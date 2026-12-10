"""Worker dedicado em thread COM MTA para Windows UI Automation (comtypes).

Garantias de segurança embutidas:
- Ignora completamente janelas marcadas como sensíveis na política.
- Nunca lê ValuePattern / texto de controles com IsPassword=True ou ES_PASSWORD.
- Detecta telas de Windows Hello / UAC / 2FA e sinaliza pausa para ação humana.
- Tempo máximo rígido por varredura para evitar travamento por apps lentos.
"""

from __future__ import annotations

import concurrent.futures
import queue
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

from win_computer_use.desktop.windows_api import (
    Rect,
    get_foreground_window_info,
    is_hwnd_password_edit,
    list_windows,
)
from win_computer_use.security.policy import PolicyConfig

# ControlTypeIds oficiais do Microsoft UI Automation
_CONTROL_TYPE_NAMES: dict[int, str] = {
    50000: "Button",
    50001: "Calendar",
    50002: "CheckBox",
    50003: "ComboBox",
    50004: "Edit",
    50005: "Hyperlink",
    50006: "Image",
    50007: "ListItem",
    50008: "List",
    50009: "Menu",
    50010: "MenuBar",
    50011: "MenuItem",
    50012: "ProgressBar",
    50013: "RadioButton",
    50014: "ScrollBar",
    50015: "Slider",
    50016: "Spinner",
    50017: "StatusBar",
    50018: "Tab",
    50019: "TabItem",
    50020: "Text",
    50021: "ToolBar",
    50022: "ToolTip",
    50023: "Tree",
    50024: "TreeItem",
    50025: "Custom",
    50026: "Group",
    50027: "Thumb",
    50028: "DataGrid",
    50029: "DataItem",
    50030: "Document",
    50031: "SplitButton",
    50032: "Window",
    50033: "Pane",
    50034: "Header",
    50035: "HeaderItem",
    50036: "Table",
    50037: "TitleBar",
    50038: "Separator",
}

_INTERACTIVE_TYPES = frozenset(
    {
        50000,  # Button
        50002,  # CheckBox
        50003,  # ComboBox
        50004,  # Edit
        50005,  # Hyperlink
        50007,  # ListItem
        50011,  # MenuItem
        50013,  # RadioButton
        50015,  # Slider
        50016,  # Spinner
        50019,  # TabItem
        50024,  # TreeItem
        50030,  # Document
        50031,  # SplitButton
    }
)

_UIA_VALUE_PATTERN_ID = 10002


@dataclass(frozen=True)
class UIElementInfo:
    element_id: int
    control_type: str
    name: str
    automation_id: str
    enabled: bool
    is_password: bool
    value: str | None
    rect: Rect
    center_x: int
    center_y: int

    def to_dict(self) -> dict[str, object]:
        data: dict[str, object] = {
            "id": self.element_id,
            "type": "PasswordField" if self.is_password else self.control_type,
            "name": self.name,
            "enabled": self.enabled,
            "center": [self.center_x, self.center_y],
            "rect": self.rect.to_dict(),
        }
        if self.automation_id:
            data["automation_id"] = self.automation_id
        if self.is_password:
            data["is_password"] = True
            data["value"] = "<MASKED_PASSWORD>"
        elif self.value:
            data["value"] = self.value
        return data


@dataclass
class UISnapshotResult:
    window_title: str
    window_process: str
    window_hwnd: int
    elements: list[UIElementInfo]
    redacted_windows: list[str]
    requires_human_handoff: bool
    handoff_reason: str | None = None
    truncated: bool = False


class _SharedUIAEngine:
    """Mantém um único apartamento COM MTA por processo para evitar teardown/RPC_E_DISCONNECTED."""

    def __init__(self) -> None:
        self._queue: queue.Queue[tuple[Callable[[Any, Any], Any], concurrent.futures.Future]] = queue.Queue()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def _ensure_started(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._thread = threading.Thread(
                target=self._worker_loop,
                name="win-cu-uia-mta",
                daemon=True,
            )
            self._thread.start()

    def _worker_loop(self) -> None:
        already_imported = "comtypes" in sys.modules
        if not already_imported and not hasattr(sys, "coinit_flags"):
            sys.coinit_flags = 0  # COINIT_MULTITHREADED

        import comtypes
        import comtypes.client

        if already_imported:
            comtypes.CoInitializeEx(comtypes.COINIT_MULTITHREADED)

        uia = None
        ui_mod = None
        try:
            ui_mod = comtypes.client.GetModule("UIAutomationCore.dll")
            try:
                uia = comtypes.client.CreateObject(
                    "{e22ad333-b25f-460c-83d0-0581107395c9}",
                    interface=ui_mod.IUIAutomation,
                )
            except Exception:
                uia = comtypes.client.CreateObject(
                    "{ff48dba4-60ef-4201-aa87-54103eef594e}",
                    interface=ui_mod.IUIAutomation,
                )
        except Exception as exc:
            init_err = exc
        else:
            init_err = None

        while True:
            fn, fut = self._queue.get()
            if fut.cancelled():
                continue
            if init_err is not None:
                fut.set_exception(RuntimeError(f"Falha ao inicializar UIAutomation COM: {init_err}"))
                continue
            try:
                fut.set_result(fn(uia, ui_mod))
            except Exception as exc:
                fut.set_exception(exc)

    def submit(self, fn: Callable[[Any, Any], Any], *, timeout: float = 8.0) -> Any:
        self._ensure_started()
        fut: concurrent.futures.Future = concurrent.futures.Future()
        self._queue.put((fn, fut))
        return fut.result(timeout=timeout)


_SHARED_ENGINE = _SharedUIAEngine()


class UIAutomationWorker:
    """Fachada isolada de UI Automation sobre o apartamento COM MTA compartilhado."""

    def __init__(self) -> None:
        self._last_elements: dict[int, UIElementInfo] = {}
        self._closed = False

    def _submit(self, fn: Callable[[Any, Any], Any], *, timeout: float = 8.0) -> Any:
        if self._closed:
            raise RuntimeError("UIAutomationWorker já foi encerrado.")
        return _SHARED_ENGINE.submit(fn, timeout=timeout)

    def resolve_element_id(self, element_id: int) -> UIElementInfo:
        elem = self._last_elements.get(int(element_id))
        if elem is None:
            raise ValueError(
                f"Elemento id={element_id} não encontrado no último ui_snapshot. Execute ui_snapshot primeiro."
            )
        return elem

    def is_focused_element_password(self) -> bool:
        """Verifica se o controle com foco de teclado atual é um campo de senha."""

        def _check(uia: Any, _mod: Any) -> bool:
            try:
                el = uia.GetFocusedElement()
                if el is None:
                    return False
                if bool(el.CurrentIsPassword):
                    return True
                hwnd = int(el.CurrentNativeWindowHandle or 0)
                return is_hwnd_password_edit(hwnd)
            except Exception:
                return False

        try:
            return bool(self._submit(_check, timeout=2.0))
        except Exception:
            return False

    def snapshot_foreground(
        self,
        policy: PolicyConfig,
        *,
        hwnd: int | None = None,
        max_elements: int = 120,
        max_depth: int = 7,
        time_budget_seconds: float = 3.5,
    ) -> UISnapshotResult:
        """Extrai árvore interativa da janela ativa/especificada respeitando privacidade."""
        visible_windows = list_windows(include_minimized=False)
        redacted: list[str] = []

        # Detecta janelas sensíveis e telas que exigem autenticação humana (Windows Hello/UAC/2FA)
        for w in visible_windows:
            if policy.is_sensitive_window(w.title, w.process_name):
                redacted.append(f"{w.process_name}: {w.title[:80]}")

        target = None
        if hwnd is not None:
            for w in visible_windows:
                if w.hwnd == int(hwnd):
                    target = w
                    break
            if target is None:
                raise ValueError(f"Janela visível com HWND={hwnd} não encontrada.")
        else:
            target = get_foreground_window_info()

        if target is None:
            return UISnapshotResult(
                window_title="",
                window_process="",
                window_hwnd=0,
                elements=[],
                redacted_windows=redacted,
                requires_human_handoff=False,
            )

        if policy.is_human_auth_window(target.title, target.process_name):
            return UISnapshotResult(
                window_title=target.title,
                window_process=target.process_name,
                window_hwnd=target.hwnd,
                elements=[],
                redacted_windows=redacted,
                requires_human_handoff=True,
                handoff_reason=(
                    f"Tela de autenticação humana detectada ({target.process_name}: {target.title}). "
                    "Pausa obrigatória para o usuário concluir Windows Hello / 2FA / UAC."
                ),
            )

        if policy.is_sensitive_window(target.title, target.process_name):
            return UISnapshotResult(
                window_title="[PRIVADO / OCULTADO]",
                window_process=target.process_name,
                window_hwnd=target.hwnd,
                elements=[],
                redacted_windows=redacted,
                requires_human_handoff=False,
                handoff_reason="Janela protegida pela política de privacidade — árvore UIA omitida.",
            )

        def _walk(uia: Any, ui_mod: Any) -> tuple[list[UIElementInfo], bool]:
            root = uia.ElementFromHandle(target.hwnd)
            if root is None:
                return [], False

            walker = uia.ControlViewWalker
            elements: list[UIElementInfo] = []
            truncated = False
            deadline = time.monotonic() + max(0.5, float(time_budget_seconds))
            stack: list[tuple[Any, int]] = [(root, 0)]

            while stack:
                if time.monotonic() >= deadline or len(elements) >= max_elements:
                    truncated = True
                    break
                node, depth = stack.pop()
                try:
                    offscreen = bool(node.CurrentIsOffscreen)
                except Exception:
                    offscreen = False
                if offscreen:
                    continue

                try:
                    ctype_id = int(node.CurrentControlType)
                except Exception:
                    ctype_id = 0

                if depth > 0 and ctype_id in _INTERACTIVE_TYPES:
                    elem_info = self._extract_element(node, ui_mod, len(elements) + 1, ctype_id)
                    if elem_info is not None:
                        elements.append(elem_info)

                if depth < max_depth:
                    children: list[Any] = []
                    try:
                        child = walker.GetFirstChildElement(node)
                        while child is not None and len(children) < 80:
                            children.append(child)
                            child = walker.GetNextSiblingElement(child)
                    except Exception:
                        pass
                    for c in reversed(children):
                        stack.append((c, depth + 1))

            return elements, truncated

        elements, truncated = self._submit(_walk, timeout=time_budget_seconds + 4.0)
        self._last_elements = {el.element_id: el for el in elements}
        return UISnapshotResult(
            window_title=target.title,
            window_process=target.process_name,
            window_hwnd=target.hwnd,
            elements=elements,
            redacted_windows=redacted,
            requires_human_handoff=False,
            truncated=truncated,
        )

    @staticmethod
    def _extract_element(
        node: Any,
        ui_mod: Any,
        element_id: int,
        ctype_id: int,
    ) -> UIElementInfo | None:
        try:
            br = node.CurrentBoundingRectangle
            rect = Rect(int(br.left), int(br.top), int(br.right), int(br.bottom))
        except Exception:
            return None
        if rect.width <= 1 or rect.height <= 1:
            return None

        try:
            name = (node.CurrentName or "").strip()[:120]
        except Exception:
            name = ""
        try:
            auto_id = (node.CurrentAutomationId or "").strip()[:80]
        except Exception:
            auto_id = ""
        try:
            enabled = bool(node.CurrentIsEnabled)
        except Exception:
            enabled = True
        try:
            is_pwd = bool(node.CurrentIsPassword)
        except Exception:
            is_pwd = False
        if not is_pwd:
            try:
                nhwnd = int(node.CurrentNativeWindowHandle or 0)
                is_pwd = is_hwnd_password_edit(nhwnd)
            except Exception:
                pass

        # REGRA ABSOLUTA: jamais ler valor de campo de senha
        value_preview: str | None = None
        if not is_pwd and ctype_id in (50003, 50004):  # ComboBox / Edit
            try:
                raw_pat = node.GetCurrentPattern(_UIA_VALUE_PATTERN_ID)
                if raw_pat:
                    val_pat = raw_pat.QueryInterface(ui_mod.IUIAutomationValuePattern)
                    val = (val_pat.CurrentValue or "").strip()
                    if val:
                        value_preview = val[:80]
            except Exception:
                pass

        cx, cy = rect.center
        return UIElementInfo(
            element_id=element_id,
            control_type=_CONTROL_TYPE_NAMES.get(ctype_id, f"Control({ctype_id})"),
            name=name,
            automation_id=auto_id,
            enabled=enabled,
            is_password=is_pwd,
            value=value_preview,
            rect=rect,
            center_x=cx,
            center_y=cy,
        )

    def shutdown(self) -> None:
        self._closed = True
        self._last_elements.clear()
