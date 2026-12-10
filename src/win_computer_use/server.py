"""Servidor MCP WinComputerUseMCP (stdio-only, zero telemetria, fail-closed em 2 níveis)."""

from __future__ import annotations

import base64
import json
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

from mcp.server.mcpserver import MCPServer
from mcp.types import ImageContent, TextContent, ToolAnnotations

from win_computer_use import __version__
from win_computer_use.desktop.capture import capture_screen
from win_computer_use.desktop.input_win32 import DesktopInputController
from win_computer_use.desktop.uia_tree import UIAutomationWorker
from win_computer_use.desktop.windows_api import (
    focus_window as win_focus_window,
    get_window_info,
    init_dpi_awareness,
    list_displays as win_list_displays,
    list_windows as win_list_windows,
    resize_window as win_resize_window,
)
from win_computer_use.security.audit import AuditLogger
from win_computer_use.security.gate import HumanHandoffRequiredError, SecurityGate
from win_computer_use.security.policy import PolicyConfig, PolicyViolationError, load_policy
from win_computer_use.system import (
    apps_processes,
    clipboard_safe,
    powershell_restricted,
    registry_ro,
    sandbox_fs,
)

_SERVER_INSTRUCTIONS = """
WinComputerUseMCP — Servidor local de Windows Computer Use (zero telemetria, aprovação fail-closed em 2 níveis).

Diretrizes operacionais:
1. Para navegação no Google Chrome, prefira SEMPRE o servidor AgentChrome (`agent-chrome` / `agent_chrome`, Nova Janela isolada com grupos por agente).
2. Comece com list_windows / screenshot / ui_snapshot antes de agir com click, type_text ou shortcut.
3. Janelas sensíveis recebem tarja preta automática nos prints e são omitidas na árvore UIA.
4. Fluxo Blind-Login: nunca tente ler senhas nem pedir senhas em texto claro. Em telas autorizadas,
   clique na conta salva ou sugestão de preenchimento automático do gerenciador. Se o autofill não estiver
   disponível ou surgir Windows Hello / 2FA / OTP / CAPTCHA, chame request_human_action imediatamente e aguarde.
5. Ao concluir uma sequência de automação GUI, chame session_release para fechar a barra de controle.
""".strip()


class ServerRuntime:
    """Mantém o estado isolado do servidor (política, auditoria, gate, UIA e entrada)."""

    def __init__(
        self,
        *,
        policy: PolicyConfig | None = None,
        audit: AuditLogger | None = None,
        gate: SecurityGate | None = None,
        uia: UIAutomationWorker | None = None,
        agent_name: str | None = None,
    ) -> None:
        self.policy = policy or load_policy()
        self.audit = audit or AuditLogger()
        self.gate = gate or SecurityGate(self.policy, self.audit, agent_name=agent_name)
        self.uia = uia or UIAutomationWorker()
        self.input = DesktopInputController(self.policy, self.gate, self.uia)

    def shutdown(self) -> None:
        self.gate.shutdown()
        self.uia.shutdown()


def _json_text(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, indent=2)


def _find_window_by_hwnd_or_title(hwnd: int | None, title_contains: str | None) -> Any:
    if hwnd is not None:
        info = get_window_info(int(hwnd))
        if info is None:
            raise ValueError(f"Janela HWND={hwnd} não encontrada.")
        return info
    if not title_contains or not title_contains.strip():
        raise ValueError("Informe hwnd ou title_contains para identificar a janela.")
    needle = title_contains.strip().lower()
    for win in win_list_windows(include_minimized=True):
        if needle in win.title.lower() or needle in win.process_name.lower():
            return win
    raise ValueError(f"Nenhuma janela encontrada contendo {title_contains!r}.")


def build_server(runtime: ServerRuntime | None = None) -> MCPServer:
    """Constrói e registra todas as ferramentas do WinComputerUseMCP no SDK oficial mcp."""
    rt = runtime or ServerRuntime()
    init_dpi_awareness()

    @asynccontextmanager
    async def lifespan(_srv: MCPServer):
        try:
            yield
        finally:
            rt.shutdown()

    mcp = MCPServer(
        name="win-computer-use",
        title="Windows Computer Use (Local)",
        description="Automação segura de Windows desktop (zero telemetria, stdio-only, aprovação fail-closed).",
        instructions=_SERVER_INSTRUCTIONS,
        version=__version__,
        lifespan=lifespan,
    )

    def _audit_policy_violation(tool: str, tier: int, args: dict[str, Any] | None, exc: Exception) -> None:
        rt.audit.record(
            tool=tool,
            tier=tier,
            decision="policy_blocked",
            status="blocked",
            args=args,
            detail=str(exc),
        )

    # ==================================================================
    # 1. CONTROLE DE SESSÃO E HANDOFF HUMANO
    # ==================================================================

    @mcp.tool(
        name="control_status",
        description="Retorna o estado atual da sessão de controle, política ativa e atalhos de parada de emergência.",
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
    )
    def control_status() -> str:
        data = {
            "control": rt.gate.status(),
            "policy_path": str(rt.policy.source_path) if rt.policy.source_path else None,
            "allowed_directories": [str(d) for d in rt.policy.allowed_directories],
            "redact_sensitive_windows": rt.policy.redact_sensitive_windows,
            "block_personal_chrome_gui": rt.policy.block_personal_chrome_gui,
            "registry_read_only": True,
            "telemetry": "disabled_by_design",
        }
        return _json_text(data)

    @mcp.tool(
        name="session_release",
        description="Encerra a sessão ativa de controle GUI e remove imediatamente a barra visual da tela.",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False),
    )
    def session_release(reason: str = "Tarefa concluída pelo agente.") -> str:
        status = rt.gate.release(reason=reason)
        return _json_text({"released": True, "control": status})

    @mcp.tool(
        name="request_human_action",
        description=(
            "Pausa imediatamente o controle do agente e solicita ação manual do usuário "
            "(obrigatório quando surgir Windows Hello, UAC, 2FA/OTP, CAPTCHA ou quando o preenchimento automático não estiver disponível)."
        ),
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False),
    )
    def request_human_action(reason: str) -> str:
        status = rt.gate.pause_for_human(reason, tool="request_human_action")
        return _json_text(
            {
                "paused_for_human": True,
                "reason": reason,
                "control": status,
                "next_step": "Aguarde o usuário concluir a etapa manualmente e confirmar antes de retomar.",
            }
        )

    # ==================================================================
    # 2. OBSERVAÇÃO VISUAL, MONITORES, JANELAS E UI AUTOMATION (TIER 0)
    # ==================================================================

    @mcp.tool(
        name="list_displays",
        description="Lista os monitores ativos do Windows e suas coordenadas físicas exatas.",
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
    )
    def list_displays() -> str:
        displays = [d.to_dict() for d in win_list_displays()]
        rt.audit.record(tool="list_displays", tier=0, decision="allowed", status="ok")
        return _json_text({"displays": displays})

    @mcp.tool(
        name="list_windows",
        description="Lista janelas visíveis do Windows em ordem Z, sinalizando quais são sensíveis ou protegidas.",
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
    )
    def list_windows(include_minimized: bool = False) -> str:
        windows = win_list_windows(include_minimized=include_minimized)
        out = []
        for w in windows:
            sensitive = rt.policy.is_sensitive_window(w.title, w.process_name)
            human_auth = rt.policy.is_human_auth_window(w.title, w.process_name)
            chrome_blocked = rt.policy.is_personal_chrome_blocked(w.title, w.process_name)
            item = w.to_dict()
            if sensitive:
                item["title"] = "[PRIVADO / OCULTADO]"
            item["sensitive_redacted"] = sensitive
            item["human_auth_required"] = human_auth
            item["chrome_gui_blocked"] = chrome_blocked
            out.append(item)
        rt.audit.record(tool="list_windows", tier=0, decision="allowed", status="ok")
        return _json_text({"count": len(out), "windows": out})

    @mcp.tool(
        name="screenshot",
        description=(
            "Captura screenshot PNG da tela (ou monitor/região específica) com tarja preta automática "
            "sobre janelas sensíveis. Retorna metadados de escala/origem para conversão exata de coordenadas."
        ),
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
    )
    def screenshot(
        display_index: int | None = None,
        region: list[int] | None = None,
        max_dimension: int | None = None,
    ) -> list[TextContent | ImageContent]:
        res = capture_screen(
            rt.policy,
            display_index=display_index,
            region=region,
            max_dimension=max_dimension,
        )
        rt.audit.record(
            tool="screenshot",
            tier=0,
            decision="allowed",
            status="ok",
            args={"display_index": display_index, "region": region},
            detail=f"redacted={len(res.redacted_windows)}",
        )
        meta = {
            "origin_x": res.origin_x,
            "origin_y": res.origin_y,
            "capture_width": res.capture_width,
            "capture_height": res.capture_height,
            "image_width": res.image_width,
            "image_height": res.image_height,
            "scale_x": round(res.scale_x, 4),
            "scale_y": round(res.scale_y, 4),
            "coordinate_formula": "screen_x = origin_x + round(img_x * scale_x); screen_y = origin_y + round(img_y * scale_y)",
            "redacted_windows_count": len(res.redacted_windows),
        }
        b64 = base64.b64encode(res.png_bytes).decode("ascii")
        return [
            TextContent(type="text", text=_json_text(meta)),
            ImageContent(type="image", data=b64, mimeType="image/png"),
        ]

    @mcp.tool(
        name="ui_snapshot",
        description=(
            "Extrai a árvore interativa Windows UI Automation da janela ativa (ou HWND especificado) "
            "com IDs clicáveis. Oculta janelas sensíveis, jamais lê campos de senha e sinaliza telas de Windows Hello / 2FA."
        ),
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
    )
    def ui_snapshot(
        hwnd: int | None = None,
        max_elements: int = 120,
        max_depth: int = 7,
    ) -> str:
        snap = rt.uia.snapshot_foreground(
            rt.policy,
            hwnd=hwnd,
            max_elements=max(10, min(250, int(max_elements))),
            max_depth=max(1, min(12, int(max_depth))),
        )
        if snap.requires_human_handoff:
            rt.gate.pause_for_human(snap.handoff_reason or "Autenticação humana detectada.", tool="ui_snapshot")
        rt.audit.record(
            tool="ui_snapshot",
            tier=0,
            decision="handoff" if snap.requires_human_handoff else "allowed",
            status="ok",
            target_window=f"{snap.window_process}: {snap.window_title}",
            detail=f"elements={len(snap.elements)}",
        )
        return _json_text(
            {
                "window": {
                    "hwnd": snap.window_hwnd,
                    "title": snap.window_title,
                    "process": snap.window_process,
                },
                "requires_human_handoff": snap.requires_human_handoff,
                "handoff_reason": snap.handoff_reason,
                "redacted_windows_count": len(snap.redacted_windows),
                "truncated": snap.truncated,
                "elements_count": len(snap.elements),
                "elements": [el.to_dict() for el in snap.elements],
            }
        )

    @mcp.tool(
        name="wait",
        description="Aguarda uma quantidade limitada de segundos (máximo configurado em policy.json).",
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
    )
    def wait(seconds: float = 1.0) -> str:
        sec = float(seconds)
        if sec <= 0 or sec > rt.policy.max_wait_seconds:
            raise ValueError(f"seconds deve estar entre 0.1 e {rt.policy.max_wait_seconds}.")
        time.sleep(sec)
        return _json_text({"waited_seconds": sec})

    # ==================================================================
    # 3. ENTRADA GUI E CONTROLE DE JANELAS (TIER 1 — SESSÃO FAIL-CLOSED)
    # ==================================================================

    def _resolve_xy(x: int | None, y: int | None, element_id: int | None) -> tuple[int, int]:
        if element_id is not None:
            el = rt.uia.resolve_element_id(element_id)
            return el.center_x, el.center_y
        if x is None or y is None:
            raise ValueError("Informe (x e y) ou element_id obtido do último ui_snapshot.")
        return int(x), int(y)

    @mcp.tool(
        name="click",
        description="Clica com o mouse em (x, y) ou em um element_id do último ui_snapshot. Exige sessão Tier 1 aprovada.",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    )
    def click(
        x: int | None = None,
        y: int | None = None,
        element_id: int | None = None,
        button: Literal["left", "right", "middle"] = "left",
        clicks: int = 1,
    ) -> str:
        tx, ty = _resolve_xy(x, y, element_id)
        call_args = {"x": tx, "y": ty, "button": button, "clicks": clicks}
        try:
            win_label = rt.input.preview_point_target(tx, ty, tool="click")
        except PolicyViolationError as exc:
            _audit_policy_violation("click", 1, call_args, exc)
            raise
        rt.gate.require_tier1_session(tool="click", args=call_args, target_window=win_label)
        target = rt.input.click(tx, ty, button=button, clicks=clicks)
        rt.audit.record(tool="click", tier=1, decision="allowed", status="ok", args=call_args, target_window=target)
        return _json_text({"clicked": [tx, ty], "button": button, "clicks": clicks, "target_window": target})

    @mcp.tool(
        name="move",
        description="Move o ponteiro do mouse suavemente até (x, y) ou element_id. Exige sessão Tier 1 aprovada.",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False),
    )
    def move(x: int | None = None, y: int | None = None, element_id: int | None = None) -> str:
        tx, ty = _resolve_xy(x, y, element_id)
        call_args = {"x": tx, "y": ty}
        try:
            win_label = rt.input.preview_point_target(tx, ty, tool="move")
        except PolicyViolationError as exc:
            _audit_policy_violation("move", 1, call_args, exc)
            raise
        rt.gate.require_tier1_session(tool="move", args=call_args, target_window=win_label)
        target = rt.input.move(tx, ty)
        rt.audit.record(tool="move", tier=1, decision="allowed", status="ok", args=call_args, target_window=target)
        return _json_text({"moved_to": [tx, ty], "target_window": target})

    @mcp.tool(
        name="drag",
        description="Arrasta o mouse de (from_x, from_y) até (to_x, to_y) com liberação segura garantida. Exige sessão Tier 1.",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    )
    def drag(
        from_x: int,
        from_y: int,
        to_x: int,
        to_y: int,
        duration_seconds: float = 0.35,
    ) -> str:
        call_args = {"from": [from_x, from_y], "to": [to_x, to_y]}
        try:
            win_label = rt.input.preview_point_target(from_x, from_y, tool="drag")
            rt.input.preview_point_target(to_x, to_y, tool="drag")
        except PolicyViolationError as exc:
            _audit_policy_violation("drag", 1, call_args, exc)
            raise
        rt.gate.require_tier1_session(tool="drag", args=call_args, target_window=win_label)
        target = rt.input.drag(from_x, from_y, to_x, to_y, duration_seconds=duration_seconds)
        rt.audit.record(tool="drag", tier=1, decision="allowed", status="ok", args=call_args, target_window=target)
        return _json_text({"dragged_from": [from_x, from_y], "dragged_to": [to_x, to_y], "target_window": target})

    @mcp.tool(
        name="scroll",
        description="Rola a tela na direção indicada ('up', 'down', 'left', 'right') na posição atual ou em (x, y) / element_id.",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False),
    )
    def scroll(
        direction: Literal["up", "down", "left", "right"] = "down",
        clicks: int = 3,
        x: int | None = None,
        y: int | None = None,
        element_id: int | None = None,
    ) -> str:
        tx, ty = (None, None)
        if element_id is not None or (x is not None and y is not None):
            tx, ty = _resolve_xy(x, y, element_id)
        call_args = {"direction": direction, "clicks": clicks, "x": tx, "y": ty}
        try:
            win_label = (
                rt.input.preview_point_target(tx, ty, tool="scroll")
                if (tx is not None and ty is not None)
                else rt.input.preview_foreground_target(tool="scroll")
            )
        except PolicyViolationError as exc:
            _audit_policy_violation("scroll", 1, call_args, exc)
            raise
        rt.gate.require_tier1_session(tool="scroll", args=call_args, target_window=win_label)
        target = rt.input.scroll(x=tx, y=ty, direction=direction, clicks=clicks)
        rt.audit.record(tool="scroll", tier=1, decision="allowed", status="ok", args={"direction": direction, "clicks": clicks}, target_window=target)
        return _json_text({"scrolled": direction, "clicks": clicks, "target_window": target})

    @mcp.tool(
        name="type_text",
        description=(
            "Digita texto diretamente via Win32 SendInput KEYEVENTF_UNICODE (nunca usa clipboard nem polui histórico Win+V). "
            "Recusa digitar em campos de senha (Blind-Login) e limpa com Home->Shift+End->Backspace quando clear=True."
        ),
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    )
    def type_text(
        text: str,
        x: int | None = None,
        y: int | None = None,
        element_id: int | None = None,
        clear: bool = False,
        press_enter: bool = False,
    ) -> str:
        tx, ty = (None, None)
        if element_id is not None or (x is not None and y is not None):
            tx, ty = _resolve_xy(x, y, element_id)
        call_args = {"text": text, "x": tx, "y": ty, "clear": clear}
        try:
            win_label = (
                rt.input.preview_point_target(tx, ty, tool="type_text")
                if (tx is not None and ty is not None)
                else rt.input.preview_foreground_target(tool="type_text")
            )
        except PolicyViolationError as exc:
            _audit_policy_violation("type_text", 1, call_args, exc)
            raise
        rt.gate.require_tier1_session(tool="type_text", args=call_args, target_window=win_label)
        target = rt.input.type_text(text, x=tx, y=ty, clear=clear, press_enter=press_enter)
        rt.audit.record(
            tool="type_text",
            tier=1,
            decision="allowed",
            status="ok",
            args={"text": text, "x": tx, "y": ty, "clear": clear, "press_enter": press_enter},
            target_window=target,
        )
        return _json_text({"typed_chars": len(text), "clear": clear, "press_enter": press_enter, "target_window": target})

    @mcp.tool(
        name="shortcut",
        description="Executa combinação segura de teclas (ex.: 'ctrl+c', 'ctrl+s', 'alt+tab'). Bloqueia atalhos perigosos (win+r, ctrl+alt+del, win+l, etc.).",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    )
    def shortcut(combo: str) -> str:
        try:
            win_label = rt.input.preview_foreground_target(tool="shortcut")
            fg_proc = win_label.split(":", 1)[0].strip() if ":" in win_label else ""
            rt.policy.validate_shortcut(combo, foreground_process=fg_proc)
        except PolicyViolationError as exc:
            _audit_policy_violation("shortcut", 1, {"combo": combo}, exc)
            raise
        rt.gate.require_tier1_session(tool="shortcut", args={"combo": combo}, target_window=win_label)
        canonical, target = rt.input.shortcut(combo)
        rt.audit.record(tool="shortcut", tier=1, decision="allowed", status="ok", args={"combo": canonical}, target_window=target)
        return _json_text({"pressed": canonical, "target_window": target})

    @mcp.tool(
        name="focus_window",
        description="Restaura e traz uma janela permitida para primeiro plano por HWND ou trecho do título.",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False),
    )
    def focus_window(hwnd: int | None = None, title_contains: str | None = None) -> str:
        win = _find_window_by_hwnd_or_title(hwnd, title_contains)
        try:
            rt.input.assert_window_allowed(win.title, win.process_name, tool="focus_window")
        except PolicyViolationError as exc:
            _audit_policy_violation("focus_window", 1, {"hwnd": win.hwnd}, exc)
            raise
        rt.gate.require_tier1_session(
            tool="focus_window",
            args={"hwnd": win.hwnd},
            target_window=f"{win.process_name}: {win.title}",
        )
        ok = win_focus_window(win.hwnd)
        rt.audit.record(tool="focus_window", tier=1, decision="allowed", status="ok" if ok else "partial", target_window=f"{win.process_name}: {win.title}")
        return _json_text({"focused": ok, "hwnd": win.hwnd, "title": win.title, "process": win.process_name})

    @mcp.tool(
        name="resize_window",
        description="Move e/ou redimensiona uma janela permitida por HWND ou trecho do título.",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False),
    )
    def resize_window(
        hwnd: int | None = None,
        title_contains: str | None = None,
        x: int | None = None,
        y: int | None = None,
        width: int | None = None,
        height: int | None = None,
    ) -> str:
        win = _find_window_by_hwnd_or_title(hwnd, title_contains)
        call_args = {"hwnd": win.hwnd, "x": x, "y": y, "width": width, "height": height}
        try:
            rt.input.assert_window_allowed(win.title, win.process_name, tool="resize_window")
        except PolicyViolationError as exc:
            _audit_policy_violation("resize_window", 1, call_args, exc)
            raise
        rt.gate.require_tier1_session(
            tool="resize_window",
            args=call_args,
            target_window=f"{win.process_name}: {win.title}",
        )
        rect = win_resize_window(win.hwnd, x=x, y=y, width=width, height=height)
        rt.audit.record(tool="resize_window", tier=1, decision="allowed", status="ok", target_window=f"{win.process_name}: {win.title}")
        return _json_text({"hwnd": win.hwnd, "title": win.title, "rect": rect.to_dict()})

    # ==================================================================
    # 4. APPS E PROCESSOS
    # ==================================================================

    @mcp.tool(
        name="list_processes",
        description="Lista processos em execução no Windows (somente leitura), indicando quais são protegidos.",
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
    )
    def list_processes(
        name_filter: str | None = None,
        sort_by: Literal["memory", "cpu", "name"] = "memory",
        limit: int = 25,
    ) -> str:
        procs = apps_processes.list_processes(rt.policy, name_filter=name_filter, sort_by=sort_by, limit=limit)
        rt.audit.record(tool="list_processes", tier=0, decision="allowed", status="ok", args={"name_filter": name_filter})
        return _json_text({"count": len(procs), "processes": procs})

    @mcp.tool(
        name="launch_app",
        description=(
            "Abre um aplicativo da allowlist (Tier 1) ou um executável .exe/.lnk por caminho absoluto "
            "(exige confirmação individual Tier 2)."
        ),
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    )
    def launch_app(target: str, args: list[str] | None = None) -> str:
        try:
            res = apps_processes.launch_app(target, rt.policy, rt.gate, args=args)
        except PolicyViolationError as exc:
            _audit_policy_violation("launch_app", 2, {"target": target}, exc)
            raise
        rt.audit.record(tool="launch_app", tier=1 if res["allowlisted"] else 2, decision="allowed", status="ok", args={"target": target})
        return _json_text(res)

    @mcp.tool(
        name="terminate_process",
        description="Encerra um processo não-crítico do usuário pelo PID. Bloqueia processos de sistema/antivírus/IDE e exige confirmação individual Tier 2.",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    )
    def terminate_process(pid: int, force: bool = False) -> str:
        try:
            res = apps_processes.terminate_process(pid, rt.policy, rt.gate, force=force)
        except PolicyViolationError as exc:
            _audit_policy_violation("terminate_process", 2, {"pid": pid, "force": force}, exc)
            raise
        rt.audit.record(tool="terminate_process", tier=2, decision="allowed", status="ok", args={"pid": pid, "force": force})
        return _json_text(res)

    # ==================================================================
    # 5. ARQUIVOS EM SANDBOX + LIXEIRA DO WINDOWS
    # ==================================================================

    @mcp.tool(
        name="fs_list",
        description="Lista arquivos e pastas estritamente dentro das pastas liberadas em policy.json, omitindo itens sensíveis.",
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
    )
    def fs_list(path: str, pattern: str | None = None, recursive: bool = False) -> str:
        try:
            res = sandbox_fs.fs_list(rt.policy, path, pattern=pattern, recursive=recursive)
        except PolicyViolationError as exc:
            _audit_policy_violation("fs_list", 0, {"path": path, "pattern": pattern}, exc)
            raise
        rt.audit.record(tool="fs_list", tier=0, decision="allowed", status="ok", args={"path": path, "pattern": pattern})
        return _json_text(res)

    @mcp.tool(
        name="fs_read",
        description="Lê texto de um arquivo estritamente dentro das pastas liberadas (bloqueia arquivos sensíveis como .env, .pem, .key, credenciais).",
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
    )
    def fs_read(
        path: str,
        offset_line: int | None = None,
        limit_lines: int | None = None,
    ) -> str:
        try:
            res = sandbox_fs.fs_read(rt.policy, path, offset_line=offset_line, limit_lines=limit_lines)
        except PolicyViolationError as exc:
            _audit_policy_violation("fs_read", 0, {"path": path}, exc)
            raise
        rt.audit.record(tool="fs_read", tier=0, decision="allowed", status="ok", args={"path": path})
        return _json_text(res)

    @mcp.tool(
        name="fs_write",
        description="Cria ou atualiza arquivo de texto estritamente dentro das pastas liberadas. Exige sessão Tier 1.",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    )
    def fs_write(path: str, content: str, append: bool = False, create_parents: bool = True) -> str:
        call_args = {"path": path, "content": content, "append": append}
        try:
            rt.policy.validate_filesystem_path(path, allow_directory=False)
        except PolicyViolationError as exc:
            _audit_policy_violation("fs_write", 1, call_args, exc)
            raise
        rt.gate.require_tier1_session(tool="fs_write", args=call_args)
        res = sandbox_fs.fs_write(rt.policy, path, content, append=append, create_parents=create_parents)
        rt.audit.record(tool="fs_write", tier=1, decision="allowed", status="ok", args=call_args)
        return _json_text(res)

    @mcp.tool(
        name="fs_copy",
        description="Copia arquivo ou pasta estritamente entre pastas liberadas. Exige sessão Tier 1.",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False),
    )
    def fs_copy(source: str, destination: str, overwrite: bool = False) -> str:
        call_args = {"source": source, "destination": destination}
        try:
            rt.policy.validate_filesystem_path(source, allow_directory=True)
            rt.policy.validate_filesystem_path(destination, allow_directory=True)
        except PolicyViolationError as exc:
            _audit_policy_violation("fs_copy", 1, call_args, exc)
            raise
        rt.gate.require_tier1_session(tool="fs_copy", args=call_args)
        res = sandbox_fs.fs_copy(rt.policy, source, destination, overwrite=overwrite)
        rt.audit.record(tool="fs_copy", tier=1, decision="allowed", status="ok", args=call_args)
        return _json_text(res)

    @mcp.tool(
        name="fs_move",
        description="Move ou renomeia arquivo/pasta estritamente entre pastas liberadas. Exige sessão Tier 1.",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    )
    def fs_move(source: str, destination: str, overwrite: bool = False) -> str:
        call_args = {"source": source, "destination": destination}
        try:
            rt.policy.validate_filesystem_path(source, allow_directory=True)
            rt.policy.validate_filesystem_path(destination, allow_directory=True)
        except PolicyViolationError as exc:
            _audit_policy_violation("fs_move", 1, call_args, exc)
            raise
        rt.gate.require_tier1_session(tool="fs_move", args=call_args)
        res = sandbox_fs.fs_move(rt.policy, source, destination, overwrite=overwrite)
        rt.audit.record(tool="fs_move", tier=1, decision="allowed", status="ok", args=call_args)
        return _json_text(res)

    @mcp.tool(
        name="fs_delete_to_recycle_bin",
        description="Move um arquivo ou pasta dentro das pastas liberadas para a Lixeira do Windows (reversível; nunca exclusão permanente). Exige confirmação individual Tier 2.",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    )
    def fs_delete_to_recycle_bin(path: str) -> str:
        try:
            target = sandbox_fs.validate_recycle_target(rt.policy, path)
        except PolicyViolationError as exc:
            _audit_policy_violation("fs_delete_to_recycle_bin", 2, {"path": path}, exc)
            raise
        rt.gate.require_tier2_action(
            tool="fs_delete_to_recycle_bin",
            action_title="Mover item para a Lixeira do Windows",
            details=f"Caminho a enviar para a Lixeira (reversível):\n{target}",
            args={"path": str(target)},
        )
        res = sandbox_fs.fs_delete_to_recycle_bin(rt.policy, str(target))
        rt.audit.record(tool="fs_delete_to_recycle_bin", tier=2, decision="allowed", status="ok", args={"path": str(target)})
        return _json_text(res)

    # ==================================================================
    # 6. ÁREA DE TRANSFERÊNCIA CONTROLADA (SEM WIN+V, SEM LOG EM CLARO)
    # ==================================================================

    @mcp.tool(
        name="clipboard_get",
        description="Lê o texto atual da área de transferência do Windows. Exige sessão Tier 1 aprovada e nunca grava o conteúdo no log de auditoria.",
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
    )
    def clipboard_get() -> str:
        rt.gate.require_tier1_session(tool="clipboard_get")
        text = clipboard_safe.clipboard_get()
        rt.audit.record(tool="clipboard_get", tier=1, decision="allowed", status="ok", args={"clipboard": text})
        return _json_text({"length": len(text), "text": text})

    @mcp.tool(
        name="clipboard_set",
        description="Define texto na área de transferência do Windows excluindo do histórico Win+V e da sincronização na nuvem. Exige sessão Tier 1.",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False),
    )
    def clipboard_set(text: str) -> str:
        rt.gate.require_tier1_session(tool="clipboard_set", args={"clipboard": text})
        length = clipboard_safe.clipboard_set(text)
        rt.audit.record(tool="clipboard_set", tier=1, decision="allowed", status="ok", args={"clipboard": text})
        return _json_text({"set_length": length, "excluded_from_win_v_history": True})

    # ==================================================================
    # 7. REGISTRO DO WINDOWS — ESTRITAMENTE SOMENTE LEITURA (winreg)
    # ==================================================================

    @mcp.tool(
        name="registry_get",
        description="Lê um valor do Registro do Windows (100% somente leitura via winreg nativo; chaves SAM/SECURITY bloqueadas).",
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
    )
    def registry_get(hive: str, subkey: str, value_name: str = "") -> str:
        call_args = {"hive": hive, "subkey": subkey, "value_name": value_name}
        try:
            res = registry_ro.registry_get(rt.policy, hive, subkey, value_name=value_name)
        except PolicyViolationError as exc:
            _audit_policy_violation("registry_get", 0, call_args, exc)
            raise
        rt.audit.record(tool="registry_get", tier=0, decision="allowed", status="ok", args=call_args)
        return _json_text(res)

    @mcp.tool(
        name="registry_list",
        description="Lista subchaves e valores do Registro do Windows (100% somente leitura via winreg nativo).",
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
    )
    def registry_list(hive: str, subkey: str, max_items: int = 100) -> str:
        call_args = {"hive": hive, "subkey": subkey}
        try:
            res = registry_ro.registry_list(rt.policy, hive, subkey, max_items=max_items)
        except PolicyViolationError as exc:
            _audit_policy_violation("registry_list", 0, call_args, exc)
            raise
        rt.audit.record(tool="registry_list", tier=0, decision="allowed", status="ok", args=call_args)
        return _json_text(res)

    # ==================================================================
    # 8. POWERSHELL RESTRITO (DENYLIST + CONFIRMAÇÃO INDIVIDUAL TIER 2)
    # ==================================================================

    @mcp.tool(
        name="run_powershell",
        description=(
            "Executa comando PowerShell restrito (-ExecutionPolicy Restricted) fora do sandbox. "
            "Bloqueia comandos destrutivos, rede/exfiltração, persistência e ofuscação, e exige "
            "confirmação individual Tier 2 exibindo o comando completo antes de rodar."
        ),
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False),
    )
    def run_powershell(
        command: str,
        timeout_seconds: int = 20,
        working_directory: str | None = None,
    ) -> str:
        try:
            res = powershell_restricted.run_powershell(
                command,
                rt.policy,
                rt.gate,
                timeout_seconds=timeout_seconds,
                working_directory=working_directory,
            )
        except PolicyViolationError as exc:
            _audit_policy_violation("run_powershell", 2, {"command": command}, exc)
            raise
        rt.audit.record(
            tool="run_powershell",
            tier=2,
            decision="allowed",
            status="ok" if res["exit_code"] == 0 else f"exit:{res['exit_code']}",
            args={"command": command, "timeout_seconds": timeout_seconds},
        )
        return _json_text(res)

    return mcp


def run_stdio_server(agent_name: str | None = None) -> None:
    """Executa o servidor exclusivamente em modo stdio (zero HTTP/SSE/rede)."""
    server = build_server(ServerRuntime(agent_name=agent_name))
    server.run(transport="stdio")
