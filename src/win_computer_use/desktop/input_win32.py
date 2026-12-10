"""Motor de entrada física Win32 (SendInput KEYEVENTF_UNICODE, zero Win+V, Blind-Login seguro)."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import time

from win_computer_use.desktop.uia_tree import UIAutomationWorker
from win_computer_use.desktop.windows_api import (
    get_cursor_position,
    get_foreground_window_info,
    get_window_at_point,
    validate_screen_point,
)
from win_computer_use.security.gate import HumanHandoffRequiredError, SecurityGate
from win_computer_use.security.policy import PolicyConfig, PolicyViolationError

user32 = ctypes.windll.user32

INPUT_MOUSE = 0
INPUT_KEYBOARD = 1

MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004
MOUSEEVENTF_RIGHTDOWN = 0x0008
MOUSEEVENTF_RIGHTUP = 0x0010
MOUSEEVENTF_MIDDLEDOWN = 0x0020
MOUSEEVENTF_MIDDLEUP = 0x0040
MOUSEEVENTF_WHEEL = 0x0800
MOUSEEVENTF_HWHEEL = 0x01000
WHEEL_DELTA = 120

KEYEVENTF_EXTENDEDKEY = 0x0001
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004

ULONG_PTR = ctypes.c_size_t


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", wt.LONG),
        ("dy", wt.LONG),
        ("mouseData", wt.DWORD),
        ("dwFlags", wt.DWORD),
        ("time", wt.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", wt.WORD),
        ("wScan", wt.WORD),
        ("dwFlags", wt.DWORD),
        ("time", wt.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class HARDWAREINPUT(ctypes.Structure):
    _fields_ = [
        ("uMsg", wt.DWORD),
        ("wParamL", wt.WORD),
        ("wParamH", wt.WORD),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [
        ("mi", MOUSEINPUT),
        ("ki", KEYBDINPUT),
        ("hi", HARDWAREINPUT),
    ]


class INPUT(ctypes.Structure):
    _fields_ = [
        ("type", wt.DWORD),
        ("union", _INPUT_UNION),
    ]


_VK_MAP: dict[str, int] = {
    "ctrl": 0x11,
    "alt": 0x12,
    "shift": 0x10,
    "win": 0x5B,
    "enter": 0x0D,
    "tab": 0x09,
    "esc": 0x1B,
    "space": 0x20,
    "backspace": 0x08,
    "del": 0x2E,
    "insert": 0x2D,
    "home": 0x24,
    "end": 0x23,
    "pageup": 0x21,
    "pagedown": 0x22,
    "up": 0x26,
    "down": 0x28,
    "left": 0x25,
    "right": 0x27,
    "capslock": 0x14,
    "printscreen": 0x2C,
    **{f"f{i}": 0x6F + i for i in range(1, 13)},
    **{chr(c): c for c in range(ord("0"), ord("9") + 1)},
    **{chr(c).lower(): c for c in range(ord("A"), ord("Z") + 1)},
}

_EXTENDED_VKS = frozenset({0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x2D, 0x2E, 0x5B})


def _send_input(*events: INPUT) -> None:
    if not events:
        return
    user32.SendInput.argtypes = [wt.UINT, ctypes.c_void_p, ctypes.c_int]
    user32.SendInput.restype = wt.UINT
    arr = (INPUT * len(events))(*events)
    sent = user32.SendInput(len(events), ctypes.byref(arr), ctypes.sizeof(INPUT))
    if sent != len(events):
        raise OSError(f"SendInput enviou apenas {sent}/{len(events)} eventos.")


def _key_event(vk: int, *, key_up: bool = False) -> INPUT:
    flags = KEYEVENTF_KEYUP if key_up else 0
    if vk in _EXTENDED_VKS:
        flags |= KEYEVENTF_EXTENDEDKEY
    inp = INPUT(type=INPUT_KEYBOARD)
    inp.union.ki = KEYBDINPUT(wVk=vk, wScan=0, dwFlags=flags, time=0, dwExtraInfo=0)
    return inp


def _unicode_char_events(ch: str) -> list[INPUT]:
    """Codifica um caractere Unicode em eventos KEYEVENTF_UNICODE (sem usar clipboard)."""
    raw_u16 = ch.encode("utf-16-le")
    events: list[INPUT] = []
    for i in range(0, len(raw_u16), 2):
        code_unit = int.from_bytes(raw_u16[i : i + 2], "little")
        down = INPUT(type=INPUT_KEYBOARD)
        down.union.ki = KEYBDINPUT(wVk=0, wScan=code_unit, dwFlags=KEYEVENTF_UNICODE, time=0, dwExtraInfo=0)
        up = INPUT(type=INPUT_KEYBOARD)
        up.union.ki = KEYBDINPUT(
            wVk=0,
            wScan=code_unit,
            dwFlags=KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
            time=0,
            dwExtraInfo=0,
        )
        events.extend((down, up))
    return events


def _mouse_event(flags: int, mouse_data: int = 0) -> INPUT:
    inp = INPUT(type=INPUT_MOUSE)
    inp.union.mi = MOUSEINPUT(dx=0, dy=0, mouseData=mouse_data, dwFlags=flags, time=0, dwExtraInfo=0)
    return inp


class DesktopInputController:
    """Executa ações de mouse e teclado respeitando política, Kill-Switch e Blind-Login."""

    def __init__(
        self,
        policy: PolicyConfig,
        gate: SecurityGate,
        uia: UIAutomationWorker,
    ) -> None:
        self.policy = policy
        self.gate = gate
        self.uia = uia

    def assert_window_allowed(self, title: str, process_name: str, *, tool: str) -> None:
        """Aplica bloqueio de autenticação humana, janelas sensíveis e Chrome pessoal."""
        if self.policy.is_human_auth_window(title, process_name):
            self.gate.pause_for_human(
                f"Tela de autenticação humana detectada ({process_name}: {title}). Conclua manualmente e avise para retomar.",
                tool=tool,
            )
            raise HumanHandoffRequiredError(
                f"Pausa automática: janela de autenticação humana detectada ({process_name}: {title}). "
                "Solicite ao usuário concluir Windows Hello / 2FA / UAC."
            )

        if self.policy.is_sensitive_window(title, process_name):
            raise PolicyViolationError(
                f"Interação bloqueada sobre janela sensível protegida ({process_name}: {title})."
            )

        if self.policy.is_personal_chrome_blocked(title, process_name):
            raise PolicyViolationError(
                f"Interação GUI bloqueada sobre janela pessoal do Chrome ({title}). "
                "Para navegar no Chrome, utilize o servidor MCP AgentChrome na Nova Janela isolada."
            )

    def preview_point_target(self, x: int, y: int, *, tool: str) -> str:
        """Valida coordenadas e janela alvo antes de solicitar aprovação de sessão."""
        return self._check_point_target(x, y, tool=tool)

    def preview_foreground_target(self, *, tool: str) -> str:
        """Valida a janela atualmente em foco antes de solicitar aprovação de sessão."""
        fg = get_foreground_window_info()
        if fg is not None:
            self.assert_window_allowed(fg.title, fg.process_name, tool=tool)
            return f"{fg.process_name}: {fg.title}"
        return ""

    def _check_point_target(self, x: int, y: int, *, tool: str) -> str:
        validate_screen_point(x, y)
        win = get_window_at_point(x, y)
        if win is not None:
            self.assert_window_allowed(win.title, win.process_name, tool=tool)
            return f"{win.process_name}: {win.title}"
        return ""

    def move(self, x: int, y: int) -> str:
        target = self._check_point_target(x, y, tool="move")
        self.gate.checkpoint()
        cx, cy = get_cursor_position()
        steps = max(1, min(40, max(abs(x - cx), abs(y - cy)) // 25))
        for step in range(1, steps + 1):
            self.gate.checkpoint()
            nx = cx + round((x - cx) * step / steps)
            ny = cy + round((y - cy) * step / steps)
            user32.SetCursorPos(nx, ny)
            time.sleep(0.004)
        return target

    def click(self, x: int, y: int, *, button: str = "left", clicks: int = 1) -> str:
        if button not in ("left", "right", "middle"):
            raise ValueError("button deve ser 'left', 'right' ou 'middle'.")
        if clicks < 1 or clicks > 3:
            raise ValueError("clicks deve estar entre 1 e 3.")

        target = self._check_point_target(x, y, tool="click")
        self.gate.checkpoint()
        user32.SetCursorPos(x, y)
        time.sleep(0.02)

        btn_flags = {
            "left": (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
            "right": (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
            "middle": (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
        }[button]

        for i in range(clicks):
            self.gate.checkpoint()
            _send_input(_mouse_event(btn_flags[0]), _mouse_event(btn_flags[1]))
            if i < clicks - 1:
                time.sleep(0.06)
        return target

    def drag(
        self,
        from_x: int,
        from_y: int,
        to_x: int,
        to_y: int,
        *,
        duration_seconds: float = 0.35,
    ) -> str:
        if duration_seconds < 0.05 or duration_seconds > 5.0:
            raise ValueError("duration_seconds deve estar entre 0.05 e 5.0 segundos.")
        target = self._check_point_target(from_x, from_y, tool="drag")
        self._check_point_target(to_x, to_y, tool="drag")

        self.gate.checkpoint()
        user32.SetCursorPos(from_x, from_y)
        time.sleep(0.03)
        _send_input(_mouse_event(MOUSEEVENTF_LEFTDOWN))
        try:
            steps = max(4, min(100, int(duration_seconds / 0.015)))
            step_delay = duration_seconds / steps
            for step in range(1, steps + 1):
                self.gate.checkpoint()
                nx = from_x + round((to_x - from_x) * step / steps)
                ny = from_y + round((to_y - from_y) * step / steps)
                user32.SetCursorPos(nx, ny)
                time.sleep(step_delay)
        finally:
            # Garante liberação do botão esquerdo mesmo em caso de Kill-Switch
            _send_input(_mouse_event(MOUSEEVENTF_LEFTUP))
        return target

    def scroll(
        self,
        *,
        x: int | None = None,
        y: int | None = None,
        direction: str = "down",
        clicks: int = 3,
    ) -> str:
        if direction not in ("up", "down", "left", "right"):
            raise ValueError("direction deve ser 'up', 'down', 'left' ou 'right'.")
        if clicks < 1 or clicks > 30:
            raise ValueError("clicks deve estar entre 1 e 30.")

        target = ""
        if x is not None and y is not None:
            target = self._check_point_target(x, y, tool="scroll")
            self.gate.checkpoint()
            user32.SetCursorPos(x, y)
            time.sleep(0.02)
        else:
            fg = get_foreground_window_info()
            if fg:
                self.assert_window_allowed(fg.title, fg.process_name, tool="scroll")
                target = f"{fg.process_name}: {fg.title}"

        flag = MOUSEEVENTF_WHEEL if direction in ("up", "down") else MOUSEEVENTF_HWHEEL
        sign = 1 if direction in ("up", "right") else -1
        delta = ctypes.c_uint32(sign * WHEEL_DELTA).value

        for _ in range(clicks):
            self.gate.checkpoint()
            _send_input(_mouse_event(flag, mouse_data=delta))
            time.sleep(0.02)
        return target

    def type_text(
        self,
        text: str,
        *,
        x: int | None = None,
        y: int | None = None,
        clear: bool = False,
        press_enter: bool = False,
    ) -> str:
        """Digita texto via KEYEVENTF_UNICODE (zero clipboard / zero histórico Win+V).

        Respeita Blind-Login: recusa digitar senhas cruas em campos IsPassword —
        para logins autorizados, use o clique no preenchimento automático do gerenciador
        ou pause para o usuário digitar manualmente.
        """
        if len(text) > self.policy.max_type_length:
            raise ValueError(f"Texto excede o limite máximo de {self.policy.max_type_length} caracteres.")

        target = ""
        if x is not None and y is not None:
            target = self.click(x, y, button="left", clicks=1)
            time.sleep(0.08)
        else:
            fg = get_foreground_window_info()
            if fg:
                self.assert_window_allowed(fg.title, fg.process_name, tool="type_text")
                target = f"{fg.process_name}: {fg.title}"

        # Proteção Blind-Login: jamais aceitar digitação de senha crua em campo de senha
        if self.uia.is_focused_element_password():
            self.gate.pause_for_human(
                "Campo de senha detectado com foco. Por segurança (Blind-Login), senhas não transitam "
                "no contexto do agente: use preenchimento automático autorizado ou conclua manualmente.",
                tool="type_text",
            )
            raise HumanHandoffRequiredError(
                "Campo de senha detectado: digitação direta bloqueada para manter a senha fora do contexto, "
                "do clipboard e dos logs. Use o autofill autorizado por clique ou peça ao usuário preencher."
            )

        if clear:
            self._safe_clear_line()

        delay = self.policy.type_char_delay_seconds
        for ch in text:
            self.gate.checkpoint()
            if ch == "\n":
                _send_input(_key_event(_VK_MAP["enter"]), _key_event(_VK_MAP["enter"], key_up=True))
            elif ch == "\r":
                continue
            elif ch == "\t":
                _send_input(_key_event(_VK_MAP["tab"]), _key_event(_VK_MAP["tab"], key_up=True))
            else:
                _send_input(*_unicode_char_events(ch))
            if delay > 0:
                time.sleep(delay)

        if press_enter:
            self.gate.checkpoint()
            _send_input(_key_event(_VK_MAP["enter"]), _key_event(_VK_MAP["enter"], key_up=True))
        return target

    def _safe_clear_line(self) -> None:
        """Limpa campo usando Home -> Shift+End -> Backspace (nunca Ctrl+A)."""
        self.gate.checkpoint()
        _send_input(_key_event(_VK_MAP["home"]), _key_event(_VK_MAP["home"], key_up=True))
        time.sleep(0.02)
        _send_input(
            _key_event(_VK_MAP["shift"]),
            _key_event(_VK_MAP["end"]),
            _key_event(_VK_MAP["end"], key_up=True),
            _key_event(_VK_MAP["shift"], key_up=True),
        )
        time.sleep(0.02)
        _send_input(_key_event(_VK_MAP["backspace"]), _key_event(_VK_MAP["backspace"], key_up=True))
        time.sleep(0.02)

    def shortcut(self, combo: str) -> tuple[str, str]:
        """Valida e executa combinação de teclas com liberação garantida em finally."""
        fg = get_foreground_window_info()
        fg_proc = fg.process_name if fg else ""
        fg_title = fg.title if fg else ""
        if fg:
            self.assert_window_allowed(fg_title, fg_proc, tool="shortcut")

        canonical = self.policy.validate_shortcut(combo, foreground_process=fg_proc)
        parts = canonical.split("+")
        vks: list[int] = []
        for part in parts:
            vk = _VK_MAP.get(part)
            if vk is None:
                raise ValueError(f"Tecla não suportada no atalho: {part!r}")
            vks.append(vk)

        self.gate.checkpoint()
        pressed: list[int] = []
        try:
            for vk in vks:
                _send_input(_key_event(vk, key_up=False))
                pressed.append(vk)
                time.sleep(0.015)
        finally:
            for vk in reversed(pressed):
                _send_input(_key_event(vk, key_up=True))
                time.sleep(0.01)

        return canonical, f"{fg_proc}: {fg_title}" if fg else ""
