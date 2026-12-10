"""Bindings Win32 nativos via ctypes (monitores, janelas DWM, foco confiável e DPI)."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import time
from dataclasses import dataclass

import psutil

user32 = ctypes.windll.user32
gdi32 = ctypes.windll.gdi32
kernel32 = ctypes.windll.kernel32
dwmapi = ctypes.windll.dwmapi

# Assinaturas explícitas para ponteiros/handles 64-bit
user32.GetForegroundWindow.argtypes = []
user32.GetForegroundWindow.restype = wt.HWND
user32.GetAncestor.argtypes = [wt.HWND, wt.UINT]
user32.GetAncestor.restype = wt.HWND
user32.IsWindow.argtypes = [wt.HWND]
user32.IsWindow.restype = wt.BOOL
user32.IsWindowVisible.argtypes = [wt.HWND]
user32.IsWindowVisible.restype = wt.BOOL
user32.IsIconic.argtypes = [wt.HWND]
user32.IsIconic.restype = wt.BOOL
user32.ShowWindow.argtypes = [wt.HWND, ctypes.c_int]
user32.ShowWindow.restype = wt.BOOL
user32.SetForegroundWindow.argtypes = [wt.HWND]
user32.SetForegroundWindow.restype = wt.BOOL
user32.BringWindowToTop.argtypes = [wt.HWND]
user32.BringWindowToTop.restype = wt.BOOL
user32.GetWindowTextLengthW.argtypes = [wt.HWND]
user32.GetWindowTextLengthW.restype = ctypes.c_int
user32.GetWindowTextW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
user32.GetWindowTextW.restype = ctypes.c_int
user32.GetClassNameW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
user32.GetClassNameW.restype = ctypes.c_int
user32.GetWindowLongW.argtypes = [wt.HWND, ctypes.c_int]
user32.GetWindowLongW.restype = wt.LONG
user32.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
user32.GetWindowThreadProcessId.restype = wt.DWORD
user32.AttachThreadInput.argtypes = [wt.DWORD, wt.DWORD, wt.BOOL]
user32.AttachThreadInput.restype = wt.BOOL
user32.SetWindowPos.argtypes = [wt.HWND, wt.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wt.UINT]
user32.SetWindowPos.restype = wt.BOOL
user32.MoveWindow.argtypes = [wt.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wt.BOOL]
user32.MoveWindow.restype = wt.BOOL
kernel32.GetCurrentThreadId.argtypes = []
kernel32.GetCurrentThreadId.restype = wt.DWORD

# Constantes Win32
SM_XVIRTUALSCREEN = 76
SM_YVIRTUALSCREEN = 77
SM_CXVIRTUALSCREEN = 78
SM_CYVIRTUALSCREEN = 79

DWMWA_EXTENDED_FRAME_BOUNDS = 9
DWMWA_CLOAKED = 14

GA_ROOT = 2
GWL_STYLE = -16
ES_PASSWORD = 0x0020

SW_RESTORE = 9
SW_SHOW = 5
HWND_TOP = 0
SWP_NOMOVE = 0x0002
SWP_NOSIZE = 0x0001
SWP_SHOWWINDOW = 0x0040
MONITORINFOF_PRIMARY = 0x00000001

_dpi_initialized = False


class RECT(ctypes.Structure):
    _fields_ = [
        ("left", ctypes.c_long),
        ("top", ctypes.c_long),
        ("right", ctypes.c_long),
        ("bottom", ctypes.c_long),
    ]


class POINT(ctypes.Structure):
    _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]


class MONITORINFOEXW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wt.DWORD),
        ("rcMonitor", RECT),
        ("rcWork", RECT),
        ("dwFlags", wt.DWORD),
        ("szDevice", wt.WCHAR * 32),
    ]


@dataclass(frozen=True)
class Rect:
    left: int
    top: int
    right: int
    bottom: int

    @property
    def width(self) -> int:
        return max(0, self.right - self.left)

    @property
    def height(self) -> int:
        return max(0, self.bottom - self.top)

    @property
    def center(self) -> tuple[int, int]:
        return ((self.left + self.right) // 2, (self.top + self.bottom) // 2)

    def to_dict(self) -> dict[str, int]:
        return {
            "left": self.left,
            "top": self.top,
            "right": self.right,
            "bottom": self.bottom,
            "width": self.width,
            "height": self.height,
        }


@dataclass(frozen=True)
class DisplayInfo:
    index: int
    device: str
    is_primary: bool
    rect: Rect
    work_rect: Rect

    def to_dict(self) -> dict[str, object]:
        return {
            "index": self.index,
            "device": self.device,
            "is_primary": self.is_primary,
            "rect": self.rect.to_dict(),
            "work_rect": self.work_rect.to_dict(),
        }


@dataclass(frozen=True)
class WindowInfo:
    hwnd: int
    title: str
    class_name: str
    pid: int
    process_name: str
    rect: Rect
    is_minimized: bool
    is_foreground: bool
    z_order: int

    def to_dict(self) -> dict[str, object]:
        return {
            "hwnd": self.hwnd,
            "title": self.title,
            "class_name": self.class_name,
            "pid": self.pid,
            "process_name": self.process_name,
            "rect": self.rect.to_dict(),
            "is_minimized": self.is_minimized,
            "is_foreground": self.is_foreground,
            "z_order": self.z_order,
        }


def init_dpi_awareness() -> None:
    """Ativa Per-Monitor V2 DPI awareness para coordenadas físicas exatas."""
    global _dpi_initialized
    if _dpi_initialized:
        return
    _dpi_initialized = True
    try:
        # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (DPI_AWARENESS_CONTEXT)-4
        user32.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
        user32.SetProcessDpiAwarenessContext.restype = wt.BOOL
        if user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):
            return
    except Exception:
        pass
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
        return
    except Exception:
        pass
    try:
        user32.SetProcessDPIAware()
    except Exception:
        pass


def get_virtual_screen_rect() -> Rect:
    """Retorna o retângulo completo do desktop virtual (todos os monitores)."""
    init_dpi_awareness()
    left = int(user32.GetSystemMetrics(SM_XVIRTUALSCREEN))
    top = int(user32.GetSystemMetrics(SM_YVIRTUALSCREEN))
    width = int(user32.GetSystemMetrics(SM_CXVIRTUALSCREEN))
    height = int(user32.GetSystemMetrics(SM_CYVIRTUALSCREEN))
    return Rect(left, top, left + width, top + height)


def validate_screen_point(x: int, y: int) -> None:
    """Valida que (x, y) pertence aos limites reais do desktop virtual."""
    vs = get_virtual_screen_rect()
    if not (vs.left <= x < vs.right and vs.top <= y < vs.bottom):
        raise ValueError(
            f"Coordenada ({x}, {y}) fora dos limites do desktop virtual "
            f"[{vs.left}..{vs.right - 1}, {vs.top}..{vs.bottom - 1}]."
        )


def get_cursor_position() -> tuple[int, int]:
    pt = POINT()
    if user32.GetCursorPos(ctypes.byref(pt)):
        return int(pt.x), int(pt.y)
    return 0, 0


def list_displays() -> list[DisplayInfo]:
    """Enumera todos os monitores ativos ordenados (primário primeiro)."""
    init_dpi_awareness()
    displays: list[DisplayInfo] = []

    MONITORENUMPROC = ctypes.WINFUNCTYPE(
        wt.BOOL, wt.HMONITOR, wt.HDC, ctypes.POINTER(RECT), wt.LPARAM
    )

    def _callback(hmonitor, _hdc, _lprect, _lparam) -> bool:
        info = MONITORINFOEXW()
        info.cbSize = ctypes.sizeof(MONITORINFOEXW)
        if user32.GetMonitorInfoW(hmonitor, ctypes.byref(info)):
            r = info.rcMonitor
            w = info.rcWork
            displays.append(
                DisplayInfo(
                    index=len(displays),
                    device=info.szDevice,
                    is_primary=bool(info.dwFlags & MONITORINFOF_PRIMARY),
                    rect=Rect(r.left, r.top, r.right, r.bottom),
                    work_rect=Rect(w.left, w.top, w.right, w.bottom),
                )
            )
        return True

    user32.EnumDisplayMonitors(0, 0, MONITORENUMPROC(_callback), 0)
    displays.sort(key=lambda d: (not d.is_primary, d.rect.left, d.rect.top))
    return [
        DisplayInfo(
            index=idx,
            device=d.device,
            is_primary=d.is_primary,
            rect=d.rect,
            work_rect=d.work_rect,
        )
        for idx, d in enumerate(displays)
    ]


def _get_window_text(hwnd: int) -> str:
    length = int(user32.GetWindowTextLengthW(hwnd))
    if length <= 0:
        return ""
    buf = ctypes.create_unicode_buffer(length + 1)
    user32.GetWindowTextW(hwnd, buf, length + 1)
    return buf.value


def _get_class_name(hwnd: int) -> str:
    buf = ctypes.create_unicode_buffer(256)
    user32.GetClassNameW(hwnd, buf, 256)
    return buf.value


def _is_window_cloaked(hwnd: int) -> bool:
    cloaked = wt.DWORD(0)
    try:
        hr = dwmapi.DwmGetWindowAttribute(
            wt.HWND(hwnd),
            wt.DWORD(DWMWA_CLOAKED),
            ctypes.byref(cloaked),
            ctypes.sizeof(cloaked),
        )
        return hr == 0 and cloaked.value != 0
    except Exception:
        return False


def get_window_rect(hwnd: int) -> Rect:
    rect = RECT()
    try:
        hr = dwmapi.DwmGetWindowAttribute(
            wt.HWND(hwnd),
            wt.DWORD(DWMWA_EXTENDED_FRAME_BOUNDS),
            ctypes.byref(rect),
            ctypes.sizeof(rect),
        )
        if hr == 0 and rect.right > rect.left and rect.bottom > rect.top:
            return Rect(rect.left, rect.top, rect.right, rect.bottom)
    except Exception:
        pass
    if user32.GetWindowRect(wt.HWND(hwnd), ctypes.byref(rect)):
        return Rect(rect.left, rect.top, rect.right, rect.bottom)
    return Rect(0, 0, 0, 0)


def _process_name_for_pid(pid: int, cache: dict[int, str]) -> str:
    if pid in cache:
        return cache[pid]
    try:
        name = psutil.Process(pid).name()
    except Exception:
        name = ""
    cache[pid] = name
    return name


def get_window_info(hwnd: int, *, pid_cache: dict[int, str] | None = None, z_order: int = 0) -> WindowInfo | None:
    if not hwnd or not user32.IsWindow(wt.HWND(hwnd)):
        return None
    cache = pid_cache if pid_cache is not None else {}
    pid = wt.DWORD(0)
    user32.GetWindowThreadProcessId(wt.HWND(hwnd), ctypes.byref(pid))
    fg = int(user32.GetForegroundWindow() or 0)
    return WindowInfo(
        hwnd=int(hwnd),
        title=_get_window_text(hwnd),
        class_name=_get_class_name(hwnd),
        pid=int(pid.value),
        process_name=_process_name_for_pid(int(pid.value), cache),
        rect=get_window_rect(hwnd),
        is_minimized=bool(user32.IsIconic(wt.HWND(hwnd))),
        is_foreground=(int(hwnd) == fg),
        z_order=z_order,
    )


def list_windows(*, include_minimized: bool = False) -> list[WindowInfo]:
    """Lista janelas visíveis de topo em ordem Z (da frente para o fundo)."""
    init_dpi_awareness()
    results: list[WindowInfo] = []
    pid_cache: dict[int, str] = {}
    fg = int(user32.GetForegroundWindow() or 0)

    WNDENUMPROC = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

    def _cb(hwnd, _lparam) -> bool:
        h = int(hwnd)
        if not user32.IsWindowVisible(hwnd):
            return True
        if _is_window_cloaked(h):
            return True
        minimized = bool(user32.IsIconic(hwnd))
        if minimized and not include_minimized:
            return True
        title = _get_window_text(h).strip()
        if not title or "Windows Control ATIVO" in title:
            return True
        rect = get_window_rect(h)
        if not minimized and (rect.width <= 1 or rect.height <= 1):
            return True
        pid = wt.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        proc = _process_name_for_pid(int(pid.value), pid_cache)
        results.append(
            WindowInfo(
                hwnd=h,
                title=title,
                class_name=_get_class_name(h),
                pid=int(pid.value),
                process_name=proc,
                rect=rect,
                is_minimized=minimized,
                is_foreground=(h == fg),
                z_order=len(results),
            )
        )
        return True

    user32.EnumWindows(WNDENUMPROC(_cb), 0)
    return results


def get_foreground_window_info() -> WindowInfo | None:
    fg = int(user32.GetForegroundWindow() or 0)
    if not fg:
        return None
    return get_window_info(fg)


def get_window_at_point(x: int, y: int) -> WindowInfo | None:
    user32.WindowFromPoint.argtypes = [POINT]
    user32.WindowFromPoint.restype = wt.HWND
    pt = POINT(int(x), int(y))
    hwnd = int(user32.WindowFromPoint(pt) or 0)
    if not hwnd:
        return None
    root = int(user32.GetAncestor(wt.HWND(hwnd), wt.UINT(GA_ROOT)) or hwnd)
    return get_window_info(root)


def is_hwnd_password_edit(hwnd: int) -> bool:
    """Verifica o estilo Win32 ES_PASSWORD em controles nativos Edit."""
    if not hwnd:
        return False
    try:
        cls = _get_class_name(hwnd).lower()
        if "edit" not in cls:
            return False
        style = int(user32.GetWindowLongW(wt.HWND(hwnd), GWL_STYLE))
        return bool(style & ES_PASSWORD)
    except Exception:
        return False


def focus_window(hwnd: int) -> bool:
    """Restaura (se minimizada) e traz a janela para primeiro plano com foco real."""
    if not user32.IsWindow(wt.HWND(hwnd)):
        raise ValueError(f"Handle de janela inválido: {hwnd}")

    if user32.IsIconic(wt.HWND(hwnd)):
        user32.ShowWindow(wt.HWND(hwnd), SW_RESTORE)

    fg = int(user32.GetForegroundWindow() or 0)
    cur_tid = int(kernel32.GetCurrentThreadId())
    fg_tid = int(user32.GetWindowThreadProcessId(wt.HWND(fg), None)) if fg else 0
    target_tid = int(user32.GetWindowThreadProcessId(wt.HWND(hwnd), None))

    attached: list[int] = []
    try:
        user32.AllowSetForegroundWindow(ctypes.c_uint(-1))
        for tid in (fg_tid, target_tid):
            if tid and tid != cur_tid and tid not in attached:
                if user32.AttachThreadInput(cur_tid, tid, True):
                    attached.append(tid)
        user32.SetForegroundWindow(wt.HWND(hwnd))
        user32.BringWindowToTop(wt.HWND(hwnd))
        user32.SetWindowPos(
            wt.HWND(hwnd),
            wt.HWND(HWND_TOP),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
        )
    finally:
        for tid in reversed(attached):
            user32.AttachThreadInput(cur_tid, tid, False)

    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        if int(user32.GetForegroundWindow() or 0) == int(hwnd):
            return True
        time.sleep(0.05)
    return int(user32.GetForegroundWindow() or 0) == int(hwnd)


def resize_window(
    hwnd: int,
    *,
    x: int | None = None,
    y: int | None = None,
    width: int | None = None,
    height: int | None = None,
) -> Rect:
    """Move e/ou redimensiona uma janela visível."""
    if not user32.IsWindow(wt.HWND(hwnd)):
        raise ValueError(f"Handle de janela inválido: {hwnd}")
    if user32.IsIconic(wt.HWND(hwnd)):
        user32.ShowWindow(wt.HWND(hwnd), SW_RESTORE)

    current = get_window_rect(hwnd)
    nx = current.left if x is None else int(x)
    ny = current.top if y is None else int(y)
    nw = current.width if width is None else max(120, int(width))
    nh = current.height if height is None else max(80, int(height))

    if not user32.MoveWindow(wt.HWND(hwnd), nx, ny, nw, nh, True):
        raise OSError(f"Falha ao redimensionar janela HWND={hwnd}.")
    return get_window_rect(hwnd)
