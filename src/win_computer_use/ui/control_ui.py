"""Diálogo de consentimento fail-closed e barra visual de emergência em subprocesso Tkinter.

Executa sempre em processo Python separado com stdin/stdout/stderr=DEVNULL para
jamais interferir no transporte stdio JSON-RPC do servidor MCP.

Códigos de saída (consent):
- 10: allow (clique explícito em Permitir)
- 11: deny (clique em Negar, tecla Esc ou fechamento da janela)
- 12: timeout (contagem encerrada -> tratado como DENY fail-closed)
Qualquer outro código (0, 1, crash) é tratado como DENY pelo gate.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path

EXIT_ALLOW = 10
EXIT_DENY = 11
EXIT_TIMEOUT = 12


def run_consent_dialog(
    *,
    title: str,
    summary: str,
    details: str = "",
    timeout_seconds: int = 30,
    allow_label: str = "Permitir",
    deny_label: str = "Negar",
) -> str:
    """Abre o diálogo nativo fail-closed e retorna 'allow', 'deny', 'timeout' ou 'error'."""
    payload = {
        "title": title,
        "summary": summary,
        "details": details,
        "timeout_seconds": max(5, int(timeout_seconds)),
        "allow_label": allow_label,
        "deny_label": deny_label,
    }
    encoded = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")

    try:
        proc = subprocess.Popen(
            [sys.executable, "-m", "win_computer_use.ui.control_ui", "consent", encoded],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except OSError:
        return "error"

    try:
        code = proc.wait(timeout=timeout_seconds + 10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        return "timeout"

    if code == EXIT_ALLOW:
        return "allow"
    if code == EXIT_DENY:
        return "deny"
    if code == EXIT_TIMEOUT:
        return "timeout"
    return "error"


def launch_status_bar(
    stop_file: Path,
    hotkey_label: str = "Ctrl+Alt+Backspace",
    *,
    agent_label: str = "Agent",
    border_color: str = "#FE710B",
) -> subprocess.Popen | None:
    """Inicia a barra visual permanente no topo da tela + moldura laranja click-through."""
    payload = {
        "stop_file": str(stop_file),
        "hotkey_label": hotkey_label,
        "agent_label": agent_label,
        "border_color": border_color,
    }
    encoded = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    try:
        return subprocess.Popen(
            [sys.executable, "-m", "win_computer_use.ui.control_ui", "bar", encoded],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except OSError:
        return None


# ---------------------------------------------------------------------------
# Implementação Tkinter executada apenas no subprocesso isolado
# ---------------------------------------------------------------------------


def _enable_dpi_awareness() -> None:
    try:
        import ctypes

        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass


def _show_consent_tk(payload: dict) -> int:
    import tkinter as tk

    _enable_dpi_awareness()
    result_code = EXIT_DENY

    root = tk.Tk()
    root.title("WinComputerUseMCP — Aprovação de Segurança")
    root.configure(bg="#111827", padx=22, pady=18)
    root.attributes("-topmost", True)
    root.resizable(False, False)

    def finish(code: int) -> None:
        nonlocal result_code
        result_code = code
        try:
            root.destroy()
        except Exception:
            pass

    root.protocol("WM_DELETE_WINDOW", lambda: finish(EXIT_DENY))
    root.bind("<Escape>", lambda _e: finish(EXIT_DENY))

    tk.Label(
        root,
        text="🔒 " + str(payload.get("title", "Aprovação necessária")),
        bg="#111827",
        fg="#F9FAFB",
        font=("Segoe UI", 12, "bold"),
        justify="left",
        wraplength=500,
    ).pack(anchor="w")

    tk.Label(
        root,
        text=str(payload.get("summary", "")),
        bg="#111827",
        fg="#D1D5DB",
        font=("Segoe UI", 10),
        justify="left",
        wraplength=500,
    ).pack(anchor="w", pady=(8, 8))

    details = str(payload.get("details", "")).strip()
    if details:
        box_frame = tk.Frame(root, bg="#1F2937", highlightbackground="#374151", highlightthickness=1)
        box_frame.pack(fill="both", expand=True, pady=(0, 10))
        txt = tk.Text(
            box_frame,
            height=min(10, max(3, details.count("\n") + 2)),
            width=62,
            bg="#0B1120",
            fg="#E5E7EB",
            font=("Consolas", 9),
            relief="flat",
            wrap="word",
            padx=8,
            pady=6,
        )
        txt.insert("1.0", details)
        txt.configure(state="disabled")
        txt.pack(fill="both", expand=True)

    countdown_var = tk.StringVar()
    tk.Label(
        root,
        textvariable=countdown_var,
        bg="#111827",
        fg="#FBBF24",
        font=("Segoe UI", 9, "bold"),
    ).pack(anchor="w", pady=(0, 12))

    btn_frame = tk.Frame(root, bg="#111827")
    btn_frame.pack(anchor="e")

    tk.Button(
        btn_frame,
        text=str(payload.get("deny_label", "Negar")),
        width=16,
        takefocus=0,
        bg="#DC2626",
        fg="#FFFFFF",
        activebackground="#B91C1C",
        activeforeground="#FFFFFF",
        relief="flat",
        font=("Segoe UI", 10, "bold"),
        cursor="hand2",
        command=lambda: finish(EXIT_DENY),
    ).pack(side="left", padx=(0, 10))

    tk.Button(
        btn_frame,
        text=str(payload.get("allow_label", "Permitir")),
        width=18,
        takefocus=0,
        bg="#16A34A",
        fg="#FFFFFF",
        activebackground="#15803D",
        activeforeground="#FFFFFF",
        relief="flat",
        font=("Segoe UI", 10, "bold"),
        cursor="hand2",
        command=lambda: finish(EXIT_ALLOW),
    ).pack(side="left")

    def tick(remaining: int) -> None:
        if remaining <= 0:
            finish(EXIT_TIMEOUT)
            return
        countdown_var.set(
            f"Negação automática (fail-closed) em {remaining}s — clique em Permitir apenas se confiar."
        )
        root.after(1000, tick, remaining - 1)

    tick(int(payload.get("timeout_seconds", 30)))
    root.update_idletasks()
    x = (root.winfo_screenwidth() - root.winfo_reqwidth()) // 2
    y = max(40, (root.winfo_screenheight() - root.winfo_reqheight()) // 3)
    root.geometry(f"+{x}+{y}")
    root.lift()
    root.mainloop()
    return result_code


class _OrangeGlowOverlay:
    """Moldura/nuvem luminosa laranja (per-pixel alpha click-through) ao redor da tela toda."""

    def __init__(self, width: int, height: int, border_color: str = "#FE710B") -> None:
        self.width = max(1, int(width))
        self.height = max(1, int(height))
        self.border_color = border_color
        self._hwnd: int | None = None
        self._mem_dc: int | None = None
        self._old_bmp: int | None = None
        self._hbmp: int | None = None
        self._class_name = f"WinCUGlowOverlay_{os.getpid()}"
        self._phase = 0.0

    def _parse_rgb(self) -> tuple[int, int, int]:
        hx = self.border_color.lstrip("#")
        if len(hx) == 6:
            return int(hx[0:2], 16), int(hx[2:4], 16), int(hx[4:6], 16)
        return (254, 113, 11)

    def _build_bgra_premultiplied(self) -> bytes:
        from PIL import Image, ImageDraw, ImageFilter

        # Gera a nuvem difusa em 1/4 da resolução e redimensiona com bilinear (~25ms, super suave)
        scale = 4
        sw = max(64, self.width // scale)
        sh = max(64, self.height // scale)
        r, g, b = self._parse_rgb()
        r2, g2, b2 = min(255, r + 25), min(255, g + 55), min(255, b + 40)

        # Camada externa (glow largo tipo nuvem)
        canvas = Image.new("RGBA", (sw, sh), (0, 0, 0, 0))
        draw = ImageDraw.Draw(canvas)
        outer_w = max(6, min(sw, sh) // 24)
        # Retângulo na borda inteira
        draw.rectangle([0, 0, sw - 1, sh - 1], outline=(r, g, b, 235), width=outer_w)
        # Toque mais quente e denso nos cantos para efeito nuvem orgânico
        corner_r = max(14, min(sw, sh) // 10)
        for cx, cy in ((0, 0), (sw - 1, 0), (0, sh - 1), (sw - 1, sh - 1)):
            draw.ellipse(
                [cx - corner_r, cy - corner_r, cx + corner_r, cy + corner_r],
                fill=(r2, g2, b2, 165),
            )
        # Blur forte cria o degradê suave para dentro da tela
        glow = canvas.filter(ImageFilter.GaussianBlur(radius=max(10, outer_w * 2)))

        # Borda interna fina luminosa para dar definição nítida na extremidade da tela
        rim = Image.new("RGBA", (sw, sh), (0, 0, 0, 0))
        rdraw = ImageDraw.Draw(rim)
        rdraw.rectangle([0, 0, sw - 1, sh - 1], outline=(r2, g2, b2, 220), width=max(1, outer_w // 4))
        rim = rim.filter(ImageFilter.GaussianBlur(radius=2))

        composed = Image.alpha_composite(glow, rim)
        full = composed.resize((self.width, self.height), Image.Resampling.BILINEAR)
        # Converte para premultiplied RGBA (RGBa) em C nativo e reordena para BGRA (Windows DIB)
        premul = full.convert("RGBa")
        pr, pg, pb, pa = premul.split()
        bgra = Image.merge("RGBA", (pb, pg, pr, pa))
        return bgra.tobytes()

    def start(self) -> bool:
        try:
            import ctypes
            import ctypes.wintypes as wt

            user32 = ctypes.WinDLL("user32", use_last_error=True)
            gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            self._user32 = user32
            self._gdi32 = gdi32

            WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)

            class WNDCLASSW(ctypes.Structure):
                _fields_ = [
                    ("style", wt.UINT),
                    ("lpfnWndProc", WNDPROC),
                    ("cbClsExtra", ctypes.c_int),
                    ("cbWndExtra", ctypes.c_int),
                    ("hInstance", wt.HINSTANCE),
                    ("hIcon", wt.HICON),
                    ("hCursor", wt.HICON),
                    ("hbrBackground", wt.HBRUSH),
                    ("lpszMenuName", wt.LPCWSTR),
                    ("lpszClassName", wt.LPCWSTR),
                ]

            class BITMAPINFOHEADER(ctypes.Structure):
                _fields_ = [
                    ("biSize", wt.DWORD),
                    ("biWidth", wt.LONG),
                    ("biHeight", wt.LONG),
                    ("biPlanes", wt.WORD),
                    ("biBitCount", wt.WORD),
                    ("biCompression", wt.DWORD),
                    ("biSizeImage", wt.DWORD),
                    ("biXPelsPerMeter", wt.LONG),
                    ("biYPelsPerMeter", wt.LONG),
                    ("biClrUsed", wt.DWORD),
                    ("biClrImportant", wt.DWORD),
                ]

            # Assinaturas 64-bit seguras
            kernel32.GetModuleHandleW.argtypes = [wt.LPCWSTR]
            kernel32.GetModuleHandleW.restype = wt.HMODULE

            user32.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
            user32.DefWindowProcW.restype = ctypes.c_ssize_t
            user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
            user32.RegisterClassW.restype = wt.ATOM
            user32.CreateWindowExW.argtypes = [
                wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD,
                ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                wt.HWND, wt.HMENU, wt.HINSTANCE, wt.LPVOID,
            ]
            user32.CreateWindowExW.restype = wt.HWND
            user32.DestroyWindow.argtypes = [wt.HWND]
            user32.DestroyWindow.restype = wt.BOOL
            user32.SetWindowDisplayAffinity.argtypes = [wt.HWND, wt.DWORD]
            user32.SetWindowDisplayAffinity.restype = wt.BOOL
            user32.GetDC.argtypes = [wt.HWND]
            user32.GetDC.restype = wt.HDC
            user32.ReleaseDC.argtypes = [wt.HWND, wt.HDC]
            user32.ReleaseDC.restype = ctypes.c_int
            user32.UpdateLayeredWindow.argtypes = [
                wt.HWND, wt.HDC, ctypes.POINTER(wt.POINT), ctypes.POINTER(wt.SIZE),
                wt.HDC, ctypes.POINTER(wt.POINT), wt.COLORREF, ctypes.c_void_p, wt.DWORD,
            ]
            user32.UpdateLayeredWindow.restype = wt.BOOL

            gdi32.CreateCompatibleDC.argtypes = [wt.HDC]
            gdi32.CreateCompatibleDC.restype = wt.HDC
            gdi32.DeleteDC.argtypes = [wt.HDC]
            gdi32.DeleteDC.restype = wt.BOOL
            gdi32.CreateDIBSection.argtypes = [
                wt.HDC, ctypes.c_void_p, wt.UINT, ctypes.POINTER(ctypes.c_void_p), wt.HANDLE, wt.DWORD,
            ]
            gdi32.CreateDIBSection.restype = wt.HBITMAP
            gdi32.SelectObject.argtypes = [wt.HDC, wt.HGDIOBJ]
            gdi32.SelectObject.restype = wt.HGDIOBJ
            gdi32.DeleteObject.argtypes = [wt.HGDIOBJ]
            gdi32.DeleteObject.restype = wt.BOOL

            def _wnd_proc(hwnd, msg, wp, lp):
                return user32.DefWindowProcW(hwnd, msg, wp, lp)

            self._wnd_proc_ref = WNDPROC(_wnd_proc)
            hinst = kernel32.GetModuleHandleW(None)
            wc = WNDCLASSW()
            wc.lpfnWndProc = self._wnd_proc_ref
            wc.hInstance = hinst
            wc.lpszClassName = self._class_name
            user32.RegisterClassW(ctypes.byref(wc))

            WS_POPUP = 0x80000000
            WS_VISIBLE = 0x10000000
            WS_EX_LAYERED = 0x00080000
            WS_EX_TRANSPARENT = 0x00000020
            WS_EX_TOPMOST = 0x00000008
            WS_EX_TOOLWINDOW = 0x00000080
            WS_EX_NOACTIVATE = 0x08000000

            hwnd = user32.CreateWindowExW(
                WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                self._class_name,
                "Windows Control ATIVO",
                WS_POPUP | WS_VISIBLE,
                0,
                0,
                self.width,
                self.height,
                None,
                None,
                hinst,
                None,
            )
            if not hwnd:
                return False
            self._hwnd = int(hwnd)

            # Exclui a aura/nuvem das capturas de tela (WDA_EXCLUDEFROMCAPTURE = 0x11)
            try:
                user32.SetWindowDisplayAffinity(self._hwnd, 0x00000011)
            except Exception:
                pass

            pixels = self._build_bgra_premultiplied()
            screen_dc = user32.GetDC(None)
            mem_dc = gdi32.CreateCompatibleDC(screen_dc)
            bmi = BITMAPINFOHEADER()
            bmi.biSize = ctypes.sizeof(BITMAPINFOHEADER)
            bmi.biWidth = self.width
            bmi.biHeight = -self.height  # top-down DIB
            bmi.biPlanes = 1
            bmi.biBitCount = 32
            bmi.biCompression = 0  # BI_RGB

            bits_ptr = ctypes.c_void_p()
            hbmp = gdi32.CreateDIBSection(mem_dc, ctypes.byref(bmi), 0, ctypes.byref(bits_ptr), None, 0)
            if not hbmp or not bits_ptr.value:
                user32.ReleaseDC(None, screen_dc)
                gdi32.DeleteDC(mem_dc)
                return False

            ctypes.memmove(bits_ptr.value, pixels, len(pixels))
            old_bmp = gdi32.SelectObject(mem_dc, hbmp)
            user32.ReleaseDC(None, screen_dc)

            self._mem_dc = int(mem_dc)
            self._hbmp = int(hbmp)
            self._old_bmp = int(old_bmp)
            self.update_alpha(235)
            return True
        except Exception:
            self.close()
            return False

    def update_alpha(self, constant_alpha: int) -> None:
        if not self._hwnd or not self._mem_dc:
            return
        try:
            import ctypes
            import ctypes.wintypes as wt

            class BLENDFUNCTION(ctypes.Structure):
                _fields_ = [
                    ("BlendOp", ctypes.c_ubyte),
                    ("BlendFlags", ctypes.c_ubyte),
                    ("SourceConstantAlpha", ctypes.c_ubyte),
                    ("AlphaFormat", ctypes.c_ubyte),
                ]

            user32 = self._user32
            screen_dc = user32.GetDC(None)
            pt_dst = wt.POINT(0, 0)
            pt_src = wt.POINT(0, 0)
            sz = wt.SIZE(self.width, self.height)
            blend = BLENDFUNCTION(0, 0, max(0, min(255, int(constant_alpha))), 1)  # AC_SRC_ALPHA = 1
            user32.UpdateLayeredWindow(
                self._hwnd,
                screen_dc,
                ctypes.byref(pt_dst),
                ctypes.byref(sz),
                self._mem_dc,
                ctypes.byref(pt_src),
                0,
                ctypes.byref(blend),
                2,  # ULW_ALPHA
            )
            user32.ReleaseDC(None, screen_dc)
        except Exception:
            pass

    def pulse_step(self) -> None:
        import math

        self._phase = (self._phase + 0.14) % (2.0 * math.pi)
        alpha = int(205 + 45 * math.sin(self._phase))
        self.update_alpha(alpha)

    def close(self) -> None:
        try:
            user32 = getattr(self, "_user32", None)
            gdi32 = getattr(self, "_gdi32", None)
            if self._hwnd and user32:
                user32.DestroyWindow(self._hwnd)
                self._hwnd = None
            if self._mem_dc and gdi32:
                if self._old_bmp:
                    gdi32.SelectObject(self._mem_dc, self._old_bmp)
                    self._old_bmp = None
                gdi32.DeleteDC(self._mem_dc)
                self._mem_dc = None
            if self._hbmp and gdi32:
                gdi32.DeleteObject(self._hbmp)
                self._hbmp = None
        except Exception:
            pass


def _show_status_bar_tk(payload: dict) -> int:
    import tkinter as tk

    _enable_dpi_awareness()
    stop_file = Path(str(payload["stop_file"]))
    hotkey_label = str(payload.get("hotkey_label", "Ctrl+Alt+Backspace"))
    agent_label = str(payload.get("agent_label", "Agent"))
    border_color = str(payload.get("border_color", "#FE710B"))

    root = tk.Tk()
    root.title(f"{agent_label} Windows Control ATIVO")
    root.overrideredirect(True)
    root.attributes("-topmost", True)
    root.configure(bg="#1A120B")

    sw = root.winfo_screenwidth()
    sh = root.winfo_screenheight()

    # Aura / nuvem luminosa laranja ao redor da tela toda (per-pixel alpha click-through)
    glow_overlay = _OrangeGlowOverlay(sw, sh, border_color=border_color)
    glow_active = glow_overlay.start()

    outer = tk.Frame(root, bg="#1A120B", highlightbackground=border_color, highlightthickness=2, padx=12, pady=6)
    outer.pack()

    tk.Label(
        outer,
        text=f"🤖 {agent_label} Windows Control ATIVO  •  {hotkey_label}",
        bg="#1A120B",
        fg="#FFF7ED",
        font=("Segoe UI", 9, "bold"),
    ).pack(side="left", padx=(0, 12))

    def shutdown_ui() -> None:
        glow_overlay.close()
        try:
            root.destroy()
        except Exception:
            pass

    def trigger_stop() -> None:
        try:
            stop_file.parent.mkdir(parents=True, exist_ok=True)
            stop_file.write_text("STOP", encoding="utf-8")
        except OSError:
            pass
        shutdown_ui()

    tk.Button(
        outer,
        text="PARAR",
        bg="#DC2626",
        fg="#FFFFFF",
        activebackground="#991B1B",
        activeforeground="#FFFFFF",
        relief="flat",
        font=("Segoe UI", 9, "bold"),
        padx=10,
        pady=2,
        takefocus=0,
        cursor="hand2",
        command=trigger_stop,
    ).pack(side="left")

    root.update_idletasks()
    w = root.winfo_reqwidth()
    x = max(20, (sw - w) // 2)
    root.geometry(f"+{x}+12")
    root.lift()

    # Encerra automaticamente se o servidor remover o arquivo-pai ou sinalizar saída
    def watch_stop() -> None:
        if stop_file.exists():
            shutdown_ui()
            return
        if glow_active:
            glow_overlay.pulse_step()
        root.after(70, watch_stop)

    root.after(70, watch_stop)
    try:
        root.mainloop()
    finally:
        glow_overlay.close()
    return 0


def _cli_main(argv: list[str]) -> int:
    if len(argv) < 3:
        return EXIT_DENY
    mode = argv[1]
    payload = json.loads(base64.urlsafe_b64decode(argv[2].encode("ascii")).decode("utf-8"))
    if mode == "consent":
        return _show_consent_tk(payload)
    if mode == "bar":
        return _show_status_bar_tk(payload)
    return EXIT_DENY


if __name__ == "__main__":
    sys.exit(_cli_main(sys.argv))
