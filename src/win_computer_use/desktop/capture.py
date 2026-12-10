"""Captura de tela Win32 GDI nativa + tarja preta automática de privacidade (Pillow)."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import io
from dataclasses import dataclass

from PIL import Image, ImageDraw, ImageGrab

from win_computer_use.desktop.windows_api import (
    Rect,
    WindowInfo,
    get_virtual_screen_rect,
    init_dpi_awareness,
    list_displays,
    list_windows,
)
from win_computer_use.security.policy import PolicyConfig

user32 = ctypes.windll.user32
gdi32 = ctypes.windll.gdi32

# Assinaturas 64-bit explícitas para evitar truncamento de HDC/HBITMAP em x64
user32.GetDC.argtypes = [wt.HWND]
user32.GetDC.restype = wt.HDC
user32.ReleaseDC.argtypes = [wt.HWND, wt.HDC]
user32.ReleaseDC.restype = ctypes.c_int

gdi32.CreateCompatibleDC.argtypes = [wt.HDC]
gdi32.CreateCompatibleDC.restype = wt.HDC
gdi32.CreateCompatibleBitmap.argtypes = [wt.HDC, ctypes.c_int, ctypes.c_int]
gdi32.CreateCompatibleBitmap.restype = wt.HBITMAP
gdi32.SelectObject.argtypes = [wt.HDC, wt.HGDIOBJ]
gdi32.SelectObject.restype = wt.HGDIOBJ
gdi32.BitBlt.argtypes = [
    wt.HDC,
    ctypes.c_int,
    ctypes.c_int,
    ctypes.c_int,
    ctypes.c_int,
    wt.HDC,
    ctypes.c_int,
    ctypes.c_int,
    wt.DWORD,
]
gdi32.BitBlt.restype = wt.BOOL
gdi32.GetDIBits.argtypes = [
    wt.HDC,
    wt.HBITMAP,
    wt.UINT,
    wt.UINT,
    ctypes.c_void_p,
    ctypes.c_void_p,
    wt.UINT,
]
gdi32.GetDIBits.restype = ctypes.c_int
gdi32.DeleteObject.argtypes = [wt.HGDIOBJ]
gdi32.DeleteObject.restype = wt.BOOL
gdi32.DeleteDC.argtypes = [wt.HDC]
gdi32.DeleteDC.restype = wt.BOOL

SRCCOPY = 0x00CC0020
CAPTUREBLT = 0x40000000
DIB_RGB_COLORS = 0
BI_RGB = 0


class BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wt.DWORD),
        ("biWidth", ctypes.c_long),
        ("biHeight", ctypes.c_long),
        ("biPlanes", wt.WORD),
        ("biBitCount", wt.WORD),
        ("biCompression", wt.DWORD),
        ("biSizeImage", wt.DWORD),
        ("biXPelsPerMeter", ctypes.c_long),
        ("biYPelsPerMeter", ctypes.c_long),
        ("biClrUsed", wt.DWORD),
        ("biClrImportant", wt.DWORD),
    ]


class BITMAPINFO(ctypes.Structure):
    _fields_ = [("bmiHeader", BITMAPINFOHEADER), ("bmiColors", wt.DWORD * 3)]


@dataclass(frozen=True)
class CaptureResult:
    png_bytes: bytes
    origin_x: int
    origin_y: int
    capture_width: int
    capture_height: int
    image_width: int
    image_height: int
    scale_x: float
    scale_y: float
    redacted_windows: list[str]


def _grab_gdi_region(rect: Rect) -> Image.Image:
    """Captura pixels exatos do desktop via Win32 GDI BitBlt (zero dependências de GPU)."""
    init_dpi_awareness()
    width = rect.width
    height = rect.height
    if width <= 0 or height <= 0:
        raise ValueError(f"Região de captura inválida: {rect}")

    hdc_screen = user32.GetDC(0)
    if not hdc_screen:
        raise RuntimeError("Falha ao obter DC da tela (GetDC).")

    hdc_mem = None
    hbmp = None
    old_obj = None
    try:
        hdc_mem = gdi32.CreateCompatibleDC(hdc_screen)
        if not hdc_mem:
            raise RuntimeError("Falha ao criar DC compatível.")
        hbmp = gdi32.CreateCompatibleBitmap(hdc_screen, width, height)
        if not hbmp:
            raise RuntimeError("Falha ao criar bitmap compatível.")

        old_obj = gdi32.SelectObject(hdc_mem, hbmp)
        ok = gdi32.BitBlt(
            hdc_mem,
            0,
            0,
            width,
            height,
            hdc_screen,
            rect.left,
            rect.top,
            SRCCOPY | CAPTUREBLT,
        )
        if not ok:
            raise RuntimeError("Falha no BitBlt ao capturar a tela.")

        bmi = BITMAPINFO()
        bmi.bmiHeader.biSize = ctypes.sizeof(BITMAPINFOHEADER)
        bmi.bmiHeader.biWidth = width
        bmi.bmiHeader.biHeight = -height  # top-down DIB
        bmi.bmiHeader.biPlanes = 1
        bmi.bmiHeader.biBitCount = 32
        bmi.bmiHeader.biCompression = BI_RGB

        buf_size = width * height * 4
        raw = ctypes.create_string_buffer(buf_size)
        lines = gdi32.GetDIBits(
            hdc_mem,
            hbmp,
            0,
            height,
            raw,
            ctypes.byref(bmi),
            DIB_RGB_COLORS,
        )
        if lines == 0:
            raise RuntimeError("Falha em GetDIBits ao extrair pixels da captura.")

        return Image.frombuffer("RGB", (width, height), raw.raw, "raw", "BGRX", 0, 1).copy()
    finally:
        if old_obj and hdc_mem:
            gdi32.SelectObject(hdc_mem, old_obj)
        if hbmp:
            gdi32.DeleteObject(hbmp)
        if hdc_mem:
            gdi32.DeleteDC(hdc_mem)
        user32.ReleaseDC(0, hdc_screen)


def apply_privacy_redaction(
    image: Image.Image,
    *,
    capture_rect: Rect,
    windows: list[WindowInfo],
    policy: PolicyConfig,
) -> tuple[Image.Image, list[str]]:
    """Pinta tarja preta sólida sobre qualquer janela sensível visível dentro da captura."""
    if not policy.redact_sensitive_windows:
        return image, []

    redacted_titles: list[str] = []
    draw: ImageDraw.ImageDraw | None = None

    for win in windows:
        if win.is_minimized:
            continue
        if not policy.is_sensitive_window(win.title, win.process_name):
            continue

        ix1 = max(capture_rect.left, win.rect.left) - capture_rect.left
        iy1 = max(capture_rect.top, win.rect.top) - capture_rect.top
        ix2 = min(capture_rect.right, win.rect.right) - capture_rect.left
        iy2 = min(capture_rect.bottom, win.rect.bottom) - capture_rect.top
        if ix2 <= ix1 or iy2 <= iy1:
            continue

        if draw is None:
            image = image.copy()
            draw = ImageDraw.Draw(image)

        draw.rectangle([ix1, iy1, ix2 - 1, iy2 - 1], fill=(0, 0, 0), outline=(220, 38, 38), width=3)
        label = "[PRIVADO / OCULTADO PELA POLITICA DE SEGURANCA]"
        tx = ix1 + 14
        ty = iy1 + 14
        if ix2 - ix1 > 200 and iy2 - iy1 > 40:
            draw.text((tx, ty), label, fill=(248, 113, 113))
        redacted_titles.append(f"{win.process_name}: {win.title[:80]}")

    return image, redacted_titles


def resolve_capture_rect(
    *,
    display_index: int | None = None,
    region: list[int] | None = None,
) -> Rect:
    """Resolve o retângulo alvo (region > display_index > desktop virtual completo)."""
    vs = get_virtual_screen_rect()
    if region is not None:
        if len(region) != 4:
            raise ValueError("region deve conter exatamente 4 inteiros [left, top, right, bottom].")
        left, top, right, bottom = (int(v) for v in region)
        if right <= left or bottom <= top:
            raise ValueError("region inválida: right deve ser > left e bottom > top.")
        if left < vs.left or top < vs.top or right > vs.right or bottom > vs.bottom:
            raise ValueError(
                f"region {[left, top, right, bottom]} ultrapassa os limites do desktop virtual {vs.to_dict()}."
            )
        return Rect(left, top, right, bottom)

    if display_index is not None:
        displays = list_displays()
        if display_index < 0 or display_index >= len(displays):
            raise ValueError(
                f"display_index {display_index} fora do intervalo (0..{max(0, len(displays) - 1)})."
            )
        return displays[display_index].rect

    return vs


def capture_screen(
    policy: PolicyConfig,
    *,
    display_index: int | None = None,
    region: list[int] | None = None,
    max_dimension: int | None = None,
) -> CaptureResult:
    """Captura a tela com redação automática de janelas sensíveis e retorno PNG."""
    capture_rect = resolve_capture_rect(display_index=display_index, region=region)
    windows = list_windows(include_minimized=False)
    try:
        img = _grab_gdi_region(capture_rect)
    except RuntimeError:
        # Fallback seguro via Pillow ImageGrab caso GDI BitBlt esteja indisponível na sessão
        img = ImageGrab.grab(
            bbox=(capture_rect.left, capture_rect.top, capture_rect.right, capture_rect.bottom),
            all_screens=True,
        )
    img, redacted = apply_privacy_redaction(
        img,
        capture_rect=capture_rect,
        windows=windows,
        policy=policy,
    )

    orig_w, orig_h = img.size
    limit = max_dimension if max_dimension is not None else policy.screenshot_max_dimension
    limit = max(320, min(2560, int(limit)))

    if max(orig_w, orig_h) > limit:
        ratio = limit / float(max(orig_w, orig_h))
        new_w = max(1, round(orig_w * ratio))
        new_h = max(1, round(orig_h * ratio))
        img = img.resize((new_w, new_h), Image.Resampling.LANCZOS)

    out_w, out_h = img.size
    buf = io.BytesIO()
    img.save(buf, format="PNG", optimize=True)

    return CaptureResult(
        png_bytes=buf.getvalue(),
        origin_x=capture_rect.left,
        origin_y=capture_rect.top,
        capture_width=orig_w,
        capture_height=orig_h,
        image_width=out_w,
        image_height=out_h,
        scale_x=orig_w / float(out_w),
        scale_y=orig_h / float(out_h),
        redacted_windows=redacted,
    )
