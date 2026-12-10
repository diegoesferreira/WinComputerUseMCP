"""Área de transferência controlada via Win32 sem poluir histórico Win+V nem nuvem."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import time

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32

CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002

# Tipagem explícita de ponteiros 64-bit para evitar truncamento de HGLOBAL em x64
user32.OpenClipboard.argtypes = [wt.HWND]
user32.OpenClipboard.restype = wt.BOOL
user32.CloseClipboard.argtypes = []
user32.CloseClipboard.restype = wt.BOOL
user32.EmptyClipboard.argtypes = []
user32.EmptyClipboard.restype = wt.BOOL
user32.IsClipboardFormatAvailable.argtypes = [wt.UINT]
user32.IsClipboardFormatAvailable.restype = wt.BOOL
user32.GetClipboardData.argtypes = [wt.UINT]
user32.GetClipboardData.restype = ctypes.c_void_p
user32.SetClipboardData.argtypes = [wt.UINT, ctypes.c_void_p]
user32.SetClipboardData.restype = ctypes.c_void_p
user32.RegisterClipboardFormatW.argtypes = [wt.LPCWSTR]
user32.RegisterClipboardFormatW.restype = wt.UINT

kernel32.GlobalAlloc.argtypes = [wt.UINT, ctypes.c_size_t]
kernel32.GlobalAlloc.restype = ctypes.c_void_p
kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
kernel32.GlobalLock.restype = ctypes.c_void_p
kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
kernel32.GlobalUnlock.restype = wt.BOOL
kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
kernel32.GlobalFree.restype = ctypes.c_void_p

# Formatos oficiais da Microsoft para suprimir Histórico Win+V e Sincronização em Nuvem
_FMT_EXCLUDE_MONITOR = user32.RegisterClipboardFormatW("ExcludeClipboardContentFromMonitorProcessing")
_FMT_NO_HISTORY = user32.RegisterClipboardFormatW("CanIncludeInClipboardHistory")
_FMT_NO_CLOUD = user32.RegisterClipboardFormatW("CanUploadToCloudClipboard")


def _open_clipboard_retry(attempts: int = 6) -> None:
    for i in range(attempts):
        if user32.OpenClipboard(None):
            return
        time.sleep(0.03 * (i + 1))
    raise OSError("Área de transferência ocupada por outro aplicativo. Tente novamente.")


def _set_dword_format(fmt: int, value: int) -> None:
    if not fmt:
        return
    hmem = kernel32.GlobalAlloc(GMEM_MOVEABLE, 4)
    if not hmem:
        return
    ptr = kernel32.GlobalLock(hmem)
    if not ptr:
        kernel32.GlobalFree(hmem)
        return
    try:
        ctypes.memmove(ptr, ctypes.byref(wt.DWORD(value)), 4)
    finally:
        kernel32.GlobalUnlock(hmem)
    if not user32.SetClipboardData(fmt, hmem):
        kernel32.GlobalFree(hmem)


def clipboard_get(*, max_chars: int = 32_000) -> str:
    """Lê texto Unicode da área de transferência do Windows."""
    _open_clipboard_retry()
    try:
        if not user32.IsClipboardFormatAvailable(CF_UNICODETEXT):
            return ""
        handle = user32.GetClipboardData(CF_UNICODETEXT)
        if not handle:
            return ""
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            return ""
        try:
            text = ctypes.wstring_at(ptr)
        finally:
            kernel32.GlobalUnlock(handle)
        if len(text) > max_chars:
            return text[:max_chars] + f"\n... (truncado em {max_chars} caracteres)"
        return text
    finally:
        user32.CloseClipboard()


def clipboard_set(text: str) -> int:
    """Grava texto Unicode na área de transferência marcando exclusão do histórico Win+V e nuvem."""
    encoded = (text + "\0").encode("utf-16-le")
    _open_clipboard_retry()
    try:
        if not user32.EmptyClipboard():
            raise OSError("Falha ao limpar a área de transferência.")
        hmem = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(encoded))
        if not hmem:
            raise MemoryError("Falha ao alocar memória global para a área de transferência.")
        ptr = kernel32.GlobalLock(hmem)
        if not ptr:
            kernel32.GlobalFree(hmem)
            raise MemoryError("Falha ao travar memória global da área de transferência.")
        try:
            ctypes.memmove(ptr, encoded, len(encoded))
        finally:
            kernel32.GlobalUnlock(hmem)
        if not user32.SetClipboardData(CF_UNICODETEXT, hmem):
            kernel32.GlobalFree(hmem)
            raise OSError("Falha ao gravar texto na área de transferência.")

        # Impede gravação no histórico Win+V e sincronização na nuvem do Windows
        _set_dword_format(_FMT_EXCLUDE_MONITOR, 1)
        _set_dword_format(_FMT_NO_HISTORY, 0)
        _set_dword_format(_FMT_NO_CLOUD, 0)
        return len(text)
    finally:
        user32.CloseClipboard()
