"""Testes de captura, tarja preta automática, UIA STA, structs Win32 x64 e handshake MCP stdio."""

from __future__ import annotations

import ctypes
import io
import json
import subprocess
import sys

import pytest
from PIL import Image

from win_computer_use.desktop import capture as capture_mod
from win_computer_use.desktop.capture import apply_privacy_redaction, capture_screen
from win_computer_use.desktop.input_win32 import INPUT
from win_computer_use.desktop.uia_tree import UIAutomationWorker
from win_computer_use.desktop.windows_api import Rect, WindowInfo, list_displays, list_windows
from win_computer_use.security.policy import load_policy


def test_win32_input_struct_size_on_x64() -> None:
    if ctypes.sizeof(ctypes.c_void_p) == 8:
        assert ctypes.sizeof(INPUT) == 40


def test_privacy_redaction_blacks_out_sensitive_window_pixels() -> None:
    policy = load_policy()
    img = Image.new("RGB", (800, 600), color=(0, 255, 0))
    windows = [
        WindowInfo(
            hwnd=1,
            title="Bloco de Notas",
            class_name="Notepad",
            pid=100,
            process_name="notepad.exe",
            rect=Rect(20, 20, 200, 200),
            is_minimized=False,
            is_foreground=True,
            z_order=0,
        ),
        WindowInfo(
            hwnd=2,
            title="Serasa Web - Entrar - Senha",
            class_name="Chrome_WidgetWin_1",
            pid=200,
            process_name="chrome.exe",
            rect=Rect(300, 100, 700, 500),
            is_minimized=False,
            is_foreground=False,
            z_order=1,
        ),
    ]

    redacted, titles = apply_privacy_redaction(
        img,
        capture_rect=Rect(0, 0, 800, 600),
        windows=windows,
        policy=policy,
    )

    assert len(titles) == 1
    assert "Serasa" in titles[0]
    assert redacted.getpixel((50, 50)) == (0, 255, 0)
    assert redacted.getpixel((500, 300)) == (0, 0, 0)


def test_capture_screen_pipeline_scaling_and_redaction(monkeypatch: pytest.MonkeyPatch) -> None:
    policy = load_policy()
    fake_rect = Rect(100, 50, 2020, 1130)  # 1920x1080 deslocado
    fake_img = Image.new("RGB", (1920, 1080), color=(30, 144, 255))
    fake_windows = [
        WindowInfo(
            hwnd=10,
            title="Itaú Empresas - Internet Banking",
            class_name="Chrome_WidgetWin_1",
            pid=999,
            process_name="chrome.exe",
            rect=Rect(100, 50, 1060, 1130),
            is_minimized=False,
            is_foreground=True,
            z_order=0,
        )
    ]

    monkeypatch.setattr(capture_mod, "resolve_capture_rect", lambda **_kw: fake_rect)
    monkeypatch.setattr(capture_mod, "list_windows", lambda **_kw: fake_windows)
    monkeypatch.setattr(capture_mod, "_grab_gdi_region", lambda _r: fake_img)

    shot = capture_screen(policy, max_dimension=960)
    assert shot.png_bytes.startswith(b"\x89PNG\r\n\x1a\n")
    assert shot.origin_x == 100 and shot.origin_y == 50
    assert shot.capture_width == 1920 and shot.capture_height == 1080
    assert shot.image_width == 960 and shot.image_height == 540
    assert shot.scale_x == 2.0 and shot.scale_y == 2.0
    assert len(shot.redacted_windows) == 1

    decoded = Image.open(io.BytesIO(shot.png_bytes))
    # Metade esquerda (janela bancária) deve estar preta; metade direita azul
    assert decoded.getpixel((200, 270)) == (0, 0, 0)
    assert decoded.getpixel((750, 270)) == (30, 144, 255)


def test_live_display_windows_and_uia_worker_lifecycle() -> None:
    displays = list_displays()
    assert len(displays) >= 1
    windows = list_windows()
    assert isinstance(windows, list)

    worker = UIAutomationWorker()
    try:
        # Deve inicializar o apartamento COM STA e encerrar sem exceção
        assert isinstance(worker.is_focused_element_password(), bool)
        with pytest.raises(ValueError):
            worker.snapshot_foreground(load_policy(), hwnd=999999999)
    finally:
        worker.shutdown()


def test_mcp_stdio_handshake_and_tools_list() -> None:
    """Inicia o servidor real via stdio e valida initialize + tools/list + control_status."""
    proc = subprocess.Popen(
        [sys.executable, "-m", "win_computer_use"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    assert proc.stdin is not None and proc.stdout is not None

    try:
        messages = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest-verifier", "version": "1.0"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "control_status", "arguments": {}},
            },
        ]
        for msg in messages:
            proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()

        resp1 = json.loads(proc.stdout.readline())
        resp2 = json.loads(proc.stdout.readline())
        resp3 = json.loads(proc.stdout.readline())

        assert resp1["id"] == 1
        assert resp1["result"]["serverInfo"]["name"] == "win-computer-use"

        assert resp2["id"] == 2
        tool_names = {t["name"] for t in resp2["result"]["tools"]}
        expected_core = {
            "control_status",
            "session_release",
            "request_human_action",
            "screenshot",
            "ui_snapshot",
            "list_windows",
            "list_displays",
            "click",
            "move",
            "drag",
            "scroll",
            "type_text",
            "shortcut",
            "focus_window",
            "resize_window",
            "list_processes",
            "launch_app",
            "terminate_process",
            "fs_list",
            "fs_read",
            "fs_write",
            "fs_copy",
            "fs_move",
            "fs_delete_to_recycle_bin",
            "clipboard_get",
            "clipboard_set",
            "registry_get",
            "registry_list",
            "run_powershell",
        }
        assert expected_core.issubset(tool_names), f"Ferramentas ausentes: {expected_core - tool_names}"

        assert resp3["id"] == 3
        text_out = resp3["result"]["content"][0]["text"]
        status_json = json.loads(text_out)
        assert status_json["telemetry"] == "disabled_by_design"
        assert status_json["registry_read_only"] is True
        assert status_json["control"]["fail_closed"] is True
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
