"""Testes estáticos AST garantindo zero telemetria, zero rede e zero hooks keylogger."""

from __future__ import annotations

import ast
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "win_computer_use"

FORBIDDEN_IMPORTS = {
    "posthog",
    "requests",
    "httpx",
    "urllib",
    "urllib3",
    "socket",
    "http",
    "aiohttp",
    "sentry_sdk",
    "starlette",
    "uvicorn",
    "fastmcp",
}


def _iter_source_files() -> list[Path]:
    return sorted(SRC_ROOT.rglob("*.py"))


def test_zero_telemetry_and_zero_network_imports() -> None:
    violations: list[str] = []
    for py_file in _iter_source_files():
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top in FORBIDDEN_IMPORTS:
                        violations.append(f"{py_file.name}:{node.lineno}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                if top in FORBIDDEN_IMPORTS:
                    violations.append(f"{py_file.name}:{node.lineno}: from {node.module} import ...")
    assert not violations, f"Imports proibidos detectados: {violations}"


def test_zero_global_keylogger_hooks() -> None:
    forbidden_tokens = ("SetWindowsHookEx", "WH_KEYBOARD_LL", "WH_MOUSE_LL")
    violations: list[str] = []
    for py_file in _iter_source_files():
        text = py_file.read_text(encoding="utf-8")
        for line_no, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            for token in forbidden_tokens:
                if token in stripped:
                    violations.append(f"{py_file.name}:{line_no}: {token}")
    assert not violations, f"Hooks globais de baixo nível detectados: {violations}"


def test_sandbox_fs_never_calls_permanent_delete() -> None:
    fs_file = SRC_ROOT / "system" / "sandbox_fs.py"
    text = fs_file.read_text(encoding="utf-8")
    for forbidden in ("shutil.rmtree", "os.remove(", "os.unlink(", ".unlink(", ".rmdir("):
        assert forbidden not in text, f"Exclusão permanente encontrada em sandbox_fs.py: {forbidden}"


def test_registry_module_is_strictly_read_only() -> None:
    reg_file = SRC_ROOT / "system" / "registry_ro.py"
    text = reg_file.read_text(encoding="utf-8")
    for forbidden in (
        "SetValue",
        "DeleteKey",
        "DeleteValue",
        "CreateKey",
        "KEY_WRITE",
        "KEY_SET_VALUE",
        "KEY_ALL_ACCESS",
    ):
        assert forbidden not in text, f"Operação de escrita encontrada em registry_ro.py: {forbidden}"
