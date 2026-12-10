"""Executor PowerShell restrito com denylist rígida, aprovação individual Tier 2 e timeout."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any

from win_computer_use.security.gate import SecurityGate
from win_computer_use.security.policy import PolicyConfig

_PS_EXE = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"


def run_powershell(
    command: str,
    policy: PolicyConfig,
    gate: SecurityGate,
    *,
    timeout_seconds: int = 20,
    working_directory: str | None = None,
) -> dict[str, Any]:
    """Valida comando, exige aprovação individual Tier 2 e executa com timeout estrito."""
    validated_cmd = policy.validate_powershell_command(command)
    timeout = max(1, min(policy.ps_max_timeout_seconds, int(timeout_seconds)))

    if working_directory:
        cwd = policy.validate_filesystem_path(working_directory, allow_directory=True)
        if not cwd.is_dir():
            raise NotADirectoryError(f"Diretório de trabalho inválido: {cwd}")
    else:
        cwd = policy.allowed_directories[0] if policy.allowed_directories else Path.home()

    details = (
        f"Diretório: {cwd}\n"
        f"Timeout máximo: {timeout}s\n"
        f"ExecutionPolicy: Restricted\n\n"
        f"Comando exato:\n{validated_cmd}"
    )
    gate.require_tier2_action(
        tool="run_powershell",
        action_title="Executar comando PowerShell restrito",
        details=details,
        args={"command": validated_cmd, "timeout_seconds": timeout, "cwd": str(cwd)},
    )

    wrapped = (
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        f"{validated_cmd}"
    )

    args = [
        str(_PS_EXE),
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Restricted",
        "-OutputFormat",
        "Text",
        "-Command",
        wrapped,
    ]

    try:
        proc = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            cwd=str(cwd),
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired as exc:
        return {
            "timed_out": True,
            "exit_code": -1,
            "stdout": (exc.stdout or "")[: policy.ps_max_output_chars] if isinstance(exc.stdout, str) else "",
            "stderr": f"Comando excedeu o limite de {timeout}s e foi encerrado.",
        }

    stdout = proc.stdout or ""
    stderr = proc.stderr or ""
    max_chars = policy.ps_max_output_chars
    if len(stdout) > max_chars:
        stdout = stdout[:max_chars] + f"\n... (saída truncada em {max_chars} caracteres)"
    if len(stderr) > max_chars:
        stderr = stderr[:max_chars] + f"\n... (stderr truncado em {max_chars} caracteres)"

    return {
        "timed_out": False,
        "exit_code": proc.returncode,
        "stdout": stdout,
        "stderr": stderr,
    }
