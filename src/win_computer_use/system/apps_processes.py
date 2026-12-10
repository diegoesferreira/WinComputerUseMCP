"""Listagem segura de processos, abertura controlada de apps e encerramento com Tier 2."""

from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path
from typing import Any

import psutil

from win_computer_use.security.gate import SecurityGate
from win_computer_use.security.policy import PolicyConfig, PolicyViolationError

_ALLOWED_EXECUTABLE_EXTENSIONS = frozenset({".exe", ".lnk"})


def list_processes(
    policy: PolicyConfig,
    *,
    name_filter: str | None = None,
    sort_by: str = "memory",
    limit: int = 25,
) -> list[dict[str, Any]]:
    """Lista processos em execução (Tier 0 somente-leitura)."""
    if sort_by not in ("memory", "cpu", "name"):
        raise ValueError("sort_by deve ser 'memory', 'cpu' ou 'name'.")
    limit = max(1, min(100, int(limit)))

    candidates: list[psutil.Process] = []
    for proc in psutil.process_iter(["pid", "name", "memory_info"]):
        if proc.info["pid"] == 0:
            continue
        try:
            proc.cpu_percent(None)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        candidates.append(proc)

    time.sleep(0.15)
    query = (name_filter or "").strip().lower()
    rows: list[dict[str, Any]] = []

    for proc in candidates:
        try:
            info = proc.info
            pname = info["name"] or "Unknown"
            if query and query not in pname.lower():
                continue
            mem_mb = round((info["memory_info"].rss / (1024 * 1024)), 1) if info["memory_info"] else 0.0
            try:
                cpu = round(proc.cpu_percent(None), 1)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                cpu = 0.0
            rows.append(
                {
                    "pid": int(info["pid"]),
                    "name": pname,
                    "memory_mb": mem_mb,
                    "cpu_percent": cpu,
                    "protected": policy.is_protected_process(pname, pid=int(info["pid"])),
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    key_fn = {
        "memory": lambda r: r["memory_mb"],
        "cpu": lambda r: r["cpu_percent"],
        "name": lambda r: r["name"].lower(),
    }[sort_by]
    rows.sort(key=key_fn, reverse=(sort_by != "name"))
    return rows[:limit]


def resolve_app_target(target: str, policy: PolicyConfig) -> tuple[Path, bool]:
    """Resolve um apelido da allowlist ou um caminho absoluto de executável (.exe/.lnk)."""
    if not isinstance(target, str) or not target.strip():
        raise ValueError("Informe o nome do aplicativo ou caminho do executável.")
    cleaned = target.strip()
    low = cleaned.lower()

    if low in policy.allowed_apps:
        exe = Path(policy.allowed_apps[low]).resolve()
        if not exe.is_file():
            raise FileNotFoundError(f"Executável configurado na allowlist não existe: {exe}")
        return exe, True

    candidate = Path(os.path.expandvars(os.path.expanduser(cleaned)))
    if not candidate.is_absolute():
        available = ", ".join(sorted(policy.allowed_apps.keys()))
        raise PolicyViolationError(
            f"Aplicativo '{cleaned}' não está na allowlist ({available}). "
            "Para abrir outro programa, informe o caminho absoluto do .exe (exige confirmação Tier 2)."
        )

    resolved = Path(os.path.realpath(str(candidate)))
    if not resolved.is_file():
        raise FileNotFoundError(f"Executável não encontrado: {resolved}")
    if resolved.suffix.lower() not in _ALLOWED_EXECUTABLE_EXTENSIONS:
        raise PolicyViolationError(
            f"Somente arquivos .exe ou .lnk podem ser abertos via launch_app (recebido: {resolved.suffix})."
        )
    return resolved, False


def launch_app(
    target: str,
    policy: PolicyConfig,
    gate: SecurityGate,
    *,
    args: list[str] | None = None,
) -> dict[str, Any]:
    """Inicia um aplicativo com aprovação Tier 1 (allowlist) ou Tier 2 (executável arbitrário)."""
    exe_path, is_allowlisted = resolve_app_target(target, policy)
    safe_args = [str(a) for a in (args or [])]

    if is_allowlisted and not safe_args:
        gate.require_tier1_session(tool="launch_app", args={"target": target})
    else:
        details = f"Executável: {exe_path}"
        if safe_args:
            details += f"\nArgumentos: {safe_args}"
        gate.require_tier2_action(
            tool="launch_app",
            action_title="Abrir executável externo",
            details=details,
            args={"target": str(exe_path), "args": safe_args},
        )

    if exe_path.suffix.lower() == ".lnk":
        os.startfile(str(exe_path))  # noqa: S606 — aprovado pelo gate acima
        return {"launched": str(exe_path), "pid": None, "allowlisted": is_allowlisted}

    proc = subprocess.Popen(
        [str(exe_path), *safe_args],
        shell=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
    )
    return {
        "launched": str(exe_path),
        "args": safe_args,
        "pid": proc.pid,
        "allowlisted": is_allowlisted,
    }


def terminate_process(
    pid: int,
    policy: PolicyConfig,
    gate: SecurityGate,
    *,
    force: bool = False,
) -> dict[str, Any]:
    """Encerra processo não-crítico do usuário mediante aprovação individual Tier 2."""
    pid_int = int(pid)
    if policy.is_protected_process("", pid=pid_int):
        raise PolicyViolationError(f"PID {pid_int} é protegido pelo sistema/servidor e não pode ser encerrado.")

    try:
        proc = psutil.Process(pid_int)
        pname = proc.name()
    except psutil.NoSuchProcess as exc:
        raise ValueError(f"Processo PID {pid_int} não encontrado.") from exc
    except psutil.AccessDenied as exc:
        raise PermissionError(f"Acesso negado ao inspecionar PID {pid_int}.") from exc

    if policy.is_protected_process(pname, pid=pid_int):
        raise PolicyViolationError(
            f"Processo protegido '{pname}' (PID {pid_int}) não pode ser encerrado pela política de segurança."
        )

    try:
        exe_info = proc.exe()
    except Exception:
        exe_info = "(indisponível)"

    details = (
        f"Processo: {pname}\n"
        f"PID: {pid_int}\n"
        f"Executável: {exe_info}\n"
        f"Modo: {'FORÇADO (kill)' if force else 'Gracioso (terminate)'}"
    )
    gate.require_tier2_action(
        tool="terminate_process",
        action_title=f"Encerrar processo {pname} (PID {pid_int})",
        details=details,
        args={"pid": pid_int, "name": pname, "force": force},
    )

    try:
        if force:
            proc.kill()
        else:
            proc.terminate()
        return {"terminated": True, "pid": pid_int, "name": pname, "force": force}
    except psutil.NoSuchProcess:
        return {"terminated": True, "pid": pid_int, "name": pname, "note": "Processo já encerrado."}
    except psutil.AccessDenied as exc:
        raise PermissionError(f"Permissão negada ao encerrar {pname} (PID {pid_int}).") from exc
