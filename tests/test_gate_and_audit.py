"""Testes do Gate Fail-Closed em 2 níveis, Kill-Switch e sanitização do log JSONL."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from win_computer_use.security.audit import AuditLogger
from win_computer_use.security.gate import ApprovalDeniedError, SecurityGate, SessionPausedError
from win_computer_use.security.policy import load_policy


@pytest.mark.parametrize("dialog_result", ["deny", "timeout", "error", "unexpected"])
def test_tier1_strictly_fail_closed(tmp_path: Path, dialog_result: str) -> None:
    policy = load_policy()
    policy.auto_approve_tier1_session = False
    policy.enable_status_bar = False
    audit = AuditLogger(tmp_path / "audit.jsonl")
    gate = SecurityGate(
        policy,
        audit,
        consent_fn=lambda **_kw: dialog_result,
        enable_watchdog=False,
    )

    with pytest.raises(ApprovalDeniedError):
        gate.require_tier1_session(tool="click", args={"x": 10, "y": 20})

    assert gate.status()["session_active"] is False
    assert gate.status()["state"] == "idle"


def test_tier1_session_reuse_and_kill_switch_revocation(tmp_path: Path) -> None:
    policy = load_policy()
    policy.auto_approve_tier1_session = False
    policy.enable_status_bar = False
    policy.enable_corner_failsafe = False
    audit = AuditLogger(tmp_path / "audit.jsonl")
    prompts = 0

    def _allow(**_kw) -> str:
        nonlocal prompts
        prompts += 1
        return "allow"

    gate = SecurityGate(policy, audit, consent_fn=_allow, enable_watchdog=False)
    gate.require_tier1_session(tool="click")
    gate.require_tier1_session(tool="move")
    assert prompts == 1
    assert gate.status()["session_active"] is True

    # Simula clique no botão vermelho PARAR (arquivo IPC de parada)
    gate._stop_file.write_text("STOP", encoding="utf-8")
    with pytest.raises(SessionPausedError):
        gate.checkpoint()

    assert gate.status()["session_active"] is False
    assert gate.status()["state"] == "paused_by_user"
    gate.shutdown()


def test_tier2_always_prompts_individually_and_fails_closed(tmp_path: Path) -> None:
    policy = load_policy()
    policy.auto_approve_tier1_session = False
    policy.enable_status_bar = False
    policy.enable_corner_failsafe = False
    audit = AuditLogger(tmp_path / "audit.jsonl")
    responses = iter(["allow", "timeout", "allow"])

    gate = SecurityGate(
        policy,
        audit,
        consent_fn=lambda **_kw: next(responses),
        enable_watchdog=False,
    )
    gate.require_tier1_session(tool="click")
    assert gate.status()["session_active"] is True

    # Mesmo com Tier 1 ativo, timeout em Tier 2 NEGA
    with pytest.raises(ApprovalDeniedError):
        gate.require_tier2_action(tool="run_powershell", action_title="PS", details="Get-Date")

    # Nova tentativa aprovada passa
    gate.require_tier2_action(tool="run_powershell", action_title="PS", details="Get-Date")
    gate.shutdown()


def test_tier1_auto_approve_still_respects_kill_switch_and_tier2_prompt(tmp_path: Path) -> None:
    policy = load_policy()
    policy.auto_approve_tier1_session = True
    policy.enable_status_bar = False
    policy.enable_corner_failsafe = False
    audit = AuditLogger(tmp_path / "audit.jsonl")
    prompts = 0

    def _deny(**_kw) -> str:
        nonlocal prompts
        prompts += 1
        return "deny"

    gate = SecurityGate(policy, audit, consent_fn=_deny, enable_watchdog=False)
    gate.require_tier1_session(tool="click")
    assert prompts == 0
    assert gate.status()["session_active"] is True

    # Tier 2 continua exigindo confirmação individual e negando se recusado
    with pytest.raises(ApprovalDeniedError):
        gate.require_tier2_action(tool="run_powershell", action_title="PS", details="Get-Date")
    assert prompts == 1

    # Após kill-switch (paused_by_user), retomar Tier 1 volta a exigir aprovação explícita
    gate._stop_file.write_text("STOP", encoding="utf-8")
    with pytest.raises(SessionPausedError):
        gate.checkpoint()
    with pytest.raises(ApprovalDeniedError):
        gate.require_tier1_session(tool="click")
    assert prompts == 2
    gate.shutdown()


import time


def test_status_bar_enabled_does_not_self_kill_session(tmp_path: Path) -> None:
    """Regressão crítica: ativar sessão com enable_status_bar=True e watchdog=True não pode criar arquivo STOP residual."""
    policy = load_policy()
    policy.enable_status_bar = True
    policy.enable_corner_failsafe = False
    audit = AuditLogger(tmp_path / "audit.jsonl")

    launched_files: list[Path] = []

    class _DummyBarProc:
        def poll(self):
            return None

        def terminate(self):
            pass

        def wait(self, timeout=None):
            pass

    def _fake_bar(stop_file: Path, hotkey_label: str = ""):
        launched_files.append(stop_file)
        return _DummyBarProc()

    gate = SecurityGate(
        policy,
        audit,
        consent_fn=lambda **_kw: "allow",
        status_bar_fn=_fake_bar,
        enable_watchdog=True,
    )
    try:
        gate.require_tier1_session(tool="click")
        assert len(launched_files) == 1
        assert not launched_files[0].exists(), "Arquivo STOP não pode existir no início da sessão!"
        time.sleep(0.18)  # Deixa o watchdog rodar múltiplos ciclos de 50ms
        gate.checkpoint()  # Deve continuar ativa sem levantar SessionPausedError
        assert gate.status()["session_active"] is True

        # Simula pausa pelo usuário e depois reaprovação em nova geração + chamada Tier 2
        launched_files[0].write_text("STOP", encoding="utf-8")
        with pytest.raises(SessionPausedError):
            gate.checkpoint()

        # Tier 2 após pausa manual deve voltar a consultar o usuário normalmente
        gate.require_tier2_action(tool="run_powershell", action_title="PS", details="Get-Date")

        # Nova sessão Tier 1 gera um novo arquivo flag limpo
        gate.require_tier1_session(tool="move")
        assert len(launched_files) == 2
        assert launched_files[1] != launched_files[0]
        assert not launched_files[1].exists()
        gate.checkpoint()
    finally:
        gate.shutdown()


def test_audit_logger_sanitizes_secrets_and_clipboard(tmp_path: Path) -> None:
    log_file = tmp_path / "audit.jsonl"
    audit = AuditLogger(log_file)
    audit.record(
        tool="type_text",
        tier=1,
        decision="allowed",
        status="ok",
        args={"text": "MinhaSenhaSuperSecreta123!", "clipboard": "TokenPrivadoXYZ", "x": 100},
    )

    raw = log_file.read_text(encoding="utf-8")
    assert "MinhaSenhaSuperSecreta123!" not in raw
    assert "TokenPrivadoXYZ" not in raw
    entry = json.loads(raw.strip())
    assert entry["args"]["text"] == "<REDACTED:26 chars>"
    assert entry["args"]["clipboard"] == "<REDACTED:15 chars>"
    assert entry["args"]["x"] == 100


def test_server_prevalidates_policy_before_consent_and_audits_block(tmp_path: Path) -> None:
    """Garante que violações de política bloqueiam ANTES de abrir modal de aprovação e gravam policy_blocked."""
    import asyncio
    from win_computer_use.server import ServerRuntime, build_server

    policy = load_policy()
    policy.enable_status_bar = False
    policy.enable_corner_failsafe = False
    log_file = tmp_path / "audit.jsonl"
    audit = AuditLogger(log_file)
    consent_calls = 0

    def _never_called_consent(**_kw) -> str:
        nonlocal consent_calls
        consent_calls += 1
        return "allow"

    gate = SecurityGate(policy, audit, consent_fn=_never_called_consent, enable_watchdog=False)
    rt = ServerRuntime(policy=policy, audit=audit, gate=gate)
    mcp = build_server(rt)
    try:
        for tool_name, tool_args in [
            ("fs_read", {"path": r"C:\Windows\win.ini"}),
            ("fs_write", {"path": r"C:\Windows\System32\evil.txt", "content": "x"}),
            ("fs_delete_to_recycle_bin", {"path": r"C:\Windows\win.ini"}),
            ("run_powershell", {"command": "Invoke-WebRequest https://example.com"}),
            ("shortcut", {"combo": "win+r"}),
        ]:
            with pytest.raises(Exception):
                asyncio.run(mcp.call_tool(tool_name, tool_args))

        assert consent_calls == 0, "Modal de aprovação não deve abrir para ações proibidas por política!"
        entries = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        blocked_tools = [e["tool"] for e in entries if e["decision"] == "policy_blocked"]
        assert blocked_tools == [
            "fs_read",
            "fs_write",
            "fs_delete_to_recycle_bin",
            "run_powershell",
            "shortcut",
        ]
    finally:
        rt.shutdown()

