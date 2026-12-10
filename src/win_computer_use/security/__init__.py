"""Camada de segurança, políticas, auditoria local e gate fail-closed."""

from win_computer_use.security.audit import AuditLogger
from win_computer_use.security.gate import (
    ApprovalDeniedError,
    HumanHandoffRequiredError,
    SecurityGate,
    SessionPausedError,
)
from win_computer_use.security.policy import PolicyConfig, PolicyViolationError, load_policy

__all__ = [
    "ApprovalDeniedError",
    "AuditLogger",
    "HumanHandoffRequiredError",
    "PolicyConfig",
    "PolicyViolationError",
    "SecurityGate",
    "SessionPausedError",
    "load_policy",
]
