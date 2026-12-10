"""Coordenador de autorização fail-closed em 2 níveis e Kill-Switch sem hooks globais."""

from __future__ import annotations

import ctypes
import ctypes.wintypes
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable

from mcp.server.mcpserver.exceptions import ToolError

from win_computer_use.security.audit import AuditLogger
from win_computer_use.security.policy import PolicyConfig
from win_computer_use.ui.control_ui import launch_status_bar, run_consent_dialog

# Códigos de teclas virtuais Win32 para GetAsyncKeyState (sem SetWindowsHookExW)
_VK_CONTROL = 0x11
_VK_MENU = 0x12  # Alt
_VK_BACK = 0x08  # Backspace


class ApprovalDeniedError(ToolError, PermissionError):
    """Lançada quando o usuário nega ou expira o consentimento fail-closed."""


class SessionPausedError(ToolError, RuntimeError):
    """Lançada quando o usuário aciona o Kill-Switch ou o botão PARAR."""


class HumanHandoffRequiredError(ToolError, RuntimeError):
    """Lançada quando uma tela exige autenticação humana (Windows Hello, UAC, 2FA)."""


class _POINT(ctypes.Structure):
    _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]


def _is_kill_hotkey_pressed() -> bool:
    """Verifica Ctrl+Alt+Backspace via GetAsyncKeyState (sem hook global de keylogger)."""
    try:
        user32 = ctypes.windll.user32
        ctrl = bool(user32.GetAsyncKeyState(_VK_CONTROL) & 0x8000)
        alt = bool(user32.GetAsyncKeyState(_VK_MENU) & 0x8000)
        back = bool(user32.GetAsyncKeyState(_VK_BACK) & 0x8000)
        return ctrl and alt and back
    except Exception:
        return False


def _is_cursor_at_failsafe_corner() -> bool:
    """Retorna True se o cursor físico estiver encostado no canto superior esquerdo (0, 0)."""
    try:
        pt = _POINT()
        if ctypes.windll.user32.GetCursorPos(ctypes.byref(pt)):
            return pt.x <= 2 and pt.y <= 2
    except Exception:
        pass
    return False


def _format_agent_label(agent_name: str | None) -> str:
    raw = (agent_name or os.environ.get("WIN_COMPUTER_USE_AGENT") or "Agent").strip()
    return raw[:1].upper() + raw[1:] if raw else "Agent"


class SecurityGate:
    """Gate central fail-closed em 2 níveis + Kill-Switch + barra visual permanente."""

    def __init__(
        self,
        policy: PolicyConfig,
        audit: AuditLogger,
        *,
        consent_fn: Callable[..., str] | None = None,
        status_bar_fn: Callable[..., Any] | None = None,
        enable_watchdog: bool = True,
        agent_name: str | None = None,
    ) -> None:
        self.policy = policy
        self.audit = audit
        self.agent_label = _format_agent_label(agent_name)
        self._consent_fn = consent_fn or run_consent_dialog
        self._status_bar_fn = status_bar_fn or launch_status_bar
        self._enable_watchdog = enable_watchdog

        self._lock = threading.RLock()
        self._session_active = False
        self._paused_reason: str | None = None
        self._state = "idle"  # idle | active | paused_by_user | paused_for_human
        self._session_started_at: float | None = None
        self._generation = 0

        self._stop_file = Path(tempfile.gettempdir()) / f"win_cu_stop_{os.getpid()}_0.flag"
        self._bar_proc: Any | None = None
        self._watchdog_stop = threading.Event()
        self._watchdog_thread: threading.Thread | None = None

    def status(self) -> dict[str, Any]:
        """Retorna o estado atual da sessão de controle."""
        with self._lock:
            return {
                "agent": self.agent_label,
                "state": self._state,
                "session_active": self._session_active,
                "paused_reason": self._paused_reason,
                "kill_hotkey": self.policy.kill_hotkey,
                "corner_failsafe": self.policy.enable_corner_failsafe,
                "fail_closed": True,
            }

    def require_tier1_session(
        self,
        *,
        tool: str,
        args: dict[str, Any] | None = None,
        target_window: str | None = None,
    ) -> None:
        """Exige sessão GUI/Tier 1 aprovada (1x por sessão, fail-closed)."""
        with self._lock:
            if self._session_active and self._state == "active":
                self._check_kill_signals_locked()
                return

            # Se auto_approve_tier1_session estiver ativo na policy e não houve kill-switch do usuário,
            # inicia a sessão direto já acendendo a nuvem laranja + barra PARAR (Tier 2 segue fail-closed).
            if self.policy.auto_approve_tier1_session and self._state == "idle":
                self._activate_session_locked()
                self.audit.record(
                    tool=tool,
                    tier=1,
                    decision="auto_approved_session",
                    status="active",
                    args=args,
                    target_window=target_window,
                )
                return

            # Exige nova aprovação explícita sempre que estiver idle (sem auto_approve) ou pausado pelo usuário
            summary = (
                f"O {self.agent_label} está solicitando permissão para iniciar uma sessão de controle "
                "nesta área de trabalho (GUI, janelas, clipboard e pastas liberadas).\n"
                "Você poderá interromper tudo instantaneamente pelo botão PARAR no topo da tela, "
                f"pressionando {self.policy.kill_hotkey.upper()} ou levando o mouse ao canto superior esquerdo."
            )
            details = f"Primeira ferramenta solicitada: {tool}"
            if target_window:
                details += f"\nJanela alvo: {target_window}"

            answer = self._consent_fn(
                title=f"Iniciar sessão de Windows Computer Use ({self.agent_label})?",
                summary=summary,
                details=details,
                timeout_seconds=self.policy.consent_timeout_seconds,
                allow_label="Permitir sessão",
                deny_label="Negar",
            )

            if answer != "allow":
                self._session_active = False
                self._state = "idle"
                self.audit.record(
                    tool=tool,
                    tier=1,
                    decision=f"denied:{answer}",
                    status="blocked",
                    args=args,
                    target_window=target_window,
                    detail="Consentimento Tier 1 negado ou expirado (fail-closed).",
                )
                raise ApprovalDeniedError(
                    f"Aprovação Tier 1 negada (motivo: {answer}, modo fail-closed). Nenhuma ação foi executada."
                )

            self._activate_session_locked()
            self.audit.record(
                tool=tool,
                tier=1,
                decision="approved_session",
                status="active",
                args=args,
                target_window=target_window,
            )

    def require_tier2_action(
        self,
        *,
        tool: str,
        action_title: str,
        details: str,
        args: dict[str, Any] | None = None,
        target_window: str | None = None,
    ) -> None:
        """Exige confirmação individual fail-closed exibindo o alvo/comando exato."""
        with self._lock:
            if self._state == "paused_for_human":
                raise SessionPausedError(
                    f"Sessão aguardando autenticação humana ({self._paused_reason}). Conclua manualmente antes."
                )

            answer = self._consent_fn(
                title=f"Confirmar ação sensível: {action_title}",
                summary=(
                    "Esta operação exige confirmação individual obrigatória antes da execução.\n"
                    "Revise exatamente o alvo abaixo antes de clicar em Permitir."
                ),
                details=details,
                timeout_seconds=self.policy.consent_timeout_seconds,
                allow_label="Permitir esta ação",
                deny_label="Negar",
            )

            if answer != "allow":
                self.audit.record(
                    tool=tool,
                    tier=2,
                    decision=f"denied:{answer}",
                    status="blocked",
                    args=args,
                    target_window=target_window,
                    detail=f"Aprovação individual Tier 2 negada ({answer}).",
                )
                raise ApprovalDeniedError(
                    f"Ação '{action_title}' negada pelo usuário ou expirada ({answer}, fail-closed)."
                )

            self.audit.record(
                tool=tool,
                tier=2,
                decision="approved_once",
                status="executing",
                args=args,
                target_window=target_window,
            )

    def checkpoint(self) -> None:
        """Verifica se a sessão continua ativa e se o Kill-Switch não foi acionado."""
        with self._lock:
            if not self._session_active or self._state != "active":
                raise SessionPausedError(
                    f"Controle pausado ou encerrado ({self._paused_reason or self._state})."
                )
            self._check_kill_signals_locked()

    def pause_for_human(self, reason: str, *, tool: str = "system") -> dict[str, Any]:
        """Pausa imediatamente a sessão para autenticação humana (Windows Hello / 2FA)."""
        with self._lock:
            self._deactivate_session_locked(new_state="paused_for_human", reason=reason)
            self.audit.record(
                tool=tool,
                tier=1,
                decision="paused_for_human",
                status="handoff",
                detail=reason,
            )
            return self.status()

    def release(self, reason: str = "Sessão liberada pelo agente.") -> dict[str, Any]:
        """Encerra a sessão ativa de controle e fecha a barra visual."""
        with self._lock:
            self._deactivate_session_locked(new_state="idle", reason=reason)
            self.audit.record(
                tool="session_release",
                tier=0,
                decision="released",
                status="idle",
                detail=reason,
            )
            return self.status()

    def shutdown(self) -> None:
        """Limpeza segura ao encerrar o servidor MCP."""
        with self._lock:
            self._deactivate_session_locked(new_state="idle", reason="shutdown")
            self._stop_file.unlink(missing_ok=True)

    # ------------------------------------------------------------------
    # Interno: barra visual e watchdog de parada de emergência
    # ------------------------------------------------------------------

    def _activate_session_locked(self) -> None:
        # Encerra eventual barra anterior ANTES de criar o novo arquivo flag limpo desta geração
        self._stop_bar_locked()
        self._stop_file.unlink(missing_ok=True)

        self._generation += 1
        self._stop_file = (
            Path(tempfile.gettempdir()) / f"win_cu_stop_{os.getpid()}_{self._generation}.flag"
        )
        self._stop_file.unlink(missing_ok=True)

        self._session_active = True
        self._state = "active"
        self._paused_reason = None
        self._session_started_at = time.monotonic()

        if self.policy.enable_status_bar:
            if self._status_bar_fn is launch_status_bar:
                self._bar_proc = self._status_bar_fn(
                    self._stop_file,
                    hotkey_label=self.policy.kill_hotkey.upper(),
                    agent_label=self.agent_label,
                )
            else:
                self._bar_proc = self._status_bar_fn(
                    self._stop_file,
                    hotkey_label=self.policy.kill_hotkey.upper(),
                )

        if self._enable_watchdog and (
            self._watchdog_thread is None or not self._watchdog_thread.is_alive()
        ):
            self._watchdog_stop.clear()
            self._watchdog_thread = threading.Thread(
                target=self._watchdog_loop,
                name="win-cu-killswitch",
                daemon=True,
            )
            self._watchdog_thread.start()

    def _deactivate_session_locked(self, *, new_state: str, reason: str) -> None:
        self._session_active = False
        self._state = new_state
        self._paused_reason = reason
        self._watchdog_stop.set()
        self._stop_bar_locked()

    def _stop_bar_locked(self) -> None:
        try:
            self._stop_file.write_text("STOP", encoding="utf-8")
        except OSError:
            pass
        proc = self._bar_proc
        self._bar_proc = None
        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=1.5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

    def _check_kill_signals_locked(self) -> None:
        reason: str | None = None
        if self._stop_file.exists():
            reason = "Botão PARAR clicado na barra de controle."
        elif _is_kill_hotkey_pressed():
            reason = f"Atalho de emergência {self.policy.kill_hotkey.upper()} acionado."
        elif (
            self.policy.enable_corner_failsafe
            and self._session_started_at is not None
            and (time.monotonic() - self._session_started_at) > 1.0
            and _is_cursor_at_failsafe_corner()
        ):
            reason = "Fail-safe ativado: cursor movido para o canto superior esquerdo (0, 0)."

        if reason is not None:
            self._deactivate_session_locked(new_state="paused_by_user", reason=reason)
            self.audit.record(
                tool="kill_switch",
                tier=1,
                decision="emergency_stop",
                status="paused_by_user",
                detail=reason,
            )
            raise SessionPausedError(reason)

    def _watchdog_loop(self) -> None:
        while not self._watchdog_stop.wait(0.05):
            with self._lock:
                if not self._session_active or self._state != "active":
                    return
                try:
                    self._check_kill_signals_locked()
                except SessionPausedError:
                    return
