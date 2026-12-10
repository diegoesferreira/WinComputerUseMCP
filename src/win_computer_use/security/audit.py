"""Log local append-only em JSONL com sanitização automática de dados sensíveis."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from win_computer_use import DEFAULT_LOG_DIR

_SENSITIVE_ARG_KEYS = frozenset({"text", "content", "password", "secret", "token", "clipboard"})
_MAX_LOG_BYTES = 5 * 1024 * 1024  # 5 MB por arquivo
_MAX_BACKUPS = 3


def sanitize_args(args: dict[str, Any] | None) -> dict[str, Any]:
    """Mascara argumentos sensíveis (textos digitados, conteúdo de arquivo/clipboard)."""
    if not args:
        return {}
    clean: dict[str, Any] = {}
    for key, value in args.items():
        low = key.lower()
        if low in _SENSITIVE_ARG_KEYS and isinstance(value, str):
            clean[key] = f"<REDACTED:{len(value)} chars>"
        elif isinstance(value, str) and len(value) > 300:
            clean[key] = value[:300] + f"... <{len(value)} chars>"
        else:
            clean[key] = value
    return clean


class AuditLogger:
    """Registra eventos de segurança e execução apenas localmente (zero rede)."""

    def __init__(self, log_path: Path | None = None) -> None:
        self.log_path = log_path or (DEFAULT_LOG_DIR / "audit.jsonl")
        self._lock = threading.Lock()

    def _rotate_if_needed(self) -> None:
        if not self.log_path.exists():
            return
        try:
            if self.log_path.stat().st_size < _MAX_LOG_BYTES:
                return
        except OSError:
            return

        for idx in range(_MAX_BACKUPS, 0, -1):
            src = self.log_path.with_suffix(f".jsonl.{idx}")
            dst = self.log_path.with_suffix(f".jsonl.{idx + 1}")
            if idx == _MAX_BACKUPS and src.exists():
                src.unlink(missing_ok=True)
            elif src.exists():
                src.replace(dst)
        self.log_path.replace(self.log_path.with_suffix(".jsonl.1"))

    def record(
        self,
        *,
        tool: str,
        tier: int,
        decision: str,
        status: str,
        args: dict[str, Any] | None = None,
        target_window: str | None = None,
        detail: str | None = None,
    ) -> None:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "tool": tool,
            "tier": tier,
            "decision": decision,
            "status": status,
            "args": sanitize_args(args),
        }
        if target_window:
            entry["target_window"] = target_window[:160]
        if detail:
            entry["detail"] = detail[:400]

        line = json.dumps(entry, ensure_ascii=False) + "\n"
        with self._lock:
            try:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                self._rotate_if_needed()
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(line)
            except OSError:
                # Nunca deixa falha de I/O derrubar ou vazar para stdout do MCP
                pass
