"""WinComputerUseMCP — Servidor MCP local de Windows Computer Use, zero telemetria."""

from __future__ import annotations

from pathlib import Path

__version__ = "1.0.0"

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_POLICY_PATH = PROJECT_ROOT / "policy.json"
DEFAULT_LOG_DIR = PROJECT_ROOT / "logs"
