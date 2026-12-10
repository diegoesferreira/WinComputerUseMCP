"""Ponto de entrada CLI do WinComputerUseMCP (transporte stdio exclusivo)."""

from __future__ import annotations

import argparse
import os

from win_computer_use.server import run_stdio_server


def main() -> None:
    parser = argparse.ArgumentParser(description="WinComputerUseMCP (multi-agente, stdio-only).")
    parser.add_argument(
        "--agent",
        default=os.environ.get("WIN_COMPUTER_USE_AGENT", "Agent"),
        help="Agent label displayed on the active overlay bar and approval prompts (e.g. primary, worker).",
    )
    args = parser.parse_args()
    run_stdio_server(agent_name=args.agent)


if __name__ == "__main__":
    main()
