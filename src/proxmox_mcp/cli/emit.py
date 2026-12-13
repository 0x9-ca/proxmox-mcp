"""The operator command line's only writer to stdout (SR-43; named exception to SR-34).

`scripts/grep_gates.sh` names this file. In a server process stdout carries MCP
frames, so `emit` refuses there.
"""

from __future__ import annotations

import sys

from proxmox_mcp.server import server_path_entered

__all__ = ["emit"]


def emit(text: str) -> None:
    """Write *text* and a newline to stdout. Never pass it a secret (SR-46)."""
    if server_path_entered():
        msg = "stdout is reserved for MCP frames in a server process"
        raise RuntimeError(msg)
    sys.stdout.write(f"{text}\n")
    sys.stdout.flush()
