"""The operator command line's only writer to stdout (SR-43; named exception to SR-34).

`scripts/grep_gates.sh` names this file. In a server process stdout carries MCP
frames, so `emit` refuses there.
"""

from __future__ import annotations

import os
import sys

from proxmox_mcp.server import server_path_entered

__all__ = ["OutputError", "abandon_stdout", "emit"]


class OutputError(Exception):
    """Standard output could not be written: a full disk, a closed pipe (T-231)."""


def emit(text: str) -> None:
    """Write *text* and a newline to stdout. Never pass it a secret (SR-46).

    Raises `OutputError` if stdout cannot take it; `proxmox_mcp.cli.main` turns that
    into a message and a documented status.
    """
    if server_path_entered():
        msg = "stdout is reserved for MCP frames in a server process"
        raise RuntimeError(msg)
    try:
        sys.stdout.write(f"{text}\n")
        sys.stdout.flush()
    except (OSError, ValueError):  # ValueError: a closed stream
        raise OutputError from None


def abandon_stdout() -> None:
    """Point descriptor 1 at the null device, after `OutputError`.

    What is still buffered could not be written, and the interpreter would try
    again at exit and end with status 120 whatever the command returned.
    """
    try:
        null = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(null, 1)
        finally:
            os.close(null)
    except OSError:
        return
