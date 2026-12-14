"""The operator command line's only writer to stdout (SR-43; named exception to SR-34).

`scripts/grep_gates.sh` names this file. In a server process stdout carries MCP
frames, so `emit` refuses there.
"""

from __future__ import annotations

import os
import sys
from typing import Final

from proxmox_mcp.server import server_path_entered

__all__ = ["OutputError", "abandon_stdout", "emit"]

_FULL: Final = "it cannot take the output (a full disk or a closed pipe)"
_CLOSED: Final = "it is closed"
_ENCODING: Final = (
    "it cannot show a character of the output in its encoding; "
    "set PYTHONIOENCODING=utf-8 or use another terminal"
)


class OutputError(Exception):
    """Standard output could not be written (T-231).

    *why* completes "standard output: ..."; *dirty* says that buffered text is
    left in a stream that cannot take it (`settle` deals with that).
    """

    def __init__(self, why: str, *, dirty: bool = False) -> None:
        super().__init__(why)
        self.why = why
        self.dirty = dirty

    def message(self) -> str:
        return f"cannot write to standard output: {self.why}"

    def settle(self) -> None:
        """Make the interpreter's own flush at exit harmless, where it would fail."""
        if self.dirty:
            abandon_stdout()


def emit(text: str) -> None:
    """Write *text* and a newline to stdout. Never pass it a secret (SR-46).

    Raises `OutputError` if stdout cannot take it; `proxmox_mcp.cli.main` turns that
    into a message and a documented status.
    """
    if server_path_entered():
        msg = "stdout is reserved for MCP frames in a server process"
        raise RuntimeError(msg)
    stream = sys.stdout
    if stream is None:  # the descriptor was closed before the process started
        raise OutputError(_CLOSED)
    try:
        stream.write(f"{text}\n")
        stream.flush()
    except UnicodeEncodeError:
        raise OutputError(_ENCODING) from None
    except (OSError, ValueError):  # ValueError: a closed stream
        raise OutputError(_FULL, dirty=True) from None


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
