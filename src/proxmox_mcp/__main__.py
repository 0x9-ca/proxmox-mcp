"""Command-line entry point for ``proxmox-mcp`` (``python -m proxmox_mcp``).

If the first argument is an operator command (`CLI_COMMANDS`) it goes to
`proxmox_mcp.cli`, imported only then (SR-43). Anything else is the server: see
`proxmox_mcp.server` for the start-up sequence and exit codes. The server
speaks MCP over stdio only; stdout carries protocol frames and nothing else.
"""

import sys
from collections.abc import Sequence
from typing import Final

from proxmox_mcp.server import ExitCode
from proxmox_mcp.server import main as server_main

__all__ = ["CLI_COMMANDS", "EXIT_USAGE", "main"]

EXIT_USAGE = ExitCode.USAGE
CLI_COMMANDS: Final = frozenset({"doctor", "init", "token", "print-client-config"})


def main(argv: Sequence[str] | None = None) -> int:
    """Console entry point. Returns the process exit status (`ExitCode`)."""
    args = sys.argv[1:] if argv is None else list(argv)
    if args and args[0] in CLI_COMMANDS:
        from proxmox_mcp import cli

        return cli.main(args)
    return server_main(argv)


if __name__ == "__main__":
    sys.exit(main())
