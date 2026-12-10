"""Command-line entry point for ``proxmox-mcp`` (``python -m proxmox_mcp``).

See `proxmox_mcp.server` for the start-up sequence and exit codes. The server
speaks MCP over stdio only; stdout carries protocol frames and nothing else.
"""

import sys

from proxmox_mcp.server import ExitCode, main

__all__ = ["EXIT_USAGE", "main"]

EXIT_USAGE = ExitCode.USAGE

if __name__ == "__main__":
    sys.exit(main())
