"""Operator command line (T-192; SR-43, SR-44).

``proxmox-mcp doctor``, ``init``, ``token import`` and ``print-client-config``.
`proxmox_mcp.__main__` imports this package only when the first argument is one
of these commands; the server start-up path never does (SR-43). None of them is
implemented yet: each says so on stderr and exits with the usage status.

No command takes a secret as an argument. The token secret variable is removed
from the environment and not read, ``RLIMIT_CORE`` is 0 before the command
line is parsed, and argument errors never show a value.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence

from proxmox_mcp.auth import SECRET_ENV_VAR
from proxmox_mcp.server import ExitCode, StderrArgumentParser, disable_core_dumps

__all__ = ["main"]


def _say(text: str) -> None:
    """One server-authored line on stderr. Never pass it anything the operator typed."""
    sys.stderr.write(f"proxmox-mcp: {text}\n")


def _parser() -> StderrArgumentParser:
    parser = StderrArgumentParser(prog="proxmox-mcp")
    commands = parser.add_subparsers(required=True, metavar="COMMAND")

    def command(group: argparse._SubParsersAction[StderrArgumentParser], name: str) -> None:
        sub = group.add_parser(name, description="Not implemented yet.")
        sub.set_defaults(command=sub.prog)

    command(commands, "doctor")
    command(commands, "init")
    token = commands.add_parser("token")
    command(token.add_subparsers(required=True, metavar="ACTION"), "import")
    command(commands, "print-client-config")
    return parser


def main(argv: Sequence[str]) -> int:
    """Run one operator command; *argv* starts with its name. Returns an `ExitCode`."""
    had_secret = os.environ.pop(SECRET_ENV_VAR, None) is not None
    try:
        disable_core_dumps()
    except (OSError, ValueError):
        _say("cannot disable core dumps")
        return ExitCode.INTERNAL
    if had_secret:
        _say(f"{SECRET_ENV_VAR} is set; this command does not read it and has removed it")
    try:
        args = _parser().parse_args(argv)
    except SystemExit as exc:  # argparse: usage error or --help
        return int(exc.code) if isinstance(exc.code, int) else ExitCode.USAGE
    _say(f"'{args.command}' is not implemented yet")
    return ExitCode.USAGE
