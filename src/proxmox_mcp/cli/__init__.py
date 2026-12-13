"""Operator command line (T-192; SR-43, SR-44).

``proxmox-mcp doctor``, ``init``, ``token import`` and ``print-client-config``.
`proxmox_mcp.__main__` imports this package only when the first argument is one
of these commands; the server start-up path never does (SR-43). ``doctor``
(`proxmox_mcp.cli.doctor`) checks a configuration; the other three are not
implemented yet, say so on stderr and exit with the usage status.

No command takes a secret as an argument. The token secret variable is removed
from the environment first. Only ``doctor`` keeps the value, to judge it as the
server would (SR-44, SR-47; review T-192 section 5); no command takes a secret
from it to store. ``RLIMIT_CORE`` is 0 and logging is redacted before the
command line is parsed, argument errors never show a value, and no failure
prints a traceback.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from proxmox_mcp import logsetup
from proxmox_mcp.auth import SECRET_ENV_VAR
from proxmox_mcp.cli import doctor
from proxmox_mcp.config import CONFIG_ENV_VAR, ENV_PREFIX
from proxmox_mcp.errors import to_client_error
from proxmox_mcp.server import (
    ExitCode,
    StderrArgumentParser,
    disable_core_dumps,
    nothing_configured,
)

__all__ = ["main"]

_log = logging.getLogger(__name__)


def _say(text: str) -> None:
    """One server-authored line on stderr. Never pass it anything the operator typed."""
    sys.stderr.write(f"proxmox-mcp: {text}\n")


def _parser() -> StderrArgumentParser:
    parser = StderrArgumentParser(prog="proxmox-mcp")
    commands = parser.add_subparsers(required=True, metavar="COMMAND")

    def command(group: argparse._SubParsersAction[StderrArgumentParser], name: str) -> None:
        sub = group.add_parser(name, description="Not implemented yet.")
        sub.set_defaults(command=sub.prog)

    check = commands.add_parser(
        "doctor",
        description="Check what the server would do with this configuration.",
    )
    check.add_argument(
        "--config",
        type=Path,
        default=None,
        help=f"TOML config file (absolute path); default ${CONFIG_ENV_VAR}",
    )
    check.add_argument(
        "--online",
        action="store_true",
        help="also contact Proxmox (GET only): the version, the token and the guests it sees",
    )
    check.add_argument("--json", action="store_true", help="report as one JSON document")
    check.add_argument(
        "--strict",
        action="store_true",
        help=f"exit {ExitCode.DOCTOR_WARN} if there are warnings and no failure",
    )
    check.set_defaults(command=check.prog)
    command(commands, "init")
    token = commands.add_parser("token")
    command(token.add_subparsers(required=True, metavar="ACTION"), "import")
    command(commands, "print-client-config")
    return parser


def _doctor(args: argparse.Namespace, env_secret: str | None) -> int:
    if nothing_configured(args.config, env_secret, os.environ):
        _say(f"not configured: set --config or ${CONFIG_ENV_VAR} / {ENV_PREFIX}* variables")
        return ExitCode.USAGE
    report = doctor.diagnose(args.config, env_secret, os.environ, online=args.online, announce=_say)
    return doctor.render(report, strict=args.strict, as_json=args.json)


def _run(argv: Sequence[str], env_secret: str | None) -> int:
    try:
        args = _parser().parse_args(argv)
    except SystemExit as exc:  # argparse: usage error or --help
        return int(exc.code) if isinstance(exc.code, int) else ExitCode.USAGE
    if args.command == "proxmox-mcp doctor":
        return _doctor(args, env_secret)
    _say(f"'{args.command}' is not implemented yet")
    return ExitCode.USAGE


def main(argv: Sequence[str]) -> int:
    """Run one operator command; *argv* starts with its name. Returns an `ExitCode`."""
    value = os.environ.pop(SECRET_ENV_VAR, None)
    had_secret = value is not None
    env_secret = value if argv[:1] == ["doctor"] else None
    del value
    try:
        logsetup.configure_logging("WARNING")  # redaction, before any secret is loaded
        try:
            disable_core_dumps()
        except (OSError, ValueError):
            _say("cannot disable core dumps")
            return ExitCode.INTERNAL
        if had_secret:
            use = (
                "doctor only checks it as the server would, and it has been removed"
                if argv[:1] == ["doctor"]
                else "this command does not read it and has removed it"
            )
            _say(f"{SECRET_ENV_VAR} is set; {use}")
        return _run(argv, env_secret)
    except KeyboardInterrupt:
        return ExitCode.INTERRUPTED
    except Exception as exc:  # noqa: BLE001 - last-resort boundary: no traceback on stderr
        err = to_client_error(exc)
        _log.critical("unexpected failure", extra=err.log_fields())
        _say(f"failed: internal error [correlation_id={err.correlation_id}]")
        return ExitCode.INTERNAL
