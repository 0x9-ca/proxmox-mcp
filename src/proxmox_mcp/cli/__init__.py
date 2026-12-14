"""Operator command line (T-192; SR-43, SR-44).

``proxmox-mcp doctor``, ``init``, ``token import`` and ``print-client-config``.
`proxmox_mcp.__main__` imports this package only when the first argument is one
of these commands; the server start-up path never does (SR-43). ``doctor``
(`proxmox_mcp.cli.doctor`) checks a configuration, ``token import``
(`proxmox_mcp.cli.token_import`) stores a token secret, ``init``
(`proxmox_mcp.cli.init`) creates a configuration and ``print-client-config``
(`proxmox_mcp.cli.client_config`) prints an MCP client entry.

No command takes a secret as an argument. The token secret variable is removed
from the environment first. Only ``doctor`` keeps the value, to judge it as the
server would (SR-44, SR-47; review T-192 section 5); no command takes a secret
from it to store. ``RLIMIT_CORE`` is 0 and logging is redacted before the
command line is parsed, argument errors never show a value, and no failure
prints a traceback. SIGTERM and SIGHUP interrupt a command as Ctrl-C does, so
that its clean-up runs (a half-written secret file is removed, the terminal gets
its echo back) and it exits with status 130.
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from types import FrameType

from proxmox_mcp import logsetup
from proxmox_mcp.auth import SECRET_ENV_VAR
from proxmox_mcp.cli import client_config, doctor, init, token_import
from proxmox_mcp.cli.emit import OutputError, abandon_stdout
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

_STOP_SIGNALS = (signal.SIGTERM, signal.SIGHUP)


def _interrupt(_signum: int, _frame: FrameType | None) -> None:
    for signum in _STOP_SIGNALS:  # a second one must not cut the clean-up short
        signal.signal(signum, signal.SIG_IGN)
    raise KeyboardInterrupt


@contextmanager
def _signals_interrupt() -> Iterator[None]:
    """SIGTERM and SIGHUP raise ``KeyboardInterrupt`` inside; a signal ignored stays so."""
    saved = {signum: signal.getsignal(signum) for signum in _STOP_SIGNALS}
    try:
        for signum, handler in saved.items():
            if handler is not signal.SIG_IGN:  # nohup ignores SIGHUP on purpose
                signal.signal(signum, _interrupt)
        yield
    finally:
        for signum, handler in saved.items():
            signal.signal(signum, signal.SIG_DFL if handler is None else handler)


def _say(text: str) -> None:
    """One server-authored line on stderr.

    Never pass it anything the operator typed, except a path or name that has
    passed its rules and holds no secret.
    """
    sys.stderr.write(f"proxmox-mcp: {text}\n")


def _parser() -> StderrArgumentParser:
    parser = StderrArgumentParser(prog="proxmox-mcp")
    commands = parser.add_subparsers(required=True, metavar="COMMAND")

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
    creator = commands.add_parser("init", description=init.DESCRIPTION)
    init.add_arguments(creator)
    creator.set_defaults(command=creator.prog)
    token = commands.add_parser("token")
    importer = token.add_subparsers(required=True, metavar="ACTION").add_parser(
        "import", description=token_import.DESCRIPTION, help="store an API token secret"
    )
    token_import.add_arguments(importer)
    importer.set_defaults(command=importer.prog)
    printer = commands.add_parser("print-client-config", description=client_config.DESCRIPTION)
    client_config.add_arguments(printer)
    printer.set_defaults(command=printer.prog)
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
    if args.command == "proxmox-mcp token import":
        return token_import.run(args, _say)
    if args.command == "proxmox-mcp init":
        return init.run(args, _say)
    return client_config.run(args, _say)  # the parser knows no other command


def main(argv: Sequence[str]) -> int:
    """Run one operator command; *argv* starts with its name. Returns an `ExitCode`."""
    value = os.environ.pop(SECRET_ENV_VAR, None)
    had_secret = value is not None
    env_secret = value if argv[:1] == ["doctor"] else None
    del value
    try:
        with _signals_interrupt():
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
    except OutputError:
        abandon_stdout()
        _say("cannot write to standard output (full disk or closed pipe); the report is incomplete")
        return ExitCode.OUTPUT
    except Exception as exc:  # noqa: BLE001 - last-resort boundary: no traceback on stderr
        err = to_client_error(exc)
        _log.critical("unexpected failure", extra=err.log_fields())
        _say(f"failed: internal error [correlation_id={err.correlation_id}]")
        return ExitCode.INTERNAL
