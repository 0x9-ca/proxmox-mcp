"""``proxmox-mcp print-client-config`` (T-195; design T-191 section 4.3, SR-49).

Prints the entry that makes an MCP client start this server with one
configuration file, to stdout and nowhere else: no client file is read or
written. The entry holds the command (``proxmox-mcp``, or the absolute path
given with ``--command``), a server name and the absolute path of the config,
built by a serializer. It never holds a secret, a
``PROXMOX_MCP_TOKEN*`` variable or an auto-approve key, and it names no tier:
the config file is the only authority on that.

The config passes the server's own loader first, judged without this shell's
``PROXMOX_MCP_*`` variables, which the client would not have. The secret file is
checked by its metadata only and is never opened.

Client formats are third-party and drift. How each was verified (2026-12-14):

- ``claude-code``: Claude Code 2.1.346, the printed ``claude mcp add`` line run
  against a scratch config directory and the stored entry read back.
- ``kiro``: kiro-cli 2.20.2, ``kiro-cli mcp add --scope workspace`` in a scratch
  directory, and the keys of a working user file.
- ``opencode``: OpenCode 2.5.1, ``opencode mcp add`` in a scratch home,
  ``opencode debug config`` and https://opencode.ai/docs/mcp-servers/. This is
  the ``mcp.servers`` form; OpenCode 1.x used ``mcp.<name>`` (not run here).
- ``claude-desktop``: https://modelcontextprotocol.io/docs/develop/connect-local-servers
  only; **not run**.
- ``json``: the ``mcpServers`` form of the above, for other clients; **not
  verified** against any particular one.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
from collections.abc import Callable
from pathlib import Path
from typing import Final

from proxmox_mcp.auth import check_secret_file
from proxmox_mcp.cli.emit import emit
from proxmox_mcp.config import CONFIG_ENV_VAR
from proxmox_mcp.errors import ConfigError
from proxmox_mcp.server import ExitCode, StartupError, load_start_settings

__all__ = ["CLIENTS", "DESCRIPTION", "add_arguments", "render", "run"]

DESCRIPTION: Final = (
    "Print the MCP client entry for one configuration file. Nothing is written "
    "and the secret file is not read."
)
_COMMAND: Final = "proxmox-mcp"
_NAME_RE: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", re.ASCII)
"""Claude Code accepts no other characters in a server name; a leading ``-`` reads as an option."""
_SECRET_FORM_RE: Final = re.compile(r"[0-9a-f-]{36}", re.ASCII | re.IGNORECASE)
"""The form of a Proxmox token secret. This command never reads the secret, so it
cannot compare: a name that holds this form is refused (SR-46, review T-195)."""
_SUBSTITUTIONS: Final = ("${", "{env:", "{file:")
"""Sequences that some clients replace inside their config values."""


def _claude_code(name: str, argv: list[str], env: dict[str, str]) -> str:
    # -e takes several values, so it must follow the name.
    variables = [part for key, value in env.items() for part in ("-e", f"{key}={value}")]
    add = ["claude", "mcp", "add", "--scope", "user", name, *variables, "--", *argv]
    return shlex.join(add)


def _mcp_servers(name: str, argv: list[str], env: dict[str, str]) -> str:
    command, *args = argv
    entry: dict[str, object] = {"command": command}
    if args:
        entry["args"] = args
    if env:
        entry["env"] = env
    return json.dumps({"mcpServers": {name: entry}}, indent=2)


def _opencode(name: str, argv: list[str], env: dict[str, str]) -> str:
    entry: dict[str, object] = {"type": "local", "command": argv}
    if env:
        entry["environment"] = env
    return json.dumps({"mcp": {"servers": {name: entry}}}, indent=2)


CLIENTS: Final[dict[str, Callable[[str, list[str], dict[str, str]], str]]] = {
    "claude-code": _claude_code,
    "claude-desktop": _mcp_servers,
    "kiro": _mcp_servers,
    "opencode": _opencode,
    "json": _mcp_servers,
}


def render(client: str, name: str, config: str, *, use_env: bool, command: str = _COMMAND) -> str:
    """The snippet for *client*. *config* goes into ``--config`` or, with *use_env*, the env."""
    argv = [command] if use_env else [command, "--config", config]
    env = {CONFIG_ENV_VAR: config} if use_env else {}
    return CLIENTS[client](name, argv, env)


def _path_refusal(option: str, path: str) -> str | None:
    """Why *path* cannot go into an entry, without repeating it; None if it can."""
    if not path.isprintable() or not Path(path).is_absolute():
        return f"{option} must be an absolute path without control characters"
    if any(marker in path for marker in _SUBSTITUTIONS):
        return f"{option} must not contain {', '.join(_SUBSTITUTIONS)}: MCP clients replace these"
    return None


def add_arguments(parser: argparse.ArgumentParser) -> None:
    """The options of ``print-client-config``."""
    parser.add_argument("--client", required=True, choices=tuple(CLIENTS), help="the MCP client")
    parser.add_argument("--config", required=True, help="TOML config file (absolute path)")
    parser.add_argument("--name", help="server name in the client (default: proxmox-<tier>)")
    parser.add_argument(
        "--command",
        dest="server_command",  # "command" is the subcommand's own name in the namespace
        help=f"absolute path of the server program (default: {_COMMAND}, found on PATH)",
    )
    parser.add_argument(
        "--use-env",
        action="store_true",
        help=f"pass the path in ${CONFIG_ENV_VAR} instead of --config",
    )


def run(args: argparse.Namespace, say: Callable[[str], None]) -> int:
    """Run ``print-client-config``; *say* writes one line to stderr. Returns an `ExitCode`."""
    path: str = args.config
    if args.name is not None and not _NAME_RE.fullmatch(args.name):
        say("--name is 1-64 ASCII letters, digits, '_' or '-', starting with a letter or digit")
        return ExitCode.USAGE
    if args.name is not None and _SECRET_FORM_RE.search(args.name):
        say(
            "--name has the form of a token secret and would be printed; if it is one, it "
            "has been on the command line: treat it as exposed and replace it "
            "(PROXMOX_SETUP.md section 11)"
        )
        return ExitCode.USAGE
    command: str | None = args.server_command
    refusal = _path_refusal("--config", path)
    if refusal is None and command is not None:
        refusal = _path_refusal("--command", command)
    if refusal is not None:
        say(refusal)
        return ExitCode.USAGE
    try:
        settings = load_start_settings(Path(path), {})
    except StartupError as exc:
        say(exc.error.safe_message())
        return exc.exit_code
    if settings.token_secret_file is None:
        say(
            "the config sets no token_secret_file, so the client would have to hold the "
            "secret; this command never writes one. See: proxmox-mcp token import --help"
        )
        return ExitCode.SECRET
    try:
        check_secret_file(settings.token_secret_file)
    except ConfigError as exc:
        say(exc.safe_message())
        return ExitCode.SECRET
    name = args.name or f"proxmox-{settings.tier.value}"
    program = _COMMAND if command is None else command
    emit(render(args.client, name, path, use_env=args.use_env, command=program))
    return ExitCode.OK
