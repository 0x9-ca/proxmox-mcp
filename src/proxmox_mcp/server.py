"""Server start-up and the stdio entry point (T-019; SR-03, SR-14, SR-22, SR-33, SR-34, SR-37).

Start-up sequence (`main`):

1. `logsetup.configure_logging`: stderr only, redaction, library level caps,
   L-1 exception hooks. Nothing logs before this.
2. ``RLIMIT_CORE`` set to 0 (SR-03): no core dump can hold the secret.
3. `config.load_settings` (``--config PATH`` or ``$PROXMOX_MCP_CONFIG``).
4. Every `Settings.startup_summary` line and every
   `Settings.security_warnings` entry is written **directly to stderr**,
   independent of the log level (D-08, review T-030 C-3).
5. `auth.load_api_token` (``$PROXMOX_MCP_TOKEN_SECRET`` was already removed at the
   very start of `main`/`startup`, T-070; the call scrubs it again).
6. `client.ProxmoxClient`, then ``GET /version``: fail fast.
7. ``GET /access/permissions`` -> `privcheck.check_privileges`; its lines go to
   stderr; `PrivilegeReport.enforce` refuses per D-10/D-11.
8. `policy.create_server` + `policy.register_enabled` with `tools.REGISTRY`
   (importing `proxmox_mcp.tools` declares every tool; only those at or below
   the tier are registered, SR-10); the registration summary goes to stderr.
   `logsetup.ensure_redaction` re-checks the logging set-up after every import
   (L-3).
9. stdio transport only (no network listener). The client is closed on exit.

Failures never print a traceback. Each failure class has its own exit code
(`ExitCode`) and a one-line, server-authored message on stderr with the
error code and correlation ID; details go to the (redacted) log. stdout is
reserved for MCP frames (SR-34): nothing here writes to it.

`startup` runs steps 3-8 and returns a `Started` object without touching
stdio, so tests (and the T-028 smoke test) can drive it with a fake
transport and environment.

Steps 3, 5, 6 and 7 are `load_start_settings`, `load_start_token`,
`build_start_client`, `fetch_start_version`, `check_start_privileges` and
`enforce_start_privileges`. The operator's ``doctor`` command calls the same
ones (the last three only with ``--online``), and `nothing_configured`, so there
is one implementation (SR-47). None of them marks the server path, writes to
stdout or creates a file.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import re
import resource
import sys
import threading
from collections.abc import Mapping, MutableMapping, Sequence
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any, Final, NoReturn, TextIO, cast

from proxmox_mcp import __version__, logsetup
from proxmox_mcp.audit import AuditLogger
from proxmox_mcp.auth import SECRET_ENV_VAR, ApiToken, load_api_token
from proxmox_mcp.client import ProxmoxClient
from proxmox_mcp.config import CONFIG_ENV_VAR, ENV_PREFIX, Settings, load_settings
from proxmox_mcp.confirm import ElicitationConfirmer
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.errors import (
    AuthError,
    NotFound,
    PermissionDenied,
    ProxmoxMCPError,
    TLSError,
    TokenRefused,
    UpstreamTimeout,
    to_client_error,
)
from proxmox_mcp.guards import MutationGuard, mutation_cap
from proxmox_mcp.policy import Policy, create_server, register_enabled
from proxmox_mcp.pools import GuestSnapshot
from proxmox_mcp.privcheck import PrivilegeReport, check_privileges
from proxmox_mcp.storage_content import storage_warnings
from proxmox_mcp.tools import REGISTRY as TOOL_REGISTRY
from proxmox_mcp.validation import VMID, NodeName

__all__ = [
    "ExitCode",
    "ServerClient",
    "Started",
    "StartupError",
    "build_start_client",
    "check_start_privileges",
    "enforce_start_privileges",
    "fetch_start_version",
    "load_start_settings",
    "load_start_token",
    "main",
    "nothing_configured",
    "server_path_entered",
    "startup",
]

_log = logging.getLogger(__name__)
_PREFIX: Final = "proxmox-mcp"
_UNPRINTABLE_RE: Final = re.compile(r"[^\x20-\x7e]")
_SERVER_PATH: Final = threading.Event()


def server_path_entered() -> bool:
    """True once `startup` has run here: stdout then belongs to MCP (SR-34, SR-43)."""
    return _SERVER_PATH.is_set()


class ExitCode(IntEnum):
    """Process exit status, one per failure class."""

    OK = 0
    USAGE = 2
    """Bad command-line arguments."""
    CONFIG = 3
    """Invalid settings or config file."""
    SECRET = 4
    """Token secret missing, unreadable or unsafe (SR-02/SR-03)."""
    TLS = 5
    """TLS verification of the Proxmox endpoint failed."""
    UNREACHABLE = 6
    """Proxmox unreachable, timed out or returned an unusable response."""
    AUTH = 7
    """Proxmox rejected the token (401) or denied permission (403)."""
    TOKEN_REFUSED = 8
    """root@pam, over-privileged token, or the permission check could not complete (SR-37,
    D-10: malformed or failed ``/access/permissions`` answer)."""
    DOCTOR_WARN = 9
    """``doctor --strict`` found warnings (CLI only; the server never exits with it)."""
    INTERNAL = 70
    """Unexpected failure (details in the log only)."""
    OUTPUT = 74
    """CLI only: standard output could not be written (full disk, closed pipe; T-231)."""
    INTERRUPTED = 130


class StartupError(Exception):
    """A start-up step failed; carries the exit code and the client-safe error."""

    def __init__(self, code: ExitCode, phase: str, error: ProxmoxMCPError) -> None:
        super().__init__(f"{phase}: {error.code}")
        self.exit_code = code
        self.phase = phase
        self.error = error


# ---------------------------------------------------------------- stderr output


def _say(stream: TextIO | None, text: str) -> None:
    """Write one server-authored line to stderr, bypassing logging (D-08).

    Non-printable characters (e.g. a newline in a configured path) become
    ``?`` so a line can never be forged.
    """
    if stream is None:
        return
    stream.write(f"{_PREFIX}: {_UNPRINTABLE_RE.sub('?', text)}\n")
    stream.flush()


# ---------------------------------------------------------------- policy client adapter


class ServerClient:
    """Implements `policy.PolicyClient` on top of `ProxmoxClient`; handlers use ``.api``.

    ``pve_version`` is the Proxmox version string seen at startup (untrusted
    text, sanitized again on output); ``pve_server_status`` reports it without a request.
    """

    def __init__(self, api: ProxmoxClient, *, pve_version: str | None = None) -> None:
        self.api = api
        self.pve_version = pve_version

    async def guest_snapshot(self, *, correlation_id: str | None = None) -> GuestSnapshot:
        """One ``GET /cluster/resources?type=vm``: node and pool of every guest (SR-41).

        The read is of the call that asked and is never kept (`proxmox_mcp.pools`).
        """
        data = await self.api.request(
            EndpointId.CLUSTER_RESOURCES, params={"type": "vm"}, correlation_id=correlation_id
        )
        return GuestSnapshot.from_upstream(data)

    async def locate_guest(self, vmid: VMID, *, correlation_id: str | None = None) -> NodeName:
        """Find the node of guest *vmid* via ``GET /cluster/resources?type=vm`` (SR-06).

        A VMID is unique in a healthy cluster. More than one row for it is ambiguous, so
        it fails closed with `UpstreamDataError` rather than picking one (T65-7, SR-12).
        """
        entry = (await self.guest_snapshot(correlation_id=correlation_id)).lookup(int(vmid))
        if entry is None:
            raise NotFound()
        return entry.node


# ---------------------------------------------------------------- start-up


@dataclass
class Started:
    """Everything `startup` built. Close with `aclose`."""

    settings: Settings
    token: ApiToken
    client: ProxmoxClient
    server: Any  # mcp MCPServer
    policy: Policy
    audit: AuditLogger
    tools: tuple[str, ...]
    pve_version: str | None = None
    _closed: bool = field(default=False, repr=False)

    async def aclose(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            await self.client.aclose()
        finally:
            self.audit.close()


def _fail(code: ExitCode, phase: str, exc: BaseException) -> NoReturn:
    raise StartupError(code, phase, to_client_error(exc)) from None


def _upstream_code(err: ProxmoxMCPError) -> ExitCode:
    if isinstance(err, TLSError):
        return ExitCode.TLS
    if isinstance(err, UpstreamTimeout):
        return ExitCode.UNREACHABLE
    if isinstance(err, AuthError | PermissionDenied):
        return ExitCode.AUTH
    if isinstance(err, TokenRefused):
        return ExitCode.TOKEN_REFUSED
    return ExitCode.UNREACHABLE


# ---------------------------------------------------------------- loading, shared with doctor


def nothing_configured(
    config_path: Path | None, env_secret: str | None, environ: Mapping[str, str]
) -> bool:
    """True if there is no config file, secret or ``PROXMOX_MCP_*`` variable at all."""
    return (
        config_path is None
        and env_secret is None
        and not any(k.startswith(ENV_PREFIX) for k in environ)
    )


def load_start_settings(config_path: Path | None, environ: Mapping[str, str]) -> Settings:
    """Step 3. Raises `StartupError`."""
    try:
        return load_settings(config_path, environ=environ)
    except TokenRefused as exc:
        _fail(ExitCode.TOKEN_REFUSED, "config", exc)
    except ProxmoxMCPError as exc:
        _fail(ExitCode.CONFIG, "config", exc)


def load_start_token(
    settings: Settings, environ: MutableMapping[str, str], env_secret: str | None
) -> ApiToken:
    """Step 5. Raises `StartupError`."""
    try:
        return load_api_token(
            settings.token_id,
            settings.token_secret_file,
            environ=environ,
            env_secret=env_secret,
        )
    except TokenRefused as exc:
        _fail(ExitCode.TOKEN_REFUSED, "token", exc)
    except ProxmoxMCPError as exc:
        _fail(ExitCode.SECRET, "token", exc)


def build_start_client(
    settings: Settings, token: ApiToken, *, transport: object = None
) -> ProxmoxClient:
    """The client of step 6: loads the TLS trust and sends nothing. Raises `StartupError`."""
    try:
        return ProxmoxClient(settings, token, transport=cast(Any, transport))
    except ProxmoxMCPError as exc:
        code = ExitCode.TLS if isinstance(exc, TLSError) else ExitCode.CONFIG
        _fail(code, "client", exc)


async def fetch_start_version(client: ProxmoxClient) -> Mapping[str, object]:
    """Step 6, the connectivity check: ``GET /version``. Raises `StartupError`."""
    try:
        return await client.get_version()
    except ProxmoxMCPError as exc:
        _fail(_upstream_code(exc), "connect", exc)


async def check_start_privileges(
    client: ProxmoxClient, settings: Settings, token_id: str, version: Mapping[str, object]
) -> tuple[PrivilegeReport, Mapping[str, object]]:
    """Step 7 up to the verdict: ``GET /access/permissions`` and `check_privileges`.

    Returns the report and the answer it was made from. `enforce_start_privileges`
    gives the verdict, after the report's lines have been shown. Raises `StartupError`.
    """
    try:
        permissions = await client.get_permissions()
        report = check_privileges(
            permissions,
            tier=settings.tier.value,
            token_id=token_id,
            allow_overprivileged_token=settings.allow_overprivileged_token,
            pve_version=version,
            allowed_pools=settings.allowed_pools,
            backup_tools=settings.backup_tools,
            clone_tools=settings.clone_tools,
            allowed_storages=settings.allowed_storages,
        )
    except (TLSError, AuthError, PermissionDenied, UpstreamTimeout) as exc:
        _fail(_upstream_code(exc), "privileges", exc)
    except ProxmoxMCPError as exc:
        # D-10: a malformed or unusable permissions answer refuses start-up
        # (fail closed); it is reported as a token refusal.
        _fail(ExitCode.TOKEN_REFUSED, "privileges", exc)
    return report, permissions


def enforce_start_privileges(report: PrivilegeReport) -> None:
    """The verdict of step 7. Raises `StartupError` if the server must not start."""
    try:
        report.enforce()
    except ProxmoxMCPError as exc:
        _fail(ExitCode.TOKEN_REFUSED, "privileges", exc)


async def startup(
    *,
    config_path: Path | None = None,
    environ: MutableMapping[str, str] | None = None,
    transport: object = None,
    stderr: TextIO | None = None,
    env_secret: str | None = None,
) -> Started:
    """Run start-up steps 3-8. Raises `StartupError`; never touches stdio.

    *environ* defaults to `os.environ` (the secret variable is removed from
    it). *transport* is an opaque test hook (an ``httpx2`` transport) passed
    straight to `ProxmoxClient`; server.py does not import ``httpx2`` (D-03/D-11).
    *env_secret* is a secret value `main` already took out of the environment.
    The secret variable is removed from *environ* before settings load (T-070),
    so it is gone even when config loading fails.
    """
    _SERVER_PATH.set()
    env = os.environ if environ is None else environ
    popped = env.pop(SECRET_ENV_VAR, None)
    if env_secret is None:
        env_secret = popped
    err_stream = sys.stderr if stderr is None else stderr

    # 3. settings
    settings = load_start_settings(config_path, env)

    # 4. posture, straight to stderr (D-08)
    for line in settings.startup_summary():
        _say(err_stream, f"config: {line}")
    for warning in settings.security_warnings():
        _say(err_stream, f"SECURITY WARNING: {warning}")

    # 5. token
    token = load_start_token(settings, env, env_secret)

    # 6. client + connectivity
    client = build_start_client(settings, token, transport=transport)
    audit: AuditLogger | None = None
    try:
        version = await fetch_start_version(client)

        # 7. privilege check (SR-37, D-10/D-11)
        report, _ = await check_start_privileges(client, settings, str(token.token_id), version)
        for line in report.log_lines():
            _say(err_stream, line)
        enforce_start_privileges(report)
        _say(err_stream, f"connected: Proxmox VE {report.pve_version or 'unknown version'}")
        for warning in await storage_warnings(client, settings):  # counts only (BK-18)
            _say(err_stream, f"SECURITY WARNING: {warning}")

        # 8. MCP server and tools
        try:
            audit = AuditLogger(
                tls_verify=settings.tls_verify,
                token_id=str(token.token_id),
                path=settings.audit_log_path,
                to_stderr=settings.audit_log_path is None,
            )
            server = create_server(version=__version__)
            policy = register_enabled(
                server,
                settings,
                client=ServerClient(client, pve_version=report.pve_version),
                audit=audit,
                registry=TOOL_REGISTRY,
                # T-084: after the rate limiter (P-1)
                pre_mutation=[MutationGuard(mutation_cap(settings.max_concurrent_requests))],
                confirmer=ElicitationConfirmer(),  # T-100, SR-16
            )
        except ProxmoxMCPError as exc:
            _fail(ExitCode.CONFIG, "register", exc)
        tools = tuple(sorted(t.name for t in await server.list_tools()))
        _say(
            err_stream,
            f"registered {len(tools)} tool(s) at tier {settings.effective_tier.value}"
            + (f": {', '.join(tools)}" if tools else ""),
        )
        logsetup.ensure_redaction()  # L-3: after every import, before serving
    except BaseException:
        await client.aclose()
        if audit is not None:
            audit.close()
        raise
    return Started(
        settings=settings,
        token=token,
        client=client,
        server=server,
        policy=policy,
        audit=audit,
        tools=tools,
        pve_version=report.pve_version,
    )


# ---------------------------------------------------------------- entry point


class StderrArgumentParser(argparse.ArgumentParser):
    """argparse for both command lines: stderr only, no abbreviations, no values in errors.

    SR-34: help and version go to stderr. SR-44 (E-1): argparse quotes the offending
    argument in its error text, and a guess such as ``--secret=...`` would end up in
    the MCP client's server log, so that text is dropped. Sub-parsers are created
    from this class and inherit both rules.
    """

    def __init__(self, **kwargs: Any) -> None:  # noqa: ANN401
        kwargs["allow_abbrev"] = False
        super().__init__(**kwargs)

    def error(self, message: str) -> NoReturn:
        del message  # may quote an argument value
        self.print_usage()
        self.exit(
            ExitCode.USAGE,
            f"{self.prog}: error: invalid command line; arguments are not shown (see --help)\n",
        )

    def _print_message(self, message: str, file: Any = None) -> None:  # noqa: ANN401
        del file
        if message:
            sys.stderr.write(message)


OPERATOR_COMMANDS_HELP: Final = """\
operator commands (run one with --help for its options):
  doctor               check what the server would do with a configuration
  init                 create a new configuration from a few questions
  token import         store an API token secret that Proxmox has issued
  print-client-config  print the entry that makes an MCP client start the server
"""
"""T-241: the top-level help names the operator commands that `__main__` routes away."""


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = StderrArgumentParser(
        prog="proxmox-mcp",
        description="Secure-by-default MCP server for the Proxmox VE API (stdio only).",
        epilog=OPERATOR_COMMANDS_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help=f"TOML config file (absolute path); default ${CONFIG_ENV_VAR}",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="stderr log level (default INFO)",
    )
    parser.add_argument("--version", action="version", version=f"proxmox-mcp {__version__}")
    return parser.parse_args(argv)


def disable_core_dumps() -> None:
    """SR-03: ``RLIMIT_CORE = 0`` so no core file can contain the secret."""
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


async def _serve(started: Started) -> None:
    try:
        await started.server.run_stdio_async()
    finally:
        await started.aclose()


async def _amain(config_path: Path | None, env_secret: str | None = None) -> ExitCode:
    started = await startup(config_path=config_path, env_secret=env_secret)
    await _serve(started)
    return ExitCode.OK


def main(argv: Sequence[str] | None = None) -> int:
    """Console entry point. Returns the process exit status (`ExitCode`).

    The token secret variable is removed from ``os.environ`` first of all
    (T-070) and kept only in memory.
    """
    env_secret = os.environ.pop(SECRET_ENV_VAR, None)
    try:
        args = _parse_args(argv)
    except SystemExit as exc:  # argparse: usage error, --help or --version
        return int(exc.code) if isinstance(exc.code, int) else ExitCode.USAGE
    if nothing_configured(args.config, env_secret, os.environ):
        # Nothing configured at all: show usage instead of a config error. Inert:
        # no logging set-up, no environment change, no network.
        StderrArgumentParser(prog="proxmox-mcp").print_usage()
        _say(
            sys.stderr,
            f"not configured: set --config or ${CONFIG_ENV_VAR} / {ENV_PREFIX}* variables",
        )
        return ExitCode.USAGE
    logsetup.configure_logging(args.log_level)  # 1. before anything can log
    try:
        disable_core_dumps()  # 2.
    except (OSError, ValueError):
        _say(sys.stderr, "startup failed (rlimit): cannot disable core dumps")
        return ExitCode.INTERNAL
    try:
        return asyncio.run(_amain(args.config, env_secret))
    except StartupError as exc:
        err = exc.error
        _log.error("startup failed", extra={"phase": exc.phase, **err.log_fields()})
        _say(
            sys.stderr,
            f"startup failed ({exc.phase}): {err.safe_message()} "
            f"[code={err.code}, correlation_id={err.correlation_id}]",
        )
        return exc.exit_code
    except KeyboardInterrupt:
        return ExitCode.INTERRUPTED
    except Exception as exc:  # noqa: BLE001 - last-resort boundary: no traceback on stderr
        err = to_client_error(exc)
        _log.critical("unexpected failure", extra=err.log_fields())
        _say(
            sys.stderr,
            f"failed: internal error [correlation_id={err.correlation_id}]",
        )
        return ExitCode.INTERNAL
