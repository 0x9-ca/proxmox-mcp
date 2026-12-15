"""``proxmox-mcp doctor`` (T-193, T-194; design T-191 section 4.1, SR-46, SR-47).

Tells the operator what the server would do at start-up with this shell's
files and environment, and what is weaker than it should be. It changes no
file and creates none. Without ``--online`` it sends nothing to Proxmox; with
it, only the three GETs of `proxmox_mcp.cli.online`.

Parity (SR-47): settings, token and client are built by the server's own
`server.load_start_settings`, `load_start_token` and `build_start_client`, and
a failure gives the server's exit status and message. The first failure in
start-up order decides the status. Everything else is advice: a ``WARN`` never
changes the status unless ``--strict`` asks for it (`ExitCode.DOCTOR_WARN`).

Output (SR-46): every line goes through the log redactor and has
non-printable characters replaced. The only value derived from the secret is
`auth.secret_fingerprint`. Configured pool and node names are counted, not
listed, and no value of the intent file is echoed unless it passed the same
validator as the setting it describes.

Checks ``D-01`` to ``D-15`` are here; ``D-16`` to ``D-21`` (``--online``) are
in `proxmox_mcp.cli.online`.
"""

from __future__ import annotations

import asyncio
import datetime
import json
import os
import re
import shlex
import stat
from collections.abc import Callable, Iterable, MutableMapping
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import ClassVar, Final

from proxmox_mcp import logsetup
from proxmox_mcp.audit import check_audit_path
from proxmox_mcp.auth import SECRET_ENV_VAR, ApiToken, secret_fingerprint
from proxmox_mcp.cli.emit import emit
from proxmox_mcp.cli.files import ca_exposure, chmod_would_harm
from proxmox_mcp.cli.intent import Intent, IntentError, intent_path, read_intent
from proxmox_mcp.cli.online import check_online, listed
from proxmox_mcp.client import ProxmoxClient
from proxmox_mcp.config import CONFIG_ENV_VAR, ENV_PREFIX, Settings, Tier, VmidRange
from proxmox_mcp.errors import ConfigError, TLSError
from proxmox_mcp.server import (
    ExitCode,
    StartupError,
    build_start_client,
    load_start_settings,
    load_start_token,
)
from proxmox_mcp.tls import build_ssl_context, ca_certificates

__all__ = ["REPORT_FORMAT", "Check", "Report", "Severity", "diagnose", "render"]

REPORT_FORMAT: Final = 1
"""The ``format`` number of ``--json``."""

_EXPIRY_WARN_DAYS: Final = 14
_CA_WARN_DAYS: Final = 30
_WIDE_RANGE: Final = 1000
_SYNC_PREFIXES: Final = ("dropbox", "nextcloud", "onedrive", "icloud", "mobile documents")
_TOKEN_NAME_SPLIT_RE: Final = re.compile(r"[-._]", re.ASCII)
_UNPRINTABLE_RE: Final = re.compile(r"[^\x20-\x7e]")
_SECRET_AS_TOKEN_NAME_RE: Final = re.compile(
    r"(?<=!)[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE | re.ASCII
)
"""A token name shaped like a secret (a UUID), masked even if the secret never loads."""
_NAME_UNSAFE_RE: Final = re.compile(r"[^A-Za-z0-9 ._()-]")
_SEES: Final = "doctor sees this shell's environment and files, not the MCP client's env block"
_CAVEAT: Final = (
    "offline: Proxmox was not contacted, so reachability, TLS, the token and its privileges "
    f"are not checked (--online checks them). {_SEES}, and the result is a snapshot."
)
_ONLINE_CAVEAT: Final = (
    f"{_SEES}. Proxmox ACLs, the token's expiry and the files can change later: the result "
    "is a snapshot."
)

Span = tuple[int, int]


class Severity(StrEnum):
    OK = "ok"
    INFO = "info"
    WARN = "warn"
    FAIL = "fail"


@dataclass(frozen=True)
class Check:
    id: str
    severity: Severity
    message: str
    fix: str | None = None


@dataclass
class Report:
    """The findings, and the exit status of the first one the server would stop at."""

    severity: ClassVar[type[Severity]] = Severity
    checks: list[Check] = field(default_factory=list)
    failure: ExitCode | None = None
    online: bool = False

    def add(self, check_id: str, severity: Severity, message: str, fix: str | None = None) -> None:
        self.checks.append(Check(check_id, severity, _clean(message), fix and _clean(fix)))

    def ok(self, check_id: str, message: str) -> None:
        self.add(check_id, Severity.OK, message)

    def info(self, check_id: str, message: str) -> None:
        self.add(check_id, Severity.INFO, message)

    def warn(self, check_id: str, message: str, fix: str | None = None) -> None:
        self.add(check_id, Severity.WARN, message, fix)

    def fail(self, code: ExitCode, check_id: str, message: str, fix: str | None = None) -> None:
        self.add(check_id, Severity.FAIL, message, fix)
        if self.failure is None:
            self.failure = code

    def count(self, severity: Severity) -> int:
        return sum(check.severity is severity for check in self.checks)

    def exit_code(self, *, strict: bool) -> ExitCode:
        if self.failure is not None:
            return self.failure
        if strict and self.count(Severity.WARN):
            return ExitCode.DOCTOR_WARN
        return ExitCode.OK


def _clean(text: str) -> str:
    """Redact, then replace non-printable characters so no line can be forged."""
    text = _SECRET_AS_TOKEN_NAME_RE.sub(logsetup.REDACTED, logsetup.redact_text(text))
    return _UNPRINTABLE_RE.sub("?", text)


# ---------------------------------------------------------------- the checks


def diagnose(
    config_path: Path | None,
    env_secret: str | None,
    environ: MutableMapping[str, str],
    *,
    online: bool = False,
    announce: Callable[[str], None] | None = None,
    now: datetime.datetime | None = None,
) -> Report:
    """Run the checks in the server's start-up order.

    *env_secret* is the value of the secret variable, which the caller has
    already removed from *environ*; None if it was not set. With *online*,
    *announce* is told where the requests go before the first one is sent.
    """
    report = Report(online=online)
    caveat = _ONLINE_CAVEAT if online else _CAVEAT
    now = now or datetime.datetime.now(datetime.UTC)
    today = now.date()
    if env_secret is None:
        report.ok("D-06", f"{SECRET_ENV_VAR} is not set in this shell")
    else:
        # The load may refuse both sources and register neither.
        if len(value := env_secret.strip()) >= logsetup.MIN_SECRET_LEN:
            logsetup.register_redaction_literal(value)
        report.warn(
            "D-06",
            f"{SECRET_ENV_VAR} is set in this shell. It is the weaker source: MCP client "
            "configs keep env values in plaintext.",
            f"use token_secret_file and unset {SECRET_ENV_VAR}",
        )
    settings = _settings(report, config_path, environ)
    if settings is None:
        report.info("D-12", "the other checks need a configuration that loads; not run")
        report.info("D-12", caveat)
        return report
    used = config_path or _env_config(environ)
    intent = None if used is None else _intent(report, used)

    token = _token(report, settings, env_secret, environ)
    _token_name(report, settings)
    if settings.token_secret_file is not None:
        _secret_location(report, settings.token_secret_file, loaded=token is not None)
    client = _trust(report, settings, token, now, online=online)
    if client is not None and token is not None and online:
        if announce is not None:
            announce(_clean(_destination(settings)))
        asyncio.run(check_online(report, client, settings, token, intent, today))
    elif client is not None:
        asyncio.run(client.aclose())  # nothing was sent
    elif online:
        report.info(
            "D-16",
            "Proxmox was not contacted: an earlier step failed, and the server would stop there",
        )
    _warnings(report, settings)
    _width(report, settings)
    _summary(report, settings)
    if intent is not None:
        _compare(report, settings, intent)
    _expiry(report, intent, today)
    if token is not None:
        _fingerprint(report, token, intent)
    report.info("D-12", caveat)
    return report


def _destination(settings: Settings) -> str:
    via = f" through the proxy {settings.proxy}" if settings.proxy else ""
    return (
        f"doctor --online: sending GET requests to {settings.host} port {settings.port}{via} "
        f"with token {settings.token_id}"
    )


def _env_config(environ: MutableMapping[str, str]) -> Path | None:
    value = environ.get(CONFIG_ENV_VAR)
    return Path(value) if value else None


def _settings(
    report: Report, config_path: Path | None, environ: MutableMapping[str, str]
) -> Settings | None:
    """D-01 and D-07: the server's own settings load."""
    try:
        settings = load_start_settings(config_path, environ)
    except StartupError as exc:
        message = exc.error.safe_message()
        report.fail(exc.exit_code, "D-07" if "'token_id'" in message else "D-01", message)
        return None
    used = config_path or _env_config(environ)
    if used is None:
        report.info("D-01", "no config file: the settings come from PROXMOX_MCP_* variables")
    else:
        report.ok("D-01", f"the config file passes the server's checks: {used}")
    # Known setting names only: the load refuses any other PROXMOX_MCP_ variable.
    names = sorted(k for k in environ if k.startswith(ENV_PREFIX) and k != CONFIG_ENV_VAR)
    if names:
        report.info("D-01", f"settings taken from this shell's environment: {', '.join(names)}")
    report.ok("D-07", f"token ID is well formed and not root@pam: {settings.token_id}")
    return settings


def _token(
    report: Report,
    settings: Settings,
    env_secret: str | None,
    environ: MutableMapping[str, str],
) -> ApiToken | None:
    """D-02 and D-05: the server's own secret loading."""
    file = settings.token_secret_file
    try:
        token = load_start_token(settings, environ, env_secret)
    except StartupError as exc:
        check_id = "D-02" if file is not None and env_secret is None else "D-05"
        report.fail(exc.exit_code, check_id, exc.error.safe_message())
        return None
    if file is not None:
        report.ok("D-02", f"the secret file passes the server's checks: {file}")
        report.ok("D-05", "exactly one secret source: token_secret_file")
    else:
        report.ok("D-05", f"exactly one secret source: {SECRET_ENV_VAR}")
    return token


def _token_name(report: Report, settings: Settings) -> None:
    """D-08: a token named after another tier."""
    name = settings.token_id.tokenid
    suffix = _TOKEN_NAME_SPLIT_RE.split(name.lower())[-1]
    if suffix in {t.value for t in Tier} and suffix != settings.tier.value:
        report.warn(
            "D-08",
            f"the token name '{name}' suggests tier {suffix}; the configured tier is "
            f"{settings.tier.value}",
            "check that this is the token made for this tier",
        )
    else:
        report.ok("D-08", "the token name does not point to another tier")


def _secret_location(report: Report, path: Path, *, loaded: bool) -> None:
    """D-03 and D-04: where the secret file lives."""
    _secret_directory(report, path.parent, loaded=loaded)
    found = _shared_locations(path)
    for what, where in found:
        report.warn(
            "D-04",
            f"the secret file is inside {what} ({where}): it can be committed or copied "
            "to other machines",
            "keep the secret file outside working trees and synced folders",
        )
    if not found:
        report.ok("D-04", "the secret file is not in a git working tree or a known sync folder")


def _secret_directory(report: Report, directory: Path, *, loaded: bool) -> None:
    try:
        st = directory.stat()
    except OSError:
        report.info("D-03", f"the secret directory cannot be examined: {directory}")
        return
    mode = stat.S_IMODE(st.st_mode)
    if st.st_uid != os.geteuid():
        report.warn(
            "D-03",
            f"the secret directory is not owned by this user: {directory}",
            "move the secret file into a directory of your own with mode 0700",
        )
    elif mode & 0o077:
        text = f"the secret directory has mode {mode:04o}, looser than 0700: {directory}"
        if mode & stat.S_IWOTH and not mode & stat.S_ISVTX:
            text += ". It is world-writable without the sticky bit: any user can rename or "
            text += "replace what is in it"
        if loaded:
            text += ". The server does not check the directory; the secret file itself is "
            text += "still protected by its own mode and owner checks"
        if chmod_would_harm(st):
            fix = "move the secret file into its own directory with mode 0700"
        else:
            fix = f"chmod 700 {shlex.quote(str(directory))}"
        report.warn("D-03", text, fix)
    else:
        report.ok("D-03", f"the secret directory is private: {directory}")


def _exists(path: Path) -> bool:
    try:
        path.stat()
    except OSError:  # absent, or not ours to look at
        return False
    return True


def _shared_locations(path: Path) -> list[tuple[str, Path]]:
    """Git working trees and sync folders above *path*, as written and as resolved."""
    found: dict[str, Path] = {}
    for candidate in (path, Path(os.path.realpath(path))):
        for parent in candidate.parents:
            if _exists(parent / ".git"):
                found.setdefault("a git working tree", parent)
            if parent.name.lower().startswith(_SYNC_PREFIXES) or _exists(parent / ".stfolder"):
                found.setdefault("a synced folder", parent)
    return list(found.items())


def _trust(
    report: Report,
    settings: Settings,
    token: ApiToken | None,
    now: datetime.datetime,
    *,
    online: bool,
) -> ProxmoxClient | None:
    """D-09: the server's client construction, then the CA certificates' dates.

    Returns the client, which has sent nothing and is the caller's to close.
    """
    client = None
    try:
        if token is not None:
            client = build_start_client(settings, token)
        elif not settings.tls_insecure_skip_verify:
            build_ssl_context(settings.ca_bundle, insecure=False)
    except StartupError as exc:
        report.fail(exc.exit_code, "D-09", exc.error.safe_message())
        return None
    except TLSError as exc:
        report.fail(ExitCode.TLS, "D-09", exc.safe_message())
        return None
    if settings.tls_insecure_skip_verify:
        report.info("D-09", "TLS verification is disabled: there is no trust anchor to check")
    elif settings.ca_bundle is None:
        report.info("D-09", "no ca_bundle: the operating system's CA store is trusted")
    else:
        if (exposed := ca_exposure(settings.ca_bundle)) is not None:
            report.warn(
                "D-09",
                f"another local user could change the trust anchor in ca_bundle: {exposed}",
                "keep a copy that only you can write (chmod go-w), in a directory of yours",
            )
        # Online, the handshake gives the verdict, in the server's words.
        _ca_dates(report, settings.ca_bundle, now, verdict=not online)
    return client


def _ca_dates(report: Report, bundle: Path, now: datetime.datetime, *, verdict: bool) -> None:
    """Validity is judged at *now*, as the TLS handshake would, not by calendar day."""
    certs = ca_certificates(bundle)
    valid = 0
    for name, not_before, not_after in certs:
        starts = datetime.datetime.fromtimestamp(not_before, datetime.UTC).date()
        ends = datetime.datetime.fromtimestamp(not_after, datetime.UTC).date()
        label = f"CA certificate '{_NAME_UNSAFE_RE.sub('?', name)[:64]}'"
        if not_after <= now.timestamp():
            report.warn("D-09", f"{label} expired on {ends}")
            continue
        if not_before > now.timestamp():
            report.warn("D-09", f"{label} is not valid before {starts}")
            continue
        valid += 1
        if (ends - now.date()).days < _CA_WARN_DAYS:
            report.warn("D-09", f"{label} expires on {ends}, in under {_CA_WARN_DAYS} days")
        else:
            report.ok("D-09", f"{label} is valid until {ends}")
    if not valid and verdict:
        report.fail(
            ExitCode.TLS,
            "D-09",
            "no CA certificate in ca_bundle is valid now: TLS verification will fail",
            "check this machine's clock, or copy the current /etc/pve/pve-root-ca.pem from a node",
        )


def _warnings(report: Report, settings: Settings) -> None:
    """D-10: what the server warns about, word for word."""
    warnings = settings.security_warnings()
    for warning in warnings:
        report.warn("D-10", warning)
    if not warnings:
        report.ok("D-10", "no setting that the server warns about is on")


def _merged(ranges: Iterable[VmidRange]) -> list[Span]:
    """The ranges as sorted spans, with overlapping and adjacent ones joined."""
    out: list[Span] = []
    for first, last in sorted((int(r.first), int(r.last)) for r in ranges):
        if out and first <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], last))
        else:
            out.append((first, last))
    return out


def _outside(have: list[Span], allowed: list[Span]) -> list[Span]:
    """The parts of *have* that *allowed* does not cover (both merged)."""
    out: list[Span] = []
    for first, last in have:
        at = first
        for start, end in allowed:
            if end < at or start > last:
                continue
            if start > at:
                out.append((at, start - 1))
            at = end + 1
        if at <= last:
            out.append((at, last))
    return out


def _spans(spans: list[Span]) -> str:
    return listed([str(a) if a == b else f"{a}-{b}" for a, b in spans])


def _width(report: Report, settings: Settings) -> None:
    """D-11. The loader already refuses VMIDs below 100."""
    narrowed = settings.allowed_nodes or settings.allowed_vmids or settings.allowed_pools
    wide = [(a, b) for a, b in _merged(settings.allowed_vmids or ()) if b - a + 1 > _WIDE_RANGE]
    above_read = settings.tier > Tier.READ
    if above_read and not narrowed:
        report.warn(
            "D-11",
            f"tier {settings.tier.value} with no allowed_vmids, allowed_pools or allowed_nodes: "
            "every guest the token can see is in reach",
            "set at least one allowlist",
        )
    if wide:
        report.warn(
            "D-11",
            f"allowed_vmids has a range of more than {_WIDE_RANGE} IDs: {_spans(wide)}",
            "list only the VMIDs that are needed",
        )
    if not wide and (narrowed or not above_read):
        report.ok("D-11", "no overly wide allowlist for this tier")


def _summary(report: Report, settings: Settings) -> None:
    """D-12: the posture in effect, and whether the audit log could be opened."""
    report.info(
        "D-12",
        f"tier {settings.tier.value}, Proxmox {settings.host} port {settings.port}, "
        f"TLS trust {settings.trust_anchor}, confirm_destructive "
        f"{settings.confirm_destructive.value}",
    )
    nodes = "all" if settings.allowed_nodes is None else len(settings.allowed_nodes)
    pools = "all" if settings.allowed_pools is None else len(settings.allowed_pools)
    vmids = (
        "all"
        if settings.allowed_vmids is None
        else listed([str(r) for r in settings.allowed_vmids])
    )
    report.info("D-12", f"allowlists: nodes {nodes}, pools {pools}, VMIDs {vmids}")
    if settings.backup_tools or settings.allowed_storages is not None:
        stores = "all" if settings.allowed_storages is None else len(settings.allowed_storages)
        report.info("D-12", f"storages {stores}, backup_tools {settings.backup_tools}")
    path = settings.audit_log_path
    if path is None:
        report.info("D-12", "audit log: stderr only")
        return
    try:
        check_audit_path(path)
    except ConfigError as exc:
        report.fail(ExitCode.CONFIG, "D-12", f"{exc.safe_message()} ({path})")
    else:
        report.info(
            "D-12",
            f"audit log: {path} (judged from its permissions; doctor does not open or create it)",
        )


def _intent(report: Report, config_path: Path) -> Intent | None:
    path = intent_path(config_path)
    try:
        intent = read_intent(path)
    except IntentError as exc:
        report.warn("D-13", f"the intent file is ignored because it {exc}: {path}")
        return None
    if intent is None:
        report.info(
            "D-13", f"no intent file ({path}): a wrong token ID or a widened scope is not detected"
        )
    return intent


def _differences(settings: Settings, intent: Intent) -> list[str]:
    """Where the config differs from, or is wider than, what was meant."""
    out: list[str] = []
    if intent.token_id is not None and intent.token_id != settings.token_id:
        out.append(f"token_id is {settings.token_id}; the intent file records {intent.token_id}")
    if intent.tier is not None and intent.tier is not settings.tier:
        out.append(f"tier is {settings.tier.value}; the intent file records {intent.tier.value}")
    if intent.allowed_vmids is not None:
        meant = _merged(intent.allowed_vmids)
        if settings.allowed_vmids is None:
            out.append(f"allowed_vmids is not set; the intent file limits it to {_spans(meant)}")
        elif extra := _outside(_merged(settings.allowed_vmids), meant):
            out.append(f"allowed_vmids is wider than intended: {_spans(extra)}")
    for key, have, meant_names in (
        ("allowed_nodes", settings.allowed_nodes, intent.allowed_nodes),
        ("allowed_pools", settings.allowed_pools, intent.allowed_pools),
    ):
        if meant_names is None:
            continue
        if have is None:
            out.append(f"{key} is not set; the intent file limits it to {len(meant_names)}")
        elif more := len(frozenset(have) - meant_names):
            out.append(f"{key} is wider than intended: {more} not in the intent file")
    return out


def _compare(report: Report, settings: Settings, intent: Intent) -> None:
    """D-13."""
    differences = _differences(settings, intent)
    for text in differences:
        report.warn(
            "D-13",
            f"{text} (advisory)",
            "correct the config, or the intent file if the change was meant",
        )
    if not differences:
        report.ok("D-13", "the config is within what the intent file records (advisory)")


def _expiry(report: Report, intent: Intent | None, today: datetime.date) -> None:
    """D-14: from the intent file; Proxmox decides."""
    if intent is None:
        report.info("D-14", "token expiry unknown: there is no usable intent file")
        return
    if intent.expires is None:
        report.info("D-14", "token expiry unknown: the intent file records no expiry")
        return
    days = (intent.expires - today).days
    fix = "create a new token before this one stops working"
    if days < 0:
        report.warn(
            "D-14",
            f"the token expired on {intent.expires} according to the intent file; Proxmox "
            "will reject it",
            "create a new token",
        )
    elif days <= _EXPIRY_WARN_DAYS:
        report.warn("D-14", f"the token expires on {intent.expires}, in {days} day(s)", fix)
    else:
        report.ok("D-14", f"the token expires on {intent.expires} (advisory)")


def _fingerprint(report: Report, token: ApiToken, intent: Intent | None) -> None:
    """D-15."""
    fingerprint = secret_fingerprint(token)
    report.info("D-15", f"secret fp: {fingerprint}")
    if intent is None or intent.secret_fp is None:
        return
    if intent.secret_fp == fingerprint:
        report.ok("D-15", "the secret is the one the intent file records")
    else:
        report.warn(
            "D-15",
            "the secret does not match the intent file's secret_fp: it is not the one that "
            "was issued (a stale copy?)",
            "import the current secret",
        )


# ---------------------------------------------------------------- output


def render(report: Report, *, strict: bool, as_json: bool) -> ExitCode:
    """Write the report to stdout and return the exit status."""
    code = report.exit_code(strict=strict)
    # Again: lines added before the secret was loaded (D-07) could not mask it (T201-1).
    checks = [
        Check(c.id, c.severity, _clean(c.message), c.fix and _clean(c.fix)) for c in report.checks
    ]
    if as_json:
        document = {"format": REPORT_FORMAT, "checks": [asdict(c) for c in checks]}
        emit(json.dumps(document, ensure_ascii=True))
        return code
    for check in checks:
        emit(f"{f'[{check.severity.upper()}]':<6} {check.id} {check.message}")
        if check.fix is not None:
            emit(f"       fix: {check.fix}")
    emit(
        f"doctor: {report.count(Severity.FAIL)} failure(s), {report.count(Severity.WARN)} "
        f"warning(s), exit status {code.value}. {'Online' if report.online else 'Offline'}, "
        "a snapshot."
    )
    return code
