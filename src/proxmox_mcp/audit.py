"""JSON-lines audit log for mutating calls (T-015; SR-27, SR-31, SR-34).

Each mutating tool call produces:

* one ``attempt`` record after validation and authorization, before the
  Proxmox request (`AuditLogger.begin`); and
* one ``outcome`` record (`AuditCall.finish`) with one of the `Outcome`
  values. A call that policy refuses before the attempt (tier, allowlist, rate
  limit, guard, confirmation, unknown argument name, or a tool name that is not
  registered, recorded as ``unknown``) gets only an ``outcome`` record
  (`AuditLogger.refused`). Arguments that the MCP SDK's argument model rejects
  never reach policy and are not audited.

Record schema
-------------
Every record is one JSON object on one line. All keys are always present
(``null`` when unknown), so the schema is stable::

    ts             UTC ISO-8601, millisecond precision, "Z" suffix
    event          "attempt" | "outcome" | "confirmation_requested" (the call ended
                   by asking the human, MCP 2026-07-28; the answer is a new call)
    correlation_id the ID also used in the client error and the stderr log
    tool, tier     tool name and its capability tier
    target         short target description, e.g. "node=pve1 vmid=100"
    args           validated arguments, after the redaction hook
    token_id       the API token ID (not secret; never the secret)
    outcome        null on attempt; Outcome value on outcome records
    error_code     the ProxmoxMCPError code on error/denied outcomes
    upid           Proxmox task ID, once Proxmox has returned a valid one
    http_status    HTTP status of the Proxmox request, if it was answered
    duration_ms    attempt-to-outcome time (outcome records only)
    confirmation   "elicitation" | "client" on the attempt and outcome of a
                   confirmed destructive call, else null
    tls_verify     false when tls_insecure_skip_verify is set (SR-27)

Injection and size
------------------
Every string value goes through `output.strip_controls` (single-line mode,
which removes C0/C1, ANSI, bidi, zero-width and tag characters and turns line
breaks into spaces). It is then masked by `logsetup.redact_text` and clipped
to `VALUE_MAX` characters. ``args`` is limited to `ARGS_MAX_ITEMS` keys,
nesting depth 2 and `LIST_MAX_ITEMS` items per list. Records are serialized
with ``json.dumps(ensure_ascii=True)``, so no raw newline, U+2028 or other
non-ASCII character reaches the file. One record is always exactly one line.

Redaction
---------
``args`` goes through the redaction hook (default: `output.redact`, which
masks values of keys like ``password`` or ``token``). It then always goes
through `output.redact` again, so a custom hook can't remove the default
masking. If the hook raises, the arguments are dropped, not logged unredacted.
Callers pass validated identifiers (node, vmid, snapshot) only, never
Proxmox free text.

Destinations
------------
stderr, a file, or both. Never stdout (SR-34). The file is opened with
``O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK``
(non-blocking only for the open, so a FIFO can't hang startup) and mode ``0o600``
when it is created. An existing file must be a regular file owned by the
current user with no group or other permission bits, or `ConfigError` is
raised. Its mode is never changed afterwards. ``O_NOFOLLOW`` only refuses a
symlink in the final path component. The parent directory must be trusted.
Each record is written with a single ``os.write`` on the ``O_APPEND``
descriptor. A WARNING is logged when the file's directory is group- or
world-writable (AU-3).

Failure policy (team decision D-07): if an ``attempt`` record (or a `refused`
record) can't be written, `InternalError` is raised, so the call stops before
any request is sent (fail closed). With two destinations, if the file took
the attempt but stderr failed, an ``outcome`` record (``error``,
``internal_error``, no ``duration_ms``) is written to the file on a best-effort
basis before raising (AU-2). **An attempt with no outcome means the request
may have been sent**: the process died, or the outcome write failed.

If an ``outcome`` record can't be written for any reason (I/O, or an
exception while building the record; AU-1), nothing is raised: the
mutation already happened, and an error could make the model retry it. A
CRITICAL banner is written straight to stderr, and `AuditCall.finish`
returns ``True`` (``audit_degraded``) so the tool layer can add
``audit_degraded: true`` to the real result.
"""

from __future__ import annotations

import contextlib
import json
import logging
import math
import os
import re
import stat
import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from enum import StrEnum
from itertools import islice
from pathlib import Path
from typing import Final, TextIO

from proxmox_mcp.errors import ConfigError, InternalError, ProxmoxMCPError
from proxmox_mcp.logsetup import redact_text
from proxmox_mcp.output import REDACTED, redact, strip_controls

__all__ = [
    "ARGS_MAX_ITEMS",
    "LIST_MAX_ITEMS",
    "VALUE_MAX",
    "AuditCall",
    "AuditEvent",
    "AuditLogger",
    "Confirmation",
    "Outcome",
    "RedactionHook",
    "check_audit_path",
]

VALUE_MAX: Final = 256
"""Maximum length of any string value in a record."""
ARGS_MAX_ITEMS: Final = 32
LIST_MAX_ITEMS: Final = 16
_ARGS_MAX_DEPTH: Final = 2
_KEY_MAX: Final = 64
_TRUNC: Final = "...[truncated]"
_ERROR_CODE_RE: Final = re.compile(r"[a-z][a-z0-9_]{0,39}", re.ASCII)

logger = logging.getLogger(__name__)

RedactionHook = Callable[[Mapping[str, object]], Mapping[str, object]]
"""Takes the validated args and returns them with secrets masked."""


class AuditEvent(StrEnum):
    ATTEMPT = "attempt"
    OUTCOME = "outcome"
    CONFIRMATION_REQUESTED = "confirmation_requested"


class Confirmation(StrEnum):
    """Who confirmed a destructive call (SR-16)."""

    ELICITATION = "elicitation"
    """The human, through this server's question."""
    CLIENT = "client"
    """Nobody here: ``confirm_destructive = client`` and a client that cannot be asked."""


class Outcome(StrEnum):
    """Outcome values (SR-31)."""

    SUCCESS = "success"
    ERROR = "error"
    DENIED = "denied"
    DECLINED = "declined"
    RATE_LIMITED = "rate_limited"


# ---------------------------------------------------------------- sanitizing


def _clean_str(value: str, max_len: int = VALUE_MAX) -> str:
    # Pre-clip so the per-character work is bounded for huge inputs.
    text = strip_controls(value[: max_len * 4 + 64]).strip()
    text = redact_text(text)
    if len(text) > max_len or len(value) > max_len * 4 + 64:
        text = text[: max_len - len(_TRUNC)] + _TRUNC
    return text


def _clean_value(value: object, depth: int) -> object:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        # Bounded, so json.dumps can never hit the int-to-str digit limit (AU-1).
        return value if -(2**63) <= value < 2**63 else "<int out of range>"
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        return _clean_str(value)
    if depth >= _ARGS_MAX_DEPTH:
        return "<omitted>"
    if isinstance(value, Mapping):
        return _clean_mapping(_str_keys(value), depth + 1)
    if isinstance(value, Sequence) and not isinstance(value, bytes | bytearray):
        items = [_clean_value(v, depth + 1) for v in list(value)[:LIST_MAX_ITEMS]]
        if len(value) > LIST_MAX_ITEMS:
            items.append("<truncated>")
        return items
    # Unknown objects: record the type only, never their str()/repr().
    return f"<{type(value).__name__}>"


def _clean_mapping(data: Mapping[str, object], depth: int) -> dict[str, object]:
    out: dict[str, object] = {}
    for i, (key, value) in enumerate(data.items()):
        if i >= ARGS_MAX_ITEMS:
            out["_truncated"] = True
            break
        out[_clean_str(str(key), _KEY_MAX)] = _clean_value(value, depth)
    # Mask again after cleaning, in case a key only became recognisable then.
    return redact(out)


def _str_keys(data: Mapping[object, object]) -> dict[str, object]:
    # Bounded: one more than the cap, so truncation is still detected.
    return {str(k): v for k, v in islice(data.items(), ARGS_MAX_ITEMS + 1)}


def _opt_str(value: str | None) -> str | None:
    return None if value is None else _clean_str(value)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


# ---------------------------------------------------------------- logger


class AuditLogger:
    """Writes audit records to stderr and/or a 0600 append-only file.

    Args:
        tls_verify: whether TLS verification is on. It is written into every
            record (SR-27).
        token_id: the API token ID (``user@realm!name``). It is not secret.
        path: audit file path (config ``audit_log_path``), or ``None``.
        to_stderr: also write records to stderr.
        redaction_hook: masks secrets in ``args``. `output.redact` is always
            applied after it as well.

    Raises:
        ConfigError: no destination, or the audit file is unsafe or can't be
            opened.
    """

    def __init__(
        self,
        *,
        tls_verify: bool,
        token_id: str | None = None,
        path: Path | None = None,
        to_stderr: bool = True,
        redaction_hook: RedactionHook | None = None,
    ) -> None:
        if path is None and not to_stderr:
            raise ConfigError("Audit log needs at least one destination.")  # noqa: TRY003
        self._tls_verify = bool(tls_verify)
        self._token_id = _opt_str(token_id)
        self._to_stderr = to_stderr
        self._hook: RedactionHook = redaction_hook if redaction_hook is not None else redact
        self._lock = threading.Lock()
        self._fd: int | None = _open_audit_file(path) if path is not None else None
        self._file_written = False

    # -------------------------------------------------- public API

    def begin(
        self,
        *,
        tool: str,
        tier: str,
        args: Mapping[str, object],
        target: str | None = None,
        correlation_id: str,
        confirmation: Confirmation | None = None,
    ) -> AuditCall:
        """Write the ``attempt`` record and return a handle for the outcome.

        *confirmation* is written on the attempt and on its outcome.
        """
        call = AuditCall(self, tool, tier, args, target, correlation_id, confirmation)
        try:
            self._write(
                AuditEvent.ATTEMPT,
                tool=tool,
                tier=tier,
                args=args,
                target=target,
                correlation_id=correlation_id,
                confirmation=confirmation,
            )
        except InternalError as exc:
            if self._file_written:
                # AU-2: the file took the attempt but stderr failed, so the call
                # is stopped. Close the attempt in the file (best effort).
                self._compensate(tool, tier, args, target, correlation_id, exc, confirmation)
            raise
        return call

    def _compensate(
        self,
        tool: str,
        tier: str,
        args: Mapping[str, object],
        target: str | None,
        correlation_id: str,
        error: InternalError,
        confirmation: Confirmation | None,
    ) -> None:
        # Best effort: the caller already gets an error.
        with contextlib.suppress(Exception):
            self._write(
                AuditEvent.OUTCOME,
                tool=tool,
                tier=tier,
                args=args,
                target=target,
                correlation_id=correlation_id,
                outcome=Outcome.ERROR,
                error=error,
                file_only=True,
                confirmation=confirmation,
            )

    def refused(
        self,
        *,
        tool: str,
        tier: str,
        args: Mapping[str, object],
        target: str | None = None,
        correlation_id: str,
        outcome: Outcome = Outcome.DENIED,
        error: ProxmoxMCPError | None = None,
    ) -> None:
        """Write an ``outcome`` record for a call refused before any attempt."""
        self._write(
            AuditEvent.OUTCOME,
            tool=tool,
            tier=tier,
            args=args,
            target=target,
            correlation_id=correlation_id,
            outcome=outcome,
            error=error,
        )

    def confirmation_requested(
        self,
        *,
        tool: str,
        tier: str,
        args: Mapping[str, object],
        target: str | None = None,
        correlation_id: str,
    ) -> None:
        """Record that a destructive call ended by asking the human (MCP 2026-07-28)."""
        self._write(
            AuditEvent.CONFIRMATION_REQUESTED,
            tool=tool,
            tier=tier,
            args=args,
            target=target,
            correlation_id=correlation_id,
        )

    def close(self) -> None:
        with self._lock:
            if self._fd is not None:
                os.close(self._fd)
                self._fd = None

    # -------------------------------------------------- internals

    def _redact_args(self, args: Mapping[str, object]) -> dict[str, object]:
        try:
            hooked: object = self._hook(args)
            if not isinstance(hooked, Mapping):
                return {"_args": REDACTED}
            return _clean_mapping(redact(_str_keys(hooked)), 0)
        except Exception:  # noqa: BLE001 - never log unredacted args
            return {"_args": REDACTED}

    def _write(
        self,
        event: AuditEvent,
        *,
        tool: str,
        tier: str,
        args: Mapping[str, object],
        target: str | None,
        correlation_id: str,
        outcome: Outcome | None = None,
        error: ProxmoxMCPError | None = None,
        upid: str | None = None,
        http_status: int | None = None,
        duration_ms: int | None = None,
        file_only: bool = False,
        confirmation: Confirmation | None = None,
    ) -> None:
        error_code = None
        if error is not None:
            error_code = error.code if _ERROR_CODE_RE.fullmatch(error.code) else "unknown"
            if http_status is None:
                http_status = error.http_status
        if http_status is not None and (
            isinstance(http_status, bool) or not 100 <= http_status <= 599
        ):
            http_status = None
        record: dict[str, object] = {
            "ts": _now_iso(),
            "event": event.value,
            "correlation_id": _clean_str(correlation_id, 64),
            "tool": _clean_str(tool, 64),
            "tier": _clean_str(tier, 32),
            "target": _opt_str(target),
            "args": self._redact_args(args),
            "token_id": self._token_id,
            "outcome": None if outcome is None else Outcome(outcome).value,
            "error_code": error_code,
            "upid": _opt_str(upid),
            "http_status": http_status,
            "duration_ms": None if duration_ms is None else max(0, int(duration_ms)),
            "confirmation": None if confirmation is None else Confirmation(confirmation).value,
            "tls_verify": self._tls_verify,
        }
        line = json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n"
        self._emit(line, file_only=file_only)

    def _emit(self, line: str, *, file_only: bool = False) -> None:
        data = line.encode("ascii")
        self._file_written = False
        try:
            with self._lock:
                if self._fd is not None:
                    _write_all(self._fd, data)
                    self._file_written = True
                if self._to_stderr and not file_only:
                    stream = sys.stderr
                    if stream is None:
                        raise OSError("stderr is not available")  # noqa: TRY003, TRY301
                    stream.write(line)
                    stream.flush()
        except (OSError, ValueError) as exc:
            raise InternalError("Audit log write failed.") from exc  # noqa: TRY003


class AuditCall:
    """One in-flight mutating call. Created by `AuditLogger.begin`."""

    def __init__(
        self,
        logger: AuditLogger,
        tool: str,
        tier: str,
        args: Mapping[str, object],
        target: str | None,
        correlation_id: str,
        confirmation: Confirmation | None = None,
    ) -> None:
        self._confirmation = confirmation
        self._logger = logger
        self._tool = tool
        self._tier = tier
        self._args = args
        self._target = target
        self._correlation_id = correlation_id
        self._start = time.monotonic()
        self._finished = False
        self._degraded = False
        self._upid: str | None = None

    def bind_upid(self, upid: str) -> None:
        """Remember the task Proxmox started; `finish` records it, however the call ends.

        *upid* must already be validated and bound to this call's target.
        """
        self._upid = upid

    @property
    def correlation_id(self) -> str:
        return self._correlation_id

    @property
    def audit_degraded(self) -> bool:
        """True if the outcome record could not be written (D-07)."""
        return self._degraded

    def finish(
        self,
        outcome: Outcome,
        *,
        upid: str | None = None,
        http_status: int | None = None,
        error: ProxmoxMCPError | None = None,
    ) -> bool:
        """Write the ``outcome`` record and return ``audit_degraded``.

        Without *upid*, the one given to `bind_upid` is recorded.

        Only the first call has an effect; later calls return the same flag.
        A write failure does **not** raise (team decision D-07): the mutation has
        already happened, and an error could make the model retry it. A CRITICAL
        banner goes straight to stderr instead, and ``True`` is returned so the
        tool layer can add ``audit_degraded: true`` to the real result.
        """
        if self._finished:
            return self._degraded
        self._finished = True
        duration_ms = round((time.monotonic() - self._start) * 1000)
        try:
            self._logger._write(
                AuditEvent.OUTCOME,
                tool=self._tool,
                tier=self._tier,
                args=self._args,
                target=self._target,
                correlation_id=self._correlation_id,
                outcome=outcome,
                error=error,
                upid=self._upid if upid is None else upid,
                http_status=http_status,
                duration_ms=duration_ms,
                confirmation=self._confirmation,
            )
        except Exception:  # noqa: BLE001 - AU-1/D-07: never turn a done mutation into an error
            self._degraded = True
            _degraded_banner(self._correlation_id)
        return self._degraded


_BANNER_ID_RE: Final = re.compile(r"[^A-Za-z0-9-]")


def _degraded_banner(correlation_id: object) -> None:
    """Write the D-07 banner to stderr directly, bypassing logging and its levels.

    Cannot raise (AU-1): the correlation ID is reduced to a fixed ASCII
    charset without calling the redactor (which may be what failed), and
    every step is wrapped.
    """
    with contextlib.suppress(Exception):
        cid = (
            _BANNER_ID_RE.sub("", str.__str__(correlation_id))[:64]
            if isinstance(correlation_id, str)
            else ""
        )
        banner = (
            "CRITICAL: proxmox-mcp: AUDIT LOG WRITE FAILED for the outcome of a completed "
            f"mutating call (correlation_id={cid or 'unknown'}). "
            "The audit trail is incomplete; check the audit log destination.\n"
        )
        for stream in (sys.stderr, sys.__stderr__):
            if stream is not None and _write_banner(stream, banner):
                return


def _write_banner(stream: TextIO, banner: str) -> bool:
    with contextlib.suppress(Exception):
        stream.write(banner)
        stream.flush()
        return True
    return False


# ---------------------------------------------------------------- file I/O


_CANNOT_OPEN: Final = "Audit log file could not be opened safely."


def _audit_file_problem(st: os.stat_result) -> str | None:
    """Why the server refuses an existing audit file with status *st*, or None."""
    if not stat.S_ISREG(st.st_mode):
        return "Audit log path is not a regular file."
    if st.st_uid != os.geteuid():
        return "Audit log file is not owned by this user."
    if st.st_mode & 0o077:
        return "Audit log file must not be group/other accessible (use 0600)."
    return None


def _refusal_for(path: Path) -> str:
    """The server's words for a path it could not open: what is there, as `check_audit_path`.

    A symlink, a directory or nothing at all gives `_CANNOT_OPEN`; any other
    existing file gives the reason `_audit_file_problem` finds, so a FIFO, a
    socket or a file of another user is worded the same for ``doctor`` and the server.
    """
    try:
        st = os.lstat(path)
    except OSError:
        return _CANNOT_OPEN
    if stat.S_ISLNK(st.st_mode) or stat.S_ISDIR(st.st_mode):
        return _CANNOT_OPEN
    return _audit_file_problem(st) or _CANNOT_OPEN


def check_audit_path(path: Path) -> None:
    """Raise `ConfigError` if the server could not use *path* for its audit log.

    Read-only, for ``doctor``: nothing is created, opened or written, so this is
    a prediction from the file's and directory's status, with the messages the
    server uses.
    """
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        if os.access(path.parent, os.W_OK | os.X_OK):
            return  # the server creates it, mode 0600
        raise ConfigError(_CANNOT_OPEN) from None
    except OSError:
        raise ConfigError(_CANNOT_OPEN) from None
    if stat.S_ISLNK(st.st_mode) or stat.S_ISDIR(st.st_mode):
        raise ConfigError(_CANNOT_OPEN)
    problem = _audit_file_problem(st)
    if problem is not None:
        raise ConfigError(problem)
    if not os.access(path, os.W_OK):
        raise ConfigError(_CANNOT_OPEN)


def _open_audit_file(path: Path) -> int:
    # O_NONBLOCK: opening a FIFO with no reader fails at once (ENXIO) instead of
    # hanging startup; it is cleared again once the file is known to be regular.
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    try:
        fd = os.open(path, flags, 0o600)
    except OSError:
        # Covers ELOOP (symlink), EACCES, ENOENT (missing parent), EISDIR, and ENXIO
        # (a FIFO with no reader, a socket). What is there decides the words (T-230).
        raise ConfigError(_refusal_for(path)) from None
    try:
        problem = _audit_file_problem(os.fstat(fd))
        if problem is not None:
            raise ConfigError(problem)  # noqa: TRY301
        os.set_blocking(fd, True)
    except BaseException:
        os.close(fd)
        raise
    _warn_if_shared_directory(path)
    return fd


def _warn_if_shared_directory(path: Path) -> None:
    """AU-3: others could rename or delete the audit file in a shared directory."""
    try:
        mode = path.parent.stat().st_mode
    except OSError:
        return
    if mode & 0o022:
        logger.warning(
            "Audit log directory is group- or world-writable; other users may be able "
            "to rename or delete the audit log. Use a directory only this user can write."
        )


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]
