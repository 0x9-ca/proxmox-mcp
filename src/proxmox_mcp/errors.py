"""Exception hierarchy with client-safe messages (SR-22).

Every error the server raises derives from `ProxmoxMCPError`. Each class has:

* a stable machine-readable ``code`` (never changes once released);
* one of the SR-22 ``category`` values (`ErrorCategory`);
* a short, **server-authored** message. Messages are forced to printable
  ASCII and capped at `MESSAGE_MAX` characters. They must never contain
  secrets, headers, Proxmox strings or user input values; callers pass fixed
  literals (validation errors name the *field*, never the value);
* a correlation ID that appears both in the client-facing error and in the
  stderr log record, so operators can match the two.

A failed mutation whose effect is not known carries ``outcome_unknown: true``
and a fixed message (`ProxmoxMCPError.mark_outcome_unknown`).

`to_client()` is the only thing that crosses to the MCP client. It never
contains tracebacks, exception reprs, chained causes or raw upstream bodies.
Proxmox's per-parameter ``errors`` field may be attached to `UpstreamError`;
it is sanitized here (SR-23) whether or not the caller already did, capped at
`UPSTREAM_DETAIL_MAX` characters per value
and placed under ``untrusted_text`` with the untrusted-data notice (SR-25).

`to_client_error()` maps *any* exception to a safe `ProxmoxMCPError`; tool
handlers use it at their single exception boundary.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Mapping
from enum import StrEnum
from typing import ClassVar, Final

from pydantic import ValidationError

from proxmox_mcp.output import UNTRUSTED_NOTICE, sanitize_text, sanitize_text_ex

__all__ = [
    "MESSAGE_MAX",
    "OUTCOME_UNKNOWN_MESSAGE",
    "UNKNOWN_FIELD",
    "UPSTREAM_DETAIL_MAX",
    "UPSTREAM_DETAIL_TOTAL_MAX",
    "AuthError",
    "BackupBusy",
    "BackupCheckBlind",
    "BackupLimitReached",
    "CloneBusy",
    "CloneUnverified",
    "ConfigError",
    "Declined",
    "ErrorCategory",
    "InputValidationError",
    "InternalError",
    "NewNumberTaken",
    "NotFound",
    "PermissionDenied",
    "PolicyDenied",
    "ProxmoxMCPError",
    "RateLimited",
    "ResponseTooLarge",
    "SourceRunning",
    "StorageNotUsable",
    "TLSError",
    "TargetNotAllowed",
    "TierNotEnabled",
    "TokenRefused",
    "UpstreamDataError",
    "UpstreamError",
    "UpstreamTimeout",
    "new_correlation_id",
    "to_client_error",
]

MESSAGE_MAX: Final = 200
"""Maximum length of a client-facing message."""
UPSTREAM_DETAIL_MAX: Final = 512
"""Maximum length of each sanitized Proxmox ``errors`` value (SR-22)."""
UPSTREAM_DETAIL_TOTAL_MAX: Final = 2048
"""Maximum total characters (keys + values) across all Proxmox ``errors`` entries (SR-22)."""
UPSTREAM_DETAIL_ITEMS: Final = 8
"""Maximum number of Proxmox ``errors`` entries passed on."""
_UPSTREAM_KEY_MAX: Final = 64

_CORRELATION_ID_RE: Final = re.compile(r"[A-Za-z0-9-]{8,64}", re.ASCII)
_FIELD_RE: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_.\[\]-]{0,79}", re.ASCII)
_IDENT_RE: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}", re.ASCII)
UNKNOWN_FIELD: Final = "<unknown>"
"""Placeholder for an argument name the client sent that the model does not declare."""
_NON_PRINTABLE_ASCII_RE: Final = re.compile(r"[^\x20-\x7e]")

OUTCOME_UNKNOWN_MESSAGE: Final = (
    "Outcome unknown: Proxmox may have applied the change. Check the guest before retrying."
)


class ErrorCategory(StrEnum):
    """Client-visible error categories (SR-22)."""

    VALIDATION = "validation"
    FORBIDDEN = "forbidden"
    NOT_FOUND = "not_found"
    UPSTREAM_ERROR = "upstream_error"
    TIMEOUT = "timeout"
    TLS = "tls"
    RATE_LIMITED = "rate_limited"
    INTERNAL = "internal"


def new_correlation_id() -> str:
    """Return a fresh random correlation ID (a uuid4 string)."""
    return str(uuid.uuid4())


_UPID_TEXT_RE: Final = re.compile(r"UPID:[A-Za-z0-9._:@!-]{1,250}")


def _safe_ascii(text: str, limit: int) -> str:
    text = _NON_PRINTABLE_ASCII_RE.sub("?", text).strip()
    return text if len(text) <= limit else text[: limit - 3] + "..."


class ProxmoxMCPError(Exception):
    """Base class of all proxmox-mcp errors.

    *message* must be a server-authored literal. It is coerced to printable
    ASCII and capped, as a last line of defence, but that does not make it
    safe to put secrets or Proxmox data in it.
    """

    category: ClassVar[ErrorCategory] = ErrorCategory.INTERNAL
    code: ClassVar[str] = "internal_error"
    default_message: ClassVar[str] = "Internal error."
    security_event: ClassVar[bool] = False
    """True for errors that the logger should flag as security events."""

    def __init__(
        self,
        message: str | None = None,
        *,
        correlation_id: str | None = None,
        http_status: int | None = None,
    ) -> None:
        msg = _safe_ascii(message if message is not None else self.default_message, MESSAGE_MAX)
        self._message = msg or self.default_message
        if correlation_id is None or not _CORRELATION_ID_RE.fullmatch(correlation_id):
            correlation_id = new_correlation_id()
        self._correlation_id = correlation_id
        if http_status is not None and (
            isinstance(http_status, bool) or not 100 <= http_status <= 599
        ):
            http_status = None
        self._http_status = http_status
        self._cause_type: str | None = None
        self._outcome_unknown = False
        # Only the safe message goes into ``args`` so that str()/repr()/
        # traceback rendering of this exception can never leak more.
        super().__init__(self._message)

    @property
    def correlation_id(self) -> str:
        return self._correlation_id

    @property
    def http_status(self) -> int | None:
        return self._http_status

    @property
    def outcome_unknown(self) -> bool:
        """True if a change may have been made although the call failed (G-6)."""
        return self._outcome_unknown

    def mark_outcome_unknown(self) -> None:
        """Replace the message with `OUTCOME_UNKNOWN_MESSAGE`; code and category stay."""
        self._outcome_unknown = True
        self._message = OUTCOME_UNKNOWN_MESSAGE
        self.args = (self._message,)

    def safe_message(self) -> str:
        """The client-safe message (printable ASCII, at most `MESSAGE_MAX` chars)."""
        return self._message

    def _extra_client_fields(self, *, include_untrusted_text: bool) -> dict[str, object]:
        return {}

    def to_client(self, *, include_untrusted_text: bool = False) -> dict[str, object]:
        """The structured error payload returned to the MCP client.

        Text written by Proxmox is included, under ``untrusted_text``, only when
        *include_untrusted_text* is true (the operator opt-in, SR-24).
        """
        err: dict[str, object] = {
            "category": self.category.value,
            "code": self.code,
            "message": self._message,
            "correlation_id": self._correlation_id,
        }
        if self._http_status is not None:
            err["http_status"] = self._http_status
        if self._outcome_unknown:
            err["outcome_unknown"] = True
        err.update(self._extra_client_fields(include_untrusted_text=include_untrusted_text))
        return {"error": err}

    def log_fields(self) -> dict[str, object]:
        """Structured fields for the (redacting) stderr log; no secrets, no bodies.

        The cause is described by its type name only: exception messages from
        libraries can carry URLs, headers or Proxmox text.
        """
        fields: dict[str, object] = {
            "error_category": self.category.value,
            "error_code": self.code,
            "correlation_id": self._correlation_id,
            "security_event": self.security_event,
        }
        if self._http_status is not None:
            fields["http_status"] = self._http_status
        cause = self.__cause__ or self.__context__
        cause_type = self._cause_type or (type(cause).__name__ if cause is not None else None)
        if cause_type is not None:
            fields["cause_type"] = cause_type
        return fields

    def __str__(self) -> str:
        return f"{self.code}: {self._message} [correlation_id={self._correlation_id}]"

    def __repr__(self) -> str:
        return f"{type(self).__name__}(code={self.code!r}, correlation_id={self._correlation_id!r})"


# ---------------------------------------------------------------- startup


class ConfigError(ProxmoxMCPError):
    """Invalid configuration; raised at startup (the process exits)."""

    code = "config_error"
    default_message = "Invalid configuration."


class TokenRefused(ConfigError):  # noqa: N818 - name fixed by T-044 / D-10
    """The API token is unsafe to run with (SR-37, D-10): root@pam or over-privileged."""

    code = "token_refused"
    default_message = "The configured API token is refused; see the server log."
    security_event = True


# ---------------------------------------------------------------- client input


class InputValidationError(ProxmoxMCPError, ValueError):
    """A tool argument failed validation.

    Also a `ValueError`, so pydantic validators can raise it directly. The
    message names the field and the rule, never the rejected value.
    """

    category = ErrorCategory.VALIDATION
    code = "invalid_input"
    default_message = "Invalid input."

    def __init__(
        self,
        reason: str | None = None,
        *,
        field: str | None = None,
        correlation_id: str | None = None,
    ) -> None:
        self.field = (
            field
            if field is not None and (field == UNKNOWN_FIELD or _FIELD_RE.fullmatch(field))
            else None
        )
        self.reason = _safe_ascii(reason, MESSAGE_MAX) if reason else None
        message = self.reason or self.default_message
        if self.field is not None:
            message = f"Invalid value for '{self.field}': {message}"
        super().__init__(message, correlation_id=correlation_id)

    def _extra_client_fields(self, *, include_untrusted_text: bool) -> dict[str, object]:
        return {"field": self.field} if self.field is not None else {}

    @classmethod
    def from_pydantic(
        cls, exc: ValidationError, *, correlation_id: str | None = None
    ) -> InputValidationError:
        """Build from a pydantic `ValidationError` using only field locations and error types.

        Pydantic's own messages embed the input value, so they are never used.
        When the failure came from one of our validators (an
        `InputValidationError` raised inside pydantic), its server-authored
        rule text is reused.

        Only *declared* field names are echoed. Key names the client chose
        (an undeclared argument rejected by ``extra="forbid"``, or a key of a
        ``dict`` field) are attacker/LLM-controlled text, so they are never
        reflected back: an undeclared top-level argument is reported as
        `UNKNOWN_FIELD`, and nothing below the top-level field name is used.
        This assumes the validated object is a pydantic model (SR-09), whose
        top-level locations are declared field names.
        """
        errors = exc.errors(include_url=False, include_input=False)
        if not errors:
            return cls(correlation_id=correlation_id)
        first = errors[0]
        loc = _declared_field(first["loc"], first["type"])
        cause = (first.get("ctx") or {}).get("error")
        if isinstance(cause, InputValidationError) and cause.reason:
            reason = cause.reason
        else:
            kind = first["type"] if re.fullmatch(r"[a-z_]{1,40}", first["type"]) else "invalid"
            reason = f"failed check '{kind}'"
        if len(errors) > 1:
            reason += f" (and {len(errors) - 1} more error(s))"
        return cls(reason, field=loc, correlation_id=correlation_id)


# ---------------------------------------------------------------- policy


class PolicyDenied(ProxmoxMCPError):  # noqa: N818 - name fixed by T-010
    """The server's own policy refused the call; no request was sent."""

    category = ErrorCategory.FORBIDDEN
    code = "policy_denied"
    default_message = "Operation denied by server policy."
    security_event = True


class TierNotEnabled(PolicyDenied):
    """The tool's capability tier is above the enabled tier."""

    code = "tier_not_enabled"
    default_message = "This operation's capability tier is not enabled."


class TargetNotAllowed(PolicyDenied):
    """The node or VMID is not in the configured allowlist."""

    code = "target_not_allowed"
    default_message = "Target is not in the configured allowlist."


class NewNumberTaken(TargetNotAllowed):
    """A clone's new number is not free (T-267): the free-number read says it is taken.

    The read answers for guests the token cannot see (the guest list hides them), so it is
    raised before any clone request goes out; it is also raised on the late path where Proxmox
    refuses the clone request itself and names the number (`_refused_as_taken`). Nothing was
    changed, so the answer is the one for every other unusable number: same code, same fixed
    text, no VMID, no Proxmox words, no ``untrusted_text``. A success answer that is not the
    number is not this error: it is `UpstreamDataError`. `mark_outcome_unknown` does nothing,
    so the generic "outcome unknown" text never replaces it (as for `CloneUnverified`).
    """

    def mark_outcome_unknown(self) -> None:
        """Keep the fixed text: Proxmox refused before it changed anything."""
        self._outcome_unknown = False


class Declined(PolicyDenied):
    """The human declined (or could not be asked to confirm) a destructive call (SR-16)."""

    code = "declined"
    default_message = "Operation was not confirmed by the user."


class BackupBusy(PolicyDenied):
    """A backup is already running on the node, or the guest is locked (T-258, ruling 3.2).

    Proxmox would accept a second backup and queue it behind its node-wide lock, so the
    server refuses to queue one. No request was sent.
    """

    code = "backup_busy"
    default_message = "A backup is already running on this node. Try again when it has finished."


class BackupCheckBlind(PolicyDenied):
    """The token cannot see other users' tasks on the node, so a running backup is not ruled out.

    Proxmox lists another user's tasks only to a caller with ``Sys.Audit`` on the node. The
    node status read is guarded by the same privilege, so its refusal (403) is the exact
    signal. No request that changes anything was sent. The text is fixed: no Proxmox wording
    and no node name.
    """

    code = "backup_check_blind"
    default_message = (
        "This token cannot see other users' tasks on this node, so a running backup cannot be "
        "ruled out. Grant the token Sys.Audit on the node (see the setup guide) or start the "
        "backup in the web interface."
    )


class BackupLimitReached(PolicyDenied):
    """The guest already holds ``backup_max_per_guest`` backups on the storage (T-258)."""

    code = "backup_limit_reached"
    default_message = "This guest already has the maximum number of backups on this storage."


class StorageNotUsable(PolicyDenied):
    """The storage cannot take a backup now; no request was sent (T-258, ruling 3.1).

    Not active, no ``backup`` content, no readable size, not on the node, or under the 5
    percent free-space reserve. One message for all of them, so it says nothing about a
    storage the token cannot see.
    """

    code = "storage_not_usable"
    default_message = (
        "The storage cannot take a backup: it is not active, does not hold backups, or has "
        "too little free space."
    )


class UnknownTool(ProxmoxMCPError):  # noqa: N818 - parallels PolicyDenied naming
    """The tool name is not one this server registered (T-248).

    The same answer for a name that never existed and for one above the enabled tier or
    behind a switch that is off, so the reply says nothing about what exists.
    """

    category = ErrorCategory.NOT_FOUND
    code = "unknown_tool"
    default_message = "Unknown tool."
    security_event = True


class CloneBusy(PolicyDenied):
    """The source or the new-number row is locked, or the source is being cloned (T-257).

    Ruling 4.2. No request was sent. One message for every cause.
    """

    code = "clone_busy"
    default_message = "The guest is busy: a clone or another task holds it. Try again later."


class SourceRunning(PolicyDenied):
    """The source of a container clone is running; no request was sent (T-257, ruling 4.4)."""

    code = "source_running"
    default_message = "Stop the container first; a running container is not cloned."


CLONE_UNVERIFIED_REASONS: Final = (
    "missing",
    "wrong_node",
    "wrong_pool",
    "wrong_storage",
    "locked",
    "storage_exhausted",
)
"""The reasons of `CloneUnverified` (ruling 4.6)."""
_CLONE_UNVERIFIED_TEXT: Final = (
    "The task finished, but the new guest could not be verified. Check the new guest in the "
    "Proxmox web interface before using it. The server removed nothing."
)
_CLONE_EXHAUSTED_TEXT: Final = (
    "The task reported success but the storage is full. Treat the new guest as broken and "
    "remove it in the Proxmox web interface (protection may need to be cleared first)."
)


class CloneUnverified(ProxmoxMCPError):  # noqa: N818 - parallels PolicyDenied naming
    """The clone task finished but the read-back of the new guest failed (T-257, ruling 4.6).

    Carries ``reason`` (one of `CLONE_UNVERIFIED_REASONS`), the validated ``new_vmid`` and
    the UPID. The text is fixed; nothing from Proxmox is in it. The change was made, so the
    generic "outcome unknown" text must not replace it: `mark_outcome_unknown` keeps the
    fixed text and only sets the flag.
    """

    category = ErrorCategory.UPSTREAM_ERROR
    code = "clone_unverified"
    default_message = _CLONE_UNVERIFIED_TEXT

    def __init__(
        self,
        reason: str = "missing",
        *,
        new_vmid: int = 0,
        upid: str = "",
        correlation_id: str | None = None,
    ) -> None:
        if reason not in CLONE_UNVERIFIED_REASONS:
            reason = "missing"
        self.reason = reason
        self.new_vmid = int(new_vmid)
        self.upid = upid if _UPID_TEXT_RE.fullmatch(upid) else ""
        message = _CLONE_EXHAUSTED_TEXT if reason == "storage_exhausted" else None
        super().__init__(message, correlation_id=correlation_id)

    def mark_outcome_unknown(self) -> None:
        """Keep the fixed text: the outcome is known, and the text says what to do."""
        self._outcome_unknown = False

    def _extra_client_fields(self, *, include_untrusted_text: bool) -> dict[str, object]:
        fields: dict[str, object] = {"reason": self.reason, "new_vmid": self.new_vmid}
        if self.upid:
            fields["upid"] = self.upid
        return fields


class RateLimited(ProxmoxMCPError):  # noqa: N818 - name fixed by T-010
    """The mutation rate limit was exceeded (SR-17)."""

    category = ErrorCategory.RATE_LIMITED
    code = "rate_limited"
    default_message = "Too many operations; try again later."
    security_event = True


# ---------------------------------------------------------------- upstream


class AuthError(ProxmoxMCPError):
    """Proxmox rejected the API token (401) or the token is unusable."""

    category = ErrorCategory.FORBIDDEN
    code = "auth_failed"
    default_message = "Authentication to Proxmox failed."
    security_event = True


class PermissionDenied(ProxmoxMCPError):  # noqa: N818 - parallels AuthError naming
    """Proxmox accepted the token but refused the operation (403).

    Distinct from :class:`AuthError` (401): the credentials work, but the
    token lacks the privilege on that path. Not treated as a security event
    by default; the audit log still records the denied call.
    """

    category = ErrorCategory.FORBIDDEN
    code = "permission_denied"
    default_message = "Proxmox denied permission for this operation."


class NotFound(ProxmoxMCPError):  # noqa: N818 - name fixed by T-010
    """The requested object does not exist (or is not visible to the token)."""

    category = ErrorCategory.NOT_FOUND
    code = "not_found"
    default_message = "Object not found."


class UpstreamError(ProxmoxMCPError):
    """Proxmox returned an error or an unusable response.

    *upstream_errors* is Proxmox's ``errors`` object (parameter -> message).
    It is sanitized and capped, and only ever returned under
    ``untrusted_text``; it never becomes part of the message.
    """

    category = ErrorCategory.UPSTREAM_ERROR
    code = "upstream_error"
    default_message = "Proxmox returned an error."

    def __init__(
        self,
        message: str | None = None,
        *,
        status: int | None = None,
        upstream_errors: object = None,
        correlation_id: str | None = None,
    ) -> None:
        super().__init__(message, correlation_id=correlation_id, http_status=status)
        self._upstream_errors = _sanitize_upstream_errors(upstream_errors)

    @property
    def upstream_errors(self) -> dict[str, str]:
        return dict(self._upstream_errors)

    def _extra_client_fields(self, *, include_untrusted_text: bool) -> dict[str, object]:
        if not include_untrusted_text or not self._upstream_errors:
            return {}
        return {
            "untrusted_text": {"upstream_errors": dict(self._upstream_errors)},
            "_notice": UNTRUSTED_NOTICE,
        }


def _declared_field(loc: tuple[int | str, ...], err_type: str) -> str | None:
    """The top-level declared field name for an error location, or `UNKNOWN_FIELD`."""
    if not loc:
        return None
    head = loc[0]
    if (err_type == "extra_forbidden" and len(loc) == 1) or not isinstance(head, str):
        return UNKNOWN_FIELD
    return head if _IDENT_RE.fullmatch(head) else UNKNOWN_FIELD


_MIN_VALUE_LEN: Final = 16  # room for a little text plus the truncation marker
_REDACT_WINDOW: Final = 4096
"""Characters kept after cleaning and *before* redaction; the final clip comes after."""


def _clean_redacted(text: str, max_len: int) -> str:
    """Sanitize upstream text, mask the server's own secrets, then clip (SR-20, SR-23).

    Order matters. Redaction runs on the cleaned but still wide text, so a
    secret is masked whole before the clip can cut it in half (a clipped
    secret prefix would no longer match). Cleaning comes first because
    stripping invisible characters or NFKC-normalizing could otherwise
    reassemble a secret that a hostile upstream had split. The raw text is
    redacted too, so nothing depends on cleaning to be recognised.
    """
    # Imported here: logsetup imports this module (ProxmoxMCPError) at load time.
    from proxmox_mcp.logsetup import redact_text

    # The text is cut here. The inner call masks the raw text (whole literals, and the tail
    # of a cut text) before cleaning, then the cleaned text.
    cut = len(text) > _REDACT_WINDOW * 4
    raw = text[: _REDACT_WINDOW * 4]
    wide = redact_text(sanitize_text_ex(raw, max_len=_REDACT_WINDOW, cut=cut)[0])
    return sanitize_text(wide, max_len=max_len)


def _sanitize_upstream_errors(raw: object) -> dict[str, str]:
    if not isinstance(raw, Mapping):
        return {}
    out: dict[str, str] = {}
    remaining = UPSTREAM_DETAIL_TOTAL_MAX
    for key, value in raw.items():
        if len(out) >= UPSTREAM_DETAIL_ITEMS:
            break
        if not isinstance(key, str) or not isinstance(value, str):
            continue
        k = _clean_redacted(key, _UPSTREAM_KEY_MAX)
        budget = min(UPSTREAM_DETAIL_MAX, remaining - len(k))
        if not k or budget < _MIN_VALUE_LEN:
            continue
        v = _clean_redacted(value, budget)
        out[k] = v
        remaining -= len(k) + len(v)
    return out


class UpstreamDataError(UpstreamError):
    """A value returned by Proxmox failed re-validation before reuse (SR-06)."""

    code = "upstream_invalid_data"
    default_message = "Proxmox returned data that failed validation."
    security_event = True


class ResponseTooLarge(UpstreamError):  # noqa: N818 - name fixed by T-010
    """The Proxmox response exceeded the size cap (SR-29)."""

    code = "response_too_large"
    default_message = "Proxmox response too large."


class UpstreamTimeout(ProxmoxMCPError):  # noqa: N818 - name fixed by T-010
    """The request to Proxmox (or a bounded task wait) timed out."""

    category = ErrorCategory.TIMEOUT
    code = "upstream_timeout"
    default_message = "Request to Proxmox timed out."


class TLSError(ProxmoxMCPError):
    """TLS verification of the Proxmox endpoint failed. Never retried insecurely."""

    category = ErrorCategory.TLS
    code = "tls_error"
    default_message = "TLS verification of the Proxmox server failed."
    security_event = True


class InternalError(ProxmoxMCPError):
    """Any unexpected failure; details go to the log only."""

    code = "internal_error"
    default_message = "Internal error."


# ---------------------------------------------------------------- boundary


def to_client_error(exc: BaseException, *, correlation_id: str | None = None) -> ProxmoxMCPError:
    """Map any exception to a client-safe `ProxmoxMCPError`.

    * Anything that is not an `Exception` (``asyncio.CancelledError``,
      ``KeyboardInterrupt``, ``SystemExit``, ...) is **re-raised**, never
      converted: cancellation and shutdown must propagate (T-030 A-2).
    * `ProxmoxMCPError` is returned unchanged.
    * pydantic `ValidationError` becomes `InputValidationError` (no input
      values). It is *not* chained, because it embeds the raw input; only its
      type name is kept for `log_fields`.
    * Anything else becomes a generic `InternalError` chained to *exc* for the
      server log; its message, type and traceback stay out of the client payload.
    """
    if not isinstance(exc, Exception):
        raise exc
    if isinstance(exc, ProxmoxMCPError):
        return exc
    if isinstance(exc, ValidationError):
        mapped: ProxmoxMCPError = InputValidationError.from_pydantic(
            exc, correlation_id=correlation_id
        )
        mapped._cause_type = type(exc).__name__
        return mapped
    mapped = InternalError(correlation_id=correlation_id)
    mapped.__cause__ = exc
    return mapped
