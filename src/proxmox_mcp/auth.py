"""Proxmox API-token handling (T-012; SR-02, SR-03, SR-20, SR-37).

Only Proxmox **API tokens** are supported (charter): a token ID of the form
``user@realm!tokenid`` plus a secret. There is no username/password or ticket
support.

Token ID
--------
`TokenId` validates ``user@realm!tokenid`` (printable ASCII, full match):

* user: ``[A-Za-z0-9][A-Za-z0-9._+~-]{0,59}`` (stricter than PVE, which allows
  any non-space characters except ``:`` and ``/``; ``=``, ``@`` and ``!`` would
  make the ``Authorization`` header ambiguous);
* realm: ``[A-Za-z][A-Za-z0-9._-]{1,31}`` (PVE ``pve-realm``);
* tokenid: ``[A-Za-z][A-Za-z0-9._-]{1,63}`` (PVE ``pve-tokenid``).

A token belonging to ``root@pam`` is refused unconditionally (SR-37), whatever
the case of ``root``.

Secret sources (exactly one)
----------------------------
1. **Secret file** (recommended): ``token_secret_file`` in the settings. The
   file must be a regular file (not a symlink, FIFO or device), owned by the
   effective UID, with mode exactly ``0600`` or ``0400`` (SR-02). It is opened
   with ``O_NOFOLLOW`` and every check after the open uses ``fstat`` on the
   open descriptor, so the file checked is the file read (no TOCTOU).
2. **Environment variable** ``PROXMOX_MCP_TOKEN_SECRET`` (weaker: MCP client
   configs keep ``env`` in plaintext and ``/proc/<pid>/environ`` keeps the
   initial value). The variable is **always removed** from the environment
   by `load_api_token`, even when loading then fails (SR-03).

Setting both is an error. The secret has exactly one trailing newline
stripped (``\\n`` or ``\\r\\n``), must be `SECRET_MIN_LEN` to
`SECRET_MAX_LEN` characters and contain only printable non-space ASCII
(which also rules out header injection).

Secret hygiene (SR-20)
----------------------
The secret is held only as `pydantic.SecretStr` inside `ApiToken`.
The secret is unwrapped in exactly one place in ``src/``: the private
``_unwrap``, which also registers the literal with the log redaction filter
(D-05), so no caller can hold a plain secret the redactor does not know. It has
two callers, both in this module (a grep gate keeps it so):
`authorization_header_value`, which builds the
``PVEAPIToken=user@realm!tokenid=secret`` header value for the HTTP client, and
`secret_fingerprint`, which returns 32 bits of a hash for the operator commands
(SR-46).
Error messages name the path or the variable, never the content, and no
exception raised here chains an exception that holds secret bytes.
"""

# ConfigError takes a server-authored message by design (errors.py); TRY003 does not apply.
# ruff: noqa: TRY003

from __future__ import annotations

import hashlib
import logging
import os
import re
import stat
from collections.abc import MutableMapping
from pathlib import Path
from typing import ClassVar, Final, Self

from pydantic import BaseModel, ConfigDict, GetCoreSchemaHandler, SecretStr
from pydantic_core import core_schema

from proxmox_mcp import logsetup
from proxmox_mcp.errors import ConfigError, TokenRefused

__all__ = [
    "FINGERPRINT_PREFIX",
    "SECRET_ENV_VAR",
    "SECRET_MAX_LEN",
    "SECRET_MIN_LEN",
    "ApiToken",
    "TokenId",
    "authorization_header_value",
    "check_secret_file",
    "load_api_token",
    "read_secret_file",
    "secret_fingerprint",
]

_log = logging.getLogger(__name__)

SECRET_ENV_VAR: Final = "PROXMOX_MCP_TOKEN_SECRET"  # noqa: S105 - variable name, not a secret
"""Environment variable that may hold the token secret (removed after reading)."""
SECRET_MIN_LEN: Final = 8
"""Minimum accepted secret length (the log redactor refuses shorter literals)."""
SECRET_MAX_LEN: Final = 512
"""Maximum accepted secret length (PVE secrets are 36-character UUIDs)."""
_SECRET_FILE_READ_MAX: Final = SECRET_MAX_LEN + 2  # plus an optional CRLF
_ALLOWED_SECRET_FILE_MODES: Final = frozenset({0o600, 0o400})
_TOKEN_ID_MAX_LEN: Final = 160

_TOKEN_ID_RE: Final = re.compile(
    r"(?P<user>[A-Za-z0-9][A-Za-z0-9._+~-]{0,59})"
    r"@(?P<realm>[A-Za-z][A-Za-z0-9._-]{1,31})"
    r"!(?P<tokenid>[A-Za-z][A-Za-z0-9._-]{1,63})",
    re.ASCII,
)
_AUTH_SCHEME: Final = "PVEAPIToken"
FINGERPRINT_PREFIX: Final = b"proxmox-mcp fp v1\n"
"""Hashed before the secret, so a fingerprint matches no other hash of it."""
_FINGERPRINT_HEX: Final = 8


def _fail(message: str) -> ConfigError:
    """A `ConfigError` with a server-authored *message* (paths and names, never content)."""
    return ConfigError(message)


def _printable_secret(raw: bytes | str) -> bool:
    """True if *raw* is printable, non-space ASCII (0x21-0x7e) only."""
    codes = raw if isinstance(raw, bytes) else raw.encode("utf-8", errors="surrogatepass")
    return all(0x21 <= b <= 0x7E for b in codes)


# ---------------------------------------------------------------- token ID


class TokenId(str):
    """A validated Proxmox API token ID ``user@realm!tokenid``; never ``root@pam``.

    Raises `ConfigError` (naming the field, never the value) when invalid.
    Usable as a pydantic field type (strict ``str`` input).
    """

    __slots__ = ()
    _field: ClassVar[str] = "token_id"

    def __new__(cls, value: object) -> Self:
        if not isinstance(value, str):
            raise _fail(f"Invalid '{cls._field}': must be a string.")
        raw = str.__str__(value)
        m = _TOKEN_ID_RE.fullmatch(raw) if len(raw) <= _TOKEN_ID_MAX_LEN else None
        if m is None:
            raise _fail(
                f"Invalid '{cls._field}': must have the form user@realm!tokenid "
                "(ASCII letters, digits and . _ - only)."
            )
        if m["user"].lower() == "root" and m["realm"].lower() == "pam":
            raise TokenRefused(
                f"Invalid '{cls._field}': tokens of root@pam are refused; "
                "use a dedicated, privilege-separated user (SR-37)."
            )
        return super().__new__(cls, raw)

    @property
    def user(self) -> str:
        """The user name part (before ``@``)."""
        return self.partition("@")[0]

    @property
    def realm(self) -> str:
        """The authentication realm (between ``@`` and ``!``)."""
        return self.partition("@")[2].partition("!")[0]

    @property
    def userid(self) -> str:
        """``user@realm``."""
        return self.partition("!")[0]

    @property
    def tokenid(self) -> str:
        """The token name (after ``!``)."""
        return self.partition("!")[2]

    def __repr__(self) -> str:
        return f"TokenId({str.__repr__(self)})"

    @classmethod
    def __get_pydantic_core_schema__(
        cls, source: object, handler: GetCoreSchemaHandler
    ) -> core_schema.CoreSchema:
        del source, handler
        return core_schema.no_info_after_validator_function(
            cls,
            core_schema.str_schema(strict=True, max_length=_TOKEN_ID_MAX_LEN),
            serialization=core_schema.to_string_ser_schema(),
        )


# ---------------------------------------------------------------- token


class ApiToken(BaseModel):
    """A token ID plus its secret. ``repr``/``str``/dumps show the secret as ``**********``."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    token_id: TokenId
    secret: SecretStr


def _unwrap(token: ApiToken) -> str:
    """The plain secret. The **only** place it is unwrapped (SR-20, D-05).

    Registers it with the log redaction filter before returning it
    (`proxmox_mcp.logsetup.register_redaction_literal`, idempotent).
    """
    secret = token.secret.get_secret_value()
    logsetup.register_redaction_literal(secret)
    return secret


def authorization_header_value(token: ApiToken) -> str:
    """Return the ``Authorization`` header value ``PVEAPIToken=user@realm!tokenid=secret``.

    Building it registers the secret with the log redactor (`_unwrap`), so the
    redactor knows it before the header can reach any request.
    `load_api_token` calls this once at load time for that reason.

    The client calls this per request and attaches the value to that one
    request only (never as a default header). Never log it, return it to a
    client or put it in an exception.
    """
    secret = _unwrap(token)
    return f"{_AUTH_SCHEME}={str.__str__(token.token_id)}={secret}"


def secret_fingerprint(token: ApiToken) -> str:
    """8 hex characters that identify the secret without revealing it (SR-46).

    ``SHA-256(FINGERPRINT_PREFIX + secret)``, cut to 32 bits. The only value
    derived from the secret that may be printed or stored.
    """
    digest = hashlib.sha256(FINGERPRINT_PREFIX + _unwrap(token).encode("utf-8"))
    return digest.hexdigest()[:_FINGERPRINT_HEX]


# ---------------------------------------------------------------- secret sources


def _secret_rule_error(source: str) -> ConfigError:
    return _fail(
        f"Token secret from {source} must be {SECRET_MIN_LEN}-{SECRET_MAX_LEN} printable "
        "ASCII characters without spaces (one trailing newline allowed)."
    )


def _strip_one_newline(raw: bytes) -> bytes:
    if raw.endswith(b"\r\n"):
        return raw[:-2]
    if raw.endswith(b"\n"):
        return raw[:-1]
    return raw


def _lstat_secret_file(path: Path) -> os.stat_result:
    """The rules that need no descriptor: absolute, reachable, a regular file, no symlink."""
    shown = str(path)
    if not path.is_absolute():
        raise _fail(f"Token secret file must be an absolute path: {shown}")
    try:
        st = path.lstat()
    except OSError:
        raise _fail(f"Token secret file cannot be accessed: {shown}") from None
    if stat.S_ISLNK(st.st_mode):
        raise _fail(f"Token secret file must not be a symlink: {shown}")
    if not stat.S_ISREG(st.st_mode):
        raise _fail(f"Token secret file must be a regular file: {shown}")
    return st


def _check_secret_metadata(st: os.stat_result, shown: str) -> None:
    """Owner, mode and size of a secret file."""
    if st.st_uid != os.geteuid():
        raise _fail(f"Token secret file must be owned by the user running the server: {shown}")
    if stat.S_IMODE(st.st_mode) not in _ALLOWED_SECRET_FILE_MODES:
        raise _fail(f"Token secret file must have mode 0600 or 0400: {shown}")
    if st.st_size > _SECRET_FILE_READ_MAX:
        raise _fail(f"Token secret file is too large: {shown}")


def check_secret_file(path: Path) -> None:
    """The SR-02 rules that can be judged without opening the file.

    For callers that must not read the secret (SR-49). The content is not checked.
    """
    _check_secret_metadata(_lstat_secret_file(path), str(path))


def read_secret_file(path: Path) -> SecretStr:
    """Read and check a token secret file (SR-02); see the module docstring for the rules.

    Raises `ConfigError` naming *path* and the violated rule, never the content.
    """
    shown = str(path)
    # Pre-check without opening, so FIFOs/devices are never opened at all.
    pre = _lstat_secret_file(path)

    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY
    try:
        fd = os.open(path, flags)
    except OSError:
        raise _fail(f"Token secret file cannot be opened (symlink or no access): {shown}") from None
    try:
        st = os.fstat(fd)
        # From here on only fstat results of the open descriptor are trusted.
        if (st.st_dev, st.st_ino) != (pre.st_dev, pre.st_ino) or not stat.S_ISREG(st.st_mode):
            raise _fail(f"Token secret file changed while being opened: {shown}")
        _check_secret_metadata(st, shown)
        try:
            raw = os.read(fd, _SECRET_FILE_READ_MAX + 1)
        except OSError:
            raw = None
    finally:
        os.close(fd)
    if raw is None:
        raise _fail(f"Token secret file cannot be read: {shown}")
    if len(raw) > _SECRET_FILE_READ_MAX:
        raise _fail(f"Token secret file is too large: {shown}")
    value = _strip_one_newline(raw)
    del raw
    # Checked on bytes, so no decode error (whose args would hold the content) can occur.
    if not SECRET_MIN_LEN <= len(value) <= SECRET_MAX_LEN or not _printable_secret(value):
        raise _secret_rule_error(f"file {shown}")
    return SecretStr(value.decode("ascii"))


def _secret_from_env_value(value: str) -> SecretStr:
    stripped = value[:-2] if value.endswith("\r\n") else value.removesuffix("\n")
    if not SECRET_MIN_LEN <= len(stripped) <= SECRET_MAX_LEN or not _printable_secret(stripped):
        raise _secret_rule_error(f"${SECRET_ENV_VAR}")
    return SecretStr(stripped)


def load_api_token(
    token_id: str,
    secret_file: Path | None,
    *,
    environ: MutableMapping[str, str] | None = None,
    env_secret: str | None = None,
) -> ApiToken:
    """Build the `ApiToken` from *token_id* and exactly one secret source.

    *environ* defaults to `os.environ`. ``PROXMOX_MCP_TOKEN_SECRET`` is removed
    from it first, unconditionally (SR-03), so it is gone even if this call
    raises. Raises `ConfigError` if the token ID is invalid or ``root@pam``,
    if both or neither source is set, or if the secret fails the SR-02 rules.
    *env_secret* is a value the caller already removed from the environment
    (T-070); it takes the place of the variable's value.
    """
    env = os.environ if environ is None else environ
    env_value = env.pop(SECRET_ENV_VAR, None)
    if env_secret is not None:
        env_value = env_secret
    tid = TokenId(token_id)
    if secret_file is not None and env_value is not None:
        raise _fail(
            f"Set either token_secret_file or ${SECRET_ENV_VAR}, not both "
            f"(${SECRET_ENV_VAR} has been removed from the environment)."
        )
    if secret_file is not None:
        secret = read_secret_file(secret_file)
    elif env_value is not None:
        secret = _secret_from_env_value(env_value)
        del env_value
        _log.warning(
            "Token secret read from $%s. A secret file (token_secret_file, mode 0600) "
            "is recommended: MCP client configs store env values in plaintext.",
            SECRET_ENV_VAR,
        )
    else:
        raise _fail(f"No token secret: set token_secret_file or ${SECRET_ENV_VAR}.")
    token = ApiToken(token_id=tid, secret=secret)
    # Register the secret with the log redactor now, before anything can log
    # or send it (D-05). The returned header value is deliberately discarded.
    authorization_header_value(token)
    return token
