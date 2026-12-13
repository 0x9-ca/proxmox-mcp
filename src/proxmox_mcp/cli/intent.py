"""Read the intent file next to a config (T-193; design T-191 section 5.3, SR-47).

``<name>.intent`` sits beside ``<name>.toml`` and records what the issuer of a
token meant: ``token_id``, ``tier``, ``allowed_nodes``, ``allowed_vmids``,
``allowed_pools``, ``expires`` (``YYYY-MM-DD``), ``secret_fp`` and
``issued_by``. Every key is optional; an unknown key makes the whole file
unusable.

It is **not a security control**, only a typo detector: whoever can write the
config can write this file. ``doctor`` reads it; the server never does.

Errors are server-authored and name a known key at most, never a value or an
unknown key: the file is input, and somebody may paste a secret into it. They
are raised outside ``except`` blocks, so no chained exception holds content.
"""

# IntentError takes a short server-authored message by design; TRY003 does not apply.
# ruff: noqa: TRY003

from __future__ import annotations

import datetime
import os
import re
import stat
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from proxmox_mcp.auth import TokenId
from proxmox_mcp.config import Tier, VmidRange
from proxmox_mcp.errors import ProxmoxMCPError
from proxmox_mcp.validation import NodeName, PoolId

__all__ = ["INTENT_SUFFIX", "Intent", "IntentError", "intent_path", "read_intent"]

INTENT_SUFFIX: Final = ".intent"
_FILE_MAX: Final = 64 * 1024
_LIST_MAX: Final = 1024
_DATE_RE: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", re.ASCII)
_FINGERPRINT_RE: Final = re.compile(r"[0-9a-f]{8}", re.ASCII)
_ISSUER_MAX: Final = 128


class IntentError(Exception):
    """The intent file exists but cannot be used; the message is safe to show."""


@dataclass(frozen=True)
class Intent:
    """What was meant. ``None`` means the issuer recorded nothing for that key."""

    token_id: str | None = None
    tier: Tier | None = None
    allowed_nodes: frozenset[str] | None = None
    allowed_vmids: tuple[VmidRange, ...] | None = None
    allowed_pools: frozenset[str] | None = None
    expires: datetime.date | None = None
    secret_fp: str | None = None
    issued_by: str | None = None


def intent_path(config_path: Path) -> Path:
    """``<name>.intent`` next to the config file ``<name>.toml``."""
    return config_path.with_suffix(INTENT_SUFFIX)


def _items(value: object) -> list[object]:
    if not isinstance(value, list) or not value or len(value) > _LIST_MAX:
        raise ValueError
    return value


def _tier(value: object) -> Tier:
    if not isinstance(value, str):
        raise ValueError  # noqa: TRY004 - one failure type for every converter
    return Tier(value)


def _nodes(value: object) -> frozenset[str]:
    return frozenset(NodeName(item) for item in _items(value))


def _vmids(value: object) -> tuple[VmidRange, ...]:
    return tuple(VmidRange.parse(item) for item in _items(value))


def _pools(value: object) -> frozenset[str]:
    return frozenset(PoolId(item) for item in _items(value))


def _expires(value: object) -> datetime.date:
    # The writer stores a quoted string; a bare TOML date is the same thing.
    if type(value) is datetime.date:
        return value
    if not isinstance(value, str) or not _DATE_RE.fullmatch(value):
        raise ValueError
    return datetime.date.fromisoformat(value)


def _fingerprint(value: object) -> str:
    if not isinstance(value, str) or not _FINGERPRINT_RE.fullmatch(value):
        raise ValueError
    return value


def _issuer(value: object) -> str:
    if not isinstance(value, str) or len(value) > _ISSUER_MAX:
        raise ValueError
    return value


_KEYS: Final[dict[str, Callable[[object], object]]] = {
    "token_id": TokenId,
    "tier": _tier,
    "allowed_nodes": _nodes,
    "allowed_vmids": _vmids,
    "allowed_pools": _pools,
    "expires": _expires,
    "secret_fp": _fingerprint,
    "issued_by": _issuer,
}


def _read(path: Path) -> bytes | None:
    """The file's bytes after the owner and permission checks; None if there is none."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError:
        raise IntentError("cannot be opened (a symlink, or no access)") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise IntentError("is not a regular file")
        if st.st_uid not in (os.geteuid(), 0):
            raise IntentError("is not owned by this user or root")
        if stat.S_IMODE(st.st_mode) & (stat.S_IWGRP | stat.S_IWOTH):
            raise IntentError("is group- or world-writable (chmod go-w)")
        with open(fd, "rb", closefd=False) as handle:
            data = handle.read(_FILE_MAX + 1)
    except OSError:
        raise IntentError("cannot be read") from None
    finally:
        os.close(fd)
    if len(data) > _FILE_MAX:
        raise IntentError("is larger than 64 KiB")
    return data


def _parse(data: bytes) -> dict[str, object] | None:
    try:
        return tomllib.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):  # bad UTF-8 and bad TOML are ValueErrors
        return None


def _convert(key: str, raw: object) -> tuple[bool, object]:
    try:
        return True, _KEYS[key](raw)
    except (ValueError, TypeError, ProxmoxMCPError):
        return False, None


def read_intent(path: Path) -> Intent | None:
    """Parse *path*; None if it does not exist. Raises `IntentError` otherwise."""
    data = _read(path)
    if data is None:
        return None
    table = _parse(data)
    if table is None:
        raise IntentError("is not valid UTF-8 TOML")
    if not table.keys() <= _KEYS.keys():
        raise IntentError("has an unknown key")
    values: dict[str, object] = {}
    for key, raw in table.items():
        ok, value = _convert(key, raw)
        if not ok:
            raise IntentError(f"has an invalid '{key}'")
        values[key] = value
    return Intent(**values)  # type: ignore[arg-type]  # each converter matches its field
