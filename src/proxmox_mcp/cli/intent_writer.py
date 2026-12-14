"""Writer of the intent file ``<name>.intent`` (T-196; design T-191 section 5.3).

The intent file records what the issuer of a token meant, so that ``doctor`` can
spot a configuration that differs. It is advisory: not a security control, and
the server never reads it. All keys are optional and no other key is written:
``token_id``, ``tier``, ``allowed_nodes``, ``allowed_vmids``, ``allowed_pools``,
``expires`` (a ``"YYYY-MM-DD"`` string), ``secret_fp`` (8 hex) and ``issued_by``.
"""

# RefusedError takes a server-authored message by design; TRY003 does not apply.
# ruff: noqa: TRY003

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, fields
from datetime import date
from pathlib import Path
from typing import Final

from proxmox_mcp.auth import TokenId
from proxmox_mcp.cli.files import SecretDir, validate_name
from proxmox_mcp.cli.refusal import RefusedError
from proxmox_mcp.cli.tomlemit import render_toml
from proxmox_mcp.config import Tier, VmidRange
from proxmox_mcp.errors import ProxmoxMCPError
from proxmox_mcp.validation import NodeName, PoolId

__all__ = ["Intent", "intent_file_name", "render_intent", "write_intent"]

# SR-46: a fingerprint is 8 hex characters; anything longer is never written.
_FINGERPRINT_RE: Final = re.compile(r"[0-9a-f]{8}", re.ASCII)
_ISSUED_BY_MAX: Final = 128
_LIST_MAX: Final = 1024  # entries in one allowlist, as in a configuration
_FILE_MAX: Final = 64 * 1024  # a larger file would be ignored


@dataclass(frozen=True, slots=True, kw_only=True)
class Intent:
    """What the issuer meant. A field that is ``None`` is not written."""

    token_id: str | None = None
    tier: str | None = None
    allowed_nodes: Sequence[str] | None = None
    allowed_vmids: Sequence[int | str] | None = None
    allowed_pools: Sequence[str] | None = None
    expires: date | None = None
    secret_fp: str | None = None
    issued_by: str | None = None


def intent_file_name(name: str) -> str:
    """The intent file's name for the configuration called *name*."""
    return f"{validate_name(name)}.intent"


def _require(ok: bool, key: str) -> None:
    if not ok:
        raise RefusedError(f"intent file: '{key}' is not valid")


def _each(key: str, items: Sequence[object], rule: Callable[[object], object]) -> None:
    """Every item of a non-empty list must pass the server's own *rule*."""
    _require(not isinstance(items, str) and 0 < len(items) <= _LIST_MAX, key)
    try:
        for item in items:
            rule(item)
    except (ValueError, ProxmoxMCPError):
        raise RefusedError(f"intent file: '{key}' is not valid") from None


def _check(intent: Intent) -> None:
    if intent.token_id is not None:
        _each("token_id", [intent.token_id], TokenId)
    if intent.tier is not None:
        _require(intent.tier in tuple(Tier), "tier")
    if intent.allowed_nodes is not None:
        _each("allowed_nodes", intent.allowed_nodes, NodeName)
    if intent.allowed_vmids is not None:
        _each("allowed_vmids", intent.allowed_vmids, VmidRange.parse)
    if intent.allowed_pools is not None:
        _each("allowed_pools", intent.allowed_pools, PoolId)
    if intent.expires is not None:
        _require(type(intent.expires) is date, "expires")
    if intent.secret_fp is not None:
        _require(_FINGERPRINT_RE.fullmatch(intent.secret_fp) is not None, "secret_fp")
    if intent.issued_by is not None:
        _require(0 < len(intent.issued_by) <= _ISSUED_BY_MAX, "issued_by")


def render_intent(intent: Intent) -> str:
    """The intent file text. Raises `RefusedError` naming the key that is not valid."""
    _check(intent)
    values: dict[str, object] = {}
    for field in fields(intent):
        value = getattr(intent, field.name)
        if value is not None:
            values[field.name] = value.isoformat() if isinstance(value, date) else value
    text = render_toml(values)
    if len(text.encode("utf-8")) > _FILE_MAX:
        raise RefusedError("intent file: the allowlists are too long to record")
    return text


def write_intent(directory: SecretDir, name: str, intent: Intent, *, replace: bool = False) -> Path:
    """Write ``<name>.intent`` (mode 0600) in *directory*; see `SecretDir.write`."""
    text = render_intent(intent)
    return directory.write(intent_file_name(name), text.encode("utf-8"), replace=replace)
