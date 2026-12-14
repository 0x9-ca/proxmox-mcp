"""The bundle ``pve-lab.sh export`` writes (T-199; design T-191 section 4.5, SR-50).

One token as its issuer meant it, piped over ``ssh`` into
``token import --from bundle``::

    PROXMOX-MCP-BUNDLE 1
    token_id=mcp-lab@pve!lifecycle
    tier=lifecycle
    expires=2027-01-11                  (optional)
    allowed_vmids=9100-9199             (optional; lists are comma separated)
    allowed_pools=mcp-lab               (optional)
    allowed_nodes=pve1                  (optional)
    secret=<36 characters>
    -----BEGIN CERTIFICATE-----         (optional: the cluster CA, one or more)
    ...
    -----END CERTIFICATE-----
    sha256=<64 hex of every byte above this line>

The grammar is exact: these keys in this order, each at most once, printable
ASCII, every line ended by a newline, at most 16 KiB (`intake.STDIN_MAX`). Every value passes the
server's own validator. The digest catches a cut or garbled transfer; it does
not authenticate the bundle, the ``ssh`` connection does that.

`parse_bundle` accepts all of it or raises. No error holds a line or a value of
the input.
"""

# RefusedError takes a server-authored message by design; TRY003 does not apply.
# ruff: noqa: TRY003

from __future__ import annotations

import datetime
import hashlib
import re
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Final

from proxmox_mcp.auth import TokenId
from proxmox_mcp.cli.intake import Secret, secret_from_input
from proxmox_mcp.cli.refusal import RefusedError
from proxmox_mcp.config import Tier, VmidRange
from proxmox_mcp.errors import ProxmoxMCPError, TLSError, TokenRefused
from proxmox_mcp.tls import ca_certificates_from_pem
from proxmox_mcp.validation import NodeName, PoolId

__all__ = ["WIDE_VMIDS", "Bundle", "parse_bundle", "vmid_width"]

WIDE_VMIDS: Final = 1000
"""An ``allowed_vmids`` that covers more IDs is wide (SR-48)."""

_HEADER: Final = b"PROXMOX-MCP-BUNDLE 1\n"
_KEYS: Final = (
    "token_id",
    "tier",
    "expires",
    "allowed_vmids",
    "allowed_pools",
    "allowed_nodes",
    "secret",
)
_LISTS: Final[dict[str, Callable[[str], str]]] = {
    "allowed_vmids": lambda item: str(VmidRange.parse(item)),
    "allowed_pools": lambda item: str(PoolId(item)),
    "allowed_nodes": lambda item: str(NodeName(item)),
}
_BEGIN: Final = b"-----BEGIN CERTIFICATE-----"
_END: Final = b"-----END CERTIFICATE-----"
_BASE64_RE: Final = re.compile(rb"[A-Za-z0-9+/=]+")
_DATE_RE: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", re.ASCII)


@dataclass(frozen=True)
class Bundle:
    """A bundle that passed every check. The caller wipes ``secret``."""

    secret: Secret
    token_id: TokenId
    tier: Tier
    expires: datetime.date | None
    lists: dict[str, list[str]]
    """The allowlists that are set, by setting name."""
    ca: str | None
    """PEM text of the CA certificate blocks."""


def vmid_width(vmids: Sequence[str] | None) -> int:
    """How many different IDs ``allowed_vmids`` covers; 0 if it is unset."""
    covered = last_counted = 0
    for item in sorted(map(VmidRange.parse, vmids or ())):
        first = max(int(item.first), last_counted + 1)
        if int(item.last) >= first:
            covered += int(item.last) - first + 1
            last_counted = int(item.last)
    return covered


def _invalid(what: str) -> RefusedError:
    return RefusedError(f"bundle rejected: {what}")


def _body(raw: bytearray) -> bytearray:
    """The lines between the header and the digest, once the framing is right."""
    if not raw.startswith(_HEADER):
        raise _invalid(
            "the input does not start with a 'PROXMOX-MCP-BUNDLE 1' line (did the command "
            "on the node fail, or a login script there print something?)"
        )
    if not all(b == 0x0A or 0x20 <= b <= 0x7E for b in raw):
        raise _invalid("it holds a byte that is not printable ASCII or a newline")
    end = raw.rfind(b"\n", 0, -1) + 1
    with memoryview(raw) as view:
        digest = hashlib.sha256(view[:end]).hexdigest().encode("ascii")
    if not raw.endswith(b"\n") or raw[end:-1] != b"sha256=" + digest:
        raise _invalid("it is cut short or changed: the sha256 line does not match")
    return raw[len(_HEADER) : end]


def _fields(lines: list[bytearray], found: dict[str, bytearray]) -> list[bytearray]:
    """Put the ``key=value`` lines, in the fixed order, in *found*; return the rest."""
    remaining = iter(_KEYS)
    for position, line in enumerate(lines):
        if line == _BEGIN:
            return lines[position:]
        key, separator, value = line.partition(b"=")
        name = key.decode("ascii")
        # `in` consumes the iterator, so a repeated or earlier key is not found.
        if not separator or name not in remaining:
            raise _invalid("a line is not one of the keys, each once and in order")
        found[name] = value
    return []


def _certificates(lines: list[bytearray]) -> str | None:
    """The CA blocks as PEM text; at least one certificate must be a CA valid now."""
    if not lines:
        return None
    inside, body = False, 0
    for line in lines:
        if not inside and line == _BEGIN:
            inside, body = True, 0
        elif inside and line == _END and body:
            inside = False
        elif inside and _BASE64_RE.fullmatch(line):
            body += 1
        else:
            raise _invalid("after the secret only whole certificate blocks may follow")
    if inside:
        raise _invalid("a certificate block has no end")
    pem = b"".join(line + b"\n" for line in lines).decode("ascii")
    try:
        certificates = ca_certificates_from_pem(pem)
    except TLSError as exc:
        raise _invalid(exc.safe_message()) from None
    now = time.time()
    if not any(starts <= now < ends for _, starts, ends in certificates):
        raise _invalid("no CA certificate in it is valid now")
    return pem


def _value[T](key: str, raw: bytearray, rule: Callable[[str], T]) -> T:
    ok, value = True, None
    try:
        value = rule(raw.decode("ascii"))
    except TokenRefused:  # root@pam: its own exit status
        raise
    except (ValueError, ProxmoxMCPError):
        ok = False
    if not ok:  # outside the handler: the error must not chain the input
        raise _invalid(f"'{key}' is not valid")
    return value  # type: ignore[return-value]


def _date(text: str) -> datetime.date:
    if not _DATE_RE.fullmatch(text):
        raise ValueError
    return datetime.date.fromisoformat(text)


def _items(rule: Callable[[str], str]) -> Callable[[str], list[str]]:
    return lambda text: [rule(item) for item in text.split(",")]


def parse_bundle(raw: bytearray, *, allow_nonstandard: bool = False) -> Bundle:
    """Parse *raw*, all or nothing. The caller wipes *raw* and the secret.

    A tier above ``read`` needs at least one allowlist, and ``allowed_vmids``
    covers at most `WIDE_VMIDS` IDs: there is no one to confirm more, as
    ``init`` would have it confirmed (SR-48).
    """
    body = _body(raw)
    lines = body.split(b"\n")[:-1]
    fields: dict[str, bytearray] = {}
    try:
        rest = _fields(lines, fields)
        if not {"token_id", "tier", "secret"} <= fields.keys():
            raise _invalid("token_id, tier and secret are required")
        token_id = _value("token_id", fields["token_id"], TokenId)
        tier = _value("tier", fields["tier"], Tier)
        expires = _value("expires", fields["expires"], _date) if "expires" in fields else None
        lists = {
            key: _value(key, fields[key], _items(rule))
            for key, rule in _LISTS.items()
            if key in fields
        }
        if tier > Tier.READ and not lists:
            raise _invalid(f"tier {tier.value} needs at least one allowlist")
        if vmid_width(lists.get("allowed_vmids")) > WIDE_VMIDS:
            raise _invalid(f"allowed_vmids covers more than {WIDE_VMIDS} IDs")
        ca = _certificates(rest)
        secret = secret_from_input(fields["secret"], allow_nonstandard=allow_nonstandard)
        return Bundle(secret, token_id, tier, expires, lists, ca)
    finally:  # copies of the secret
        for copy in (body, *lines, *fields.values()):
            copy[:] = bytes(len(copy))
