"""What a storage offers and how full it is: one reader for every consumer (T-258; BK-17).

A storage row is one entry of ``GET /nodes/{node}/storage``. Its ``content`` is a comma
list of kinds (``images``, ``rootdir``, ``backup``, ...). Everything that needs to know
whether a storage offers a kind asks `storage_offers`; nothing else parses ``content``:

* ``pve_create_backup`` (kind ``backup``, before any request that writes);
* the start-up summary and ``doctor`` (`storage_warnings`: a listed storage that offers
  ``backup`` together with ``images`` or ``rootdir``, and a listed storage whose content
  cannot be read);
* the clone tools of T-257 reuse the same helper (kinds ``images`` and ``rootdir``).

Fail closed (security rulings 3.6 and 4.5): a row with no ``content``, an empty one or
one that does not parse offers nothing. A row without readable size fields has no
`storage_space`. ``active`` must be exactly ``1`` or ``true``.

This module is not a tool module and makes no request except in `storage_warnings`, which
only reads (``GET /nodes`` and ``GET /nodes/{node}/storage``) and never raises a
`ProxmoxMCPError`: a failed read leaves the storages unclassified, which is reported.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.errors import ProxmoxMCPError
from proxmox_mcp.validation import NodeName

if TYPE_CHECKING:
    from proxmox_mcp.client import ProxmoxClient
    from proxmox_mcp.config import Settings

__all__ = [
    "CLONE_MIXED_CONTENT_WARNING",
    "MIXED_CONTENT_WARNING",
    "UNCLASSIFIED_WARNING",
    "StorageClassification",
    "classify_storages",
    "content_kinds",
    "storage_active",
    "storage_offers",
    "storage_space",
    "storage_warnings",
    "within_reserve",
]

BACKUP: Final = "backup"
GUEST_DISK_KINDS: Final = ("images", "rootdir")
"""The content kinds that hold guest disks."""

_TOKEN_RE: Final = re.compile(r"[a-z]{2,16}", re.ASCII)
_CONTENT_MAX: Final = 128
_TOKENS_MAX: Final = 16
_NODES_MAX: Final = 32
"""Most nodes `storage_warnings` reads; a larger cluster leaves the rest unclassified."""

RESERVE_PERCENT: Final = 5
"""A backup is refused when the free space is below this share of the total (ruling 3.1)."""

MIXED_CONTENT_WARNING: Final = (
    "{n} listed storage(s) hold both backup and guest-disk content. The backup privilege "
    "(Datastore.AllocateSpace) also lets a direct API call allocate guest disks there. Use "
    "storages that hold only one kind where you can."
)
CLONE_MIXED_CONTENT_WARNING: Final = (
    "{n} listed storage(s) hold both backup and guest-disk content. The privilege "
    "Datastore.AllocateSpace lets the token write guest disks and backups there, whichever of "
    "backup_tools and clone_tools is on. Use storages that hold only one kind where you can."
)
"""The mixed-content warning when ``clone_tools`` is on, alone or with ``backup_tools``
(T-257, security review F-6)."""
UNCLASSIFIED_WARNING: Final = (
    "{n} listed storage(s) could not be classified; clone and backup to them are refused."
)


def content_kinds(row: Mapping[str, object]) -> frozenset[str] | None:
    """The content kinds of a storage row, or ``None`` if the field is missing or unparsable.

    Unparsable: not a string, empty, over 128 characters, more than 16 entries, or an entry
    that is not 2 to 16 lowercase ASCII letters (so an empty entry, a space or a stray
    separator makes the whole list unparsable). Unknown but well-formed kinds are kept.
    """
    raw = row.get("content")
    if not isinstance(raw, str) or len(raw) > _CONTENT_MAX:
        return None
    tokens = raw.split(",")
    if len(tokens) > _TOKENS_MAX or not all(_TOKEN_RE.fullmatch(t) for t in tokens):
        return None
    return frozenset(tokens)


def storage_offers(row: Mapping[str, object], kind: str) -> bool:
    """True only if *row*'s content list parses and holds *kind* as an exact entry."""
    kinds = content_kinds(row)
    return kinds is not None and kind in kinds


def storage_active(row: Mapping[str, object]) -> bool:
    """True only if ``active`` is exactly ``1`` or ``true`` (anything else is not active)."""
    value = row.get("active")
    return (type(value) is int and value == 1) or value is True


def storage_space(row: Mapping[str, object]) -> tuple[int, int] | None:
    """``(total, avail)`` in bytes, or ``None`` unless both are plain integers with
    ``total > 0`` and ``0 <= avail <= total``."""
    total, avail = row.get("total"), row.get("avail")
    if type(total) is not int or type(avail) is not int:
        return None
    if total <= 0 or not 0 <= avail <= total:
        return None
    return total, avail


def within_reserve(total: int, avail: int) -> bool:
    """True if *avail* is **below** 5 percent of *total* (exactly 5 percent is not)."""
    return avail * 100 < total * RESERVE_PERCENT


# ---------------------------------------------------------------- classification of the list


@dataclass(frozen=True, slots=True)
class StorageClassification:
    """How many listed storages hold both kinds, and how many cannot be classified.

    Counts only: a storage name is never part of the result.
    """

    mixed: int
    unclassified: int


def classify_storages(
    listed: Collection[str], rows: Iterable[Mapping[str, object]]
) -> StorageClassification:
    """Classify each storage of *listed* from the rows read on every node.

    A storage is *mixed* if some row of it offers ``backup`` and ``images`` or ``rootdir``
    (decided by `storage_offers`). Else it is *unclassified* if no row of it was read or
    one row's content does not parse. Rows of unlisted storages are ignored.
    """
    by_name: dict[str, list[Mapping[str, object]]] = {name: [] for name in listed}
    for row in rows:
        name = row.get("storage")
        if isinstance(name, str) and name in by_name:
            by_name[name].append(row)
    mixed = unclassified = 0
    for found in by_name.values():
        if any(
            storage_offers(r, BACKUP) and any(storage_offers(r, k) for k in GUEST_DISK_KINDS)
            for r in found
        ):
            mixed += 1
        elif not found or any(content_kinds(r) is None for r in found):
            unclassified += 1
    return StorageClassification(mixed=mixed, unclassified=unclassified)


async def _read_rows(client: ProxmoxClient, settings: Settings) -> list[Mapping[str, object]]:
    """The storage rows of every readable node; a node that fails contributes nothing."""
    try:
        nodes = await client.request(EndpointId.NODES)
    except ProxmoxMCPError:
        return []
    names: list[NodeName] = []
    if isinstance(nodes, list):
        for entry in nodes:
            try:
                name = NodeName(entry.get("node")) if isinstance(entry, Mapping) else None
            except ValueError:
                continue
            if name is not None and settings.node_allowed(name):
                names.append(name)
    rows: list[Mapping[str, object]] = []
    for name in names[:_NODES_MAX]:
        try:
            data = await client.request(EndpointId.STORAGE_LIST, node=name)
        except ProxmoxMCPError:
            continue
        if isinstance(data, list):
            rows.extend(r for r in data if isinstance(r, Mapping))
    return rows


async def storage_warnings(client: ProxmoxClient, settings: Settings) -> tuple[str, ...]:
    """The mixed-content and unclassified warnings for ``allowed_storages`` (counts only).

    Empty with both ``backup_tools`` and ``clone_tools`` off, or no list. With ``clone_tools``
    on the mixed-content text names both switches (`CLONE_MIXED_CONTENT_WARNING`). Never raises
    a `ProxmoxMCPError`.
    """
    listed = settings.allowed_storages
    if not (settings.backup_tools or settings.clone_tools) or not listed:
        return ()
    result = classify_storages({str(s) for s in listed}, await _read_rows(client, settings))
    out: list[str] = []
    if result.mixed:
        text = CLONE_MIXED_CONTENT_WARNING if settings.clone_tools else MIXED_CONTENT_WARNING
        out.append(text.format(n=result.mixed))
    if result.unclassified:
        out.append(UNCLASSIFIED_WARNING.format(n=result.unclassified))
    return tuple(out)
