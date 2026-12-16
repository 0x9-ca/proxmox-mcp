"""Storage read tools (T-053; SR-07, SR-13, SR-24, SR-29).

* ``pve_list_storage``: the storages configured on one node with usage. The
  storage ``comment`` is free text and appears only under ``untrusted_text``
  when ``include_untrusted_text`` is enabled.
* ``pve_list_storage_content``: the volumes in one storage, optionally filtered
  by content type (the registry's enum) and guest. Volumes of guests outside the
  VMID allowlist are dropped before the cap. It never returns backup volumes.
* ``pve_list_backups`` (T-170b): the vzdump backups in one listed storage, parsed from
  a strict volume-ID pattern. Registered only with ``backup_tools``.

Storage IDs Proxmox returns are re-validated raw before they are returned
(SR-06). Both tools target the node, so the node allowlist is checked by policy
before any request is sent.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Annotated, Final, Literal

from pydantic import Field

from proxmox_mcp.config import Settings, Tier
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.errors import InternalError, TargetNotAllowed
from proxmox_mcp.output import (
    LIST_ITEMS_HARD_MAX,
    UNTRUSTED_KEY,
    BackupVolidStr,
    FreeTextStr,
    Label32Str,
    NameStr,
    PveBool,
    ShortStr,
    ToolOutput,
    UntrustedRecord,
    UntrustedText,
    VolidStr,
    cap_list,
)
from proxmox_mcp.policy import REGISTRY, ToolEnv
from proxmox_mcp.pools import GuestSnapshot
from proxmox_mcp.tools._support import api_client, build_page, pool_snapshot, upstream_records
from proxmox_mcp.validation import VMID, NodeName, StorageId, revalidate_upstream

__all__ = [
    "BackupList",
    "BackupRecord",
    "ContentType",
    "StorageContentList",
    "StorageContentRecord",
    "StorageList",
    "StorageRecord",
]

Count = Annotated[int, Field(ge=0)]
Ratio = Annotated[float, Field(ge=0)]

ContentType = Literal["images", "rootdir", "vztmpl", "iso", "backup", "snippets", "import"]
"""The registry's ``content`` enum (`endpoints._PARAM_RULES`); a test keeps them equal."""

_log = logging.getLogger(__name__)

_GUEST_CONTENT: Final = frozenset({"images", "rootdir", "backup"})
"""Content types that belong to a guest: without a VMID they are dropped under a VMID allowlist."""


# ---------------------------------------------------------------- pve_list_storage


class StorageText(UntrustedText):
    comment: FreeTextStr | None = None


class StorageRecord(UntrustedRecord):
    storage: NameStr
    type: ShortStr | None = None
    content: ShortStr | None = None
    active: PveBool | None = None
    enabled: PveBool | None = None
    shared: PveBool | None = None
    total: Count | None = None
    used: Count | None = None
    avail: Count | None = None
    used_fraction: Ratio | None = None
    untrusted_text: StorageText | None = None


class StorageList(ToolOutput):
    storages: Annotated[list[StorageRecord], Field(max_length=LIST_ITEMS_HARD_MAX)]
    total: int
    truncated: bool
    dropped: int = 0
    """Rows that passed the allowlists and were left out whole for an over-cap identifier."""


@REGISTRY.tool(
    "pve_list_storage",
    tier=Tier.READ,
    description=(
        "List the storages available on one node with type, content types, status and "
        "space usage. The storage comment is returned only when free-text output is enabled."
    ),
    read_only=True,
    destructive=False,
    idempotent=True,
    open_world=False,
    targets={"node": "node"},
)
async def list_storage(env: ToolEnv, node: NodeName) -> StorageList:
    data = await api_client(env).request(
        EndpointId.STORAGE_LIST, correlation_id=env.correlation_id, node=node
    )
    records = upstream_records(data)
    if env.settings.allowed_storages is not None:  # SR-35: a listed storage or nothing
        records = [r for r in records if env.settings.storage_allowed(r.get("storage"))]
    # Only rows in scope are checked, all of them, before the cap. A hidden row is never looked
    # at. The check raises and never drops a row: that is why `dropped` below is always 0 (R6).
    for record in records:
        revalidate_upstream(StorageId, record.get("storage"))  # raw, before any reuse (SR-06)
    rows = [_with_text(r, "comment") for r in records]
    page = build_page(rows, StorageRecord, env.settings)
    # `page.dropped` is constant 0 here, on purpose: build_page leaves a row out only for an
    # over-cap node or VMID key, none is passed here, and the raising check above means no
    # storage ID is ever left out. Kept as an output field (removing it is a major change, R6).
    return StorageList(
        storages=page.items, total=page.total, truncated=page.truncated, dropped=page.dropped
    )


# ---------------------------------------------------------------- pve_list_storage_content


class StorageContentRecord(UntrustedRecord):
    volid: VolidStr
    content: Label32Str | None = None
    format: Label32Str | None = None
    size: Count | None = None
    used: Count | None = None
    vmid: Count | None = None
    ctime: Count | None = None
    protected: PveBool | None = None


class StorageContentList(ToolOutput):
    volumes: Annotated[list[StorageContentRecord], Field(max_length=LIST_ITEMS_HARD_MAX)]
    total: int
    truncated: bool
    dropped: int = 0
    """Rows that passed the allowlists and were left out whole for an over-cap identifier."""


def _precheck_storage(settings: Settings, args: Mapping[str, object]) -> None:
    """``allowed_storages`` (SR-35): refuse an unlisted storage before any request."""
    if not settings.storage_allowed(args.get("storage")):
        raise TargetNotAllowed()


@REGISTRY.tool(
    "pve_list_storage_content",
    tier=Tier.READ,
    description=(
        "List the volumes in one storage on a node, optionally filtered by content type "
        "or guest ID. The list is capped. Backup volumes are not listed here; see "
        "pve_list_backups."
    ),
    read_only=True,
    destructive=False,
    idempotent=True,
    open_world=False,
    targets={"node": "node", "vmid": "vmid"},  # vmid optional (D-14)
    precheck=_precheck_storage,
)
async def list_storage_content(
    env: ToolEnv,
    node: NodeName,
    storage: StorageId,
    content: ContentType | None = None,
    vmid: VMID | None = None,
) -> StorageContentList:
    if content == _BACKUP:  # one door for backups: pve_list_backups; no request (T-170b)
        return StorageContentList(volumes=[], total=0, truncated=False)
    params: dict[str, str | int] = {}
    if content is not None:
        params["content"] = content
    if vmid is not None:
        params["vmid"] = int(vmid)
    data = await api_client(env).request(
        EndpointId.STORAGE_CONTENT,
        params=params,
        correlation_id=env.correlation_id,
        node=node,
        storage=storage,
    )
    guests = await pool_snapshot(env)
    records = [
        r
        for r in upstream_records(data)
        if not _is_backup_row(r) and _vmid_visible(r, env.settings, guests)
    ]
    capped = cap_list(records, env.settings.max_list_items)
    rows: list[dict[str, object]] = []
    for record in capped["items"]:
        if "vmid" in record:
            revalidate_upstream(VMID, record.get("vmid"))
        rows.append(dict(record))
    page = build_page(rows, StorageContentRecord, env.settings)
    return StorageContentList(
        volumes=page.items,
        total=capped["total"],
        truncated=capped["truncated"],
        dropped=page.dropped,
    )


def _is_backup_row(record: Mapping[str, object]) -> bool:
    """A backup volume by either signal: ``content`` or a ``backup/`` path after the storage."""
    if record.get("content") == _BACKUP:
        return True
    volid = record.get("volid")
    return isinstance(volid, str) and volid.partition(":")[2].startswith(f"{_BACKUP}/")


# ---------------------------------------------------------------- pve_list_backups

_BACKUP: Final = "backup"
_VOLID_MAX: Final = 200
_SIZE_MAX: Final = 2**60
_CTIME_MIN: Final = 1_000_000_000  # 2001-09-09
_CTIME_MAX: Final = 4_102_444_800  # 2100-01-01
BACKUP_FORMATS: Final = (
    "vma",
    "vma.gz",
    "vma.lzo",
    "vma.zst",
    "vma.bz2",
    "tar",
    "tar.gz",
    "tar.lzo",
    "tar.zst",
    "tar.bz2",
    "tgz",
)
"""The vzdump file-name extensions accepted. A backup with any other name is not listed."""
_VOLID_RE: Final = re.compile(
    r"(?P<storage>[A-Za-z][A-Za-z0-9._-]{0,98}[A-Za-z0-9]):backup/vzdump-"
    r"(?P<type>qemu|lxc)-(?P<vmid>[1-9][0-9]{2,8})-"
    r"(?P<y>[0-9]{4})_(?P<mo>[0-9]{2})_(?P<d>[0-9]{2})-"
    r"(?P<h>[0-9]{2})_(?P<mi>[0-9]{2})_(?P<s>[0-9]{2})\."
    r"(?P<ext>(?:vma|tar)(?:\.(?:gz|lzo|zst|bz2))?|tgz)",
    re.ASCII,
)
_BackupSize = Annotated[int, Field(ge=0, le=_SIZE_MAX)]
_BackupCtime = Annotated[int, Field(ge=_CTIME_MIN, le=_CTIME_MAX)]


class BackupText(UntrustedText):
    notes: FreeTextStr | None = None


class BackupRecord(UntrustedRecord):
    volid: BackupVolidStr
    storage: NameStr
    vmid: Annotated[int, Field(ge=100, le=999_999_999)]
    guest_type: Literal["qemu", "lxc"]
    time: Label32Str
    """The time in the file name: the node's local time, no zone."""
    format: Literal[
        "vma", "vma.gz", "vma.lzo", "vma.zst", "vma.bz2",
        "tar", "tar.gz", "tar.lzo", "tar.zst", "tar.bz2", "tgz",
    ]  # fmt: skip
    size: _BackupSize | None = None
    ctime: _BackupCtime | None = None
    protected: PveBool | None = None
    untrusted_text: BackupText | None = None


class BackupList(ToolOutput):
    backups: Annotated[list[BackupRecord], Field(max_length=LIST_ITEMS_HARD_MAX)]
    total: int
    truncated: bool
    dropped: int = 0
    """Rows that passed the allowlists and were left out whole for an over-cap identifier."""


def _precheck_backups(settings: Settings, args: Mapping[str, object]) -> None:
    """Refuse before any request: switch off, no storage list, or a storage not on it (SR-37).

    Not `_precheck_storage`: ``storage_allowed`` is true for every storage when no list is
    set, which must never be the answer here.
    """
    if (
        not settings.backup_tools
        or settings.allowed_storages is None
        or not settings.storage_allowed(args.get("storage"))
    ):
        raise TargetNotAllowed()


def _is_plain_int(value: object) -> bool:
    return type(value) is int


def _parse_volid(volid: object, storage: str) -> dict[str, object] | None:
    """The fields of a vzdump volume ID of *storage*, or ``None`` if it is anything else."""
    if not isinstance(volid, str) or len(volid) > _VOLID_MAX:
        return None
    m = _VOLID_RE.fullmatch(volid)
    if m is None or m["storage"] != storage:
        return None
    try:
        when = datetime(
            int(m["y"]), int(m["mo"]), int(m["d"]), int(m["h"]), int(m["mi"]), int(m["s"])
        )
    except ValueError:
        return None
    return {
        "volid": f"{storage}:backup/{volid.partition('/')[2]}",
        "storage": storage,
        "vmid": int(m["vmid"]),
        "guest_type": m["type"],
        "time": when.isoformat(),
        "format": m["ext"],
    }


def _backup_rows(
    records: Sequence[Mapping[str, object]],
    settings: Settings,
    guests: GuestSnapshot | None,
    storage: str,
    vmid: int | None,
) -> list[dict[str, object]]:
    """The one place a backup row is built: parsed fields only, rows that fail are dropped.

    Pure, no I/O. A row is dropped (not an error) unless its ``content`` is ``backup``, its
    volume ID matches the vzdump pattern of *storage*, any ``vmid`` field is the plain
    integer parsed from the ID, it is the guest asked for (if any), and its owner passes
    ``allowed_vmids`` and, via *guests*, ``allowed_pools`` / ``allowed_nodes``. With either
    list set a backup whose VMID has no guest now is hidden. *guests* is required then.
    """
    guest_lists = settings.allowed_vmids is not None or settings.allowed_pools is not None
    if guest_lists and guests is None:
        raise InternalError()
    rows: list[dict[str, object]] = []
    for record in records:
        if record.get("content") != _BACKUP:
            continue
        row = _parse_volid(record.get("volid"), storage)
        if row is None:
            continue
        try:
            parsed = int(str(row["vmid"]))
        except ValueError:  # cannot happen: the pattern allows digits only
            continue
        if vmid is not None and parsed != vmid:
            continue
        if "vmid" in record and not (_is_plain_int(record["vmid"]) and record["vmid"] == parsed):
            continue
        if not settings.vmid_allowed(parsed):
            continue
        if guest_lists and (guests is None or not guests.admits(parsed, settings)):
            continue
        size = record.get("size")
        if _is_plain_int(size) and 0 <= size <= _SIZE_MAX:  # type: ignore[operator]
            row["size"] = size
        ctime = record.get("ctime")
        if _is_plain_int(ctime) and _CTIME_MIN <= ctime <= _CTIME_MAX:  # type: ignore[operator]
            row["ctime"] = ctime
        protected = record.get("protected")
        if type(protected) in (int, bool) and protected in (0, 1):
            row["protected"] = bool(protected)
        notes = record.get("notes")
        if isinstance(notes, str):
            row[UNTRUSTED_KEY] = {"notes": notes}
        rows.append(row)
    return rows


@REGISTRY.tool(
    "pve_list_backups",
    tier=Tier.READ,
    description=(
        "List the vzdump backups in one listed storage on a node, optionally for one guest. "
        "Each entry has the guest ID and type, the file-name time (node local time, no zone), "
        "format and size. Only backups of guests inside the allowlists are listed; with a "
        "guest list set, a backup of a guest that no longer exists is hidden. A guest ID can "
        "be reused. Backups on a Proxmox Backup Server storage are not listed, and an empty "
        "list does not mean there are no backups. The list is capped. Backup notes are "
        "returned only when free-text output is enabled."
    ),
    read_only=True,
    destructive=False,
    idempotent=True,
    open_world=False,
    targets={"node": "node", "vmid": "vmid"},  # vmid optional (D-14)
    precheck=_precheck_backups,
    requires_switch="backup_tools",
)
async def list_backups(
    env: ToolEnv,
    node: NodeName,
    storage: StorageId,
    vmid: VMID | None = None,
) -> BackupList:
    params: dict[str, str | int] = {"content": _BACKUP}
    if vmid is not None:
        params["vmid"] = int(vmid)
    data = await api_client(env).request(
        EndpointId.STORAGE_CONTENT,
        params=params,
        correlation_id=env.correlation_id,
        node=node,
        storage=storage,
    )
    records = upstream_records(data)
    guests: GuestSnapshot | None = None
    if env.settings.allowed_vmids is not None or env.settings.allowed_pools is not None:
        if env.guests is None:
            raise InternalError()
        guests = await env.guests.snapshot()  # the call's one read; failure fails the call
    rows = _backup_rows(
        records, env.settings, guests, str(storage), None if vmid is None else int(vmid)
    )
    _log.debug("backup rows dropped: %d", len(records) - len(rows))
    page = build_page(rows, BackupRecord, env.settings)
    # `page.dropped` is constant 0 here too: no node or VMID key is passed to build_page, and
    # `_backup_rows` removes unusable rows before the page (uncounted). Kept as an output field
    # (removing it is a major change, R6).
    return BackupList(
        backups=page.items, total=page.total, truncated=page.truncated, dropped=page.dropped
    )


# ---------------------------------------------------------------- helpers


def _with_text(record: Mapping[str, object], key: str) -> dict[str, object]:
    """Copy *record*, moving the free-text value at *key* under ``untrusted_text``.

    Any ``untrusted_text`` key Proxmox sent is discarded: the model's own
    field is the only way free text reaches the output.
    """
    out = {k: v for k, v in record.items() if k not in (key, UNTRUSTED_KEY)}
    value = record.get(key)
    if value is not None:
        out[UNTRUSTED_KEY] = {key: value}
    return out


def _vmid_visible(
    record: Mapping[str, object], settings: Settings, guests: GuestSnapshot | None
) -> bool:
    """SR-13, SR-41: under a VMID or pool allowlist drop other guests' volumes (fail closed).

    A volume with a ``vmid`` is checked like a guest row. A volume of a guest-owned
    content type without one is dropped. ISO, template and snippet volumes pass. With
    ``allowed_pools`` set, *guests* (the call's snapshot) is required; the storage's node
    is not compared with the guest's, because backups of a guest may sit on another node's
    storage, but the guest's current node must pass ``allowed_nodes`` (T-160).
    """
    pools = settings.allowed_pools is not None
    if pools and guests is None:
        raise InternalError()
    if settings.allowed_vmids is None and not pools:
        return True
    if "vmid" not in record:
        kind = record.get("content")
        return isinstance(kind, str) and kind not in _GUEST_CONTENT
    try:
        vmid = int(VMID(record["vmid"]))
    except ValueError:
        return False
    if not settings.vmid_allowed(vmid):
        return False
    return guests is None or guests.admits(vmid, settings)
