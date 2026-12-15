"""Storage read tools (T-053; SR-07, SR-13, SR-24, SR-29).

* ``pve_list_storage``: the storages configured on one node with usage. The
  storage ``comment`` is free text and appears only under ``untrusted_text``
  when ``include_untrusted_text`` is enabled.
* ``pve_list_storage_content``: the volumes in one storage, optionally filtered
  by content type (the registry's enum) and guest. Backup ``notes`` are free
  text, gated the same way. Volumes of guests outside the VMID allowlist are
  dropped before the cap.

Storage IDs Proxmox returns are re-validated raw before they are returned
(SR-06). Both tools target the node, so the node allowlist is checked by policy
before any request is sent.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Annotated, Final, Literal

from pydantic import Field

from proxmox_mcp.config import Settings, Tier
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.errors import InternalError, TargetNotAllowed
from proxmox_mcp.output import (
    LIST_ITEMS_HARD_MAX,
    UNTRUSTED_KEY,
    FreeTextStr,
    NameStr,
    PveBool,
    ShortStr,
    ToolOutput,
    UntrustedRecord,
    UntrustedText,
    cap_list,
)
from proxmox_mcp.policy import REGISTRY, ToolEnv
from proxmox_mcp.pools import GuestSnapshot
from proxmox_mcp.tools._support import api_client, build_page, pool_snapshot, upstream_records
from proxmox_mcp.validation import VMID, NodeName, StorageId, revalidate_upstream

__all__ = [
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
    for record in records:
        revalidate_upstream(StorageId, record.get("storage"))  # raw, before any reuse (SR-06)
    if env.settings.allowed_storages is not None:  # SR-35: a listed storage or nothing
        records = [r for r in records if env.settings.storage_allowed(r.get("storage"))]
    rows = [_with_text(r, "comment") for r in records]
    page = build_page(rows, StorageRecord, env.settings)
    return StorageList(storages=page.items, total=page.total, truncated=page.truncated)


# ---------------------------------------------------------------- pve_list_storage_content


class ContentText(UntrustedText):
    notes: FreeTextStr | None = None


class StorageContentRecord(UntrustedRecord):
    volid: ShortStr
    content: ShortStr | None = None
    format: ShortStr | None = None
    size: Count | None = None
    used: Count | None = None
    vmid: Count | None = None
    ctime: Count | None = None
    protected: PveBool | None = None
    untrusted_text: ContentText | None = None


class StorageContentList(ToolOutput):
    volumes: Annotated[list[StorageContentRecord], Field(max_length=LIST_ITEMS_HARD_MAX)]
    total: int
    truncated: bool


def _precheck_storage(settings: Settings, args: Mapping[str, object]) -> None:
    """``allowed_storages`` (SR-35): refuse an unlisted storage before any request."""
    if not settings.storage_allowed(args.get("storage")):
        raise TargetNotAllowed()


@REGISTRY.tool(
    "pve_list_storage_content",
    tier=Tier.READ,
    description=(
        "List the volumes in one storage on a node, optionally filtered by content type "
        "or guest ID. The list is capped. Backup notes are returned only when free-text "
        "output is enabled."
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
    records = [r for r in upstream_records(data) if _vmid_visible(r, env.settings, guests)]
    capped = cap_list(records, env.settings.max_list_items)
    rows: list[dict[str, object]] = []
    for record in capped["items"]:
        if "vmid" in record:
            revalidate_upstream(VMID, record.get("vmid"))
        rows.append(_with_text(record, "notes"))
    page = build_page(rows, StorageContentRecord, env.settings)
    return StorageContentList(
        volumes=page.items, total=capped["total"], truncated=capped["truncated"]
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
