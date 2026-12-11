"""Snapshot read tool (T-055; SR-07, SR-24, SR-25).

* ``pve_list_snapshots``: the snapshots of one guest (QEMU or LXC). The
  ``current`` pseudo-entry that Proxmox appends (the live state, not a
  snapshot) is returned with ``is_current`` set so it is never mistaken for a
  real snapshot; two such entries are invalid upstream data. Snapshot
  descriptions are free text and appear only under ``untrusted_text`` when
  ``include_untrusted_text`` is enabled.

Snapshot names are re-validated raw before they are returned, because a later
tool call may reuse them (SR-06). Node and VMID are targets, so policy checks
the allowlists before any request.
"""

from __future__ import annotations

from typing import Annotated, Final

from pydantic import Field

from proxmox_mcp.config import Tier
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.errors import UpstreamDataError
from proxmox_mcp.output import (
    LIST_ITEMS_HARD_MAX,
    UNTRUSTED_KEY,
    FreeTextStr,
    NameStr,
    PveBool,
    ToolOutput,
    UntrustedRecord,
    UntrustedText,
)
from proxmox_mcp.policy import REGISTRY, ToolEnv
from proxmox_mcp.tools._support import api_client, build_page, upstream_records
from proxmox_mcp.validation import VMID, GuestType, NodeName, SnapshotName, revalidate_upstream

__all__ = ["SnapshotList", "SnapshotRecord"]

Count = Annotated[int, Field(ge=0)]

_CURRENT: Final = "current"


class SnapshotText(UntrustedText):
    description: FreeTextStr | None = None


class SnapshotRecord(UntrustedRecord):
    name: NameStr
    is_current: bool = False
    parent: NameStr | None = None
    snaptime: Count | None = None
    vmstate: PveBool | None = None
    running: PveBool | None = None
    untrusted_text: SnapshotText | None = None


class SnapshotList(ToolOutput):
    snapshots: Annotated[list[SnapshotRecord], Field(max_length=LIST_ITEMS_HARD_MAX)]
    total: int
    truncated: bool


@REGISTRY.tool(
    "pve_list_snapshots",
    tier=Tier.READ,
    description=(
        "List the snapshots of one guest. The entry named current is the live state, not a "
        "snapshot, and is marked is_current. Descriptions are returned only when free-text "
        "output is enabled."
    ),
    read_only=True,
    destructive=False,
    idempotent=True,
    open_world=False,
    targets={"node": "node", "vmid": "vmid"},
)
async def list_snapshots(
    env: ToolEnv, node: NodeName, guest_type: GuestType, vmid: VMID
) -> SnapshotList:
    data = await api_client(env).request(
        EndpointId.SNAPSHOT_LIST,
        correlation_id=env.correlation_id,
        node=node,
        type=guest_type,
        vmid=vmid,
    )
    rows: list[dict[str, object]] = []
    seen_current = False
    for record in upstream_records(data):
        name = record.get("name")
        is_current = name == _CURRENT
        if is_current:
            if seen_current:  # Proxmox reserves the name: two cannot occur (T65-2)
                raise UpstreamDataError()
            seen_current = True
        else:
            revalidate_upstream(SnapshotName, name)  # raw (SR-06); 'current' is reserved
        parent = record.get("parent")
        if parent is not None:
            revalidate_upstream(SnapshotName, parent)
        row = {
            k: v for k, v in record.items() if k not in ("description", UNTRUSTED_KEY, "is_current")
        }
        row["is_current"] = is_current
        if record.get("description") is not None:
            row[UNTRUSTED_KEY] = {"description": record["description"]}
        rows.append(row)
    page = build_page(rows, SnapshotRecord, env.settings)
    return SnapshotList(snapshots=page.items, total=page.total, truncated=page.truncated)
