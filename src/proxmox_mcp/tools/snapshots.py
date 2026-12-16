"""Snapshot tools: list (T-055), create (T-083), rollback and delete (T-101).

SR-07, SR-09, SR-16, SR-24, SR-25.

* ``pve_list_snapshots``: the snapshots of one guest (QEMU or LXC). The
  ``current`` pseudo-entry that Proxmox appends (the live state, not a
  snapshot) is returned with ``is_current`` set so it is never mistaken for a
  real snapshot; two such entries are invalid upstream data. Snapshot
  descriptions are free text and appear only under ``untrusted_text`` when
  ``include_untrusted_text`` is enabled.

* ``pve_create_snapshot`` (tier ``lifecycle``): starts one snapshot task. RAM state
  (``vmstate``) is neither a parameter nor sent.

* ``pve_rollback_snapshot`` and ``pve_delete_snapshot`` (tier ``destructive``): one
  task each, after policy's confirmation. Rollback refuses a protected guest (read
  after the confirmation, `_destroy.require_unprotected`): it discards the current
  disks, and the restored configuration may not carry ``protection``, so a delete
  could follow. Proxmox is sent ``start=0``; delete never sends ``force``.

Snapshot names are re-validated raw before they are returned, because a later
tool call may reuse them (SR-06). Node and VMID are targets, so policy checks
the allowlists before any request.
"""

from __future__ import annotations

from typing import Annotated, Final

from pydantic import Field, StrictBool

from proxmox_mcp.config import Tier
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.errors import UpstreamDataError
from proxmox_mcp.output import (
    LIST_ITEMS_HARD_MAX,
    SNAPSHOT_ID_MAX,
    UNTRUSTED_KEY,
    FreeTextStr,
    PveBool,
    SnapshotIdStr,
    ToolOutput,
    UntrustedRecord,
    UntrustedText,
)
from proxmox_mcp.policy import REGISTRY, ToolEnv
from proxmox_mcp.target_guard import ConfirmEcho
from proxmox_mcp.task_tracker import DEFAULT_TIMEOUT_S, TaskRef, TaskStarted, WaitSeconds
from proxmox_mcp.tools._destroy import require_unprotected
from proxmox_mcp.tools._support import (
    api_client,
    build_page,
    over_cap,
    tracker_for,
    upstream_records,
)
from proxmox_mcp.validation import (
    VMID,
    DescriptionText,
    GuestType,
    NodeName,
    SnapshotName,
    revalidate_upstream,
)

__all__ = ["SnapshotList", "SnapshotRecord"]

Count = Annotated[int, Field(ge=0)]

_CURRENT: Final = "current"
_CONFIG_ENDPOINTS: Final = {
    GuestType.QEMU: EndpointId.QEMU_CONFIG,
    GuestType.LXC: EndpointId.LXC_CONFIG,
}


class SnapshotText(UntrustedText):
    description: FreeTextStr | None = None


class SnapshotRecord(UntrustedRecord):
    name: SnapshotIdStr
    is_current: bool = False
    parent: SnapshotIdStr | None = None
    snaptime: Count | None = None
    vmstate: PveBool | None = None
    running: PveBool | None = None
    untrusted_text: SnapshotText | None = None


class SnapshotList(ToolOutput):
    snapshots: Annotated[list[SnapshotRecord], Field(max_length=LIST_ITEMS_HARD_MAX)]
    total: int
    truncated: bool
    dropped: int = 0
    """Rows that passed the allowlists and were left out whole for an over-cap identifier."""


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
    left_out = 0
    seen_current = False
    for record in upstream_records(data):
        name = record.get("name")
        # A name over its cap cannot be a snapshot name: the row is left out, not the call.
        if over_cap(name, SNAPSHOT_ID_MAX) or over_cap(record.get("parent"), SNAPSHOT_ID_MAX):
            left_out += 1
            continue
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
    page = build_page(rows, SnapshotRecord, env.settings, left_out_before=left_out)
    return SnapshotList(
        snapshots=page.items, total=page.total, truncated=page.truncated, dropped=page.dropped
    )


@REGISTRY.tool(
    "pve_create_snapshot",
    tier=Tier.LIFECYCLE,
    description=(
        "Start a task that creates a snapshot of one guest, without RAM state. Returns the "
        "task ID. With wait, also returns the task status, waiting at most timeout_s seconds."
    ),
    read_only=False,
    destructive=False,
    idempotent=False,
    open_world=False,
    targets={"node": "node", "vmid": "vmid"},
)
async def create_snapshot(
    env: ToolEnv,
    node: NodeName,
    guest_type: GuestType,
    vmid: VMID,
    snapname: SnapshotName,
    description: DescriptionText | None = None,
    wait: StrictBool = False,
    timeout_s: WaitSeconds = DEFAULT_TIMEOUT_S,
) -> TaskStarted:
    params: dict[str, str] = {"snapname": snapname}
    if description is not None:
        params["description"] = description
    upid = await api_client(env).start_task(
        EndpointId.SNAPSHOT_CREATE,
        params=params,
        correlation_id=env.correlation_id,
        node=node,
        type=guest_type,
        vmid=vmid,
    )
    ref = TaskRef.from_upstream(upid, node=node, vmid=vmid)
    return await tracker_for(env).follow(ref, wait=wait, timeout_s=timeout_s)


@REGISTRY.tool(
    "pve_rollback_snapshot",
    tier=Tier.DESTRUCTIVE,
    description=(
        "Roll one guest back to a snapshot. Disk data and configuration changes made since "
        "the snapshot are lost, and a running guest may be stopped. No start is requested "
        "afterwards, though a snapshot with RAM state may resume the guest. A guest with "
        "protection set is refused. The call needs confirmation as the server is configured. "
        "confirm repeats the target as: rollback GUEST_TYPE VMID on NODE to SNAPNAME, where "
        "GUEST_TYPE is qemu or lxc. Returns the task ID. With wait true, also waits up to "
        "timeout_s seconds for the task to stop and returns its status."
    ),
    read_only=False,
    destructive=True,
    idempotent=False,
    open_world=False,
    targets={"node": "node", "vmid": "vmid"},
)
async def rollback_snapshot(
    env: ToolEnv,
    node: NodeName,
    guest_type: GuestType,
    vmid: VMID,
    snapname: SnapshotName,
    confirm: ConfirmEcho,
    wait: StrictBool = False,
    timeout_s: WaitSeconds = DEFAULT_TIMEOUT_S,
) -> TaskStarted:
    del confirm  # compared by policy (target_guard)
    await require_unprotected(env, _CONFIG_ENDPOINTS[guest_type], node=node, vmid=vmid)
    upid = await api_client(env).start_task(
        EndpointId.SNAPSHOT_ROLLBACK,
        correlation_id=env.correlation_id,
        node=node,
        type=guest_type,
        vmid=vmid,
        snapname=snapname,
    )
    ref = TaskRef.from_upstream(upid, node=node, vmid=vmid)
    return await tracker_for(env).follow(ref, wait=wait, timeout_s=timeout_s)


@REGISTRY.tool(
    "pve_delete_snapshot",
    tier=Tier.DESTRUCTIVE,
    description=(
        "Permanently delete one snapshot of a guest. The guest itself is not deleted. The "
        "call needs confirmation as the server is configured. confirm repeats the target as: "
        "delete snapshot SNAPNAME of GUEST_TYPE VMID on NODE, where GUEST_TYPE is qemu or "
        "lxc. Returns the task ID. With wait true, also waits up to timeout_s seconds for the "
        "task to stop and returns its status."
    ),
    read_only=False,
    destructive=True,
    idempotent=False,
    open_world=False,
    targets={"node": "node", "vmid": "vmid"},
)
async def delete_snapshot(
    env: ToolEnv,
    node: NodeName,
    guest_type: GuestType,
    vmid: VMID,
    snapname: SnapshotName,
    confirm: ConfirmEcho,
    wait: StrictBool = False,
    timeout_s: WaitSeconds = DEFAULT_TIMEOUT_S,
) -> TaskStarted:
    del confirm  # compared by policy (target_guard)
    upid = await api_client(env).start_task(
        EndpointId.SNAPSHOT_DELETE,
        correlation_id=env.correlation_id,
        node=node,
        type=guest_type,
        vmid=vmid,
        snapname=snapname,
    )
    ref = TaskRef.from_upstream(upid, node=node, vmid=vmid)
    return await tracker_for(env).follow(ref, wait=wait, timeout_s=timeout_s)
