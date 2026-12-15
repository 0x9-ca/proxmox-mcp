"""``pve_create_backup`` (T-258; SR-09, SR-12, SR-17, SR-18, SR-35, SR-37, SR-41).

Tier ``lifecycle``, registered only with ``backup_tools``. It starts one vzdump task for one
guest into one listed storage and returns the task ID. The server's controls, in the order
the handler applies them (the allowlists and the mutation guard ran before, in policy):

1. the guest's row in ``/cluster/resources``: it exists, it is on the node given, it is in
   the pools, and its ``lock`` is empty. The request path has no guest ID, so this target
   check, not the path, is what binds the guest (ruling 3.1, item 5). The check runs a second
   time on a new read as the last step before the request (T-258.1), because the storage,
   count and task reads in between take time;
2. the storage: one row on the node, ``active``, its ``content`` offers ``backup`` (the shared
   `storage_offers`), it has readable size fields and 5 percent or more of it is free
   (`storage_content`, ruling 3.1 and 4.5). Anything unreadable refuses;
3. the cap ``backup_max_per_guest``: the guest's backups on that storage, counted through
   the same rows ``pve_list_backups`` returns. A failed read refuses (fail closed);
4. one backup at a time on the node: Proxmox accepts a second backup and queues it behind a
   node-wide lock, so the server refuses to queue one. A running ``vzdump`` task of any guest
   or user, or a list or all-guests job (empty task ID), refuses with `BackupBusy`
   (ruling 3.2). A token without ``Sys.Audit`` on the node sees its own tasks only, so first
   one fresh read of the node status (`node_audit_visible`) decides whether the list can be
   trusted: a 403 refuses with `BackupCheckBlind` before anything that changes is sent. If
   that probe fails in any other way, or the running-task list cannot be read, the call goes
   ahead and the result carries the warning ``busy_check_unavailable``: **the one deliberate
   fail-open decision of this tool**; only a successful probe lets the code answer "none".
   Proxmox queues and does not corrupt anything, and the rate limit bounds a pile-up. The
   guard is best effort across several server instances and scheduled jobs; the Proxmox
   lock stays the real control.

The request body is the five keys of the registry entry and nothing else: ``vmid`` (one
integer), ``storage`` and the pins ``mode=snapshot``, ``remove=0``, ``compress=zstd``.
``remove=0`` matters most: without it Proxmox prunes older backups by the storage's own
retention, a deletion this token could not otherwise make. ``all``, a VMID list and a pool
selector cannot leave the server, because the registry has no such key and the VMID rule
takes one plain integer.

The result has the task ID, the validated guest and storage, and fixed warnings; never a
volume name or Proxmox text. Nothing is cleaned up on failure (the server has no delete). The
task cannot be stopped through this server (`tasks.STOPPABLE_TASK_TYPES`).
"""

from __future__ import annotations

import contextlib
from collections.abc import Mapping
from typing import Annotated, Final

from pydantic import Field, StrictBool

from proxmox_mcp.config import Tier
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.errors import (
    BackupBusy,
    BackupCheckBlind,
    BackupLimitReached,
    InternalError,
    ProxmoxMCPError,
    StorageNotUsable,
)
from proxmox_mcp.output import NameStr, ToolWarning
from proxmox_mcp.policy import REGISTRY, ToolEnv
from proxmox_mcp.storage_content import (
    BACKUP,
    storage_active,
    storage_offers,
    storage_space,
    within_reserve,
)
from proxmox_mcp.task_tracker import (
    DEFAULT_TIMEOUT_S,
    TaskHandle,
    TaskRef,
    TaskStarted,
    WaitSeconds,
)
from proxmox_mcp.tools._support import (
    api_client,
    node_audit_visible,
    tracker_for,
    upstream_records,
)
from proxmox_mcp.tools.storage import _backup_rows, _precheck_backups
from proxmox_mcp.validation import VMID, NodeName, StorageId, parse_upid

__all__ = ["BackupHandle", "BackupStarted"]

_VZDUMP: Final = "vzdump"
_RUNNING_LIST_LIMIT: Final = 500
"""The most rows one task-list read returns. Running tasks come first."""


class BackupHandle(TaskHandle):
    """The task a backup call started, with the validated guest and storage it is for."""

    vmid: Annotated[int, Field(ge=100, le=999_999_999)]
    storage: NameStr


class BackupStarted(TaskStarted):
    """Result of ``pve_create_backup``: the task, its status if it was waited for, warnings."""

    task: BackupHandle
    warnings: Annotated[list[ToolWarning], Field(max_length=8)] = Field(default_factory=list)


# ---------------------------------------------------------------- the checks


def _storage_row(rows: list[Mapping[str, object]], storage: str) -> Mapping[str, object]:
    """The one row of *storage* on the node; no row, or more than one, is not usable."""
    found = [r for r in rows if r.get("storage") == storage]
    if len(found) != 1:
        raise StorageNotUsable()
    return found[0]


def _require_usable(row: Mapping[str, object]) -> None:
    """Ruling 3.1 / 4.5: backup content, active, readable sizes, 5 percent or more free."""
    if not storage_offers(row, BACKUP) or not storage_active(row):
        raise StorageNotUsable()
    space = storage_space(row)
    if space is None or within_reserve(*space):
        raise StorageNotUsable()


def _is_running_backup(row: Mapping[str, object]) -> bool:
    """True for a running ``vzdump`` row, False for any other row.

    Running means no ``endtime`` and a status that is absent or ``RUNNING`` (as Proxmox writes
    an active task). The task type is read from the UPID, and the row's own ``type`` counts
    too, so a row that says ``vzdump`` is never skipped because its UPID does not parse.
    """
    if row.get("endtime") is not None or row.get("status") not in (None, "RUNNING"):
        return False
    says_vzdump = row.get("type") == _VZDUMP
    with contextlib.suppress(ValueError):  # not a UPID: only the row's own type can say it
        says_vzdump = says_vzdump or parse_upid(row.get("upid")).task_type == _VZDUMP
    return says_vzdump


async def _running_backup(env: ToolEnv, node: NodeName) -> bool | None:
    """True if a backup runs on *node*; ``None`` if the running-task list cannot be read.

    Every user's tasks and every guest's, empty task IDs included: the read is not filtered
    by the allowlists on purpose (a list job or another guest's backup holds the same lock).
    A read error, a body that is no list, or a row that is no object leave the answer
    unknown unless some row shows a running backup.
    """
    try:
        data = await api_client(env).request(
            EndpointId.TASK_LIST,
            params={"source": "all", "limit": _RUNNING_LIST_LIMIT, "start": 0},
            correlation_id=env.correlation_id,
            node=node,
        )
    except ProxmoxMCPError:
        return None  # fail open, deliberately and with the warning (ruling 3.2 step 4)
    if not isinstance(data, list):
        return None
    unreadable = False
    for row in data:
        if not isinstance(row, Mapping):
            unreadable = True
        elif _is_running_backup(row):
            return True
    return None if unreadable else False


async def _count_backups(env: ToolEnv, node: NodeName, vmid: VMID, storage: StorageId) -> int:
    """The guest's backups on *storage*, from the rows ``pve_list_backups`` would return.

    Any failure propagates, so an unreadable list refuses the call (fail closed).
    """
    data = await api_client(env).request(
        EndpointId.STORAGE_CONTENT,
        params={"content": BACKUP, "vmid": int(vmid)},
        correlation_id=env.correlation_id,
        node=node,
        storage=storage,
    )
    records = upstream_records(data)
    guests = None
    if env.settings.allowed_vmids is not None or env.settings.allowed_pools is not None:
        if env.guests is None:
            raise InternalError()
        guests = await env.guests.snapshot()
    return len(_backup_rows(records, env.settings, guests, str(storage), int(vmid)))


# ---------------------------------------------------------------- the tool


@REGISTRY.tool(
    "pve_create_backup",
    tier=Tier.LIFECYCLE,
    description=(
        "Start a backup of one guest, QEMU or LXC, to one listed storage on a node, in snapshot "
        "mode with zstd compression. Nothing is pruned or deleted. If the storage already holds "
        "the maximum number of backups for this guest, the task fails. The call is refused when "
        "the guest already has backup_max_per_guest backups on that storage, and while any "
        "backup runs on the node: one backup at a time. Once started, the task cannot be "
        "stopped through this server; wait only limits how long this call waits. The guest is "
        "not shut down; a backup may briefly freeze the guest file systems and, on Proxmox 9, "
        "may trigger a guest clock sync. A running container on storage without snapshot "
        "support falls back to suspend mode, a brief freeze of the container. Returns the "
        "task ID. With wait, also returns the task status, waiting at most timeout_s seconds."
    ),
    read_only=False,
    destructive=False,
    idempotent=False,
    open_world=False,
    targets={"node": "node", "vmid": "vmid"},
    precheck=_precheck_backups,
    requires_switch="backup_tools",
)
async def create_backup(
    env: ToolEnv,
    node: NodeName,
    vmid: VMID,
    storage: StorageId,
    wait: StrictBool = False,
    timeout_s: WaitSeconds = DEFAULT_TIMEOUT_S,
) -> BackupStarted:
    api = api_client(env)
    # 1. The guest: its row, its node, its pool, its lock. A missing row, the wrong node and
    #    a pool outside the list are one answer (`TargetNotAllowed`).
    if env.guests is None:
        raise InternalError()
    snapshot = await env.guests.snapshot()
    snapshot.require(int(vmid), env.settings, node=str(node))
    if snapshot.is_locked(int(vmid)):
        raise BackupBusy()
    # 2. The storage on this node.
    rows = upstream_records(
        await api.request(EndpointId.STORAGE_LIST, correlation_id=env.correlation_id, node=node)
    )
    _require_usable(_storage_row(rows, str(storage)))
    # 3. The cap on backups of this guest.
    if await _count_backups(env, node, vmid, storage) >= env.settings.backup_max_per_guest:
        raise BackupLimitReached()
    # 4. One at a time on the node.
    warnings: list[ToolWarning] = []
    #    The probe comes first: a token without Sys.Audit on the node sees its own tasks only,
    #    so an empty-looking list proves nothing and the call is refused (nothing was sent).
    visible = await node_audit_visible(env, node)
    if visible is False:
        raise BackupCheckBlind()
    running = await _running_backup(env, node)
    if running:
        raise BackupBusy()
    if running is None or visible is None:
        warnings.append(ToolWarning.BUSY_CHECK_UNAVAILABLE)
    # 5. The guest again, on a new read, as the last step before the request (T-258.1). The
    #    snapshot of step 1 is as old as the storage, count and task reads since: a guest that
    #    left the pool, changed node, vanished or was locked meanwhile is refused here and
    #    nothing is sent. Policy renews the snapshot before the handler only with
    #    `allowed_pools`; without it nothing does, so this renewal is the tool's own.
    env.guests.renew()
    snapshot = await env.guests.snapshot()
    snapshot.require(int(vmid), env.settings, node=str(node))
    if snapshot.is_locked(int(vmid)):
        raise BackupBusy()
    upid = await api.start_task(
        EndpointId.BACKUP_CREATE,
        params={"vmid": int(vmid), "storage": str(storage)},
        correlation_id=env.correlation_id,
        node=node,
    )
    ref = TaskRef.from_upstream(upid, node=node, vmid=vmid)
    started = await tracker_for(env).follow(ref, wait=wait, timeout_s=timeout_s)
    return BackupStarted(
        task=BackupHandle(
            upid=ref.upid.raw, node=str(ref.node), vmid=int(vmid), storage=str(storage)
        ),
        task_status=started.task_status,
        timed_out=started.timed_out,
        status_unavailable=started.status_unavailable,
        warnings=warnings,
    )
