"""State pre-checks and the shared body of the guest delete tools (T-101 to T-103).

SR-09, SR-18, SR-31; T-113 pre-review rules P-1 to P-4 and S-2. Not a tool module.

Policy has already done tier, allowlists, the ``confirm`` echo, rate limit, lock and
human confirmation when a handler runs, so what is read here is the state after the
answer. A declined call therefore reads nothing either.

The checks (`require_stopped`, `require_unprotected`) look at the raw upstream
values and pass only on the exact expected one: anything missing, of another type or
unreadable sends no change. They are **not atomic** with the change that follows:
another actor can start, protect, migrate or replace the guest in between (and VMID
reuse is possible while the human is asked). Proxmox itself is the authority for
running and protected guests; the per-guest lock covers this process only.
Callers await nothing between the last check and the mutating request.
"""

# PolicyDenied messages are server-authored literals (errors.py design).
# ruff: noqa: TRY003

from __future__ import annotations

from typing import Final

from pydantic import StrictBool

from proxmox_mcp.config import Tier
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.errors import PolicyDenied
from proxmox_mcp.policy import REGISTRY, ToolEnv
from proxmox_mcp.target_guard import ConfirmEcho
from proxmox_mcp.task_tracker import DEFAULT_TIMEOUT_S, TaskRef, TaskStarted, WaitSeconds
from proxmox_mcp.tools._support import api_client, tracker_for, upstream_mapping
from proxmox_mcp.validation import VMID, NodeName

__all__ = ["declare_delete_tool", "require_stopped", "require_unprotected"]

_NOT_STOPPED: Final = "The guest is not reported as stopped; nothing was changed."
_PROTECTED: Final = "The guest is protected or its protection flag is unclear; nothing was changed."


async def require_stopped(
    env: ToolEnv, status_endpoint: EndpointId, *, node: NodeName, vmid: VMID
) -> None:
    """`PolicyDenied` unless the current status is exactly the string ``stopped`` (P-1)."""
    data = await api_client(env).request(
        status_endpoint, correlation_id=env.correlation_id, node=node, vmid=vmid
    )
    if upstream_mapping(data).get("status") != "stopped":
        raise PolicyDenied(_NOT_STOPPED, correlation_id=env.correlation_id)


async def require_unprotected(
    env: ToolEnv, config_endpoint: EndpointId, *, node: NodeName, vmid: VMID
) -> None:
    """`PolicyDenied` unless ``protection`` is absent or the integer ``0`` (P-2, D-06)."""
    data = await api_client(env).request(
        config_endpoint, correlation_id=env.correlation_id, node=node, vmid=vmid
    )
    protection = upstream_mapping(data).get("protection", 0)
    if type(protection) is not int or protection != 0:  # False, "0", 0.0 and null refuse
        raise PolicyDenied(_PROTECTED, correlation_id=env.correlation_id)


def declare_delete_tool(
    name: str,
    *,
    status_endpoint: EndpointId,
    config_endpoint: EndpointId,
    delete_endpoint: EndpointId,
    description: str,
) -> None:
    """Declare on `REGISTRY` the tool *name*, which deletes one stopped, unprotected guest.

    One DELETE, never retried, with no parameters from the call: ``purge`` and
    ``destroy-unreferenced-disks`` are pinned to 0 by `endpoints`.
    """

    async def delete_guest(
        env: ToolEnv,
        node: NodeName,
        vmid: VMID,
        confirm: ConfirmEcho,
        wait: StrictBool = False,
        timeout_s: WaitSeconds = DEFAULT_TIMEOUT_S,
    ) -> TaskStarted:
        del confirm  # compared by policy (target_guard)
        await require_stopped(env, status_endpoint, node=node, vmid=vmid)
        await require_unprotected(env, config_endpoint, node=node, vmid=vmid)
        upid = await api_client(env).start_task(
            delete_endpoint, correlation_id=env.correlation_id, node=node, vmid=vmid
        )
        ref = TaskRef.from_upstream(upid, node=node, vmid=vmid)
        return await tracker_for(env).follow(ref, wait=wait, timeout_s=timeout_s)

    delete_guest.__name__ = delete_guest.__qualname__ = name.removeprefix("pve_")
    REGISTRY.tool(
        name,
        tier=Tier.DESTRUCTIVE,
        description=description,
        read_only=False,
        destructive=True,
        idempotent=False,
        open_world=False,
        targets={"node": "node", "vmid": "vmid"},
    )(delete_guest)
