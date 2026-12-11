"""The shared body of the eight guest power tools (T-081, T-082; SR-09, SR-18, SR-31).

Not a tool module. `qemu_power` and `lxc_power` call `declare_power_tool` once per
tool with a literal name, endpoint, description and hints; everything else is the
same for all eight:

* lifecycle tier, one required ``node`` and ``vmid``, both checked by policy against
  the allowlists before any request;
* one POST to the registry endpoint, never retried. The tool passes no parameters:
  ``forceStop`` and ``timeout`` are pinned by `endpoints`;
* the returned UPID is bound to the node and guest (`TaskRef.from_upstream`) before
  `TaskTracker.follow` records it for the audit log, returns it and, with ``wait``,
  polls it.
"""

from __future__ import annotations

from pydantic import StrictBool

from proxmox_mcp.config import Tier
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.policy import REGISTRY, ToolEnv
from proxmox_mcp.task_tracker import DEFAULT_TIMEOUT_S, TaskRef, TaskStarted, WaitSeconds
from proxmox_mcp.tools._support import api_client, tracker_for
from proxmox_mcp.validation import VMID, NodeName

__all__ = ["declare_power_tool"]


def declare_power_tool(
    name: str,
    endpoint_id: EndpointId,
    *,
    description: str,
    destructive: bool,
    idempotent: bool,
) -> None:
    """Declare on `REGISTRY` the power tool *name*, which POSTs to *endpoint_id*."""

    async def power(
        env: ToolEnv,
        node: NodeName,
        vmid: VMID,
        wait: StrictBool = False,
        timeout_s: WaitSeconds = DEFAULT_TIMEOUT_S,
    ) -> TaskStarted:
        upid = await api_client(env).start_task(
            endpoint_id, correlation_id=env.correlation_id, node=node, vmid=vmid
        )
        ref = TaskRef.from_upstream(upid, node=node, vmid=vmid)
        return await tracker_for(env).follow(ref, wait=wait, timeout_s=timeout_s)

    power.__name__ = power.__qualname__ = name.removeprefix("pve_")
    REGISTRY.tool(
        name,
        tier=Tier.LIFECYCLE,
        description=description,
        read_only=False,
        destructive=destructive,
        idempotent=idempotent,
        open_world=False,
        targets={"node": "node", "vmid": "vmid"},
    )(power)
