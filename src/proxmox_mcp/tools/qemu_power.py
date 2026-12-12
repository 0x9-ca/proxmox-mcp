"""QEMU power tools (T-081; SR-09, SR-15, SR-18).

``pve_{action}_vm`` for start, shutdown, stop and reboot. See `_power` for what
they share.
"""

from __future__ import annotations

from pydantic import StrictBool

from proxmox_mcp.config import Tier
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.policy import REGISTRY, ToolEnv
from proxmox_mcp.task_tracker import DEFAULT_TIMEOUT_S, TaskStarted, WaitSeconds
from proxmox_mcp.tools._power import declare_power_tool
from proxmox_mcp.tools._support import not_implemented
from proxmox_mcp.validation import VMID, NodeName

declare_power_tool(
    "pve_start_vm",
    EndpointId.QEMU_START,
    description=(
        "Ask Proxmox to start one QEMU virtual machine. Returns the task ID. With wait true, "
        "also waits up to timeout_s seconds for the task to stop and returns its status."
    ),
    destructive=False,
    idempotent=True,
)

declare_power_tool(
    "pve_shutdown_vm",
    EndpointId.QEMU_SHUTDOWN,
    description=(
        "Ask Proxmox for a graceful shutdown of one QEMU virtual machine, allowing it 180 "
        "seconds. A hard stop is not requested if that fails. Returns the task ID. With wait "
        "true, also waits up to timeout_s seconds for the task to stop and returns its "
        "status."
    ),
    destructive=False,
    idempotent=True,
)

declare_power_tool(
    "pve_stop_vm",
    EndpointId.QEMU_STOP,
    description=(
        "Ask Proxmox to hard stop one QEMU virtual machine: immediate power off without a "
        "guest shutdown. Unsaved data in the guest can be lost. Returns the task ID. With "
        "wait true, also waits up to timeout_s seconds for the task to stop and returns its "
        "status."
    ),
    destructive=True,
    idempotent=True,
)

declare_power_tool(
    "pve_reboot_vm",
    EndpointId.QEMU_REBOOT,
    description=(
        "Ask Proxmox to reboot one QEMU virtual machine, allowing its shutdown 180 seconds. "
        "Returns the task ID. With wait true, also waits up to timeout_s seconds for the task"
        " to stop and returns its status."
    ),
    destructive=False,
    idempotent=False,
)

# ---------------------------------------------------------------- M6 stubs (T-153)
# `pve_suspend_vm` and `pve_resume_vm` are declared here with their final signature,
# tier, hints and description (T-152 section 5.4) and do nothing: they raise before
# any request. T-155 replaces each body with `declare_power_tool` (and deletes the
# stub); it must not change a declaration (the surface goldens are signed once).


@REGISTRY.tool(
    "pve_suspend_vm",
    tier=Tier.LIFECYCLE,
    description=(
        "Ask Proxmox to pause one QEMU virtual machine in memory. The guest stops running but "
        "stays in host RAM: its memory is not written to storage and it is not hibernated. "
        "Network connections of the guest can time out. Returns the task ID. With wait true, "
        "also waits up to timeout_s seconds for the task to stop and returns its status. "
        "Containers are not supported."
    ),
    read_only=False,
    destructive=False,
    idempotent=True,
    open_world=False,
    targets={"node": "node", "vmid": "vmid"},
)
async def suspend_vm(
    env: ToolEnv,
    node: NodeName,
    vmid: VMID,
    wait: StrictBool = False,
    timeout_s: WaitSeconds = DEFAULT_TIMEOUT_S,
) -> TaskStarted:
    raise not_implemented("pve_suspend_vm")


@REGISTRY.tool(
    "pve_resume_vm",
    tier=Tier.LIFECYCLE,
    description=(
        "Ask Proxmox to resume one paused QEMU virtual machine. Proxmox refuses a guest that "
        "holds a lock, such as a backup or a migration. Returns the task ID. With wait true, "
        "also waits up to timeout_s seconds for the task to stop and returns its status. "
        "Containers are not supported."
    ),
    read_only=False,
    destructive=False,
    idempotent=True,
    open_world=False,
    targets={"node": "node", "vmid": "vmid"},
)
async def resume_vm(
    env: ToolEnv,
    node: NodeName,
    vmid: VMID,
    wait: StrictBool = False,
    timeout_s: WaitSeconds = DEFAULT_TIMEOUT_S,
) -> TaskStarted:
    raise not_implemented("pve_resume_vm")
