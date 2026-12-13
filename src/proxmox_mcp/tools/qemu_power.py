"""QEMU power tools (T-081; SR-09, SR-15, SR-18).

``pve_{action}_vm`` for start, shutdown, stop, reboot, suspend and resume. See `_power`
for what they share.
"""

from __future__ import annotations

from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.tools._power import declare_power_tool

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

# T-155 (T-152 section 2): pause in host RAM and resume. `todisk` is pinned to 0 by the
# endpoint registry (nothing is written to storage); resume sends no parameter at all.
# `statestorage`, `skiplock` and `nocheck` are never sent. VM only: there is no container
# variant, and the LXC suspend and resume paths stay on the denylist.
declare_power_tool(
    "pve_suspend_vm",
    EndpointId.QEMU_SUSPEND,
    description=(
        "Ask Proxmox to pause one QEMU virtual machine in memory. The guest stops running but "
        "stays in host RAM: its memory is not written to storage and it is not hibernated. "
        "Network connections of the guest can time out. Returns the task ID. With wait true, "
        "also waits up to timeout_s seconds for the task to stop and returns its status. "
        "Containers are not supported."
    ),
    destructive=False,
    idempotent=True,
)

declare_power_tool(
    "pve_resume_vm",
    EndpointId.QEMU_RESUME,
    description=(
        "Ask Proxmox to resume one paused QEMU virtual machine. Proxmox refuses a guest that "
        "holds a lock, such as a backup or a migration. Returns the task ID. With wait true, "
        "also waits up to timeout_s seconds for the task to stop and returns its status. "
        "Containers are not supported."
    ),
    destructive=False,
    idempotent=True,
)
