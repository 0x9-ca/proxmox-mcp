"""QEMU power tools (T-081; SR-09, SR-15, SR-18).

``pve_{action}_vm`` for start, shutdown, stop and reboot. See `_power` for what
they share.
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
