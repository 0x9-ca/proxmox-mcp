"""Container power tools (T-082; SR-09, SR-15, SR-18).

``pve_{action}_container`` for start, shutdown, stop and reboot. See `_power` for what
they share.
"""

from __future__ import annotations

from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.tools._power import declare_power_tool

declare_power_tool(
    "pve_start_container",
    EndpointId.LXC_START,
    description=(
        "Ask Proxmox to start one LXC container. Returns the task ID. With wait true, also "
        "waits up to timeout_s seconds for the task to stop and returns its status."
    ),
    destructive=False,
    idempotent=True,
)

declare_power_tool(
    "pve_shutdown_container",
    EndpointId.LXC_SHUTDOWN,
    description=(
        "Ask Proxmox for a graceful shutdown of one LXC container, allowing it 180 seconds. A"
        " hard stop is not requested if that fails. Returns the task ID. With wait true, also"
        " waits up to timeout_s seconds for the task to stop and returns its status."
    ),
    destructive=False,
    idempotent=True,
)

declare_power_tool(
    "pve_stop_container",
    EndpointId.LXC_STOP,
    description=(
        "Ask Proxmox to hard stop one LXC container: immediate power off without a guest "
        "shutdown. Unsaved data in the guest can be lost. Returns the task ID. With wait "
        "true, also waits up to timeout_s seconds for the task to stop and returns its "
        "status."
    ),
    destructive=True,
    idempotent=True,
)

declare_power_tool(
    "pve_reboot_container",
    EndpointId.LXC_REBOOT,
    description=(
        "Ask Proxmox to reboot one LXC container, allowing its shutdown 180 seconds. Returns "
        "the task ID. With wait true, also waits up to timeout_s seconds for the task to stop"
        " and returns its status."
    ),
    destructive=False,
    idempotent=False,
)
