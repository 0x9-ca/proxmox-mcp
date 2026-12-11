"""``pve_delete_container`` (T-103; SR-09, SR-15, SR-16, SR-18). See `_destroy`."""

from __future__ import annotations

from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.tools._destroy import declare_delete_tool

declare_delete_tool(
    "pve_delete_container",
    status_endpoint=EndpointId.LXC_STATUS,
    config_endpoint=EndpointId.LXC_CONFIG,
    delete_endpoint=EndpointId.LXC_DELETE,
    description=(
        "Permanently delete one stopped LXC container and the volumes listed in its "
        "configuration. A container that is not stopped, or has protection set, is refused. "
        "Unreferenced volumes are kept, and backup job, replication and HA entries naming the "
        "container are not removed. The call needs confirmation as the server is configured. "
        "confirm repeats the target as: delete container VMID on NODE. Returns the task ID. "
        "With wait true, also waits up to timeout_s seconds for the task to stop and returns "
        "its status."
    ),
)
