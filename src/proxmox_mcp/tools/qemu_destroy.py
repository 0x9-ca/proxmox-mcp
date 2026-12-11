"""``pve_delete_vm`` (T-102; SR-09, SR-15, SR-16, SR-18). See `_destroy`."""

from __future__ import annotations

from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.tools._destroy import declare_delete_tool

declare_delete_tool(
    "pve_delete_vm",
    status_endpoint=EndpointId.QEMU_STATUS,
    config_endpoint=EndpointId.QEMU_CONFIG,
    delete_endpoint=EndpointId.QEMU_DELETE,
    description=(
        "Permanently delete one stopped QEMU virtual machine and the disks listed in its "
        "configuration. A VM that is not stopped, or has protection set, is refused. "
        "Unreferenced disks are kept, and backup job, replication and HA entries naming the "
        "VM are not removed. The call needs confirmation as the server is configured. "
        "confirm repeats the target as: delete vm VMID on NODE. Returns the task ID. With "
        "wait true, also waits up to timeout_s seconds for the task to stop and returns its "
        "status."
    ),
)
