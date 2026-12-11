"""``pve_update_vm_config`` (T-104; SR-09, SR-16, SR-18, SR-31).

One synchronous ``PUT`` of the keys that were given, plus ``digest``. The key set
is closed: ``delete``, ``revert``, ``protection`` and every other Proxmox option
are not parameters and are never sent (D-06). Confirmation, the echo, the refusal
of a call that changes nothing and the audited key names come from policy.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field

from proxmox_mcp.config import Tier
from proxmox_mcp.endpoints import EndpointId, ParamValue
from proxmox_mcp.output import ToolOutput
from proxmox_mcp.policy import REGISTRY, ToolEnv
from proxmox_mcp.target_guard import ConfirmEcho
from proxmox_mcp.tools._config import (
    Balloon,
    Cores,
    Digest,
    Memory,
    OnBoot,
    Sockets,
    Tags,
    UpdatedGuest,
    VmName,
)
from proxmox_mcp.tools._support import api_client
from proxmox_mcp.validation import VMID, DescriptionText, NodeName

__all__ = ["VmConfigUpdated"]

VmConfigKey = Literal[
    "name", "description", "tags", "onboot", "cores", "sockets", "memory", "balloon"
]


class VmConfigUpdated(ToolOutput):
    guest: UpdatedGuest
    changed: Annotated[list[VmConfigKey], Field(max_length=8)]
    """Names of the keys that were sent; no values."""


@REGISTRY.tool(
    "pve_update_vm_config",
    tier=Tier.DESTRUCTIVE,
    description=(
        "Change settings of one QEMU virtual machine. Only the parameters given are changed: "
        "name, description, tags, onboot, cores, sockets, memory and balloon (MiB; balloon 0 "
        "disables ballooning). At least one of them is needed. An empty string clears "
        "description or tags; tags are separated by ; and replace the existing tags. With "
        "digest, as returned by pve_get_vm_config, Proxmox refuses the change if the "
        "configuration was modified since. A change may take effect only at the next start "
        "of the machine. confirm repeats the target as: update vm VMID on NODE"
    ),
    read_only=False,
    destructive=True,
    idempotent=False,
    open_world=False,
    targets={"node": "node", "vmid": "vmid"},
)
async def update_vm_config(
    env: ToolEnv,
    node: NodeName,
    vmid: VMID,
    confirm: ConfirmEcho,
    # Not `| None`: see `tools._config`.
    name: VmName = None,  # type: ignore[assignment]
    description: DescriptionText = None,  # type: ignore[assignment]
    tags: Tags = None,  # type: ignore[assignment]
    onboot: OnBoot = None,  # type: ignore[assignment]
    cores: Cores = None,  # type: ignore[assignment]
    sockets: Sockets = None,  # type: ignore[assignment]
    memory: Memory = None,  # type: ignore[assignment]
    balloon: Balloon = None,  # type: ignore[assignment]
    digest: Digest = None,  # type: ignore[assignment]
) -> VmConfigUpdated:
    body: dict[str, ParamValue] = {}
    if name is not None:
        body["name"] = name
    if description is not None:
        body["description"] = description
    if tags is not None:
        body["tags"] = tags
    if onboot is not None:
        body["onboot"] = onboot
    if cores is not None:
        body["cores"] = cores
    if sockets is not None:
        body["sockets"] = sockets
    if memory is not None:
        body["memory"] = memory
    if balloon is not None:
        body["balloon"] = balloon
    changed = list(body)
    if digest is not None:
        body["digest"] = digest
    await api_client(env).request(
        EndpointId.QEMU_CONFIG_UPDATE,
        params=body,
        correlation_id=env.correlation_id,
        node=node,
        vmid=vmid,
    )
    return VmConfigUpdated.model_validate(
        {"guest": {"node": node, "vmid": vmid}, "changed": changed}
    )
