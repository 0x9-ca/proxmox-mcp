"""``pve_update_container_config`` (T-105; SR-09, SR-16, SR-18, SR-31).

One synchronous ``PUT`` of the keys that were given, plus ``digest``. The key set
is closed: ``delete``, ``revert``, ``protection``, mount points, ``features`` and
every other Proxmox option are not parameters and are never sent (D-06).
``hostname``, ``nameserver`` and ``searchdomain`` are left out because they need
``VM.Config.Network`` (D-04). Confirmation, the echo, the refusal of a call that
changes nothing and the audited key names come from policy.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field

from proxmox_mcp.config import Tier
from proxmox_mcp.endpoints import EndpointId, ParamValue
from proxmox_mcp.output import ToolOutput
from proxmox_mcp.policy import REGISTRY, ToolEnv
from proxmox_mcp.target_guard import ConfirmEcho
from proxmox_mcp.tools._config import Cores, Digest, Memory, OnBoot, Swap, Tags, UpdatedGuest
from proxmox_mcp.tools._support import api_client
from proxmox_mcp.validation import VMID, DescriptionText, NodeName

__all__ = ["ContainerConfigUpdated"]

ContainerConfigKey = Literal["description", "tags", "onboot", "cores", "memory", "swap"]


class ContainerConfigUpdated(ToolOutput):
    guest: UpdatedGuest
    changed: Annotated[list[ContainerConfigKey], Field(max_length=6)]
    """Names of the keys that were sent; no values."""


@REGISTRY.tool(
    "pve_update_container_config",
    tier=Tier.DESTRUCTIVE,
    description=(
        "Change settings of one LXC container. Only the parameters given are changed: "
        "description, tags, onboot, cores, memory and swap (MiB). At least one of them is "
        "needed. An empty string clears description or tags; tags are separated by ; and "
        "replace the existing tags. With digest, as returned by pve_get_container_config, "
        "Proxmox refuses the change if the configuration was modified since. A change may "
        "take effect only at the next start of the container. confirm repeats the target as: "
        "update container VMID on NODE"
    ),
    read_only=False,
    destructive=True,
    idempotent=False,
    open_world=False,
    targets={"node": "node", "vmid": "vmid"},
)
async def update_container_config(
    env: ToolEnv,
    node: NodeName,
    vmid: VMID,
    confirm: ConfirmEcho,
    # Not `| None`: see `tools._config`.
    description: DescriptionText = None,  # type: ignore[assignment]
    tags: Tags = None,  # type: ignore[assignment]
    onboot: OnBoot = None,  # type: ignore[assignment]
    cores: Cores = None,  # type: ignore[assignment]
    memory: Memory = None,  # type: ignore[assignment]
    swap: Swap = None,  # type: ignore[assignment]
    digest: Digest = None,  # type: ignore[assignment]
) -> ContainerConfigUpdated:
    body: dict[str, ParamValue] = {}
    if description is not None:
        body["description"] = description
    if tags is not None:
        body["tags"] = tags
    if onboot is not None:
        body["onboot"] = onboot
    if cores is not None:
        body["cores"] = cores
    if memory is not None:
        body["memory"] = memory
    if swap is not None:
        body["swap"] = swap
    changed = list(body)
    if digest is not None:
        body["digest"] = digest
    await api_client(env).request(
        EndpointId.LXC_CONFIG_UPDATE,
        params=body,
        correlation_id=env.correlation_id,
        node=node,
        vmid=vmid,
    )
    return ContainerConfigUpdated.model_validate(
        {"guest": {"node": node, "vmid": vmid}, "changed": changed}
    )
