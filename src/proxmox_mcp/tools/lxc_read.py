"""LXC container read tools (T-052; SR-06, SR-12, SR-13, SR-24, SR-25).

* ``pve_list_containers``: containers of one node, or of the whole cluster when
  ``node`` is omitted (``/cluster/resources?type=vm`` filtered to ``lxc``).
* ``pve_get_container_status``: current runtime status of one container.
* ``pve_get_container_config``: an explicit allowlist of configuration fields.

Same rules as ``qemu_read``. Config keys outside the allowlist are dropped, which
covers every raw ``lxc.*`` key, ``hookscript``, ``env``, ``entrypoint``,
``nameserver``, ``searchdomain``, ``devN`` and unknown keys. Network devices are
reduced to name/bridge/address/VLAN/firewall options and the ``hwaddr`` MAC is
dropped. ``description`` is free text and appears only under ``untrusted_text``
when ``include_untrusted_text`` is enabled (SR-24).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Annotated, Final, Literal

from pydantic import Field

from proxmox_mcp.config import Tier
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.output import (
    LIST_ITEMS_HARD_MAX,
    DigestStr,
    FreeTextStr,
    Label32Str,
    Label64Str,
    Label128Str,
    NameStr,
    NodeIdStr,
    PveBool,
    PveRatio,
    ShortStr,
    TagList,
    ToolOutput,
    UntrustedRecord,
    UntrustedText,
)
from proxmox_mcp.policy import REGISTRY, ToolEnv
from proxmox_mcp.tools._config_fields import disk_spec, nic_fields
from proxmox_mcp.tools._support import (
    api_client,
    build_page,
    pool_snapshot,
    upstream_mapping,
    upstream_records,
)
from proxmox_mcp.tools.qemu_read import (
    DiskRecord,
    MetricsOutput,
    PendingDelete,
    metrics_output,
    pending_parts,
    slot_values,
    summary_row,
    upstream_mapping_text,
)
from proxmox_mcp.validation import VMID, NodeName

__all__ = [
    "ContainerConfig",
    "ContainerConfigOutput",
    "ContainerList",
    "ContainerStatus",
    "ContainerStatusOutput",
    "ContainerSummary",
]

Count = Annotated[int, Field(ge=0)]
Ratio = PveRatio

# ---------------------------------------------------------------- list


class ContainerSummary(UntrustedRecord):
    vmid: int
    node: NodeIdStr | None = None
    name: Label64Str | None = None
    status: Label32Str | None = None
    tags: TagList = Field(default_factory=list)
    template: PveBool | None = None
    lock: Label32Str | None = None
    cpu: Ratio | None = None
    cpus: Count | None = None
    mem: Count | None = None
    maxmem: Count | None = None
    disk: Count | None = None
    maxdisk: Count | None = None
    uptime: Count | None = None


class ContainerList(ToolOutput):
    containers: Annotated[list[ContainerSummary], Field(max_length=LIST_ITEMS_HARD_MAX)]
    total: int
    truncated: bool
    dropped: int = 0
    """Rows that passed the allowlists and were left out whole for an over-cap identifier."""


@REGISTRY.tool(
    "pve_list_containers",
    tier=Tier.READ,
    description=(
        "List LXC containers with status, tags and resource usage, on one node or across "
        "the cluster. Only nodes and VMIDs permitted by the server's allowlists are returned."
    ),
    read_only=True,
    destructive=False,
    idempotent=True,
    open_world=False,
    targets={"node": "node"},  # optional (D-14): checked by policy when given
)
async def list_containers(env: ToolEnv, node: NodeName | None = None) -> ContainerList:
    api = api_client(env)
    if node is not None:
        data = await api.request(EndpointId.LXC_LIST, correlation_id=env.correlation_id, node=node)
        rows = [summary_row(r, str(node)) for r in upstream_records(data)]
    else:
        data = await api.request(
            EndpointId.CLUSTER_RESOURCES,
            params={"type": "vm"},
            correlation_id=env.correlation_id,
        )
        rows = [summary_row(r) for r in upstream_records(data) if r.get("type") == "lxc"]
    page = build_page(
        rows,
        ContainerSummary,
        env.settings,
        node_key="node",
        vmid_key="vmid",
        guests=await pool_snapshot(env),
    )
    return ContainerList(
        containers=page.items, total=page.total, truncated=page.truncated, dropped=page.dropped
    )


# ---------------------------------------------------------------- status


class ContainerStatus(UntrustedRecord):
    vmid: int
    node: NodeIdStr
    name: Label64Str | None = None
    status: Label32Str | None = None
    tags: TagList = Field(default_factory=list)
    template: PveBool | None = None
    lock: Label32Str | None = None
    cpu: Ratio | None = None
    cpus: Count | None = None
    mem: Count | None = None
    maxmem: Count | None = None
    swap: Count | None = None
    maxswap: Count | None = None
    disk: Count | None = None
    maxdisk: Count | None = None
    diskread: Count | None = None
    diskwrite: Count | None = None
    netin: Count | None = None
    netout: Count | None = None
    uptime: Count | None = None


class ContainerStatusOutput(ToolOutput):
    status: ContainerStatus


_STATUS_KEYS: Final = (
    "name", "status", "tags", "template", "lock", "cpu", "cpus", "mem", "maxmem", "swap",
    "maxswap", "disk", "maxdisk", "diskread", "diskwrite", "netin", "netout", "uptime",
)  # fmt: skip


@REGISTRY.tool(
    "pve_get_container_status",
    tier=Tier.READ,
    description=(
        "Get the current runtime status of one LXC container: power state, CPU, memory, "
        "swap, disk and network counters, and uptime."
    ),
    read_only=True,
    destructive=False,
    idempotent=True,
    open_world=False,
    targets={"node": "node", "vmid": "vmid"},
)
async def get_container_status(env: ToolEnv, node: NodeName, vmid: VMID) -> ContainerStatusOutput:
    data = await api_client(env).request(
        EndpointId.LXC_STATUS, correlation_id=env.correlation_id, node=node, vmid=vmid
    )
    conf = upstream_mapping(data)
    row: dict[str, object] = {k: conf[k] for k in _STATUS_KEYS if k in conf}
    # node and vmid are the validated arguments, not upstream values.
    row.update(node=str(node), vmid=int(vmid))
    return ContainerStatusOutput(
        status=ContainerStatus.from_upstream(
            row, include_untrusted_text=env.settings.include_untrusted_text
        )
    )


# ---------------------------------------------------------------- config


class NicRecord(UntrustedRecord):
    """A container network device; the MAC address (``hwaddr``) is never returned."""

    slot: NameStr
    name: Label64Str | None = None
    bridge: Label64Str | None = None
    ip: ShortStr | None = None
    gw: ShortStr | None = None
    ip6: ShortStr | None = None
    gw6: ShortStr | None = None
    tag: ShortStr | None = None
    type: ShortStr | None = None
    firewall: PveBool | None = None
    link_down: PveBool | None = None
    rate: ShortStr | None = None
    mtu: ShortStr | None = None


class ContainerText(UntrustedText):
    description: FreeTextStr | None = None


class ContainerConfig(UntrustedRecord):
    vmid: int
    node: NodeIdStr
    hostname: Label64Str | None = None
    tags: TagList = Field(default_factory=list)
    digest: DigestStr | None = None
    lock: Label32Str | None = None
    onboot: PveBool | None = None
    protection: PveBool | None = None
    template: PveBool | None = None
    unprivileged: PveBool | None = None
    ostype: Label32Str | None = None
    arch: Label32Str | None = None
    features: Label128Str | None = None
    startup: Label128Str | None = None
    cores: Count | None = None
    cpulimit: Label32Str | None = None
    cpuunits: Count | None = None
    memory: Count | None = None
    swap: Count | None = None
    disks: Annotated[list[DiskRecord], Field(max_length=LIST_ITEMS_HARD_MAX)] = Field(
        default_factory=list
    )
    networks: Annotated[list[NicRecord], Field(max_length=LIST_ITEMS_HARD_MAX)] = Field(
        default_factory=list
    )
    untrusted_text: ContainerText | None = None


class ContainerConfigOutput(ToolOutput):
    config: ContainerConfig


_CONFIG_PLAIN: Final = (
    "hostname", "tags", "digest", "lock", "onboot", "protection", "template", "unprivileged",
    "cores", "cpuunits", "memory", "swap",
)  # fmt: skip
_CONFIG_TEXT: Final = ("ostype", "arch", "features", "startup", "cpulimit")
_DISK_RE: Final = re.compile(r"rootfs|mp[0-9]{1,3}", re.ASCII)
_NET_RE: Final = re.compile(r"net[0-9]{1,2}", re.ASCII)


def nic_record(slot: str, value: str) -> dict[str, object]:
    """One ``netN`` string reduced to the fields that match their pattern; no ``hwaddr``."""
    return {"slot": slot, **nic_fields(value, kind="lxc")}


def config_input(conf: Mapping[str, object], node: NodeName, vmid: VMID) -> dict[str, object]:
    """Build the model input for a container config from the explicit allowlist (SR-25)."""
    row: dict[str, object] = {k: conf[k] for k in _CONFIG_PLAIN if k in conf}
    row.update(upstream_mapping_text(conf, _CONFIG_TEXT))
    row["disks"] = [
        {"slot": s, "spec": disk_spec(v, kind="lxc")} for s, v in slot_values(conf, _DISK_RE)
    ]
    row["networks"] = [nic_record(s, v) for s, v in slot_values(conf, _NET_RE)]
    if "description" in conf:
        row["untrusted_text"] = {"description": conf["description"]}
    row.update(node=str(node), vmid=int(vmid))
    return row


@REGISTRY.tool(
    "pve_get_container_config",
    tier=Tier.READ,
    description=(
        "Get the configuration of one LXC container: CPU, memory, swap, root filesystem and "
        "mount points, and network devices. Raw lxc.* keys, hook scripts, environment values "
        "and MAC addresses are never returned. The description is returned only when "
        "free-text output is enabled."
    ),
    read_only=True,
    destructive=False,
    idempotent=True,
    open_world=False,
    targets={"node": "node", "vmid": "vmid"},
)
async def get_container_config(env: ToolEnv, node: NodeName, vmid: VMID) -> ContainerConfigOutput:
    data = await api_client(env).request(
        EndpointId.LXC_CONFIG, correlation_id=env.correlation_id, node=node, vmid=vmid
    )
    row = config_input(upstream_mapping(data), node, vmid)
    return ContainerConfigOutput(
        config=ContainerConfig.from_upstream(
            row, include_untrusted_text=env.settings.include_untrusted_text
        )
    )


# ---------------------------------------------------------------- metrics, T-157


@REGISTRY.tool(
    "pve_get_container_metrics",
    tier=Tier.READ,
    description=(
        "Get recent CPU, memory, disk and network figures of one LXC container from the "
        "Proxmox round-robin data for a time frame: at most 500 points, oldest first. When the "
        "time frame holds more, an evenly spaced sample across all of it is returned, so short "
        "peaks can be missed. Numbers only."
    ),
    read_only=True,
    destructive=False,
    idempotent=True,
    open_world=False,
    targets={"node": "node", "vmid": "vmid"},
)
async def get_container_metrics(
    env: ToolEnv,
    node: NodeName,
    vmid: VMID,
    timeframe: Literal["hour", "day", "week", "month", "year"] = "hour",
    cf: Literal["AVERAGE", "MAX"] = "AVERAGE",
) -> MetricsOutput:
    data = await api_client(env).request(
        EndpointId.LXC_RRDDATA,
        params={"timeframe": timeframe, "cf": cf},
        correlation_id=env.correlation_id,
        node=node,
        vmid=vmid,
    )
    return metrics_output(
        data, node=node, vmid=vmid, timeframe=timeframe, cf=cf, settings=env.settings
    )


# ---------------------------------------------------------------- pending, T-158


class ContainerPendingOutput(ToolOutput):
    current: ContainerConfig
    pending: ContainerConfig
    pending_delete: PendingDelete
    other_pending_changes: Count


@REGISTRY.tool(
    "pve_get_container_pending",
    tier=Tier.READ,
    description=(
        "Get the settings of one LXC container and the changes waiting for a restart: "
        "current holds every shown setting with its current value, pending only those with a "
        "waiting value, and pending_delete the names queued for removal. "
        "Only fields the configuration tool shows are "
        "returned; credentials, SSH keys, hook scripts and raw arguments (raw lxc.* keys and "
        "environment values) are never returned. The description is returned only when "
        "free-text output is enabled."
    ),
    read_only=True,
    destructive=False,
    idempotent=True,
    open_world=False,
    targets={"node": "node", "vmid": "vmid"},
)
async def get_container_pending(env: ToolEnv, node: NodeName, vmid: VMID) -> ContainerPendingOutput:
    data = await api_client(env).request(
        EndpointId.LXC_PENDING, correlation_id=env.correlation_id, node=node, vmid=vmid
    )
    parts = pending_parts(data, config_input, node, vmid)
    include = env.settings.include_untrusted_text
    return ContainerPendingOutput(
        current=ContainerConfig.from_upstream(parts.current, include_untrusted_text=include),
        pending=ContainerConfig.from_upstream(parts.pending, include_untrusted_text=include),
        pending_delete=PendingDelete.from_upstream({"settings": parts.delete}),
        other_pending_changes=parts.other,
    )
