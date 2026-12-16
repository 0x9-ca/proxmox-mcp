"""Cluster and node read tools (T-050; SR-13, SR-15, SR-25, SR-32).

* ``pve_list_nodes``: the nodes visible to the token, filtered by the node
  allowlist and capped.
* ``pve_get_node_status``: one node's resource status (target = the node).
* ``pve_get_cluster_status``: cluster identity, quorum and member nodes,
  filtered by the node allowlist.
* ``pve_list_cluster_resources``: guests, storages or nodes of ``/cluster/resources``, one
  kind per call, cut by node, VMID and pool (T-159).

None of these return free text, so there is no ``untrusted_text`` here. The
node identifiers Proxmox returns are re-validated raw before they are returned
(SR-06). This is the reference module for the tool pattern; see the
`proxmox_mcp.tools` docstring.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Annotated, Final, Literal

from pydantic import Field

from proxmox_mcp.config import Tier
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.errors import PermissionDenied
from proxmox_mcp.output import (
    LIST_ITEMS_HARD_MAX,
    Label32Str,
    Label64Str,
    NameStr,
    NodeIdStr,
    PoolIdStr,
    PveBool,
    PveRatio,
    ShortStr,
    TagList,
    ToolOutput,
    UntrustedRecord,
)
from proxmox_mcp.policy import REGISTRY, ToolEnv, filter_by_allowlist
from proxmox_mcp.tools._support import (
    RecordPage,
    api_client,
    build_page,
    pool_snapshot,
    upstream_mapping,
    upstream_records,
)
from proxmox_mcp.validation import NodeName, PoolId, StorageId, revalidate_upstream

__all__ = [
    "ClusterInfo",
    "ClusterNode",
    "ClusterResourceList",
    "ClusterStatus",
    "NodeList",
    "NodeResource",
    "NodeStatus",
    "NodeStatusRecord",
    "NodeSummary",
    "StorageResource",
    "VmResource",
]

Count = Annotated[int, Field(ge=0)]
"""A non-negative whole number (bytes, counts, seconds)."""
Ratio = PveRatio
"""A non-negative fraction such as CPU utilisation (0.0 to 1.0, or above for load)."""


# ---------------------------------------------------------------- pve_list_nodes


class NodeSummary(UntrustedRecord):
    """One entry of ``GET /nodes``. Offline nodes carry no usage figures."""

    node: NodeIdStr
    status: ShortStr | None = None
    cpu: Ratio | None = None
    maxcpu: Count | None = None
    mem: Count | None = None
    maxmem: Count | None = None
    disk: Count | None = None
    maxdisk: Count | None = None
    uptime: Count | None = None
    level: ShortStr | None = None


class NodeList(ToolOutput):
    nodes: Annotated[list[NodeSummary], Field(max_length=LIST_ITEMS_HARD_MAX)]
    total: int
    truncated: bool
    dropped: int = 0
    """Rows that passed the allowlists and were left out whole for an over-cap identifier."""


@REGISTRY.tool(
    "pve_list_nodes",
    tier=Tier.READ,
    description=(
        "List the cluster nodes visible to the API token with their status and resource "
        "usage. Only nodes permitted by the server's node allowlist are returned."
    ),
    read_only=True,
    destructive=False,
    idempotent=True,
    open_world=False,
)
async def list_nodes(env: ToolEnv) -> NodeList:
    data = await api_client(env).request(EndpointId.NODES, correlation_id=env.correlation_id)
    page = build_page(data, NodeSummary, env.settings, node_key="node")
    return NodeList(
        nodes=page.items, total=page.total, truncated=page.truncated, dropped=page.dropped
    )


# ---------------------------------------------------------------- pve_get_node_status


class MemoryUsage(UntrustedRecord):
    total: Count | None = None
    used: Count | None = None
    free: Count | None = None


class DiskUsage(UntrustedRecord):
    total: Count | None = None
    used: Count | None = None
    avail: Count | None = None


class CpuInfo(UntrustedRecord):
    cpus: Count | None = None
    sockets: Count | None = None
    cores: Count | None = None
    model: ShortStr | None = None
    mhz: ShortStr | None = None


class NodeStatusRecord(UntrustedRecord):
    """``GET /nodes/{node}/status``: only the fields below are returned."""

    node: NodeIdStr
    cpu: Ratio | None = None
    uptime: Count | None = None
    loadavg: Annotated[list[float], Field(max_length=3)] | None = None
    kversion: ShortStr | None = None
    pveversion: ShortStr | None = None
    cpuinfo: CpuInfo | None = None
    memory: MemoryUsage | None = None
    swap: MemoryUsage | None = None
    rootfs: DiskUsage | None = None


class NodeStatus(ToolOutput):
    status: NodeStatusRecord


@REGISTRY.tool(
    "pve_get_node_status",
    tier=Tier.READ,
    description=(
        "Get the resource status of one node: CPU, load, memory, swap, root filesystem, "
        "uptime and software versions."
    ),
    read_only=True,
    destructive=False,
    idempotent=True,
    open_world=False,
    targets={"node": "node"},
)
async def get_node_status(env: ToolEnv, node: NodeName) -> NodeStatus:
    data = await api_client(env).request(
        EndpointId.NODE_STATUS, correlation_id=env.correlation_id, node=node
    )
    # `node` is the validated, allowlist-checked argument, not an upstream value.
    record = NodeStatusRecord.from_upstream(
        {**upstream_mapping(data), "node": str(node)},
        include_untrusted_text=env.settings.include_untrusted_text,
    )
    return NodeStatus(status=record)


# ---------------------------------------------------------------- pve_get_cluster_status


class ClusterInfo(UntrustedRecord):
    """The ``type = cluster`` entry. Absent on a standalone node."""

    name: NameStr
    quorate: PveBool | None = None
    version: Count | None = None


class ClusterNode(UntrustedRecord):
    """A ``type = node`` entry of ``GET /cluster/status``."""

    name: NameStr
    nodeid: Count | None = None
    ip: ShortStr | None = None
    online: PveBool | None = None
    local: PveBool | None = None
    level: ShortStr | None = None


class ClusterStatus(ToolOutput):
    cluster: ClusterInfo | None = None
    nodes: Annotated[list[ClusterNode], Field(max_length=LIST_ITEMS_HARD_MAX)]
    total: int
    truncated: bool
    dropped: int = 0
    """Rows that passed the allowlists and were left out whole for an over-cap identifier."""


def _as_cluster_entries(data: object) -> list[dict[str, object]]:
    """``GET /nodes`` rows in the shape of ``type = node`` entries of ``/cluster/status``."""
    return [
        {
            "type": "node",
            "name": row.get("node"),
            "online": 1 if row.get("status") == "online" else 0,
            "level": row.get("level"),
        }
        for row in upstream_records(data)
    ]


@REGISTRY.tool(
    "pve_get_cluster_status",
    tier=Tier.READ,
    description=(
        "Get the cluster name, quorum state and member nodes with their online state. "
        "Only nodes permitted by the server's node allowlist are listed."
    ),
    read_only=True,
    destructive=False,
    idempotent=True,
    open_world=False,
)
async def get_cluster_status(env: ToolEnv) -> ClusterStatus:
    try:
        data = await api_client(env).request(
            EndpointId.CLUSTER_STATUS, correlation_id=env.correlation_id
        )
    except PermissionDenied:
        # Proxmox wants Sys.Audit on `/` for this endpoint, which the start-up check refuses
        # (SR-37). Degrade to the node list (ACL-filtered, GET /nodes): no cluster name or
        # quorum, `online` from the node status. A second refusal propagates.
        data = await api_client(env).request(EndpointId.NODES, correlation_id=env.correlation_id)
        data = _as_cluster_entries(data)
    entries = upstream_records(data)
    cluster = next((e for e in entries if e.get("type") == "cluster"), None)
    page = build_page(
        [e for e in entries if e.get("type") == "node"],
        ClusterNode,
        env.settings,
        node_key="name",
    )
    return ClusterStatus(
        cluster=(
            ClusterInfo.from_upstream(
                cluster, include_untrusted_text=env.settings.include_untrusted_text
            )
            if cluster is not None
            else None
        ),
        nodes=page.items,
        total=page.total,
        truncated=page.truncated,
        dropped=page.dropped,
    )


# ---------------------------------------------------------------- pve_list_cluster_resources
# T-159 (T-152 section 4, R-4 to R-7). The declaration is the one Security signed in T-153.


class VmResource(UntrustedRecord):
    """A ``qemu`` or ``lxc`` row of ``GET /cluster/resources?type=vm``: numbers and names."""

    kind: Literal["vm"] = "vm"
    guest_type: Literal["qemu", "lxc"]
    vmid: int
    node: NodeIdStr
    name: Label64Str | None = None
    status: Label32Str | None = None
    pool: PoolIdStr | None = None
    tags: TagList = Field(default_factory=list)
    template: PveBool | None = None
    cpu: Ratio | None = None
    maxcpu: Count | None = None
    mem: Count | None = None
    maxmem: Count | None = None
    disk: Count | None = None
    maxdisk: Count | None = None
    uptime: Count | None = None


class StorageResource(UntrustedRecord):
    """A ``storage`` row. Shown for the nodes the allowlist permits; pools do not apply (P-3)."""

    kind: Literal["storage"] = "storage"
    storage: NameStr
    node: NodeIdStr
    status: ShortStr | None = None
    plugintype: ShortStr | None = None
    content: ShortStr | None = None
    shared: PveBool | None = None
    disk: Count | None = None
    maxdisk: Count | None = None


class NodeResource(UntrustedRecord):
    """A ``node`` row. Shown for the nodes the allowlist permits; pools do not apply (P-3)."""

    kind: Literal["node"] = "node"
    node: NodeIdStr
    status: ShortStr | None = None
    level: ShortStr | None = None
    cpu: Ratio | None = None
    maxcpu: Count | None = None
    mem: Count | None = None
    maxmem: Count | None = None
    disk: Count | None = None
    maxdisk: Count | None = None
    uptime: Count | None = None


ClusterResource = Annotated[
    VmResource | StorageResource | NodeResource, Field(discriminator="kind")
]


class ClusterResourceList(ToolOutput):
    type: Literal["vm", "storage", "node"]
    resources: Annotated[list[ClusterResource], Field(max_length=LIST_ITEMS_HARD_MAX)]
    total: int
    truncated: bool
    dropped: int = 0
    """Rows that passed the allowlists and were left out whole for an over-cap identifier."""


_VM_KEYS: Final = (
    "vmid", "node", "name", "status", "tags", "template",
    "cpu", "maxcpu", "mem", "maxmem", "disk", "maxdisk", "uptime",
)  # fmt: skip
_STORAGE_KEYS: Final = (
    "storage", "node", "status", "plugintype", "content", "shared", "disk", "maxdisk",
)  # fmt: skip
_NODE_KEYS: Final = (
    "node", "status", "level", "cpu", "maxcpu", "mem", "maxmem", "disk", "maxdisk", "uptime",
)  # fmt: skip


def _pick(record: Mapping[str, object], keys: tuple[str, ...]) -> dict[str, object]:
    """Copy only the listed keys: no ``id`` and no key this tool does not name (R-5)."""
    return {k: record[k] for k in keys if k in record}


def _shown_pool(raw: object) -> str | None:
    """The row's pool if the raw value is a valid pool id, else ``None`` (R-5)."""
    try:
        return str(PoolId(raw))
    except ValueError:
        return None


def _vm_row(record: Mapping[str, object]) -> dict[str, object]:
    row = _pick(record, _VM_KEYS)
    row["guest_type"] = record["type"]
    row["pool"] = _shown_pool(record.get("pool"))
    return row


def _storage_row(record: Mapping[str, object]) -> dict[str, object]:
    revalidate_upstream(StorageId, record.get("storage"))  # raw, before any reuse (SR-06)
    return _pick(record, _STORAGE_KEYS)


@REGISTRY.tool(
    "pve_list_cluster_resources",
    tier=Tier.READ,
    description=(
        "List guests, storages or nodes from the Proxmox cluster resources, one kind per call "
        "(type vm, storage or node), optionally for one node. Only nodes, VM IDs and pools "
        "permitted by the server's allowlists are returned. The number of entries is capped by "
        "the server's list limit (500 by default)."
    ),
    read_only=True,
    destructive=False,
    idempotent=True,
    open_world=False,
    targets={"node": "node"},
)
async def list_cluster_resources(
    env: ToolEnv,
    type: Literal["vm", "storage", "node"],  # noqa: A002 - the PVE query key
    node: NodeName | None = None,
) -> ClusterResourceList:
    # `type` is always sent: without it Proxmox also returns pool and SDN entries,
    # including pool comments (F-13, R-5). `node` is a filter here, not a query key.
    data = await api_client(env).request(
        EndpointId.CLUSTER_RESOURCES,
        params={"type": type},
        correlation_id=env.correlation_id,
    )
    records = [r for r in upstream_records(data) if node is None or r.get("node") == str(node)]
    page: RecordPage[VmResource] | RecordPage[StorageResource] | RecordPage[NodeResource]
    if type == "vm":
        # Guest rows are cut by node, VMID and pool through this call's pool snapshot (G-5).
        page = build_page(
            [_vm_row(r) for r in records if r.get("type") in ("qemu", "lxc")],
            VmResource,
            env.settings,
            node_key="node",
            vmid_key="vmid",
            guests=await pool_snapshot(env),
        )
    elif type == "storage":
        # The node allowlist first, then the storage id of the rows that remain: a malformed
        # row on a node outside the allowlist is dropped, it does not fail the call (it must
        # not make the answer depend on data outside the scope; T-159 F-1').
        in_scope = filter_by_allowlist(
            [r for r in records if r.get("type") == "storage"],
            env.settings,
            node_of=lambda r: r.get("node"),
        )
        if env.settings.allowed_storages is not None:  # SR-35: a listed storage or nothing
            in_scope = [r for r in in_scope if env.settings.storage_allowed(r.get("storage"))]
        page = build_page(
            [_storage_row(r) for r in in_scope],
            StorageResource,
            env.settings,
            node_key="node",
        )
    else:
        page = build_page(
            [_pick(r, _NODE_KEYS) for r in records if r.get("type") == "node"],
            NodeResource,
            env.settings,
            node_key="node",
        )
    return ClusterResourceList(
        type=type,
        resources=list(page.items),
        total=page.total,
        truncated=page.truncated,
        dropped=page.dropped,
    )
