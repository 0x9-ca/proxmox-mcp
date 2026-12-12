"""Cluster and node read tools (T-050; SR-13, SR-15, SR-25, SR-32).

* ``pve_list_nodes``: the nodes visible to the token, filtered by the node
  allowlist and capped.
* ``pve_get_node_status``: one node's resource status (target = the node).
* ``pve_get_cluster_status``: cluster identity, quorum and member nodes,
  filtered by the node allowlist.

None of these return free text, so there is no ``untrusted_text`` here. The
node identifiers Proxmox returns are re-validated raw before they are returned
(SR-06). This is the reference module for the tool pattern; see the
`proxmox_mcp.tools` docstring.
"""

from __future__ import annotations

from typing import Annotated, Literal, NoReturn

from pydantic import Field

from proxmox_mcp.config import Tier
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.errors import PermissionDenied
from proxmox_mcp.output import (
    LIST_ITEMS_HARD_MAX,
    NameStr,
    PveBool,
    PveRatio,
    ShortStr,
    ToolOutput,
    UntrustedRecord,
)
from proxmox_mcp.policy import REGISTRY, ToolEnv
from proxmox_mcp.tools._support import (
    api_client,
    build_page,
    not_implemented,
    upstream_mapping,
    upstream_records,
)
from proxmox_mcp.validation import NodeName

__all__ = [
    "ClusterInfo",
    "ClusterNode",
    "ClusterStatus",
    "NodeList",
    "NodeStatus",
    "NodeStatusRecord",
    "NodeSummary",
]

Count = Annotated[int, Field(ge=0)]
"""A non-negative whole number (bytes, counts, seconds)."""
Ratio = PveRatio
"""A non-negative fraction such as CPU utilisation (0.0 to 1.0, or above for load)."""


# ---------------------------------------------------------------- pve_list_nodes


class NodeSummary(UntrustedRecord):
    """One entry of ``GET /nodes``. Offline nodes carry no usage figures."""

    node: NameStr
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
    return NodeList(nodes=page.items, total=page.total, truncated=page.truncated)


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

    node: NameStr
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
    )


# ---------------------------------------------------------------- pve_list_cluster_resources
# M6 stub (T-153). Declared with its final signature, tier, hints and description
# (T-152 section 5.4) and nothing else: the body raises before any request. T-159
# writes the body and the output models; it must not change the declaration. `type` is
# required and is always sent (R-5); there is no per-call free-text switch (R-6).


@REGISTRY.tool(
    "pve_list_cluster_resources",
    tier=Tier.READ,
    description=(
        "List guests, storages or nodes from the Proxmox cluster resources, one kind per call "
        "(type vm, storage or node), optionally for one node. Only nodes, VM IDs and pools "
        "permitted by the server's allowlists are returned. At most 500 entries."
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
) -> NoReturn:
    raise not_implemented("pve_list_cluster_resources")
