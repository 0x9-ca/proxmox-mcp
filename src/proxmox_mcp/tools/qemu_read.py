"""QEMU virtual machine read tools (T-051; SR-06, SR-12, SR-13, SR-24, SR-25).

* ``pve_list_vms``: VMs of one node, or of the whole cluster when ``node`` is
  omitted (``/cluster/resources?type=vm`` filtered to ``qemu``). Filtered by the
  node and VMID allowlists before the cap; every node/VMID Proxmox returns is
  re-validated raw.
* ``pve_get_vm_status``: current runtime status of one VM.
* ``pve_get_vm_config``: an explicit allowlist of configuration fields.
* ``pve_get_vm_pending`` (T-158): current and pending values of the settings waiting for a
  restart, shaped by the same ``config_input`` as the config tool (no second allowlist).
* ``pve_get_vm_metrics`` (T-157): the numeric rrddata series of one VM, at most 500 points,
  thinned evenly over the whole time frame.
* ``pve_get_vm_pending`` (T-158): current and pending values of the settings waiting for a
  restart, shaped by the same ``config_input`` as the config tool (no second allowlist).

Config shaping (SR-25): only the keys named in ``_CONFIG_*`` below are read from
the upstream object; everything else is dropped, including ``cipassword``,
``sshkeys``, ``args``, ``hookscript``, ``ciuser``, ``smbios1`` and all unknown
keys. Network devices are reduced to model/bridge/VLAN/firewall options and
their MAC addresses are dropped; disks keep their volume specification. The
``description`` is free text and appears only under ``untrusted_text`` when
``include_untrusted_text`` is enabled (SR-24).

``parse_options``, ``slot_sort_key``, ``text_value`` and ``upstream_mapping_text``
are small helpers shared with ``lxc_read``.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Annotated, Final, Literal

from pydantic import Field

from proxmox_mcp.config import Settings, Tier
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.errors import UpstreamDataError
from proxmox_mcp.output import (
    LIST_ITEMS_HARD_MAX,
    FreeTextStr,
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
from proxmox_mcp.tools._config_fields import disk_spec
from proxmox_mcp.tools._support import (
    api_client,
    build_page,
    pool_snapshot,
    upstream_mapping,
    upstream_records,
)
from proxmox_mcp.validation import VMID, NodeName

__all__ = [
    "METRICS_MAX_POINTS",
    "MetricPoint",
    "MetricsOutput",
    "MetricsTarget",
    "PendingDelete",
    "PendingParts",
    "VmConfig",
    "VmConfigOutput",
    "VmList",
    "VmPendingOutput",
    "VmStatus",
    "VmStatusOutput",
    "VmSummary",
]

Count = Annotated[int, Field(ge=0)]
Ratio = PveRatio

# ---------------------------------------------------------------- shared helpers

_SLOT_RE: Final = re.compile(r"([a-z]+)([0-9]{1,3})", re.ASCII)


def slot_sort_key(slot: str) -> tuple[str, int]:
    """Natural order for ``scsi2`` < ``scsi10``."""
    m = _SLOT_RE.fullmatch(slot)
    return (m.group(1), int(m.group(2))) if m else (slot, 0)


def parse_options(value: str) -> list[tuple[str, str]]:
    """Split a Proxmox ``a=1,b=2`` property string into pairs (a bare item has an empty value)."""
    pairs: list[tuple[str, str]] = []
    for part in value.split(","):
        key, _, val = part.partition("=")
        if key:
            pairs.append((key, val))
    return pairs


def text_value(value: object) -> object:
    """Numbers become text for ``ShortStr`` fields; everything else is left for validation."""
    if isinstance(value, int | float) and not isinstance(value, bool):
        return str(value)
    return value


def upstream_mapping_text(conf: Mapping[str, object], keys: tuple[str, ...]) -> dict[str, object]:
    """Copy only *keys* from *conf*, with numbers turned into text."""
    return {k: text_value(conf[k]) for k in keys if k in conf}


def slot_values(conf: Mapping[str, object], pattern: re.Pattern[str]) -> list[tuple[str, str]]:
    """(slot, raw value) for every key matching *pattern*, in natural order; value must be text."""
    found: list[tuple[str, str]] = []
    for key in sorted((k for k in conf if pattern.fullmatch(k)), key=slot_sort_key):
        value = conf[key]
        if not isinstance(value, str):
            raise UpstreamDataError
        found.append((key, value))
    return found


# ---------------------------------------------------------------- list


class VmSummary(UntrustedRecord):
    vmid: int
    node: NodeIdStr | None = None
    name: NameStr | None = None
    status: ShortStr | None = None
    tags: TagList = Field(default_factory=list)
    template: PveBool | None = None
    lock: ShortStr | None = None
    cpu: Ratio | None = None
    cpus: Count | None = None
    mem: Count | None = None
    maxmem: Count | None = None
    disk: Count | None = None
    maxdisk: Count | None = None
    uptime: Count | None = None


class VmList(ToolOutput):
    vms: Annotated[list[VmSummary], Field(max_length=LIST_ITEMS_HARD_MAX)]
    total: int
    truncated: bool


_SUMMARY_KEYS: Final = (
    "vmid", "node", "name", "status", "tags", "template", "lock",
    "cpu", "mem", "maxmem", "disk", "maxdisk", "uptime",
)  # fmt: skip


def summary_row(record: Mapping[str, object], node: str | None = None) -> dict[str, object]:
    """The allowlisted fields of one list row; ``cpus`` is ``cpus`` or ``maxcpu``.

    *node* is the validated argument for per-node lists; otherwise the upstream
    ``node`` is kept so `build_page` can re-validate it raw.
    """
    row = {k: record[k] for k in _SUMMARY_KEYS if k in record}
    if "cpus" in record:
        row["cpus"] = record["cpus"]
    elif "maxcpu" in record:
        row["cpus"] = record["maxcpu"]
    if node is not None:
        row["node"] = node
    return row


@REGISTRY.tool(
    "pve_list_vms",
    tier=Tier.READ,
    description=(
        "List QEMU virtual machines with status, tags and resource usage, on one node or "
        "across the cluster. Only nodes and VMIDs permitted by the server's allowlists "
        "are returned."
    ),
    read_only=True,
    destructive=False,
    idempotent=True,
    open_world=False,
    targets={"node": "node"},  # optional (D-14): checked by policy when given
)
async def list_vms(env: ToolEnv, node: NodeName | None = None) -> VmList:
    api = api_client(env)
    if node is not None:
        data = await api.request(EndpointId.QEMU_LIST, correlation_id=env.correlation_id, node=node)
        rows = [summary_row(r, str(node)) for r in upstream_records(data)]
    else:
        data = await api.request(
            EndpointId.CLUSTER_RESOURCES,
            params={"type": "vm"},
            correlation_id=env.correlation_id,
        )
        rows = [summary_row(r) for r in upstream_records(data) if r.get("type") == "qemu"]
    page = build_page(
        rows,
        VmSummary,
        env.settings,
        node_key="node",
        vmid_key="vmid",
        guests=await pool_snapshot(env),
    )
    return VmList(vms=page.items, total=page.total, truncated=page.truncated)


# ---------------------------------------------------------------- status


class VmStatus(UntrustedRecord):
    vmid: int
    node: NodeIdStr
    name: NameStr | None = None
    status: ShortStr | None = None
    qmpstatus: ShortStr | None = None
    tags: TagList = Field(default_factory=list)
    template: PveBool | None = None
    lock: ShortStr | None = None
    agent: PveBool | None = None
    cpu: Ratio | None = None
    cpus: Count | None = None
    mem: Count | None = None
    maxmem: Count | None = None
    balloon: Count | None = None
    freemem: Count | None = None
    disk: Count | None = None
    maxdisk: Count | None = None
    diskread: Count | None = None
    diskwrite: Count | None = None
    netin: Count | None = None
    netout: Count | None = None
    uptime: Count | None = None
    running_machine: ShortStr | None = None
    running_qemu: ShortStr | None = None


class VmStatusOutput(ToolOutput):
    status: VmStatus


_STATUS_KEYS: Final = (
    "name", "status", "qmpstatus", "tags", "template", "lock", "agent", "cpu", "mem", "maxmem",
    "balloon", "freemem", "disk", "maxdisk", "diskread", "diskwrite", "netin", "netout", "uptime",
)  # fmt: skip


@REGISTRY.tool(
    "pve_get_vm_status",
    tier=Tier.READ,
    description=(
        "Get the current runtime status of one QEMU virtual machine: power state, "
        "CPU, memory, disk and network counters, and uptime."
    ),
    read_only=True,
    destructive=False,
    idempotent=True,
    open_world=False,
    targets={"node": "node", "vmid": "vmid"},
)
async def get_vm_status(env: ToolEnv, node: NodeName, vmid: VMID) -> VmStatusOutput:
    data = await api_client(env).request(
        EndpointId.QEMU_STATUS, correlation_id=env.correlation_id, node=node, vmid=vmid
    )
    conf = upstream_mapping(data)
    row: dict[str, object] = {k: conf[k] for k in _STATUS_KEYS if k in conf}
    if "cpus" in conf:
        row["cpus"] = conf["cpus"]
    for src, dst in (("running-machine", "running_machine"), ("running-qemu", "running_qemu")):
        if src in conf:
            row[dst] = conf[src]
    # node and vmid are the validated arguments, not upstream values.
    row.update(node=str(node), vmid=int(vmid))
    return VmStatusOutput(
        status=VmStatus.from_upstream(
            row, include_untrusted_text=env.settings.include_untrusted_text
        )
    )


# ---------------------------------------------------------------- config


class DiskRecord(UntrustedRecord):
    slot: NameStr
    spec: ShortStr


class NicRecord(UntrustedRecord):
    """A network device; the MAC address is never returned."""

    slot: NameStr
    model: ShortStr | None = None
    bridge: ShortStr | None = None
    tag: ShortStr | None = None
    firewall: PveBool | None = None
    link_down: PveBool | None = None
    rate: ShortStr | None = None
    mtu: ShortStr | None = None


class IpConfigRecord(UntrustedRecord):
    slot: NameStr
    ip: ShortStr | None = None
    gw: ShortStr | None = None
    ip6: ShortStr | None = None
    gw6: ShortStr | None = None


class VmText(UntrustedText):
    description: FreeTextStr | None = None


class VmConfig(UntrustedRecord):
    vmid: int
    node: NodeIdStr
    name: NameStr | None = None
    tags: TagList = Field(default_factory=list)
    digest: ShortStr | None = None
    lock: ShortStr | None = None
    onboot: PveBool | None = None
    protection: PveBool | None = None
    template: PveBool | None = None
    agent: ShortStr | None = None
    ostype: ShortStr | None = None
    bios: ShortStr | None = None
    machine: ShortStr | None = None
    arch: ShortStr | None = None
    boot: ShortStr | None = None
    bootdisk: ShortStr | None = None
    startup: ShortStr | None = None
    cpu: ShortStr | None = None
    cores: Count | None = None
    sockets: Count | None = None
    vcpus: Count | None = None
    cpulimit: ShortStr | None = None
    cpuunits: Count | None = None
    numa: PveBool | None = None
    memory: Count | None = None
    balloon: Count | None = None
    scsihw: ShortStr | None = None
    vga: ShortStr | None = None
    disks: Annotated[list[DiskRecord], Field(max_length=LIST_ITEMS_HARD_MAX)] = Field(
        default_factory=list
    )
    networks: Annotated[list[NicRecord], Field(max_length=LIST_ITEMS_HARD_MAX)] = Field(
        default_factory=list
    )
    ipconfigs: Annotated[list[IpConfigRecord], Field(max_length=LIST_ITEMS_HARD_MAX)] = Field(
        default_factory=list
    )
    untrusted_text: VmText | None = None


class VmConfigOutput(ToolOutput):
    config: VmConfig


_CONFIG_PLAIN: Final = (
    "name", "tags", "digest", "lock", "onboot", "protection", "template", "numa",
    "cores", "sockets", "vcpus", "cpuunits", "balloon", "memory",
)  # fmt: skip
_CONFIG_TEXT: Final = (
    "agent", "ostype", "bios", "machine", "arch", "boot", "bootdisk", "startup", "cpu",
    "cpulimit", "scsihw", "vga",
)  # fmt: skip
_DISK_RE: Final = re.compile(r"(?:ide|sata|scsi|virtio)[0-9]{1,2}|efidisk0|tpmstate0", re.ASCII)
_NET_RE: Final = re.compile(r"net[0-9]{1,2}", re.ASCII)
_IPCONFIG_RE: Final = re.compile(r"ipconfig[0-9]{1,2}", re.ASCII)
_NIC_MODELS: Final = frozenset(
    {"virtio", "e1000", "e1000e", "rtl8139", "vmxnet3", "i82551", "i82557b", "i82559er",
     "ne2k_isa", "ne2k_pci", "pcnet", "tulip"}
)  # fmt: skip


def nic_record(slot: str, value: str) -> dict[str, object]:
    """One ``netN`` string reduced to the NIC allowlist; the MAC address is dropped."""
    rec: dict[str, object] = {"slot": slot}
    for key, val in parse_options(value):
        if key in _NIC_MODELS:
            rec["model"] = key
        elif key in ("bridge", "tag", "rate", "mtu") or key in ("firewall", "link_down"):
            rec[key] = val
    return rec


_MEMORY_KEYS: Final = frozenset({"current", "max", "virtio"})
_MEMORY_MAX_MIB: Final = 8 * 1024 * 1024
_MEMORY_INT_RE: Final = re.compile(r"[0-9]{1,9}", re.ASCII)


def memory_mib(value: object) -> object:
    """The memory in MiB from a whole number or Proxmox's property string (``current=..``).

    Strict: only the keys ``current`` (required), ``max`` and ``virtio``, each once with a
    whole number up to 8 TiB. Anything else is returned unchanged, so the model refuses it.
    """
    if not isinstance(value, str) or "=" not in value:
        return value
    parts = value.split(",")
    found: dict[str, int] = {}
    for part in parts:
        key, sep, number = part.partition("=")
        if (
            not sep
            or key not in _MEMORY_KEYS
            or key in found
            or not _MEMORY_INT_RE.fullmatch(number)
            or int(number) > _MEMORY_MAX_MIB
        ):
            return value
        found[key] = int(number)
    return found.get("current", value)


def config_input(conf: Mapping[str, object], node: NodeName, vmid: VMID) -> dict[str, object]:
    """Build the model input for a VM config from the explicit allowlist (SR-25)."""
    row: dict[str, object] = {k: conf[k] for k in _CONFIG_PLAIN if k in conf}
    if "memory" in row:
        row["memory"] = memory_mib(row["memory"])
    row.update(upstream_mapping_text(conf, _CONFIG_TEXT))
    row["disks"] = [
        {"slot": s, "spec": disk_spec(v, kind="qemu")} for s, v in slot_values(conf, _DISK_RE)
    ]
    row["networks"] = [nic_record(s, v) for s, v in slot_values(conf, _NET_RE)]
    ipconfigs: list[dict[str, object]] = []
    for slot, value in slot_values(conf, _IPCONFIG_RE):
        rec: dict[str, object] = {"slot": slot}
        rec.update({k: v for k, v in parse_options(value) if k in ("ip", "gw", "ip6", "gw6")})
        ipconfigs.append(rec)
    row["ipconfigs"] = ipconfigs
    if "description" in conf:
        row["untrusted_text"] = {"description": conf["description"]}
    row.update(node=str(node), vmid=int(vmid))
    return row


@REGISTRY.tool(
    "pve_get_vm_config",
    tier=Tier.READ,
    description=(
        "Get the configuration of one QEMU virtual machine: CPU, memory, boot settings, "
        "disks and network devices. Credentials, SSH keys, hook scripts, raw arguments and "
        "MAC addresses are never returned. The description is returned only when free-text "
        "output is enabled."
    ),
    read_only=True,
    destructive=False,
    idempotent=True,
    open_world=False,
    targets={"node": "node", "vmid": "vmid"},
)
async def get_vm_config(env: ToolEnv, node: NodeName, vmid: VMID) -> VmConfigOutput:
    data = await api_client(env).request(
        EndpointId.QEMU_CONFIG, correlation_id=env.correlation_id, node=node, vmid=vmid
    )
    row = config_input(upstream_mapping(data), node, vmid)
    return VmConfigOutput(
        config=VmConfig.from_upstream(
            row, include_untrusted_text=env.settings.include_untrusted_text
        )
    )


# ---------------------------------------------------------------- metrics, T-157

METRICS_MAX_POINTS: Final = 500
"""At most this many points are returned, a sample of the whole series (SR-29, T-162)."""
_SERIES: Final = (
    "cpu", "maxcpu", "mem", "maxmem", "disk", "maxdisk", "diskread", "diskwrite", "netin", "netout",
)  # fmt: skip


class MetricPoint(UntrustedRecord):
    """One rrddata point: numbers only, no text field (T-152 R-2)."""

    time: Count
    cpu: Ratio | None = None
    maxcpu: Ratio | None = None
    mem: Ratio | None = None
    maxmem: Ratio | None = None
    disk: Ratio | None = None
    maxdisk: Ratio | None = None
    diskread: Ratio | None = None
    diskwrite: Ratio | None = None
    netin: Ratio | None = None
    netout: Ratio | None = None


class MetricsTarget(UntrustedRecord):
    """The validated arguments, echoed from the call and never from Proxmox."""

    node: NodeIdStr
    vmid: int


class MetricsOutput(ToolOutput):
    target: MetricsTarget
    timeframe: Literal["hour", "day", "week", "month", "year"]
    cf: Literal["AVERAGE", "MAX"]
    points: Annotated[list[MetricPoint], Field(max_length=METRICS_MAX_POINTS)]
    total: int
    truncated: bool


def _number(value: object) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool) and math.isfinite(value)


def _thin[Row](rows: list[Row], limit: int) -> list[Row]:
    """At most *limit* (>= 1) rows, evenly spaced, with the first and the newest (T-162).

    Every kept row is one Proxmox sent: no averaging and no buckets. With room for one
    row only, it is the newest.
    """
    count = len(rows)
    if count <= limit:
        return rows
    if limit == 1:
        return rows[-1:]
    return [rows[(j * (count - 1)) // (limit - 1)] for j in range(limit)]


def metrics_output(
    data: object,
    *,
    node: NodeName,
    vmid: VMID,
    timeframe: Literal["hour", "day", "week", "month", "year"],
    cf: Literal["AVERAGE", "MAX"],
    settings: Settings,
) -> MetricsOutput:
    """Shape an rrddata answer: allowlisted numeric series, oldest first.

    Every record is validated; a series over the cap is then thinned over its whole time
    frame (`_thin`). ``total`` is the number of points Proxmox sent.
    """
    records = upstream_records(data)
    rows: list[dict[str, object]] = []
    for record in records:
        when = record.get("time")
        if not isinstance(when, int) or isinstance(when, bool):
            raise UpstreamDataError
        row: dict[str, object] = {"time": when}
        for name in _SERIES:
            value = record.get(name)
            if value is None:
                continue
            if not _number(value):
                raise UpstreamDataError
            row[name] = value
        rows.append(row)
    rows.sort(key=lambda r: int(str(r["time"])))
    kept = _thin(rows, min(METRICS_MAX_POINTS, settings.max_list_items))
    return MetricsOutput(
        target=MetricsTarget(node=str(node), vmid=int(vmid)),
        timeframe=timeframe,
        cf=cf,
        points=[MetricPoint.from_upstream(r) for r in kept],
        total=len(rows),
        truncated=len(rows) > len(kept),
    )


@REGISTRY.tool(
    "pve_get_vm_metrics",
    tier=Tier.READ,
    description=(
        "Get recent CPU, memory, disk and network figures of one QEMU virtual machine from the "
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
async def get_vm_metrics(
    env: ToolEnv,
    node: NodeName,
    vmid: VMID,
    timeframe: Literal["hour", "day", "week", "month", "year"] = "hour",
    cf: Literal["AVERAGE", "MAX"] = "AVERAGE",
) -> MetricsOutput:
    data = await api_client(env).request(
        EndpointId.QEMU_RRDDATA,
        params={"timeframe": timeframe, "cf": cf},
        correlation_id=env.correlation_id,
        node=node,
        vmid=vmid,
    )
    return metrics_output(
        data, node=node, vmid=vmid, timeframe=timeframe, cf=cf, settings=env.settings
    )


# ---------------------------------------------------------------- pending, T-158


class PendingDelete(UntrustedRecord):
    """Names (from the config allowlist) of settings with a queued delete; no raw marker."""

    settings: Annotated[list[NameStr], Field(max_length=LIST_ITEMS_HARD_MAX)] = Field(
        default_factory=list
    )


class VmPendingOutput(ToolOutput):
    current: VmConfig
    pending: VmConfig
    pending_delete: PendingDelete
    other_pending_changes: Count


type ConfigInput = Callable[[Mapping[str, object], NodeName, VMID], dict[str, object]]


@dataclass(frozen=True)
class PendingParts:
    """The pieces of a pending answer, all produced by the tool's own ``config_input``."""

    current: dict[str, object]
    pending: dict[str, object]
    delete: list[str]
    other: int


_DELETE_MARKERS: Final = (1, 2, "1", "2")


def pending_parts(
    data: object, config_input_fn: ConfigInput, node: NodeName, vmid: VMID
) -> PendingParts:
    """Run the config tool's ``config_input`` on the current and on the pending values (F-9).

    No second allowlist: a key is shown exactly when ``config_input`` produces something
    for it, so a key added to (or dropped from) the config allowlist changes pending too.
    A raw ``delete`` marker is never copied; it only decides which shown names are listed.
    The descriptions stay where ``config_input`` puts them (``untrusted_text`` of the
    current and of the pending record), so they appear only when free text is enabled.
    """
    current: dict[str, object] = {}
    pending: dict[str, object] = {}
    delete: set[str] = set()
    for row in upstream_records(data):
        key = row.get("key")
        if not isinstance(key, str):
            raise UpstreamDataError
        if row.get("value") is not None:
            current[key] = row["value"]
        if row.get("pending") is not None:
            pending[key] = row["pending"]
        marker = row.get("delete")
        if not isinstance(marker, bool) and marker in _DELETE_MARKERS:
            delete.add(key)
    baseline = config_input_fn({}, node, vmid)
    shown = {k for k in (*pending, *delete) if config_input_fn({k: ""}, node, vmid) != baseline}
    cur_row = config_input_fn(current, node, vmid)
    pend_row = config_input_fn(pending, node, vmid)
    return PendingParts(
        current=cur_row,
        pending=pend_row,
        delete=sorted(delete & shown),
        other=len((set(pending) | delete) - shown),
    )


@REGISTRY.tool(
    "pve_get_vm_pending",
    tier=Tier.READ,
    description=(
        "Get the settings of one QEMU virtual machine and the changes waiting for a restart: "
        "current holds every shown setting with its current value, pending only those with a "
        "waiting value, and pending_delete the names queued for removal. "
        "Only fields the configuration tool shows are "
        "returned; credentials, SSH keys, hook scripts and raw arguments are never "
        "returned. The description is returned only when free-text output is enabled."
    ),
    read_only=True,
    destructive=False,
    idempotent=True,
    open_world=False,
    targets={"node": "node", "vmid": "vmid"},
)
async def get_vm_pending(env: ToolEnv, node: NodeName, vmid: VMID) -> VmPendingOutput:
    data = await api_client(env).request(
        EndpointId.QEMU_PENDING, correlation_id=env.correlation_id, node=node, vmid=vmid
    )
    parts = pending_parts(data, config_input, node, vmid)
    include = env.settings.include_untrusted_text
    return VmPendingOutput(
        current=VmConfig.from_upstream(parts.current, include_untrusted_text=include),
        pending=VmConfig.from_upstream(parts.pending, include_untrusted_text=include),
        pending_delete=PendingDelete.from_upstream({"settings": parts.delete}),
        other_pending_changes=parts.other,
    )
