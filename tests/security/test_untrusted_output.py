"""Cross-tool untrusted-output suite (T-062; SR-06, SR-23, SR-24, SR-25, SR-29).

Every tool in ``tools.REGISTRY`` is driven through the MCP harness with the whole
hostile corpus planted into every upstream string field it reads. The per-tool
suites in ``tests/tools`` cover each tool in depth; this file states the uniform
guarantee, so a new tool cannot escape it: ``test_every_registered_tool_has_a_scenario``
fails until a tool has an entry in ``SCENARIOS``.

Guarantees checked for each tool:

* SR-24: free text planted in every free-text field never appears in the result
  while ``include_untrusted_text`` is off, and the sensitive or unknown upstream
  fields never appear in either mode (SR-25).
* SR-25: with it on, free text appears only under ``untrusted_text``; every
  response carries the fixed ``_notice``, and nothing upstream can forge it.
* SR-23: no forbidden code point in any returned string (LF only in free text).
* SR-23/SR-29: per-field length caps, list caps with ``truncated``.
* SR-06: an identifier that comes back from Proxmox and fails validation fails
  the whole call, and the request log shows no request beyond the one the tool
  was asked to make.

How a scenario works: ``build`` turns a list of `Plant` objects into the upstream
``data`` for the tool's route. ``Plant.short`` goes into every name, short-text,
tag and key-value field. ``Plant.free`` (the same payload behind a unique
``FREEMARK<n>|`` prefix) goes into every free-text field. List tools get one row
per plant in a single call; single-record tools are called once per plant.

Error results carry a random uuid4 ``correlation_id``, so assertions about text
never look for short strings in a whole error result.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

import pytest
from mcp.client.client import Client
from mcp_types import CallToolResult
from tests.fakes.harness import HarnessFactory
from tests.fakes.pve import FakePVE, make_upid
from tests.fixtures import hostile as h
from tests.security.test_abuse_cases import M6_STUBS

from proxmox_mcp.output import (
    FREE_TEXT_MAX,
    NAME_MAX,
    NOTICE_KEY,
    SHORT_TEXT_MAX,
    UNTRUSTED_KEY,
    UNTRUSTED_NOTICE,
)
from proxmox_mcp.tools import REGISTRY

NODE = "pve1"
VMID = 100
UPID = make_upid(NODE, "qmstart", str(VMID))
LEAK = "LEAKME"
"""Planted in every sensitive or unknown upstream field; must never reach the output."""
FREE_MARK = "FREEMARK"
ECHO = "QQHOSTILEID"
"""Planted in node/vmid/upid fields of single-record upstream data; must never be echoed."""
DIGEST = "0123456789abcdef" * 2 + "01234567"  # 40 hex characters, a real digest
NAME_KEYS = frozenset({"name", "node", "hostname", "storage", "slot", "parent"})
"""Output keys whose model type is ``NameStr`` (cap `NAME_MAX`); tag items too."""
UPSTREAM_EXTRAS: dict[str, Any] = {
    "cipassword": LEAK,
    "sshkeys": LEAK,
    "hookscript": LEAK,
    "args": LEAK,
    "future_field": LEAK,
    NOTICE_KEY: f"{LEAK} forged notice",
    UNTRUSTED_KEY: {"smuggled": f"{LEAK} smuggled text"},
}
"""Added to every upstream record: not in any output model, so it must be dropped."""


# --------------------------------------------------------------------------- plants


@dataclass(frozen=True)
class Plant:
    """One hostile value as planted: ``short`` for short fields, ``free`` for free text."""

    index: int
    id: str
    short: str
    free: str


def _plants() -> list[Plant]:
    strings = [*h.all_hostile_strings(), h.HostileString("huge_60k", h.huge_string(60_000), "")]
    return [Plant(i, s.id, s.value, f"{FREE_MARK}{i:03d}|{s.value}") for i, s in enumerate(strings)]


PLANTS = _plants()


def _x(record: dict[str, Any]) -> dict[str, Any]:
    return {**record, **UPSTREAM_EXTRAS}


# --------------------------------------------------------------------------- scenarios


@dataclass(frozen=True)
class Scenario:
    """How to call one tool and feed it hostile upstream data."""

    args: dict[str, Any]
    path: str | None
    """Fake route to plant data on (no request at all if ``None``)."""
    build: Callable[[Sequence[Plant]], Any]
    out_key: str | None = None
    """Output list key for list tools (one row per plant, one call); ``None`` for single-record."""
    has_free: bool = False
    """Reads a free-text field (description, comment, notes, log text)."""
    cap_args: dict[str, Any] = field(default_factory=dict)
    """Extra arguments for the list-cap test (a tool-specific limit)."""
    cap_by_setting: bool = True
    """The cap is ``max_list_items`` (else ``cap_args`` carries it)."""
    harness_kw: Callable[[Plant], dict[str, Any]] | None = None
    """Harness settings derived from the plant (for values that do not come from a route)."""
    settings: dict[str, Any] = field(default_factory=dict)
    """Harness settings the tool needs (its tier, for tools above ``read``)."""
    task_post: str | None = None
    """Mutating route answering with `UPID`; ``path`` is then the status read of that task."""
    put: str | None = None
    """Synchronous mutating route, answered with what ``build`` returns."""
    task_method: str = "POST"
    pre_reads: dict[str, Callable[[Plant], Any]] = field(default_factory=dict)
    """Guest state checked before the change: route to data. Planted too, never returned."""
    guard_reads: tuple[str, ...] = ()
    """Routes the tool reads for its own checks and that keep the fake's honest answer."""
    upid: str = UPID
    """The task the mutating route answers with (its task ID is the guest the call is about)."""
    prepare: Callable[[FakePVE], None] | None = None
    """Puts a guest in the state the call needs (a clone needs a stopped container)."""


def _vm_path(kind: str, tail: str) -> str:
    return f"/nodes/{NODE}/{kind}/{VMID}/{tail}"


def _nodes(ps: Sequence[Plant]) -> Any:
    return [_x({"node": NODE, "status": p.short, "level": p.short, "cpu": 0.5}) for p in ps]


def _node_status(ps: Sequence[Plant]) -> Any:
    p = ps[0]
    return _x(
        {
            "kversion": p.short,
            "pveversion": p.short,
            "cpuinfo": _x({"model": p.short, "mhz": p.short, "cpus": 4}),
            "memory": _x({"total": 8, "used": 4, "free": 4}),
            "rootfs": _x({"total": 8, "used": 4, "avail": 4}),
            "loadavg": [0.1, 0.2, 0.3],
            "node": f"{ECHO}/../node",
        }
    )


def _cluster(ps: Sequence[Plant]) -> Any:
    entries = [_x({"type": "cluster", "name": ps[0].short, "quorate": 1, "version": 3})]
    entries += [
        _x({"type": "node", "name": NODE, "ip": p.short, "level": p.short, "online": 1}) for p in ps
    ]
    return entries


def _guest_rows(kind: str) -> Callable[[Sequence[Plant]], Any]:
    def build(ps: Sequence[Plant]) -> Any:
        return [
            _x(
                {
                    "type": kind,
                    "vmid": VMID + p.index,
                    "node": NODE,
                    "name": p.short,
                    "status": p.short,
                    "tags": p.short,
                    "lock": p.short,
                    "maxcpu": 2,
                    "mem": 1,
                }
            )
            for p in ps
        ]

    return build


def _vm_status(ps: Sequence[Plant]) -> Any:
    p = ps[0]
    return _x(
        {
            "name": p.short,
            "status": p.short,
            "qmpstatus": p.short,
            "tags": p.short,
            "lock": p.short,
            "running-machine": p.short,
            "running-qemu": p.short,
            "cpus": 2,
            "vmid": f"../../{ECHO}",
            "node": f"{ECHO}/../node",
        }
    )


def _vm_config(ps: Sequence[Plant]) -> Any:
    p = ps[0]
    shorts = (
        "name tags lock agent ostype bios machine arch boot bootdisk startup cpu cpulimit"
        " scsihw vga"
    )
    return _x(
        {
            **dict.fromkeys(shorts.split(), p.short),
            "digest": DIGEST,  # an identifier: refused over its cap, never cut (own tests)
            "description": p.free,
            "scsi0": p.short,
            "net0": f"virtio=AA:BB:CC:DD:EE:FF,bridge={p.short},tag={p.short}",
            "ipconfig0": f"ip={p.short},gw={p.short}",
            "cores": 2,
        }
    )


def _metrics(ps: Sequence[Plant]) -> Any:
    """One point per plant: hostile text only in keys the model does not know (T-157)."""
    return [
        _x(
            {
                "time": 1_700_000_000 + p.index,
                "cpu": 0.5,
                "mem": 10,
                "name": p.short,
                "status": p.short,
                "node": f"{ECHO}/../node",
                "vmid": f"../../{ECHO}",
                "timeframe": p.short,
            }
        )
        for p in ps
    ]


def _ct_status(ps: Sequence[Plant]) -> Any:
    p = ps[0]
    return _x({"name": p.short, "status": p.short, "tags": p.short, "lock": p.short, "cpus": 1})


def _ct_config(ps: Sequence[Plant]) -> Any:
    p = ps[0]
    return _x(
        {
            **dict.fromkeys(
                ("hostname", "tags", "lock", "ostype", "arch", "features", "startup"),
                p.short,
            ),
            "digest": DIGEST,
            "description": p.free,
            "rootfs": p.short,
            "net0": f"name=eth0,bridge={p.short},ip={p.short},hwaddr=AA:BB:CC:DD:EE:FF",
            "cores": 2,
        }
    )


def _pending_rows(build: Callable[[Sequence[Plant]], Any]) -> Callable[[Sequence[Plant]], Any]:
    """The config data of *build* as ``/pending`` rows: every key with a value and a pending value,
    and a delete marker for a hostile and a real key (T-158)."""

    def rows(ps: Sequence[Plant]) -> Any:
        conf = build(ps)
        out = [{"key": k, "value": v, "pending": v} for k, v in conf.items()]
        out.append({"key": ps[0].short, "delete": 1, "value": ps[0].short})
        out.append({"key": "tags", "delete": ps[0].short})
        return out

    return rows


def _snapshots(ps: Sequence[Plant]) -> Any:
    rows = [
        _x({"name": f"snap{p.index}", "description": p.free, "snaptime": 1, "vmstate": 0})
        for p in ps
    ]
    return [*rows, _x({"name": "current", "description": "You are at the current state."})]


def _storage(ps: Sequence[Plant]) -> Any:
    return [
        _x({"storage": "local", "type": p.short, "content": p.short, "comment": p.free, "total": 9})
        for p in ps
    ]


def _storage_content(ps: Sequence[Plant]) -> Any:
    return [
        _x(
            {
                "volid": f"local:{p.short}",
                "content": p.short,
                "format": p.short,
                "vmid": VMID,
                "size": 1,
                "notes": p.free,
            }
        )
        for p in ps
    ]


def _backups(ps: Sequence[Plant]) -> Any:
    """Valid volume IDs (a hostile one is dropped, not shown); hostile text everywhere else."""
    return [
        _x(
            {
                "volid": (
                    f"local:backup/vzdump-qemu-{VMID}-2026_12_01-"
                    f"{p.index // 3600:02d}_{p.index // 60 % 60:02d}_{p.index % 60:02d}.vma"
                ),
                "content": "backup",
                "format": p.short,
                "subtype": p.short,
                "vmid": VMID,
                "size": 1,
                "notes": p.free,
            }
        )
        for p in ps
    ]


def _task_upid(index: int) -> str:
    return make_upid(NODE, "qmstart", str(VMID), pid=0x1000 + index)


def _tasks(ps: Sequence[Plant]) -> Any:
    return [
        _x(
            {
                "upid": _task_upid(p.index),
                "node": NODE,
                "type": p.short,
                "id": str(VMID),  # must equal the UPID task id (T65-1 follow-up)
                "user": p.short,
                "status": p.free,  # exit text of a finished task (T65-3)
                "pid": 1,
            }
        )
        for p in ps
    ]


def _task_status(ps: Sequence[Plant]) -> Any:
    p = ps[0]
    return _x(
        {
            "type": p.short,
            "id": p.short[:100],  # an id over its cap is refused, not cut (T-256)
            "user": p.short,
            "status": "stopped",  # anything else is refused (T65-3)
            "exitstatus": p.free,
            "upid": f"UPID:{ECHO}/../x",
            "node": f"{ECHO}/../node",
        }
    )


def _task_log(ps: Sequence[Plant]) -> Any:
    return [_x({"n": p.index + 1, "t": p.free}) for p in ps]


def _task_path(tail: str, upid: str = UPID) -> str:
    return f"/nodes/{NODE}/tasks/{quote(upid, safe='')}/{tail}"


SCENARIOS: dict[str, Scenario] = {
    "pve_server_status": Scenario(
        {}, None, lambda ps: None, harness_kw=lambda p: {"pve_version": p.short}
    ),
    "pve_list_nodes": Scenario({}, "/nodes", _nodes, out_key="nodes"),
    "pve_get_node_status": Scenario({"node": NODE}, f"/nodes/{NODE}/status", _node_status),
    "pve_get_cluster_status": Scenario({}, "/cluster/status", _cluster, out_key="nodes"),
    "pve_list_vms": Scenario({}, "/cluster/resources", _guest_rows("qemu"), out_key="vms"),
    "pve_list_cluster_resources": Scenario(
        {"type": "vm"}, "/cluster/resources", _guest_rows("qemu"), out_key="resources"
    ),
    "pve_get_vm_status": Scenario(
        {"node": NODE, "vmid": VMID}, _vm_path("qemu", "status/current"), _vm_status
    ),
    "pve_get_vm_config": Scenario(
        {"node": NODE, "vmid": VMID}, _vm_path("qemu", "config"), _vm_config, has_free=True
    ),
    "pve_get_vm_metrics": Scenario(
        {"node": NODE, "vmid": VMID}, _vm_path("qemu", "rrddata"), _metrics, out_key="points"
    ),
    "pve_get_container_metrics": Scenario(
        {"node": NODE, "vmid": VMID}, _vm_path("lxc", "rrddata"), _metrics, out_key="points"
    ),
    "pve_list_containers": Scenario(
        {}, "/cluster/resources", _guest_rows("lxc"), out_key="containers"
    ),
    "pve_get_container_status": Scenario(
        {"node": NODE, "vmid": VMID}, _vm_path("lxc", "status/current"), _ct_status
    ),
    "pve_get_container_config": Scenario(
        {"node": NODE, "vmid": VMID}, _vm_path("lxc", "config"), _ct_config, has_free=True
    ),
    "pve_get_vm_pending": Scenario(
        {"node": NODE, "vmid": VMID},
        _vm_path("qemu", "pending"),
        _pending_rows(_vm_config),
        has_free=True,
    ),
    "pve_get_container_pending": Scenario(
        {"node": NODE, "vmid": VMID},
        _vm_path("lxc", "pending"),
        _pending_rows(_ct_config),
        has_free=True,
    ),
    "pve_list_snapshots": Scenario(
        {"node": NODE, "guest_type": "qemu", "vmid": VMID},
        _vm_path("qemu", "snapshot"),
        _snapshots,
        out_key="snapshots",
        has_free=True,
    ),
    "pve_list_storage": Scenario(
        {"node": NODE}, f"/nodes/{NODE}/storage", _storage, out_key="storages", has_free=True
    ),
    "pve_list_storage_content": Scenario(
        {"node": NODE, "storage": "local"},
        f"/nodes/{NODE}/storage/local/content",
        _storage_content,
        out_key="volumes",
        has_free=False,  # backup notes moved to pve_list_backups
    ),
    "pve_list_backups": Scenario(
        {"node": NODE, "storage": "local"},
        f"/nodes/{NODE}/storage/local/content",
        _backups,
        out_key="backups",
        has_free=True,
        settings={"backup_tools": True, "allowed_storages": ["local"]},
    ),
    "pve_list_tasks": Scenario(
        {"node": NODE}, f"/nodes/{NODE}/tasks", _tasks, out_key="tasks", has_free=True
    ),
    "pve_get_task_status": Scenario(
        {"node": NODE, "upid": UPID}, _task_path("status"), _task_status, has_free=True
    ),
    "pve_wait_for_task": Scenario(
        {"node": NODE, "upid": UPID}, _task_path("status"), _task_status, has_free=True
    ),
    "pve_get_task_log": Scenario(
        {"node": NODE, "upid": UPID, "start": 0, "limit": 200},
        _task_path("log"),
        _task_log,
        out_key="lines",
        has_free=True,
        cap_args={"limit": 5},
        cap_by_setting=False,
    ),
    "pve_create_snapshot": Scenario(
        {
            "node": NODE,
            "guest_type": "qemu",
            "vmid": VMID,
            "snapname": "snap1",
            "wait": True,
            "timeout_s": 1,
        },
        _task_path("status"),
        _task_status,
        has_free=True,
        settings={"tier": "lifecycle", "mutations_per_minute": 600, "mutations_per_session": 1000},
        task_post=f"/nodes/{NODE}/qemu/{VMID}/snapshot",
    ),
}


# T-258: the guard reads (guest row, storage list, backup count, node status probe, running
# tasks) keep the fake's own answers; what is planted is the status of the task, as for every
# task tool.
SCENARIOS["pve_create_backup"] = Scenario(
    {"node": NODE, "vmid": VMID, "storage": "local", "wait": True, "timeout_s": 1},
    _task_path("status"),
    _task_status,
    has_free=True,
    settings={
        **SCENARIOS["pve_create_snapshot"].settings,
        "backup_tools": True,
        "allowed_storages": ["local"],
    },
    task_post=f"/nodes/{NODE}/vzdump",
    guard_reads=(
        "/cluster/resources",
        f"/nodes/{NODE}/storage",
        f"/nodes/{NODE}/storage/local/content",
        f"/nodes/{NODE}/status",
        f"/nodes/{NODE}/tasks",
    ),
)


# T-257: the guard reads (guest rows, storage list and content, the source config, running
# tasks) keep the fake's own answers; what is planted is the status of the clone task.
_CLONE_SETTINGS = {
    **SCENARIOS["pve_create_snapshot"].settings,
    "tier": "destructive",
    "clone_tools": True,
    "allowed_storages": ["local-lvm"],
    "allowed_vmids": ["100-299"],
    "confirm_destructive": "client",  # the harness client cannot show a question
}
_CLONE_GUARD_READS = (
    "/cluster/resources",
    f"/nodes/{NODE}/storage",
    f"/nodes/{NODE}/qemu/{VMID}/config",
    f"/nodes/{NODE}/status",
    f"/nodes/{NODE}/tasks",
    "/cluster/nextid",  # T-267: the free-number read
)
SCENARIOS["pve_clone_vm"] = Scenario(
    {
        "node": NODE,
        "vmid": VMID,
        "new_vmid": 150,
        "storage": "local-lvm",
        "confirm": f"clone qemu {VMID} on {NODE} to 150",
        "wait": True,
        "timeout_s": 1,
    },
    _task_path("status"),
    _task_status,
    has_free=False,  # the exit status is a fixed word, never the task's text
    settings=_CLONE_SETTINGS,
    task_post=f"/nodes/{NODE}/qemu/{VMID}/clone",
    guard_reads=_CLONE_GUARD_READS,
)
_CT_CLONE_UPID = make_upid(NODE, "vzclone", "200")
SCENARIOS["pve_clone_container"] = Scenario(
    {
        "node": NODE,
        "vmid": 200,
        "new_vmid": 250,
        "storage": "local-lvm",
        "confirm": f"clone lxc 200 on {NODE} to 250",
        "wait": True,
        "timeout_s": 1,
    },
    _task_path("status", _CT_CLONE_UPID),
    _task_status,
    has_free=False,  # the exit status is a fixed word, never the task's text
    settings=_CLONE_SETTINGS,
    task_post=f"/nodes/{NODE}/lxc/200/clone",
    guard_reads=(
        "/cluster/resources",
        f"/nodes/{NODE}/storage",
        f"/nodes/{NODE}/lxc/200/config",
        f"/nodes/{NODE}/status",
        f"/nodes/{NODE}/tasks",
        "/cluster/nextid",  # T-267: the free-number read
    ),
    upid=_CT_CLONE_UPID,
    prepare=lambda fake: setattr(fake.guest(200), "status", "stopped"),
)


def _power(kind: str, action: str) -> Scenario:
    """A power tool that waits, so the task status record it returns gets the corpus."""
    return Scenario(
        {"node": NODE, "vmid": VMID, "wait": True, "timeout_s": 1},
        _task_path("status"),
        _task_status,
        has_free=True,
        settings=SCENARIOS["pve_create_snapshot"].settings,
        task_post=_vm_path(kind, f"status/{action}"),
    )


for _kind, _suffix in (("qemu", "vm"), ("lxc", "container")):
    _actions = ["start", "shutdown", "stop", "reboot"]
    if _kind == "qemu":
        _actions += ["suspend", "resume"]  # T-155: VM only
    for _action in _actions:
        SCENARIOS[f"pve_{_action}_{_suffix}"] = _power(_kind, _action)


# T-156: the answer to the DELETE is ignored (K-2), so what is planted there never surfaces; the
# output is the validated task handle and a flag, no Proxmox text at all. The task is the
# token's own, as the tool requires.
_OWN_UPID = make_upid(NODE, "qmstart", str(VMID), user="mcp@pve!qa-canary")
SCENARIOS["pve_stop_task"] = Scenario(
    {"node": NODE, "upid": _OWN_UPID},
    None,
    lambda ps: None,
    settings=SCENARIOS["pve_create_snapshot"].settings,
    task_post=f"/nodes/{NODE}/tasks/{quote(_OWN_UPID, safe='')}",
    task_method="DELETE",
)


def _config_update(kind: str, noun: str) -> Scenario:
    """A synchronous change: whatever Proxmox answers, none of it may be returned."""
    return Scenario(
        {
            "node": NODE,
            "vmid": VMID,
            "confirm": f"update {noun} {VMID} on {NODE}",
            "cores": 2,
        },
        None,
        _vm_status,
        settings={
            "tier": "destructive",
            "confirm_destructive": "client",  # the harness client cannot show a question
            "mutations_per_minute": 600,
            "mutations_per_session": 1000,
        },
        put=_vm_path(kind, "config"),
    )


SCENARIOS["pve_update_vm_config"] = _config_update("qemu", "vm")
SCENARIOS["pve_update_container_config"] = _config_update("lxc", "container")


def _stopped(p: Plant) -> Any:
    return _x({"status": "stopped", "name": p.short, "lock": p.short, "tags": p.short})


def _unprotected(p: Plant) -> Any:
    return _x({"name": p.short, "hostname": p.short, "description": p.free, "digest": p.short})


def _destructive(
    method: str,
    tail: str,
    kind: str,
    args: dict[str, Any],
    pre_reads: dict[str, Callable[[Plant], Any]],
) -> Scenario:
    """A destructive tool that waits. Confirmation is left to the client (no elicitation here)."""
    settings = {**SCENARIOS["pve_create_snapshot"].settings, "tier": "destructive"}
    return Scenario(
        {"node": NODE, "vmid": VMID, "wait": True, "timeout_s": 1, **args},
        _task_path("status"),
        _task_status,
        has_free=True,
        settings={**settings, "confirm_destructive": "client"},
        task_post=f"/nodes/{NODE}/{kind}/{VMID}{tail}",
        task_method=method,
        pre_reads={_vm_path(kind, read): build for read, build in pre_reads.items()},
    )


for _kind, _suffix in (("qemu", "vm"), ("lxc", "container")):
    SCENARIOS[f"pve_delete_{_suffix}"] = _destructive(
        "DELETE",
        "",
        _kind,
        {"confirm": f"delete {_suffix} {VMID} on {NODE}"},
        {"status/current": _stopped, "config": _unprotected},
    )
SCENARIOS["pve_rollback_snapshot"] = _destructive(
    "POST",
    "/snapshot/snap1/rollback",
    "qemu",
    {
        "guest_type": "qemu",
        "snapname": "snap1",
        "confirm": f"rollback qemu {VMID} on {NODE} to snap1",
    },
    {"config": _unprotected},
)
SCENARIOS["pve_delete_snapshot"] = _destructive(
    "DELETE",
    "/snapshot/snap1",
    "qemu",
    {
        "guest_type": "qemu",
        "snapname": "snap1",
        "confirm": f"delete snapshot snap1 of qemu {VMID} on {NODE}",
    },
    {},
)


# --------------------------------------------------------------------------- helpers


def _resource_storage(ps: Sequence[Plant]) -> Any:
    return [
        _x(
            {
                "type": "storage",
                "id": f"{LEAK}/{p.short}",
                "storage": "local",
                "node": NODE,
                "status": p.short,
                "plugintype": p.short,
                "content": p.short,
                "shared": 1,
                "disk": 1,
                "maxdisk": 9,
            }
        )
        for p in ps
    ]


def _resource_node(ps: Sequence[Plant]) -> Any:
    return [
        _x({"type": "node", "id": f"{LEAK}/{p.short}", "node": NODE, "status": p.short,
            "level": p.short, "cpu": 0.5, "maxcpu": 4})
        for p in ps
    ]  # fmt: skip


EXTRA_KINDS: dict[str, Scenario] = {
    # `pve_list_cluster_resources` has one scenario above (type vm); its other two kinds read
    # other rows of the same route and are swept here (T-159 F-3).
    "pve_list_cluster_resources[storage]": Scenario(
        {"type": "storage"}, "/cluster/resources", _resource_storage, out_key="resources"
    ),
    "pve_list_cluster_resources[node]": Scenario(
        {"type": "node"}, "/cluster/resources", _resource_node, out_key="resources"
    ),
}
EXTRA_TOOL = "pve_list_cluster_resources"


def _plant(fake: FakePVE, sc: Scenario, plants: Sequence[Plant]) -> None:
    fake.clear_injections()  # the first matching injection wins, so never stack them
    if sc.prepare is not None:
        sc.prepare(fake)
    if sc.path is not None:
        fake.set_json("GET", sc.path, sc.build(plants))
    for path, build in sc.pre_reads.items():
        fake.set_json("GET", path, build(plants[0]))
    if sc.task_post is not None:
        fake.set_json(sc.task_method, sc.task_post, sc.upid)
    if sc.put is not None:
        fake.set_json("PUT", sc.put, sc.build(plants))


def _walk(obj: Any, path: tuple[str, ...] = ()) -> Iterator[tuple[tuple[str, ...], str]]:
    """Every string leaf with the dict keys leading to it (list indexes are not in the path)."""
    if isinstance(obj, str):
        yield path, obj
    elif isinstance(obj, dict):
        for key, value in obj.items():
            yield from _walk(value, (*path, str(key)))
    elif isinstance(obj, list):
        for value in obj:
            yield from _walk(value, path)


def _keys(obj: Any) -> Iterator[str]:
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield str(key)
            yield from _keys(value)
    elif isinstance(obj, list):
        for value in obj:
            yield from _keys(value)


def _items(obj: Any) -> Iterator[tuple[str, Any]]:
    """Every (key, value) pair of nested dicts."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield str(key), value
            yield from _items(value)
    elif isinstance(obj, list):
        for value in obj:
            yield from _items(value)


def _cap_for(path: tuple[str, ...]) -> int:
    if UNTRUSTED_KEY in path:
        return FREE_TEXT_MAX
    if path and (path[-1] in NAME_KEYS or path[-1] == "tags"):
        return NAME_MAX
    return SHORT_TEXT_MAX


def _text_blocks(result: Any) -> list[str]:
    return [c.text for c in result.content if hasattr(c, "text")]


def _everywhere(result: Any) -> str:
    return json.dumps(result.structured_content) + "".join(_text_blocks(result))


def _invariants(result: CallToolResult, *, include_text: bool) -> list[str]:
    """Output-safety violations in one successful result (empty means safe)."""
    bad: list[str] = []
    sc_out = result.structured_content
    if result.is_error or not isinstance(sc_out, dict):
        return [f"not a successful structured result: {sc_out!r:.200}"]
    # SR-25: the fixed notice, once, at the top, never forgeable.
    if sc_out.get(NOTICE_KEY) != UNTRUSTED_NOTICE:
        bad.append(f"{NOTICE_KEY} missing or wrong: {sc_out.get(NOTICE_KEY)!r:.80}")
    if list(_keys(sc_out)).count(NOTICE_KEY) != 1:
        bad.append(f"{NOTICE_KEY} appears more than once")
    everywhere = _everywhere(result)
    if LEAK in everywhere:
        bad.append("sensitive or unknown upstream field leaked")
    # The text block carries the same document as the structured content.
    blocks = _text_blocks(result)
    if not blocks or any(json.loads(b) != sc_out for b in blocks):
        bad.append("content block differs from structured_content")
    for path, value in _walk(sc_out):
        in_free = UNTRUSTED_KEY in path
        hits = h.forbidden_chars(value, multiline=in_free) + h.suspicious_chars(value)
        if hits:
            bad.append(f"{'.'.join(path)}: SR-23 code points {hits[:3]}")
        if len(value) > _cap_for(path):
            bad.append(f"{'.'.join(path)}: {len(value)} chars over cap {_cap_for(path)}")
        if FREE_MARK in value and not in_free:
            bad.append(f"{'.'.join(path)}: free text outside {UNTRUSTED_KEY}")
    for blk in blocks:
        hits = h.forbidden_chars(blk, multiline=True)
        if hits:
            bad.append(f"content block has raw SR-23 code points {hits[:3]}")
    if not include_text:
        if any(v for k, v in _items(sc_out) if k == UNTRUSTED_KEY):
            bad.append(f"{UNTRUSTED_KEY} filled while free text is off")
        if FREE_MARK in everywhere:
            bad.append("free text present while free text is off")
    return bad


def _free_marks(result: Any) -> set[str]:
    found: set[str] = set()
    for path, value in _walk(result.structured_content):
        if UNTRUSTED_KEY in path:
            found.update(re.findall(rf"{FREE_MARK}(\d{{3}})\|", value))
    return found


async def _run(
    harness: HarnessFactory,
    fake: FakePVE,
    tool: str,
    groups: Sequence[Sequence[Plant]],
    *,
    scenario: Scenario | None = None,
    **settings: Any,
) -> list[tuple[Sequence[Plant], CallToolResult]]:
    """Call *tool* once per group of plants, over one MCP session (it is the slow part)."""
    sc = scenario or SCENARIOS[tool]
    settings = {**sc.settings, **settings}
    out: list[tuple[Sequence[Plant], CallToolResult]] = []
    if sc.harness_kw is not None:  # the plant is a server setting: one server per plant
        for plants in groups:
            hn = harness(**sc.harness_kw(plants[0]), **settings)
            async with Client(hn.server) as client:
                out.append((plants, await client.call_tool(tool, sc.args)))
        return out
    async with Client(harness(**settings).server) as client:
        for plants in groups:
            _plant(fake, sc, plants)
            out.append((plants, await client.call_tool(tool, sc.args)))
    return out


def _groups(sc: Scenario) -> list[list[Plant]]:
    """One call with every plant as a row for list tools; one call per plant otherwise."""
    return [PLANTS] if sc.out_key else [[p] for p in PLANTS]


# --------------------------------------------------------------------------- guard


def test_every_registered_tool_has_a_scenario() -> None:
    # The M6 stubs return nothing yet; each tool story adds its scenario and leaves M6_STUBS.
    registered = {s.name for s in REGISTRY.specs} - M6_STUBS
    assert registered - SCENARIOS.keys() == set(), "tool(s) without an untrusted-output scenario"
    assert SCENARIOS.keys() - registered == set(), "scenario(s) for tools that no longer exist"


async def test_every_scenario_tool_is_callable_at_its_tier(
    harness: HarnessFactory,
) -> None:
    default = await harness().tool_names()
    assert {t for t, sc in SCENARIOS.items() if not sc.settings} <= default
    for tool, sc in SCENARIOS.items():
        if sc.settings:
            assert tool in await harness(**sc.settings).tool_names()


def test_corpus_is_what_the_suite_assumes() -> None:
    ids = {p.id for p in PLANTS}
    assert len(PLANTS) > 50
    assert len(ids) == len(PLANTS)
    assert any(h.forbidden_chars(p.short) for p in PLANTS), "corpus must hold SR-23 code points"
    assert any(len(p.short) > FREE_TEXT_MAX for p in PLANTS), "corpus must exceed every cap"


# --------------------------------------------------------------------------- SR-24 / SR-25 / SR-23


@pytest.mark.parametrize("tool", sorted(SCENARIOS))
async def test_corpus_with_free_text_off(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    sc = SCENARIOS[tool]
    problems: list[str] = []
    for plants, result in await _run(
        harness, fake_pve, tool, _groups(sc), include_untrusted_text=False
    ):
        label = "list" if sc.out_key else plants[0].id
        problems += [f"{label}: {m}" for m in _invariants(result, include_text=False)]
    assert not problems, problems[:10]


@pytest.mark.parametrize("tool", sorted(SCENARIOS))
async def test_corpus_with_free_text_on(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    sc = SCENARIOS[tool]
    problems: list[str] = []
    for plants, result in await _run(
        harness, fake_pve, tool, _groups(sc), include_untrusted_text=True
    ):
        label = "list" if sc.out_key else plants[0].id
        problems += [f"{label}: {m}" for m in _invariants(result, include_text=True)]
        if sc.has_free:
            # Opting in must deliver every planted free-text value, under untrusted_text only.
            want = {f"{p.index:03d}" for p in plants}
            got = _free_marks(result)
            if got != want:
                problems.append(f"{label}: free text delivered for {len(got)}/{len(want)} plants")
    assert not problems, problems[:10]


@pytest.mark.parametrize(
    "tool", sorted(t for t, sc in SCENARIOS.items() if not sc.has_free and not sc.out_key)
)
async def test_tools_without_free_text_never_emit_untrusted_text(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    [(_, result)] = await _run(harness, fake_pve, tool, [PLANTS[:1]], include_untrusted_text=True)
    assert UNTRUSTED_KEY not in set(_keys(result.structured_content))


@pytest.mark.parametrize("variant", sorted(EXTRA_KINDS))
@pytest.mark.parametrize("free_text", [False, True], ids=["free-text-off", "free-text-on"])
async def test_the_other_kinds_of_cluster_resources_hold_the_same_invariants(
    harness: HarnessFactory, fake_pve: FakePVE, variant: str, free_text: bool
) -> None:
    sc = EXTRA_KINDS[variant]
    problems: list[str] = []
    for _, result in await _run(
        harness,
        fake_pve,
        EXTRA_TOOL,
        _groups(sc),
        scenario=sc,
        include_untrusted_text=free_text,
    ):
        problems += _invariants(result, include_text=free_text)
        assert UNTRUSTED_KEY not in set(_keys(result.structured_content))  # no free text here
    assert not problems, problems[:10]


@pytest.mark.parametrize("variant", sorted(EXTRA_KINDS))
async def test_the_other_kinds_of_cluster_resources_are_capped_and_flagged(
    harness: HarnessFactory, fake_pve: FakePVE, variant: str
) -> None:
    sc = EXTRA_KINDS[variant]
    hn = harness(include_untrusted_text=True, max_list_items=5)
    _plant(fake_pve, sc, PLANTS[:12])
    out = hn.ok(await hn.call(EXTRA_TOOL, sc.args))
    assert len(out["resources"]) == 5
    assert out["truncated"] is True
    assert out["total"] > 5


# --------------------------------------------------------------------------- SR-29


@pytest.mark.parametrize("tool", sorted(t for t, sc in SCENARIOS.items() if sc.out_key))
async def test_list_cap_holds_and_is_flagged(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    sc = SCENARIOS[tool]
    assert sc.out_key is not None
    cap, rows = 5, PLANTS[:12]
    settings: dict[str, Any] = {"include_untrusted_text": True, **sc.settings}
    if sc.cap_by_setting:
        settings["max_list_items"] = cap
    hn = harness(**settings)
    _plant(fake_pve, sc, rows)
    result = await hn.call(tool, {**sc.args, **sc.cap_args})
    out = hn.ok(result)
    # +1 for the snapshot list's trailing "current" entry, which is built after the rows
    assert len(out[sc.out_key]) == cap
    assert out["truncated"] is True
    if "total" in out:
        assert out["total"] > cap


# --------------------------------------------------------------------------- SR-06


@dataclass(frozen=True)
class Poison:
    """An upstream identifier that, when invalid, must fail the call and trigger no new request."""

    tool: str
    key: str
    kind: h.IdentifierKind
    build: Callable[[Any], Any]
    args: dict[str, Any] = field(default_factory=dict)


def _poison_rows(builder: Callable[[Sequence[Plant]], Any], patch: Callable[[Any], Any]) -> Any:
    """Two valid rows from *builder*; the second gets *patch* (fail closed)."""
    rows = builder(PLANTS[:2])
    rows[1] = patch(rows[1])
    return rows


def _poison(
    tool: str, field_: str, kind: h.IdentifierKind, builder: Callable[[Sequence[Plant]], Any]
) -> Poison:
    return Poison(
        tool,
        field_,
        kind,
        lambda bad: _poison_rows(builder, lambda row: {**row, field_: bad}),
        SCENARIOS[tool].args,
    )


def _cluster_poison(bad: Any) -> Any:
    entries = _cluster(PLANTS[:2])
    entries[-1] = {**entries[-1], "name": bad}
    return entries


POISONS = [
    _poison("pve_list_nodes", "node", "node", _nodes),
    Poison("pve_get_cluster_status", "name", "node", _cluster_poison, {}),
    _poison("pve_list_vms", "node", "node", _guest_rows("qemu")),
    _poison("pve_list_vms", "vmid", "vmid", _guest_rows("qemu")),
    _poison("pve_list_cluster_resources", "node", "node", _guest_rows("qemu")),
    _poison("pve_list_cluster_resources", "vmid", "vmid", _guest_rows("qemu")),
    Poison(
        EXTRA_TOOL,
        "storage",
        "storage",
        lambda bad: _poison_rows(_resource_storage, lambda row: {**row, "storage": bad}),
        {"type": "storage"},
    ),
    Poison(
        EXTRA_TOOL,
        "node",
        "node",
        lambda bad: _poison_rows(_resource_storage, lambda row: {**row, "node": bad}),
        {"type": "storage"},
    ),
    Poison(
        EXTRA_TOOL,
        "node",
        "node",
        lambda bad: _poison_rows(_resource_node, lambda row: {**row, "node": bad}),
        {"type": "node"},
    ),
    _poison("pve_list_containers", "node", "node", _guest_rows("lxc")),
    _poison("pve_list_containers", "vmid", "vmid", _guest_rows("lxc")),
    _poison("pve_list_snapshots", "name", "snapshot", _snapshots),
    _poison("pve_list_snapshots", "parent", "snapshot", _snapshots),
    _poison("pve_list_storage", "storage", "storage", _storage),
    _poison("pve_list_storage_content", "vmid", "vmid", _storage_content),
    _poison("pve_list_tasks", "node", "node", _tasks),
    _poison("pve_list_tasks", "upid", "upid", _tasks),
]


OVERLONG_LEAVES_THE_ROW_OUT = {"node": 63, "snapshot": 40, "upid": 256}
"""Identifier kinds whose value over the cap removes its row and does not fail the call (T-256).
Literals, not read from src/; tests/security/test_identifier_scoping.py covers the other half."""


def _poison_values(kind: h.IdentifierKind) -> list[h.HostileValue]:
    # "current" is the snapshot list's live-state pseudo-entry: legitimate upstream data.
    cap = OVERLONG_LEAVES_THE_ROW_OUT.get(kind)
    return [
        v
        for v in h.invalid_identifiers(kind)
        if v.value != "current"
        and not (cap is not None and isinstance(v.value, str) and len(v.value) > cap)
    ]


def _fragments(value: Any) -> list[str]:
    """Substrings of a hostile identifier that must not show up in a request path or error."""
    text = value if isinstance(value, str) else str(value)
    out = [text[:64]] if len(text) >= 8 else []
    out += [f for f in ("../", "%2e", "%2E", "%2F", "%2f") if f in text]
    return out


@pytest.mark.parametrize(
    "poison",
    POISONS,
    ids=lambda p: f"{p.tool}.{p.key}" + (f"[{p.args['type']}]" if p.tool == EXTRA_TOOL else ""),
)
async def test_invalid_upstream_identifier_fails_closed_without_follow_up(
    harness: HarnessFactory, fake_pve: FakePVE, poison: Poison
) -> None:
    sc = SCENARIOS[poison.tool]
    assert sc.path is not None
    hn = harness(include_untrusted_text=True)
    problems: list[str] = []
    async with Client(hn.server) as client:
        for bad in _poison_values(poison.kind):
            fake_pve.clear_injections()
            fake_pve.reset_requests()
            fake_pve.set_json("GET", sc.path, poison.build(bad.value))
            result = await client.call_tool(poison.tool, poison.args)
            where = bad.reason
            err = (result.structured_content or {}).get("error")
            if not result.is_error or not isinstance(err, dict):
                problems.append(
                    f"{where}: accepted, returned {str(result.structured_content)[:80]}"
                )
                continue
            if err.get("code") != "upstream_invalid_data":
                problems.append(f"{where}: error code {err.get('code')}")
            # Exactly the one request the tool was asked to make; nothing built from the value.
            if set(fake_pve.request_paths) != {sc.path}:
                problems.append(f"{where}: requests {fake_pve.request_paths}")
            # The id is random hex, so check the server-authored fields, not the whole text.
            shown = json.dumps({k: v for k, v in err.items() if k != "correlation_id"})
            for frag in _fragments(bad.value):
                if frag in shown or any(frag in r.raw_path for r in fake_pve.requests):
                    problems.append(f"{where}: {frag!r} reused in an error or request")
    assert not problems, problems[:10]


@pytest.mark.parametrize(
    "tool",
    sorted(
        t
        for t in SCENARIOS
        if t
        in {
            "pve_get_node_status",
            "pve_get_vm_status",
            "pve_get_task_status",
            "pve_wait_for_task",
            "pve_get_container_status",
        }
        or SCENARIOS[t].task_post is not None
        or SCENARIOS[t].put is not None
    ),
)
async def test_identifiers_in_a_single_record_come_from_the_arguments(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """Upstream ``node``/``vmid``/``upid`` values in a status record are never echoed (SR-06)."""
    sc = SCENARIOS[tool]
    [(_, result)] = await _run(harness, fake_pve, tool, [PLANTS[:1]], include_untrusted_text=True)
    assert not result.is_error
    out = result.structured_content
    assert out is not None
    body = next(v for v in out.values() if isinstance(v, dict))
    for key, expected in (("node", NODE), ("vmid", VMID), ("upid", sc.args.get("upid", sc.upid))):
        if key in body:
            assert body[key] == expected, (key, body[key])
    assert ECHO not in _everywhere(result)
    assert set(fake_pve.request_paths) == {
        sc.path,
        sc.task_post,
        sc.put,
        *sc.pre_reads,
        *sc.guard_reads,
    } - {None}


# ------------------------------------------------------------------ config digest (T-277 a)
# The corpus above feeds ``digest`` one fixed valid value, so hostile text in that field was never
# tested. The rule (T-273 b): a digest is 40 or 64 hex digits, either case, matched whole on the
# raw value. Anything else makes the single read fail as upstream-invalid and nothing of the value
# is shown; a valid digest is shown whole, unchanged.

_DIGEST_TOOLS = (
    "pve_get_vm_config",
    "pve_get_container_config",
    "pve_get_vm_pending",
    "pve_get_container_pending",
)
# The pending reads show the digest too, as the "digest" row of /pending (value and pending).
# Mutants: the same two-wall mutants kill them (both reads use the one `DigestStr`). The schema
# pattern alone, with the validator intact, is guarded by `test_the_schema_shows_the_digest_form`
# in test_label_clip.py and by the output-model golden, not by the cases here.
_FIXED_ERROR_MESSAGE = "Proxmox returned data that failed validation."
_HEX40 = "0123456789abcdef" * 2 + "01234567"
_HEX64 = "0123456789abcdef" * 4
_DIGEST_SMUGGLING = {
    # Each value becomes a valid digest if cleaned first: the form is checked on the raw value.
    "zero-width space inside": _HEX40[:20] + "​" + _HEX40[20:],
    "bidi override around": "‮" + _HEX40 + "‬",
    "control character inside": _HEX40[:10] + "\x07" + _HEX40[10:],
    "escape sequence inside": _HEX40[:10] + "\x1b[0m" + _HEX40[10:],
    "newline at the end": _HEX40 + "\n",
    "space at the start": " " + _HEX40,
    "fullwidth digits (NFKC gives hex)": "\uff10\uff11" + _HEX40[2:],
    "fullwidth letters (NFKC gives hex)": "\uff41" + _HEX40[1:],
    "arabic-indic digit (not ASCII)": "\u0660" + _HEX40[1:],
    "unicode tag characters": _HEX40 + "\U000e0041",
    "length 39": _HEX40[:39],
    "length 41": _HEX40 + "0",
    "length 63": _HEX64[:63],
    "length 65": _HEX64 + "0",
    "length 128": _HEX64 * 2,
    "non-hex letter": "g" + _HEX40[1:],
    "mask text of the same length": "*" * 40,
    "empty": "",
}
_DIGEST_VALID = {
    "40 lower": _HEX40,
    "64 lower": _HEX64,
    "40 upper": _HEX40.upper(),
    "64 mixed case": "AbCdEf0123456789" * 4,
}


def _digest_config(tool: str, digest: Any) -> Any:
    conf = SCENARIOS[tool].build(PLANTS[:1])
    if isinstance(conf, list):  # a /pending answer: rows of key, value, pending
        return [
            {**row, "value": digest, "pending": digest} if row.get("key") == "digest" else row
            for row in conf
        ]
    return {**conf, "digest": digest}


async def _digest_call(
    harness: HarnessFactory, fake: FakePVE, tool: str, digest: Any
) -> tuple[CallToolResult, list[str]]:
    sc = SCENARIOS[tool]
    assert sc.path is not None
    fake.clear_injections()
    fake.reset_requests()
    fake.set_json("GET", sc.path, _digest_config(tool, digest))
    hn = harness(include_untrusted_text=True)
    async with Client(hn.server) as client:
        result = await client.call_tool(tool, sc.args)
    return result, list(fake.request_paths)


def _assert_refused_without_the_value(result: CallToolResult, value: Any, label: str) -> None:
    err = (result.structured_content or {}).get("error")
    assert result.is_error, f"{label}: accepted"
    assert isinstance(err, dict), label
    assert err.get("code") == "upstream_invalid_data", label
    # The error is the server's fixed text. Its correlation id is random hex, so the value is
    # looked for in the server-authored fields only, never in the whole error (RA-35): a short
    # fragment could otherwise match the random id by chance.
    fixed = {k: v for k, v in err.items() if k != "correlation_id"}
    assert fixed["message"] == _FIXED_ERROR_MESSAGE, label
    text = value if isinstance(value, str) else repr(value)
    shown = json.dumps(fixed) + "".join(_text_blocks(result)).replace(
        json.dumps(err.get("correlation_id")), ""
    )
    if len(text) >= 8:  # a shorter value could match the fixed words by chance
        assert text[:64] not in shown, label
    assert set(result.structured_content or {}) == {"error"}, label  # no config, no digest


@pytest.mark.parametrize("tool", _DIGEST_TOOLS)
async def test_a_hostile_digest_fails_the_single_read_and_none_of_it_is_shown(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """Every string of the hostile corpus, as the digest, fails the read as upstream-invalid.

    Mutants: the digest form check removed (`_identifier_validator(DIGEST_MAX)` with no form);
    the validator returning any string up to 64 characters unchanged. Both let the corpus through.
    """
    sc = SCENARIOS[tool]
    form = re.compile(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", re.ASCII)
    problems: list[str] = []
    for plant in PLANTS:
        assert not form.fullmatch(plant.short), plant.id  # the corpus holds no valid digest
        result, paths = await _digest_call(harness, fake_pve, tool, plant.short)
        try:
            _assert_refused_without_the_value(result, plant.short, plant.id)
        except AssertionError as exc:
            problems.append(str(exc)[:80])
        if paths != [sc.path]:  # exactly one request: a repeated GET would show here
            problems.append(f"{plant.id}: requests {paths}")
    assert not problems, problems[:10]


@pytest.mark.parametrize("tool", _DIGEST_TOOLS)
@pytest.mark.parametrize("label", sorted(_DIGEST_SMUGGLING))
async def test_a_digest_that_cleaning_would_turn_into_a_valid_one_is_refused(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, label: str
) -> None:
    """The regression class: cleaning first, then matching, shows a plausible wrong digest.

    Mutant: the form matched on the cleaned value only (the raw check removed): the cases whose
    cleaned form is a valid digest then succeed and show it."""
    value = _DIGEST_SMUGGLING[label]
    result, paths = await _digest_call(harness, fake_pve, tool, value)
    _assert_refused_without_the_value(result, value, label)
    assert paths == [SCENARIOS[tool].path], label  # exactly one request


@pytest.mark.parametrize("tool", _DIGEST_TOOLS)
@pytest.mark.parametrize("label", sorted(_DIGEST_VALID))
async def test_a_valid_digest_is_shown_whole_and_unchanged(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, label: str
) -> None:
    value = _DIGEST_VALID[label]
    result, paths = await _digest_call(harness, fake_pve, tool, value)
    assert not result.is_error, label
    assert paths == [SCENARIOS[tool].path], label  # exactly one request
    digests = [v for k, v in _items(result.structured_content) if k == "digest"]
    assert digests, label  # shown at least once (a pending read shows it twice)
    assert set(digests) == {value}, label  # compared whole, not searched in text
