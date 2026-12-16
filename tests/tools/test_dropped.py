"""The integer ``dropped`` on every list output that can leave a row out (T-256.1, D-B).

``dropped`` is the number of rows that passed every scope decision (node, VMID, pool and
storage allowlists, the pool snapshot, the by-ID validity filter for tasks) and were then left
out whole for an over-cap or unusable identifier. ``total`` keeps its meaning: rows that passed
the scope decisions, left-out rows included. Rows hidden by a scope decision are in neither.

The caps used here are literals (node 63, snapshot name 40, volume ID 256, task ID node 63).
"""

from __future__ import annotations

import json
import logging
import typing
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import pytest
from tests.fakes.pve import FakePVE, make_upid
from tests.tools.conftest import HarnessFactory

from proxmox_mcp.output import ToolOutput
from proxmox_mcp.tools import REGISTRY

NODE = "pve1"
LONG_NODE = "n" * 64  # one over the 63-character node cap
LONG_VOLID = "local:iso/" + "v" * 300
LONG_SNAP = "s" * 41  # one over the 40-character snapshot cap
LOG_LINE = "rows left out for an over-cap identifier: %d"

Rows = list[dict[str, Any]]


def _vm(i: int, node: str = NODE, kind: str = "qemu", **extra: Any) -> dict[str, Any]:
    return {
        "type": kind,
        "vmid": 100 + i,
        "node": node,
        "name": f"g{i}",
        "status": "running",
        **extra,
    }


def _task(i: int, node: str = NODE, vmid: int = 100, task_id: str | None = None) -> dict[str, Any]:
    upid = make_upid(NODE, "qmstart", str(vmid), pid=0x1000 + i)
    return {
        "upid": upid,
        "node": node,
        "type": "qmstart",
        "user": "root@pam",
        "id": str(vmid) if task_id is None else task_id,
        "pid": 1,
        "starttime": 1,
        "endtime": 2,
        "status": "OK",
    }


@dataclass(frozen=True)
class ListTool:
    """One list tool: how to call it, what it reads, and how to build good and bad rows."""

    tool: str
    out_key: str
    path: str
    good: Callable[[int], dict[str, Any]]
    bad: Callable[[], dict[str, Any]] | None
    """A row that passes the scope decisions and has an over-cap identifier; ``None`` where no
    such row can exist (the model has no identifier field that a row can be left out for)."""
    args: dict[str, Any] = field(default_factory=dict)
    settings: dict[str, Any] = field(default_factory=dict)
    extra_rows: Rows = field(default_factory=list)
    """Rows that are not that kind of object at all (removed before the page, uncounted)."""
    wrap: Callable[[Rows], Any] = lambda rows: rows


STAMP = "2026_12_01-03_00_00"


def _backup(i: int) -> dict[str, Any]:
    vmid = 100 + i
    return {"volid": f"bk:backup/vzdump-qemu-{vmid}-{STAMP}.vma.zst", "content": "backup"}


def _cluster_entries(rows: Rows) -> Rows:
    return [{"type": "cluster", "name": "c1", "nodes": len(rows), "quorate": 1}, *rows]


TOOLS: list[ListTool] = [
    ListTool("pve_list_vms", "vms", "/cluster/resources", _vm, lambda: _vm(50, node=LONG_NODE)),
    ListTool(
        "pve_list_containers",
        "containers",
        "/cluster/resources",
        lambda i: _vm(i, kind="lxc"),
        lambda: _vm(50, node=LONG_NODE, kind="lxc"),
    ),
    ListTool(
        "pve_list_nodes",
        "nodes",
        "/nodes",
        lambda i: {"node": f"pve{i}", "status": "online"},
        lambda: {"node": LONG_NODE, "status": "online"},
    ),
    ListTool(
        "pve_get_cluster_status",
        "nodes",
        "/cluster/status",
        lambda i: {"type": "node", "name": f"pve{i}", "online": 1, "nodeid": i},
        lambda: {"type": "node", "name": LONG_NODE, "online": 1, "nodeid": 50},
        wrap=_cluster_entries,
    ),
    ListTool(
        "pve_list_cluster_resources",
        "resources",
        "/cluster/resources",
        lambda i: {"type": "node", "node": f"pve{i}", "status": "online"},
        lambda: {"type": "node", "node": LONG_NODE, "status": "online"},
        args={"type": "node"},
    ),
    ListTool(
        "pve_list_storage",
        "storages",
        f"/nodes/{NODE}/storage",
        lambda i: {"storage": f"st{i}", "type": "dir", "content": "iso"},
        None,
        args={"node": NODE},
    ),
    ListTool(
        "pve_list_storage_content",
        "volumes",
        f"/nodes/{NODE}/storage/local/content",
        lambda i: {"volid": f"local:iso/{i}.iso", "content": "iso", "size": 1},
        lambda: {"volid": LONG_VOLID, "content": "iso", "size": 1},
        args={"node": NODE, "storage": "local"},
    ),
    ListTool(
        "pve_list_backups",
        "backups",
        f"/nodes/{NODE}/storage/bk/content",
        _backup,
        None,
        args={"node": NODE, "storage": "bk"},
        settings={"backup_tools": True, "allowed_storages": ["bk"]},
        extra_rows=[
            {"volid": "bk:backup/not-a-vzdump-name.tar", "content": "backup"},
            {"volid": "bk:iso/other.iso", "content": "iso"},
        ],
    ),
    ListTool(
        "pve_list_snapshots",
        "snapshots",
        f"/nodes/{NODE}/qemu/100/snapshot",
        lambda i: {"name": f"snap{i}", "snaptime": i},
        lambda: {"name": LONG_SNAP, "snaptime": 99},
        args={"node": NODE, "guest_type": "qemu", "vmid": 100},
        extra_rows=[{"name": "current", "parent": "snap0"}],
    ),
    ListTool(
        "pve_list_tasks",
        "tasks",
        f"/nodes/{NODE}/tasks",
        lambda i: _task(i),
        lambda: _task(50, node=LONG_NODE),
        args={"node": NODE},
    ),
]
BY_TOOL = {t.tool: t for t in TOOLS}


def _data(lt: ListTool, good: int, *, bad_at: int | None = None) -> Any:
    rows = [lt.good(i) for i in range(good)]
    if bad_at is not None:
        assert lt.bad is not None
        rows.insert(bad_at, lt.bad())
    return lt.wrap(rows + [dict(r) for r in lt.extra_rows])


async def _run(
    harness: HarnessFactory, fake: FakePVE, lt: ListTool, data: Any, **settings: Any
) -> dict[str, Any]:
    fake.clear_injections()
    fake.reset_requests()
    fake.set_json("GET", lt.path, data)
    h = harness(**{**lt.settings, **settings})
    return h.ok(await h.call(lt.tool, lt.args))


def _ids(items: list[ListTool]) -> list[str]:
    return [t.tool for t in items]


def _check_invariants(out: dict[str, Any], lt: ListTool) -> None:
    rows = out[lt.out_key]
    assert isinstance(out["dropped"], int)
    if out["truncated"]:
        assert len(rows) + out["dropped"] <= out["total"]
    else:
        assert len(rows) + out["dropped"] == out["total"]


# ------------------------------------------------------------------ one test over every list tool


def test_the_table_names_every_list_tool_with_a_dropped_property() -> None:
    """The ten outputs of the design note, literally; a new list output must be added here."""
    expected = {
        "pve_list_vms", "pve_list_containers", "pve_list_nodes", "pve_get_cluster_status",
        "pve_list_cluster_resources", "pve_list_storage", "pve_list_storage_content",
        "pve_list_backups", "pve_list_snapshots", "pve_list_tasks",
    }  # fmt: skip
    assert {t.tool for t in TOOLS} == expected
    with_dropped = set()
    for spec in REGISTRY.specs:
        ret = typing.get_type_hints(spec.handler)["return"]
        assert issubclass(ret, ToolOutput)
        if "dropped" in ret.model_fields:
            with_dropped.add(spec.name)
    assert with_dropped == expected  # the metrics outputs and the task log have none


def test_the_shape_is_an_unbounded_integer_with_default_zero_and_not_required() -> None:
    for spec in REGISTRY.specs:
        ret = typing.get_type_hints(spec.handler)["return"]
        schema = ret.model_json_schema()
        prop = schema["properties"].get("dropped")
        if spec.name in BY_TOOL:
            assert prop == {"default": 0, "title": "Dropped", "type": "integer"}, spec.name
            assert "dropped" not in schema.get("required", []), spec.name
        else:
            assert prop is None, spec.name


@pytest.mark.parametrize("lt", TOOLS, ids=_ids(TOOLS))
async def test_dropped_is_present_and_zero_when_no_row_is_left_out(
    harness: HarnessFactory, fake_pve: FakePVE, lt: ListTool
) -> None:
    out = await _run(harness, fake_pve, lt, _data(lt, 3))
    assert out["dropped"] == 0  # a KeyError here is the failure when the property is missing
    assert len(out[lt.out_key]) >= 3
    _check_invariants(out, lt)


@pytest.mark.parametrize("lt", [t for t in TOOLS if t.bad is not None], ids=lambda t: t.tool)
async def test_a_row_left_out_for_an_identifier_is_in_total_and_in_dropped(
    harness: HarnessFactory, fake_pve: FakePVE, lt: ListTool, caplog: pytest.LogCaptureFixture
) -> None:
    clean = await _run(harness, fake_pve, lt, _data(lt, 3))
    with caplog.at_level(logging.INFO, logger="proxmox_mcp.tools"):
        out = await _run(harness, fake_pve, lt, _data(lt, 3, bad_at=1))
    assert out["dropped"] == 1
    assert out["total"] == clean["total"] + 1
    assert len(out[lt.out_key]) == len(clean[lt.out_key])
    assert out["truncated"] is False
    _check_invariants(out, lt)
    # the one log line carries the same count and no value
    lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("rows left out")]
    assert lines == [LOG_LINE % out["dropped"]]
    assert LONG_NODE not in caplog.text
    assert "v" * 300 not in caplog.text


@pytest.mark.parametrize("lt", [t for t in TOOLS if t.bad is not None], ids=lambda t: t.tool)
async def test_when_the_list_is_cut_dropped_covers_the_rows_examined(
    harness: HarnessFactory, fake_pve: FakePVE, lt: ListTool
) -> None:
    data = _data(lt, 6, bad_at=0)
    whole = await _run(harness, fake_pve, lt, data)
    out = await _run(harness, fake_pve, lt, data, max_list_items=3)
    assert out["truncated"] is True
    assert out["dropped"] == 1  # the bad row came first, so it was examined
    assert out["total"] == whole["total"]  # total stays exact
    _check_invariants(out, lt)


@pytest.mark.parametrize("lt", [t for t in TOOLS if t.bad is None], ids=lambda t: t.tool)
async def test_a_list_that_cannot_leave_a_row_out_still_reports_zero(
    harness: HarnessFactory, fake_pve: FakePVE, lt: ListTool
) -> None:
    out = await _run(harness, fake_pve, lt, _data(lt, 4), max_list_items=2)
    assert (out["dropped"], out["truncated"]) == (0, True)
    assert out["total"] == 4
    _check_invariants(out, lt)


async def test_rows_removed_before_the_page_as_not_that_kind_of_object_are_not_counted(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    lt = BY_TOOL["pve_list_backups"]
    out = await _run(harness, fake_pve, lt, _data(lt, 2))
    assert (len(out["backups"]), out["total"], out["dropped"]) == (2, 2, 0)


# ------------------------------------------------------------------ no leak through the count


@dataclass(frozen=True)
class Differential:
    id: str
    lt: ListTool
    settings: dict[str, Any]
    hidden: Callable[[], Rows]
    """Rows outside the scope of *settings*, over-cap identifiers among them."""
    base: Callable[[], Rows]


def _guest_rows(kind: str) -> Callable[[], Rows]:
    return lambda: [_vm(0, kind=kind, pool="prod"), _vm(1, kind=kind, pool="prod")]


DIFFERENTIALS: list[Differential] = [
    Differential(
        "vms-node",
        BY_TOOL["pve_list_vms"],
        {"allowed_nodes": [NODE]},
        lambda: [_vm(40, node="pve2"), _vm(41, node=LONG_NODE), _vm(42, node="x" * 5000)],
        _guest_rows("qemu"),
    ),
    Differential(
        "vms-vmid",
        BY_TOOL["pve_list_vms"],
        {"allowed_vmids": [100, 101]},
        lambda: [_vm(40), _vm(41, node=LONG_NODE), _vm(42, node="x" * 5000)],
        _guest_rows("qemu"),
    ),
    Differential(
        "vms-pool",
        BY_TOOL["pve_list_vms"],
        {"allowed_pools": ["prod"]},
        lambda: [
            _vm(40, pool="dev"),
            _vm(41, node=LONG_NODE, pool="dev"),
            _vm(42, node="x" * 5000, pool="dev"),
        ],
        _guest_rows("qemu"),
    ),
    Differential(
        "containers-node",
        BY_TOOL["pve_list_containers"],
        {"allowed_nodes": [NODE]},
        lambda: [
            _vm(40, node="pve2", kind="lxc"),
            _vm(41, node=LONG_NODE, kind="lxc"),
        ],
        _guest_rows("lxc"),
    ),
    Differential(
        "containers-vmid",
        BY_TOOL["pve_list_containers"],
        {"allowed_vmids": [100, 101]},
        lambda: [_vm(40, kind="lxc"), _vm(41, node=LONG_NODE, kind="lxc")],
        _guest_rows("lxc"),
    ),
    Differential(
        "containers-pool",
        BY_TOOL["pve_list_containers"],
        {"allowed_pools": ["prod"]},
        lambda: [_vm(41, node=LONG_NODE, kind="lxc", pool="dev")],
        _guest_rows("lxc"),
    ),
    Differential(
        "nodes-node",
        BY_TOOL["pve_list_nodes"],
        {"allowed_nodes": [NODE]},
        lambda: [{"node": "pve2", "status": "online"}, {"node": LONG_NODE, "status": "online"}],
        lambda: [{"node": NODE, "status": "online"}],
    ),
    Differential(
        "cluster-status-node",
        BY_TOOL["pve_get_cluster_status"],
        {"allowed_nodes": [NODE]},
        lambda: [
            {"type": "node", "name": "pve2", "online": 1, "nodeid": 2},
            {"type": "node", "name": LONG_NODE, "online": 1, "nodeid": 3},
        ],
        lambda: [{"type": "node", "name": NODE, "online": 1, "nodeid": 1}],
    ),
    Differential(
        "cluster-resources-node",
        BY_TOOL["pve_list_cluster_resources"],
        {"allowed_nodes": [NODE]},
        lambda: [
            {"type": "node", "node": "pve2", "status": "online"},
            {"type": "node", "node": LONG_NODE, "status": "online"},
        ],
        lambda: [{"type": "node", "node": NODE, "status": "online"}],
    ),
    Differential(
        "storage-content-vmid",
        BY_TOOL["pve_list_storage_content"],
        {"allowed_vmids": [100]},
        lambda: [
            {"volid": "local:100/vm-999-disk-0.raw", "content": "images", "vmid": 999},
            {"volid": LONG_VOLID, "content": "images", "vmid": 999},
            {"volid": LONG_VOLID, "content": "images"},  # guest content without a guest ID
        ],
        lambda: [{"volid": "local:100/vm-100-disk-0.raw", "content": "images", "vmid": 100}],
    ),
    Differential(
        "tasks-vmid",
        BY_TOOL["pve_list_tasks"],
        {"allowed_vmids": [100]},
        lambda: [
            _task(40, vmid=101),
            {**_task(41, vmid=101), "upid": "UPID:" + "x" * 4096},
            _task(42, vmid=101, node=LONG_NODE),
        ],
        lambda: [_task(0), _task(1)],
    ),
    Differential(
        "tasks-node",
        BY_TOOL["pve_list_tasks"],
        {"allowed_nodes": [NODE]},
        lambda: [_task(40, node="pve2")],
        lambda: [_task(0), _task(1)],
    ),
    Differential(
        "storage-allowlist",
        BY_TOOL["pve_list_storage"],
        {"allowed_storages": ["st0"]},
        lambda: [{"storage": "st9", "type": "dir"}, {"storage": "st8", "type": "dir"}],
        lambda: [{"storage": "st0", "type": "dir"}],
    ),
]


@pytest.mark.parametrize("case", DIFFERENTIALS, ids=lambda c: c.id)
async def test_rows_outside_the_scope_change_neither_rows_nor_total_nor_dropped(
    harness: HarnessFactory, fake_pve: FakePVE, case: Differential
) -> None:
    """Upstream data plus out-of-scope rows (over-cap identifiers among them) gives the same
    output, byte for byte, as the data without them: an allowlist hides what it hides."""
    lt = case.lt
    base_rows = case.base()
    without = await _run(harness, fake_pve, lt, lt.wrap(base_rows), **case.settings)
    with_hidden = await _run(
        harness, fake_pve, lt, lt.wrap(base_rows + case.hidden()), **case.settings
    )
    assert json.dumps(with_hidden, sort_keys=True) == json.dumps(without, sort_keys=True)
    assert without["dropped"] == 0


IN_SCOPE_OVER_CAP: list[tuple[str, dict[str, Any], Callable[[], dict[str, Any]]]] = [
    (
        "pve_list_storage_content",
        {"allowed_vmids": [100]},
        lambda: {"volid": LONG_VOLID, "content": "images", "vmid": 100},
    ),
    (
        "pve_list_vms",
        {"allowed_vmids": [100, 101]},
        lambda: _vm(0, node=LONG_NODE),  # in scope by VMID; the node is over its cap
    ),
]


@pytest.mark.parametrize(("tool", "settings", "row"), IN_SCOPE_OVER_CAP)
async def test_an_over_cap_row_that_is_in_scope_counts_under_an_allowlist(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    settings: dict[str, Any],
    row: Callable[[], dict[str, Any]],
) -> None:
    lt = BY_TOOL[tool]
    if tool == "pve_list_storage_content":
        good = [{"volid": "local:100/vm-100-disk-0.raw", "content": "images", "vmid": 100}]
    else:
        good = [_vm(1)]
    out = await _run(harness, fake_pve, lt, lt.wrap([*good, row()]), **settings)
    assert out["dropped"] == 1
    assert out["total"] == 2
    _check_invariants(out, lt)
