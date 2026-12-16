"""Identifier fields in tool output are never cut short; a list drops the row (T-256).

For every identifier-valued output field the tests feed a value of exactly the cap and a
value over it. A value at the cap is shown whole. A value over the cap is never shown in
any form, and in a list it removes that row only, never the call. The caps are literals
here, not read from ``src/``.

Fields not listed here keep their sanitizing and cap behaviour (`test_untrusted_output`).
"""

from __future__ import annotations

from typing import Any

import pytest
from mcp.client.client import Client
from tests.fakes.harness import HarnessFactory
from tests.fakes.pve import FakePVE, make_upid

NODE = "pve1"
VMID = 100
TOO_LONG_MARK = "LONGMARK"

SNAPSHOT_CAP = 40
NODE_CAP = 63
VOLID_CAP = 256
UPID_CAP = 256
TASK_ID_CAP = 128
POOL_CAP = 64


def _text(result: Any) -> str:
    return str(result.structured_content) + str(result.content)


def _padded(prefix: str, length: int) -> str:
    return prefix + "a" * (length - len(prefix))


async def _call(
    harness: HarnessFactory, fake: FakePVE, path: str, body: Any, tool: str, args: dict[str, Any]
) -> Any:
    fake.clear_injections()
    fake.reset_requests()
    fake.set_json("GET", path, body)
    async with Client(harness().server) as client:
        return await client.call_tool(tool, args)


# ------------------------------------------------------------------ snapshots

SNAP_ARGS = {"node": NODE, "guest_type": "qemu", "vmid": VMID}
SNAP_PATH = f"/nodes/{NODE}/qemu/{VMID}/snapshot"


@pytest.mark.parametrize("field", ["name", "parent"])
async def test_snapshot_identifier_over_the_cap_removes_only_its_row(
    harness: HarnessFactory, fake_pve: FakePVE, field: str
) -> None:
    long_value = _padded(TOO_LONG_MARK, SNAPSHOT_CAP + 1)
    rows: list[dict[str, Any]] = [
        {"name": "first", "snaptime": 1},
        {"name": "second", "parent": "first", "snaptime": 2},
        {"name": "third", "parent": "second", "snaptime": 3},
        {"name": "current", "parent": "third"},
    ]
    rows[1] = {**rows[1], field: long_value}
    result = await _call(harness, fake_pve, SNAP_PATH, rows, "pve_list_snapshots", SNAP_ARGS)
    assert not result.is_error, result.structured_content
    names = [s["name"] for s in result.structured_content["snapshots"]]
    assert names == ["first", "third", "current"]
    # total counts the row that was left out: total above the rows shown, truncated false
    assert result.structured_content["total"] == 4
    assert result.structured_content["truncated"] is False
    assert TOO_LONG_MARK not in _text(result)
    assert set(fake_pve.request_paths) == {SNAP_PATH}


async def test_snapshot_identifier_at_the_cap_is_shown_whole(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    at_cap = _padded("b", SNAPSHOT_CAP)
    rows = [{"name": at_cap, "snaptime": 1}, {"name": "child", "parent": at_cap, "snaptime": 2}]
    result = await _call(harness, fake_pve, SNAP_PATH, rows, "pve_list_snapshots", SNAP_ARGS)
    assert not result.is_error
    shown = result.structured_content["snapshots"]
    assert [s["name"] for s in shown] == [at_cap, "child"]
    assert shown[1]["parent"] == at_cap


async def test_snapshot_name_of_normal_length_that_is_invalid_still_fails_the_call(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    rows = [{"name": "ok", "snaptime": 1}, {"name": "bad/name", "snaptime": 2}]
    result = await _call(harness, fake_pve, SNAP_PATH, rows, "pve_list_snapshots", SNAP_ARGS)
    assert result.is_error
    assert result.structured_content["error"]["code"] == "upstream_invalid_data"


# ------------------------------------------------------------------ storage content

CONTENT_PATH = f"/nodes/{NODE}/storage/local/content"
CONTENT_ARGS = {"node": NODE, "storage": "local"}


async def test_volume_id_over_the_cap_removes_only_its_row(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    at_cap = _padded("local:iso/", VOLID_CAP)
    over = _padded(f"local:iso/{TOO_LONG_MARK}", VOLID_CAP + 1)
    rows = [
        {"volid": "local:iso/a.iso", "content": "iso", "size": 1},
        {"volid": over, "content": "iso", "size": 2},
        {"volid": at_cap, "content": "iso", "size": 3},
    ]
    result = await _call(
        harness, fake_pve, CONTENT_PATH, rows, "pve_list_storage_content", CONTENT_ARGS
    )
    assert not result.is_error, result.structured_content
    volumes = result.structured_content["volumes"]
    assert [v["volid"] for v in volumes] == ["local:iso/a.iso", at_cap]
    assert result.structured_content["total"] == 3
    assert result.structured_content["truncated"] is False
    assert TOO_LONG_MARK not in _text(result)
    assert "truncated]" not in _text(result)


# ------------------------------------------------------------------ guest lists (node)


async def test_guest_row_with_a_node_over_the_cap_is_left_out(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    at_cap = "n" * NODE_CAP
    over = _padded(TOO_LONG_MARK, NODE_CAP + 1)
    rows = [
        {"type": "qemu", "vmid": 100, "node": NODE, "name": "a", "status": "running"},
        {"type": "qemu", "vmid": 101, "node": over, "name": "b", "status": "running"},
        {"type": "qemu", "vmid": 102, "node": at_cap, "name": "c", "status": "running"},
    ]
    result = await _call(harness, fake_pve, "/cluster/resources", rows, "pve_list_vms", {})
    assert not result.is_error, result.structured_content
    assert [v["vmid"] for v in result.structured_content["vms"]] == [100, 102]
    assert TOO_LONG_MARK not in _text(result)


# ------------------------------------------------------------------ cluster resources (pool)


async def test_pool_over_the_cap_is_not_shown_in_any_form(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    at_cap = _padded("p", POOL_CAP)
    over = _padded(f"p{TOO_LONG_MARK}", POOL_CAP + 1)
    rows = [
        {"type": "qemu", "vmid": 100, "node": NODE, "name": "a", "pool": at_cap},
        {"type": "qemu", "vmid": 101, "node": NODE, "name": "b", "pool": over},
    ]
    result = await _call(
        harness, fake_pve, "/cluster/resources", rows, "pve_list_cluster_resources", {"type": "vm"}
    )
    assert not result.is_error, result.structured_content
    shown = result.structured_content["resources"]
    assert [r["pool"] for r in shown] == [at_cap, None]
    assert TOO_LONG_MARK not in _text(result)


# ------------------------------------------------------------------ tasks

TASKS_PATH = f"/nodes/{NODE}/tasks"


def _task_row(upid: str, task_id: str | None, **extra: Any) -> dict[str, Any]:
    row: dict[str, Any] = {"upid": upid, "node": NODE, "type": "qmstart", "user": "root@pam"}
    if task_id is not None:
        row["id"] = task_id
    return {**row, "pid": 1, "starttime": 1, "endtime": 2, "status": "OK", **extra}


async def test_task_list_upid_over_the_cap_removes_only_its_row(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    ok1 = make_upid(NODE, "qmstart", str(VMID), pid=0x1001)
    ok2 = make_upid(NODE, "qmstart", str(VMID), pid=0x1002)
    junk = "UPID:" + TOO_LONG_MARK + "x" * 4096  # also invalid, but only its length matters
    rows = [
        _task_row(ok1, str(VMID)),
        _task_row(junk, None),
        _task_row(ok2, str(VMID)),
    ]
    result = await _call(harness, fake_pve, TASKS_PATH, rows, "pve_list_tasks", {"node": NODE})
    assert not result.is_error, result.structured_content
    assert [t["upid"] for t in result.structured_content["tasks"]] == [ok1, ok2]
    assert result.structured_content["total"] == 3
    assert result.structured_content["truncated"] is False
    assert TOO_LONG_MARK not in _text(result)
    assert set(fake_pve.request_paths) == {TASKS_PATH}


async def test_task_list_upid_over_the_cap_but_valid_is_not_cut_short(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    # A well-formed UPID above 256 characters (the parser allows up to 512): left out whole.
    padded = make_upid(NODE, "vzdump", "i" * TASK_ID_CAP, user="u" * 100 + "@pam")
    assert UPID_CAP < len(padded) <= 512
    ok = make_upid(NODE, "qmstart", str(VMID), pid=0x1001)
    rows = [_task_row(ok, str(VMID)), _task_row(padded, "i" * TASK_ID_CAP)]
    result = await _call(harness, fake_pve, TASKS_PATH, rows, "pve_list_tasks", {"node": NODE})
    assert not result.is_error, result.structured_content
    assert [t["upid"] for t in result.structured_content["tasks"]] == [ok]
    assert "truncated]" not in _text(result)


async def test_task_list_node_over_the_cap_removes_only_its_row(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    ok1 = make_upid(NODE, "qmstart", str(VMID), pid=0x1001)
    ok2 = make_upid(NODE, "qmstart", str(VMID), pid=0x1002)
    rows = [
        _task_row(ok1, str(VMID)),
        _task_row(ok2, str(VMID), node=_padded(TOO_LONG_MARK, NODE_CAP + 1)),
    ]
    result = await _call(harness, fake_pve, TASKS_PATH, rows, "pve_list_tasks", {"node": NODE})
    assert not result.is_error, result.structured_content
    assert [t["upid"] for t in result.structured_content["tasks"]] == [ok1]
    assert TOO_LONG_MARK not in _text(result)


async def test_task_status_id_is_the_upids_even_when_upstream_sends_one_over_the_cap(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    # T-256.3(b): the status `id` comes from the validated UPID (at most 128 characters), never
    # from the upstream body, so an over-cap upstream `id` cannot fail the read (it used to be
    # refused as upstream_invalid_data). The over-cap text is never shown.
    from urllib.parse import quote

    upid = make_upid(NODE, "qmstart", str(VMID))
    path = f"/nodes/{NODE}/tasks/{quote(upid, safe='')}/status"
    args = {"node": NODE, "upid": upid}
    body = {"status": "stopped", "exitstatus": "OK", "type": "qmstart", "user": "root@pam"}

    at_cap = _padded("i", TASK_ID_CAP)
    result = await _call(
        harness, fake_pve, path, {**body, "id": at_cap}, "pve_get_task_status", args
    )
    assert not result.is_error, result.structured_content
    assert result.structured_content["task"]["id"] == str(VMID)

    over = _padded(TOO_LONG_MARK, TASK_ID_CAP + 1)
    result = await _call(harness, fake_pve, path, {**body, "id": over}, "pve_get_task_status", args)
    assert not result.is_error, result.structured_content
    assert result.structured_content["task"]["id"] == str(VMID)
    assert TOO_LONG_MARK not in _text(result)
    assert set(fake_pve.request_paths) == {path}


# ------------------------------------------------------------------ hostile over-long corpus

from tests.fixtures import hostile as h  # noqa: E402
from tests.security.test_untrusted_output import (  # noqa: E402
    EXTRA_TOOL,
    POISONS,
    SCENARIOS,
    Poison,
    _fragments,
)

_CAPPED_KINDS = {"node", "snapshot", "upid"}


def _values_of(node: Any, key: str) -> list[Any]:
    """Every value stored under *key*, at any depth of a structured result."""
    found: list[Any] = []
    if isinstance(node, dict):
        found.extend(v for k, v in node.items() if k == key)
        for v in node.values():
            found.extend(_values_of(v, key))
    elif isinstance(node, list):
        for v in node:
            found.extend(_values_of(v, key))
    return found


@pytest.mark.parametrize(
    "poison",
    [p for p in POISONS if p.kind in _CAPPED_KINDS],
    ids=lambda p: f"{p.tool}.{p.key}" + (f"[{p.args['type']}]" if p.tool == EXTRA_TOOL else ""),
)
async def test_over_long_upstream_identifier_removes_its_row_and_is_never_shown(
    harness: HarnessFactory, fake_pve: FakePVE, poison: Poison
) -> None:
    sc = SCENARIOS[poison.tool]
    assert sc.path is not None
    problems: list[str] = []
    async with Client(harness(include_untrusted_text=True).server) as client:
        for bad in h.overlong_identifiers(poison.kind):
            fake_pve.clear_injections()
            fake_pve.reset_requests()
            fake_pve.set_json("GET", sc.path, poison.build(bad.value))
            result = await client.call_tool(poison.tool, poison.args)
            if result.is_error:
                problems.append(f"{bad.reason}: the call failed")
                continue
            if set(fake_pve.request_paths) != {sc.path}:
                problems.append(f"{bad.reason}: requests {fake_pve.request_paths}")
            shown = _text(result)
            problems.extend(
                f"{bad.reason}: {frag!r} shown" for frag in _fragments(bad.value) if frag in shown
            )
            # Labels are cut with a marker now; only the identifier itself must never carry one.
            shown_ids = _values_of(result.structured_content, poison.key)
            if any("truncated]" in str(v) for v in shown_ids):
                problems.append(f"{bad.reason}: a cut identifier was shown")
            if sc.out_key is not None and poison.key not in ("vmid",):
                rows = (result.structured_content or {}).get(sc.out_key) or []
                if len(rows) >= len(poison.build("ok")):
                    problems.append(f"{bad.reason}: the row is still listed")
    assert not problems, problems[:10]


# ------------------------------------------------------------------ total and the log line


async def test_task_list_over_the_cap_row_outside_the_allowlist_adds_nothing_to_total(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    ok = make_upid(NODE, "qmstart", str(VMID), pid=0x1001)
    junk = "UPID:" + "x" * 4096
    rows = [_task_row(ok, str(VMID)), _task_row(junk, None)]
    fake_pve.clear_injections()
    fake_pve.set_json("GET", TASKS_PATH, rows)
    async with Client(harness(allowed_vmids=[VMID]).server) as client:
        result = await client.call_tool("pve_list_tasks", {"node": NODE})
    assert not result.is_error, result.structured_content
    assert [t["upid"] for t in result.structured_content["tasks"]] == [ok]
    assert result.structured_content["total"] == 1  # the out-of-scope junk row is not counted


async def test_one_log_line_with_the_count_and_no_value_per_call(
    harness: HarnessFactory, fake_pve: FakePVE, caplog: pytest.LogCaptureFixture
) -> None:
    ok = make_upid(NODE, "qmstart", str(VMID), pid=0x1001)
    junk = "UPID:" + TOO_LONG_MARK + "x" * 4096
    rows = [
        _task_row(ok, str(VMID)),
        _task_row(junk, None),
        _task_row(ok, str(VMID), node=_padded(TOO_LONG_MARK, NODE_CAP + 1)),
    ]
    with caplog.at_level("INFO", logger="proxmox_mcp.tools"):
        result = await _call(harness, fake_pve, TASKS_PATH, rows, "pve_list_tasks", {"node": NODE})
    assert not result.is_error, result.structured_content
    lines = [r.getMessage() for r in caplog.records if "left out" in r.getMessage()]
    assert lines == ["rows left out for an over-cap identifier: 2"]
    assert TOO_LONG_MARK not in caplog.text
