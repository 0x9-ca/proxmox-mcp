"""The identifier check of the task list and the storage list runs on in-scope rows only (T-275.2).

Order: scope decision (allowlists, guest-ID rule), then the identifier check on every row that
passed it, then the item cap. A row outside scope changes nothing: not the rows, not `total`, not
`dropped`, not the error. An in-scope malformed row still fails the whole call (never a drop).
"""

from __future__ import annotations

import json
import logging
from typing import Any

import pytest
from tests.fakes.pve import FakePVE, make_upid
from tests.tools.conftest import HarnessFactory

from proxmox_mcp.output import UPID_MAX
from proxmox_mcp.tools.storage import BackupList, StorageList
from proxmox_mcp.validation import UPID_ARGUMENT_MAX_LEN

NODE = "pve1"
TASKS = f"/nodes/{NODE}/tasks"
STORAGES = f"/nodes/{NODE}/storage"
# A random-looking value is not used: this marker is fixed, and no valid row can hold it.
MARK = "zz-upstream-marker-zz"


def _task(vmid: int, *, task_id: str | None = None, pid: int = 1) -> dict[str, Any]:
    return {
        "upid": make_upid(NODE, "qmstart", str(vmid), pid=0x1000 + pid),
        "node": NODE,
        "type": "qmstart",
        "user": "root@pam",
        "id": str(vmid) if task_id is None else task_id,
        "starttime": 1,
        "endtime": 2,
        "status": "OK",
    }


def _dump(out: dict[str, Any]) -> str:
    return json.dumps(out, sort_keys=True)


# ------------------------------------------------------------------ task list


async def _tasks(
    harness: HarnessFactory, fake: FakePVE, rows: list[dict[str, Any]], **settings: Any
) -> Any:
    fake.clear_injections()
    fake.reset_requests()
    fake.set_json("GET", TASKS, rows)
    h = harness(**settings)
    return h, await h.call("pve_list_tasks", {"node": NODE})


async def test_task_list_hidden_malformed_row_changes_nothing(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Kills: the id check moved back before the allowlist filter."""
    base = [_task(100, pid=1), _task(100, pid=2)]
    hidden = _task(101, task_id=MARK, pid=3)  # id differs from its UPID's, guest 101 not allowed
    h, ok = await _tasks(harness, fake_pve, base, allowed_vmids=[100])
    without = h.ok(ok)
    h, res = await _tasks(harness, fake_pve, [*base, hidden], allowed_vmids=[100])
    assert _dump(h.ok(res)) == _dump(without)
    assert without["dropped"] == 0


async def test_task_list_row_hidden_by_the_guest_id_rule_is_not_checked(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """A task the by-ID tools refuse is not listed and not checked, with no allowlist at all."""
    bad_guest = _task(100, task_id=MARK, pid=9)
    bad_guest["upid"] = make_upid(NODE, "qmstart", "9999999999", pid=0x2000)  # no valid VMID
    base = [_task(100)]
    h, ok = await _tasks(harness, fake_pve, base)
    without = h.ok(ok)
    h, res = await _tasks(harness, fake_pve, [*base, bad_guest])
    assert _dump(h.ok(res)) == _dump(without)


async def test_task_list_in_scope_malformed_row_fails_with_one_clean_warning(
    harness: HarnessFactory, fake_pve: FakePVE, caplog: pytest.LogCaptureFixture
) -> None:
    """Kills: dropping the in-scope row instead of raising (the call would succeed)."""
    rows = [_task(100, pid=1), _task(100, task_id=MARK, pid=2)]
    with caplog.at_level(logging.WARNING):
        h, res = await _tasks(harness, fake_pve, rows, allowed_vmids=[100])
    assert res.is_error
    assert h.error_code(res) == "upstream_invalid_data"
    warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(warnings) == 1
    assert MARK not in caplog.text
    assert MARK not in json.dumps(res.structured_content)


async def test_task_list_in_scope_malformed_row_past_the_cap_still_fails(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Kills: the check moved after the cap (the row past the cap is never looked at)."""
    rows = [_task(100, pid=i) for i in range(1, 4)] + [_task(100, task_id=MARK, pid=9)]
    h, res = await _tasks(harness, fake_pve, rows, allowed_vmids=[100], max_list_items=2)
    assert res.is_error
    assert h.error_code(res) == "upstream_invalid_data"


async def test_task_list_without_allowlists_a_malformed_row_still_fails(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h, res = await _tasks(harness, fake_pve, [_task(100), _task(101, task_id=MARK, pid=2)])
    assert res.is_error
    assert h.error_code(res) == "upstream_invalid_data"


async def test_task_list_over_cap_row_stays_exempt_from_the_id_check(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Kills: checking over-cap rows too (they are left out whole and counted, as before)."""
    over = _task(100, task_id=MARK, pid=5)
    over["node"] = "n" * 64
    h, res = await _tasks(harness, fake_pve, [_task(100), over], allowed_vmids=[100])
    out = h.ok(res)
    assert (out["total"], out["dropped"], len(out["tasks"])) == (2, 1, 1)


# ------------------------------------------------------------------ storage list


async def _storages(
    harness: HarnessFactory, fake: FakePVE, rows: list[dict[str, Any]], **settings: Any
) -> Any:
    fake.clear_injections()
    fake.reset_requests()
    fake.set_json("GET", STORAGES, rows)
    h = harness(**settings)
    return h, await h.call("pve_list_storage", {"node": NODE})


def _st(name: str) -> dict[str, Any]:
    return {"storage": name, "type": "dir", "content": "iso"}


@pytest.mark.parametrize("bad", ["../x", "a/b", "x" * 101, "", None, 5])
async def test_storage_list_hidden_malformed_row_changes_nothing(
    harness: HarnessFactory, fake_pve: FakePVE, bad: object
) -> None:
    """Kills: the identifier check moved back before the allowlist filter."""
    base = [_st("st0")]
    h, ok = await _storages(harness, fake_pve, base, allowed_storages=["st0"])
    without = h.ok(ok)
    h, res = await _storages(harness, fake_pve, [*base, {"storage": bad}], allowed_storages=["st0"])
    assert _dump(h.ok(res)) == _dump(without)
    assert without["dropped"] == 0


async def test_storage_list_without_allowlist_a_malformed_row_fails_even_past_the_cap(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Kills: the check moved after the cap, and the check turned into a drop."""
    rows = [_st(f"st{i}") for i in range(4)] + [{"storage": "../x"}]
    h, res = await _storages(harness, fake_pve, rows, max_list_items=2)
    assert res.is_error
    assert h.error_code(res) == "upstream_invalid_data"


async def test_storage_list_dropped_is_constant_zero_because_the_check_raises(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Pins R6: `dropped` stays an output field and is 0 for every call that succeeds.

    A malformed identifier fails the call, so no row is ever counted as left out. If the check
    ever became a drop, the second half fails (the call would succeed with `dropped` above 0)."""
    assert StorageList.model_fields["dropped"].default == 0
    assert BackupList.model_fields["dropped"].default == 0
    rows = [_st(f"st{i}") for i in range(5)]
    h, res = await _storages(harness, fake_pve, rows, max_list_items=2)
    out = h.ok(res)
    assert (out["dropped"], out["truncated"], out["total"]) == (0, True, 5)
    for bad in ["../x", "x" * 101, "a/b", None]:
        h, res = await _storages(harness, fake_pve, [*rows, {"storage": bad}])
        assert res.is_error, bad
        assert h.error_code(res) == "upstream_invalid_data", bad


# ------------------------------------------------------------------ the stop-task length check


def test_the_argument_cap_equals_the_output_cap_so_no_length_check_is_needed_later() -> None:
    """The refusal of a UPID over its length lives in the argument schema, not in
    `_check_stoppable`: any UPID that reaches it is already at most `UPID_MAX`.
    Kills: raising the argument cap above the output cap (a UPID that cannot be shown)."""
    assert UPID_ARGUMENT_MAX_LEN == UPID_MAX
