"""Strict xfails that reproduce the open T-065 findings (docs/security/reviews/T-065.md).

Each test states the behaviour Security requires. It fails today, so it is a strict
xfail: when a developer fixes the finding the test starts to pass, strict mode turns
that into a failure, and the fix commit removes the marker. Do not delete the tests.
"""

from __future__ import annotations

from typing import Any

import pytest
from tests.fakes.pve import FakePVE, RawBody
from tests.tools.conftest import HarnessFactory

NODE = "pve1"


@pytest.mark.xfail(
    strict=True,
    reason="T65-1: task tools do not apply the VMID allowlist to tasks with no single guest ID",
)
@pytest.mark.parametrize("tool", ["pve_get_task_status", "pve_get_task_log"])
@pytest.mark.parametrize("task_id", ["", "pveproxy", "200,100"])
async def test_t65_1_task_without_guest_id_refused_under_vmid_allowlist(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, task_id: str
) -> None:
    task = fake_pve.add_task(NODE, "vzdump", task_id, log=["INFO: starting vzdump 200"])
    hn = harness(allowed_vmids=[100], include_untrusted_text=True)
    args: dict[str, Any] = {"node": NODE, "upid": task.upid}
    if tool == "pve_get_task_log":
        args |= {"start": 0, "limit": 10}
    fake_pve.reset_requests()
    res = await hn.call(tool, args)
    # pve_list_tasks already drops such tasks under a VMID allowlist (SR-13); the by-ID
    # tools must refuse them too, before any request (SR-12).
    assert res.is_error
    fake_pve.assert_no_requests()


@pytest.mark.xfail(
    strict=True, reason="T65-2: two 'current' snapshot entries are returned instead of refused"
)
async def test_t65_2_duplicate_current_snapshot_is_invalid_data(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.set_json(
        "GET",
        f"/nodes/{NODE}/qemu/100/snapshot",
        [{"name": "current"}, {"name": "current"}, {"name": "snap1"}],
    )
    hn = harness()
    res = await hn.call("pve_list_snapshots", {"node": NODE, "guest_type": "qemu", "vmid": 100})
    assert hn.error_code(res) == "upstream_invalid_data"


@pytest.mark.xfail(
    strict=True, reason="T65-4: duplicate JSON object keys are accepted (last one wins)"
)
async def test_t65_4_duplicate_json_keys_are_invalid_data(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    body = b'{"data": {"cpu": 0.5, "cpu": 0.9, "uptime": 1}}'
    fake_pve.inject(RawBody(body, content_type="application/json"), path=f"/nodes/{NODE}/status")
    hn = harness()
    res = await hn.call("pve_get_node_status", {"node": NODE})
    assert hn.error_code(res) == "upstream_invalid_data"
