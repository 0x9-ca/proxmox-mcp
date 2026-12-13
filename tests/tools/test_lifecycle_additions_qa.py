"""Independent QA of `pve_suspend_vm`, `pve_resume_vm` and `pve_stop_task` (T-161).

Only what the developer suites (``test_pause.py``, ``test_stop_task.py``,
``test_power_dev.py``, ``test_pools.py``, ``test_guards_dev.py``) and the T-205
additions do not already assert: a write timeout, the full audit record of a
suspend or resume, the rate-limit charge, and the fixed refusal texts of
`pve_stop_task`. The mutation proof of each test is in the T-161 commit message.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from mcp_types import CallToolResult
from tests.fakes.harness import HarnessFactory
from tests.fakes.pve import FakePVE, Timeout, make_upid

SUSPEND, RESUME, STOP_TASK = "pve_suspend_vm", "pve_resume_vm", "pve_stop_task"
TOKEN = "mcp@pve!qa-canary"  # noqa: S105 - the harness's token ID, not a secret
VM100 = {"node": "pve1", "vmid": 100}


def own(vmid: str = "100", task_type: str = "qmstart", user: str = TOKEN) -> str:
    return make_upid("pve1", task_type, vmid, user)


def records(tmp_path: Path) -> list[dict[str, Any]]:
    path = tmp_path / "audit.jsonl"
    return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


def error_of(result: CallToolResult) -> dict[str, Any]:
    assert result.is_error
    assert result.structured_content is not None
    return dict(result.structured_content["error"])


def prepare(fake: FakePVE, tool: str) -> dict[str, Any]:
    """Put the fake in the state where *tool* succeeds, and return its arguments."""
    if tool == STOP_TASK:
        upid = own()
        fake.adopt_task(upid)
        return {"node": "pve1", "upid": upid}
    fake.guest(100).status = "running" if tool == SUSPEND else "paused"
    return dict(VM100)


THREE = pytest.mark.parametrize("tool", [SUSPEND, RESUME, STOP_TASK])
PAUSE = pytest.mark.parametrize("tool", [SUSPEND, RESUME])


@THREE
async def test_a_write_timeout_may_have_reached_proxmox_and_is_not_retried(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, tool: str
) -> None:
    """A write can time out after Proxmox has read the request: unknown, never "not sent"."""
    args = prepare(fake_pve, tool)
    fake_pve.inject(Timeout("write"), method="DELETE" if tool == STOP_TASK else "POST")
    h = harness(tier="lifecycle")
    error = error_of(await h.call(tool, args))
    assert (error["code"], error.get("outcome_unknown")) == ("upstream_timeout", True)
    assert len(fake_pve.requests) == 1
    outcome = records(tmp_path)[-1]
    assert (outcome["outcome"], outcome["error_code"]) == ("error", "upstream_timeout")


@PAUSE
async def test_a_successful_pause_call_writes_two_complete_records(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, tool: str
) -> None:
    args = prepare(fake_pve, tool)
    h = harness(tier="lifecycle")
    upid = h.ok(await h.call(tool, args))["task"]["upid"]
    attempt, outcome = records(tmp_path)
    for record in (attempt, outcome):
        assert (record["tool"], record["tier"], record["token_id"]) == (tool, "lifecycle", TOKEN)
        assert record["args"] == VM100
        assert record["target"] == "node=pve1 vmid=100"
        assert record["confirmation"] is None  # lifecycle tools are never confirmed
    assert attempt["correlation_id"] == outcome["correlation_id"]
    assert (attempt["event"], attempt["outcome"], attempt["upid"]) == ("attempt", None, None)
    assert (outcome["outcome"], outcome["upid"], outcome["http_status"]) == ("success", upid, 200)


@THREE
async def test_one_call_costs_one_unit_even_with_pools_and_the_next_is_refused(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, tool: str
) -> None:
    """The P-10 pool re-check must not charge twice; a spent budget sends no mutation."""
    fake_pve.guest(100).pool = "prod"
    args = prepare(fake_pve, tool)
    h = harness(tier="lifecycle", allowed_pools=["prod"], mutations_per_session=1)
    h.ok(await h.call(tool, args))
    assert h.policy.rate_limiter.used == 1
    fake_pve.reset_requests()
    assert error_of(await h.call(tool, args))["code"] == "rate_limited"
    assert not [r for r in fake_pve.requests if r.method != "GET"]
    last = records(tmp_path)[-1]
    assert (last["outcome"], last["error_code"]) == ("rate_limited", "rate_limited")


@pytest.mark.parametrize(
    ("upid", "code", "message"),
    [
        pytest.param(
            make_upid("pve2", "qmstart", "100", TOKEN),
            "policy_denied",
            "The task belongs to a different node.",
            id="node",
        ),
        pytest.param(
            own(user="root@pam"),
            "policy_denied",
            "Only tasks started by this server's own API token can be stopped.",
            id="user",
        ),
        pytest.param(
            own(task_type="qmstop"),
            "policy_denied",
            "This type of task cannot be stopped by this server.",
            id="type",
        ),
        pytest.param(
            own("99"),
            "target_not_allowed",
            "Target is not in the configured allowlist.",
            id="bad-vmid",
        ),
    ],
)
async def test_each_stop_task_refusal_has_its_own_code_and_a_denied_record(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tmp_path: Path,
    upid: str,
    code: str,
    message: str,
) -> None:
    h = harness(tier="lifecycle")
    error = error_of(await h.call(STOP_TASK, {"node": "pve1", "upid": upid}))
    # A fixed text, so it can never repeat the task ID.
    assert (error["code"], error["message"]) == (code, message)
    [record] = records(tmp_path)
    assert (record["outcome"], record["error_code"]) == ("denied", code)
    fake_pve.assert_no_requests()
