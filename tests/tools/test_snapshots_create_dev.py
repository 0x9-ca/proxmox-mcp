"""Developer tests for pve_create_snapshot (T-083; T-090-prereview section 2)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx2
import pytest
from mcp.client.client import Client
from tests.fakes.pve import FakePVE, Json, Raise, Status
from tests.tools.conftest import HarnessFactory, ToolHarness

from proxmox_mcp.audit import AuditEvent
from proxmox_mcp.tools import REGISTRY
from proxmox_mcp.validation import VMID, GuestType, NodeName, SnapshotName

TOOL = "pve_create_snapshot"
ARGS: dict[str, Any] = {"node": "pve1", "guest_type": "qemu", "vmid": 100, "snapname": "before_x"}


def lifecycle(harness: HarnessFactory, **overrides: Any) -> ToolHarness:
    return harness(tier="lifecycle", **overrides)


def audit(tmp_path: Path) -> list[dict[str, Any]]:
    path = tmp_path / "audit.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


async def test_absent_at_tier_read(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    h = harness()
    assert TOOL not in await h.tool_names()
    assert (await h.call(TOOL, ARGS)).is_error
    fake_pve.assert_no_requests()


async def test_annotations_and_parameters(harness: HarnessFactory) -> None:
    async with Client(lifecycle(harness).server) as c:
        tool = next(t for t in (await c.list_tools()).tools if t.name == TOOL)
    a = tool.annotations
    assert a is not None
    hints = (a.read_only_hint, a.destructive_hint, a.idempotent_hint, a.open_world_hint)
    assert hints == (False, False, False, False)
    assert set(tool.input_schema["properties"]) == {
        "node", "guest_type", "vmid", "snapname", "description", "wait", "timeout_s"
    }  # fmt: skip
    assert set(tool.input_schema["required"]) == {"node", "guest_type", "vmid", "snapname"}


@pytest.mark.parametrize(("guest_type", "vmid"), [("qemu", 100), ("lxc", 200)])
async def test_request_result_and_audit(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, guest_type: str, vmid: int
) -> None:
    h = lifecycle(harness)
    args = {
        **ARGS,
        "guest_type": guest_type,
        "vmid": vmid,
        "description": "marker\x1b‮ line\nnext",
    }
    out = h.ok(await h.call(TOOL, args))
    (post,) = fake_pve.requests
    assert (post.method, post.path) == ("POST", f"/nodes/pve1/{guest_type}/{vmid}/snapshot")
    assert post.query == []
    assert post.form() == {"snapname": ["before_x"], "description": ["marker line\nnext"]}
    upid = out["task"]["upid"]
    assert upid in fake_pve.state.tasks
    assert (out["task_status"], out["timed_out"], out["status_unavailable"]) == (None, False, False)
    attempt, outcome = audit(tmp_path)
    assert (attempt["event"], outcome["event"]) == ("attempt", "outcome")
    assert (outcome["outcome"], outcome["upid"]) == ("success", upid)
    assert (outcome["args"]["guest_type"], outcome["args"]["snapname"]) == (
        guest_type,
        "before_x",
    )
    assert "marker" not in (tmp_path / "audit.jsonl").read_text()


@pytest.mark.parametrize("extra", ["vmstate", "force", "skiplock"])
async def test_unwanted_argument_is_refused(
    harness: HarnessFactory, fake_pve: FakePVE, extra: str
) -> None:
    h = lifecycle(harness)
    assert h.error_code(await h.call(TOOL, {**ARGS, extra: 1})) == "invalid_input"
    fake_pve.assert_no_requests()


async def test_description_is_omitted_when_not_given(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = lifecycle(harness)
    h.ok(await h.call(TOOL, ARGS))
    assert fake_pve.requests[0].form() == {"snapname": ["before_x"]}


async def test_wait_returns_status_without_a_second_mutation(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = lifecycle(harness)
    out = h.ok(await h.call(TOOL, {**ARGS, "wait": True, "timeout_s": 1}))
    assert out["task_status"]["upid"] == out["task"]["upid"]
    assert [r.method for r in fake_pve.requests] == ["POST", "GET"]
    assert h.policy.rate_limiter.used == 1


async def test_failed_wait_is_not_an_error(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path
) -> None:
    fake_pve.inject(Status(500), method="GET")
    h = lifecycle(harness)
    out = h.ok(await h.call(TOOL, {**ARGS, "wait": True, "timeout_s": 1}))
    assert out["status_unavailable"] is True
    assert audit(tmp_path)[-1]["upid"] == out["task"]["upid"]


@pytest.mark.parametrize(
    "bad",
    [
        {"snapname": "CurRent"},
        {"snapname": "a/../b"},
        {"snapname": "x\n"},
        {"description": "d" * 1025},
        {"guest_type": "node"},
        {"wait": "yes"},
        {"timeout_s": 301},
        {"vmid": "100"},
    ],
)
async def test_invalid_argument_sends_nothing(
    harness: HarnessFactory, fake_pve: FakePVE, bad: dict[str, Any]
) -> None:
    assert (await lifecycle(harness).call(TOOL, {**ARGS, **bad})).is_error
    fake_pve.assert_no_requests()


@pytest.mark.parametrize("allow", [{"allowed_nodes": ["pve2"]}, {"allowed_vmids": [101]}])
async def test_allowlist_refusal(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, allow: dict[str, Any]
) -> None:
    h = lifecycle(harness, **allow)
    assert h.error_code(await h.call(TOOL, ARGS)) == "target_not_allowed"
    fake_pve.assert_no_requests()
    assert h.policy.rate_limiter.used == 0
    assert [r["outcome"] for r in audit(tmp_path)] == ["denied"]


async def test_upid_of_another_guest_is_refused(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path
) -> None:
    other = "UPID:pve1:00005001:00ABCDEF:6757B041:qmsnapshot:999:root@pam:"
    fake_pve.inject(Json(other), method="POST")
    h = lifecycle(harness)
    result = await h.call(TOOL, {**ARGS, "wait": True})
    assert h.error_code(result) == "upstream_invalid_data"
    assert other not in str(result.structured_content)
    assert other not in (tmp_path / "audit.jsonl").read_text()
    assert [r.method for r in fake_pve.requests] == ["POST"]


async def test_timeout_is_not_retried(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    fake_pve.inject(Raise(httpx2.ReadTimeout("t")), method="POST")
    result = await lifecycle(harness).call(TOOL, ARGS)
    assert result.is_error
    assert result.structured_content is not None
    assert result.structured_content["error"]["outcome_unknown"] is True
    assert len(fake_pve.requests) == 1


async def test_direct_call_at_tier_read_is_denied(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path
) -> None:
    spec = REGISTRY.get(TOOL)
    assert spec is not None
    kwargs = {
        "node": NodeName("pve1"),
        "guest_type": GuestType.QEMU,
        "vmid": VMID(100),
        "snapname": SnapshotName("before_x"),
    }
    result = await harness().policy.call(spec, kwargs, None)
    assert result.is_error
    assert result.structured_content is not None
    assert result.structured_content["error"]["code"] == "tier_not_enabled"
    fake_pve.assert_no_requests()
    assert [r["outcome"] for r in audit(tmp_path)] == ["denied"]


async def test_rate_limited_call_sends_nothing(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path
) -> None:
    h = lifecycle(harness, mutations_per_minute=1)
    h.ok(await h.call(TOOL, ARGS))
    assert h.error_code(await h.call(TOOL, {**ARGS, "snapname": "second"})) == "rate_limited"
    assert len(fake_pve.requests) == 1
    assert [r["outcome"] for r in audit(tmp_path)][2:] == ["rate_limited"]


@pytest.mark.parametrize("failing", [AuditEvent.ATTEMPT, AuditEvent.OUTCOME])
async def test_audit_write_failure(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    monkeypatch: pytest.MonkeyPatch,
    failing: AuditEvent,
) -> None:
    h = lifecycle(harness)
    write = h.policy.audit._write

    def flaky(event: AuditEvent, **fields: Any) -> None:
        if event is failing:
            raise OSError
        write(event, **fields)

    monkeypatch.setattr(h.policy.audit, "_write", flaky)
    result = await h.call(TOOL, ARGS)
    if failing is AuditEvent.ATTEMPT:  # fail closed: nothing is sent
        assert result.is_error
        fake_pve.assert_no_requests()
    else:  # the change happened: the real result, flagged
        out = h.ok(result)
        assert out["audit_degraded"] is True
        assert out["task"]["upid"] in fake_pve.state.tasks
