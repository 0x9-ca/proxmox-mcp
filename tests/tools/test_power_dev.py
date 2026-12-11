"""Developer tests for the eight power tools (T-081, T-082; SR-09 to SR-12, SR-15, SR-31).

``tools/qemu_power.py``, ``tools/lxc_power.py`` and their shared ``tools/_power.py``,
driven through MCP on the fake Proxmox. The table below is written out on purpose:
nothing in it is derived from the code under test.
"""

from __future__ import annotations

import json
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from mcp.client.client import Client
from tests.fakes.harness import HarnessFactory, ToolHarness
from tests.fakes.pve import FakePVE, Guest, Json, Status, Timeout, make_upid

from proxmox_mcp.audit import AuditLogger
from proxmox_mcp.errors import InternalError


@dataclass(frozen=True)
class Power:
    tool: str
    kind: str
    action: str
    body: dict[str, str]
    destructive: bool
    idempotent: bool


SHUTDOWN = {"forceStop": "0", "timeout": "180"}
REBOOT = {"timeout": "180"}
TOOLS = [
    Power("pve_start_vm", "qemu", "start", {}, False, True),
    Power("pve_shutdown_vm", "qemu", "shutdown", SHUTDOWN, False, True),
    Power("pve_stop_vm", "qemu", "stop", {}, True, True),
    Power("pve_reboot_vm", "qemu", "reboot", REBOOT, False, False),
    Power("pve_start_container", "lxc", "start", {}, False, True),
    Power("pve_shutdown_container", "lxc", "shutdown", SHUTDOWN, False, True),
    Power("pve_stop_container", "lxc", "stop", {}, True, True),
    Power("pve_reboot_container", "lxc", "reboot", REBOOT, False, False),
]
EVERY = pytest.mark.parametrize("power", TOOLS, ids=lambda p: p.tool)


def _guest(fake: FakePVE, power: Power) -> Guest:
    """A guest of the right kind, in the state the action needs."""
    guest = next(g for g in fake.state.guests.values() if g.kind == power.kind and g.node == "pve1")
    guest.status = "stopped" if power.action == "start" else "running"
    return guest


def _args(guest: Guest, **extra: Any) -> dict[str, Any]:
    return {"node": guest.node, "vmid": guest.vmid, **extra}


def _path(power: Power, guest: Guest) -> str:
    return f"/nodes/{guest.node}/{power.kind}/{guest.vmid}/status/{power.action}"


def _records(tmp_path: Path) -> list[dict[str, Any]]:
    path = tmp_path / "audit.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()]


def _lifecycle(harness: HarnessFactory, **settings: Any) -> ToolHarness:
    return harness(tier="lifecycle", **settings)


# ---------------------------------------------------------------- surface and tier


@EVERY
async def test_annotations_and_input_schema(harness: HarnessFactory, power: Power) -> None:
    async with Client(_lifecycle(harness).server) as client:
        tool = {t.name: t for t in (await client.list_tools()).tools}[power.tool]
    ann = tool.annotations
    assert ann is not None
    assert (
        ann.read_only_hint,
        ann.destructive_hint,
        ann.idempotent_hint,
        ann.open_world_hint,
    ) == (False, power.destructive, power.idempotent, False)
    schema = tool.input_schema
    assert set(schema["properties"]) == {"node", "vmid", "wait", "timeout_s"}
    assert set(schema["required"]) == {"node", "vmid"}
    assert schema["properties"]["wait"]["default"] is False
    assert schema["properties"]["timeout_s"]["default"] == 60


@EVERY
async def test_absent_and_unreachable_at_tier_read(
    harness: HarnessFactory, fake_pve: FakePVE, power: Power
) -> None:
    h = harness()
    assert power.tool not in await h.tool_names()
    guest = _guest(fake_pve, power)
    async with Client(h.server) as client:
        try:
            result = await client.call_tool(power.tool, _args(guest))
        except Exception:  # noqa: BLE001 - the SDK may refuse an unknown tool by raising
            result = None
    assert result is None or result.is_error
    fake_pve.assert_no_requests()


# ---------------------------------------------------------------- request, result, audit


@EVERY
async def test_one_exact_post_and_upid_in_result_and_audit(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, power: Power
) -> None:
    h = _lifecycle(harness)
    guest = _guest(fake_pve, power)
    seeded = set(fake_pve.state.tasks)
    out = h.ok(await h.call(power.tool, _args(guest)))

    [request] = fake_pve.requests
    assert (request.method, request.path) == ("POST", _path(power, guest))
    assert dict(urllib.parse.parse_qsl(request.body.decode())) == power.body
    assert not request.url.query

    [upid] = set(fake_pve.state.tasks) - seeded
    assert f":{guest.vmid}:" in upid
    assert out["task"] == {"upid": upid, "node": guest.node}
    assert (out["task_status"], out["timed_out"], out["status_unavailable"]) == (None, False, False)

    attempt, outcome = _records(tmp_path)
    assert (attempt["event"], attempt["upid"]) == ("attempt", None)
    assert (outcome["event"], outcome["outcome"]) == ("outcome", "success")
    assert (outcome["upid"], outcome["http_status"]) == (upid, 200)
    assert (outcome["tool"], outcome["tier"]) == (power.tool, "lifecycle")
    assert outcome["args"] == {"node": guest.node, "vmid": guest.vmid}


@EVERY
async def test_wait_returns_the_task_status(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, power: Power
) -> None:
    h = _lifecycle(harness)
    guest = _guest(fake_pve, power)
    out = h.ok(await h.call(power.tool, _args(guest, wait=True, timeout_s=5)))
    upid = out["task"]["upid"]
    assert (out["task_status"]["upid"], out["task_status"]["status"]) == (upid, "stopped")
    assert [r.method for r in fake_pve.requests] == ["POST", "GET"]
    assert _records(tmp_path)[-1]["upid"] == upid


@EVERY
async def test_failed_wait_is_not_an_error_and_keeps_the_upid(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, power: Power
) -> None:
    h = _lifecycle(harness)
    guest = _guest(fake_pve, power)
    fake_pve.inject(Status(500), method="GET")
    out = h.ok(await h.call(power.tool, _args(guest, wait=True, timeout_s=2)))
    assert out["status_unavailable"] is True
    assert _records(tmp_path)[-1]["upid"] == out["task"]["upid"]


@EVERY
async def test_unwanted_arguments_never_reach_the_wire(
    harness: HarnessFactory, fake_pve: FakePVE, power: Power
) -> None:
    h = _lifecycle(harness)
    guest = _guest(fake_pve, power)
    extra = {"skiplock": 1, "force": 1, "forceStop": 1, "timeout": 1, "vmstate": 1}
    await h.call(power.tool, _args(guest, **extra))
    for request in fake_pve.requests:  # refusing the call would send nothing at all
        assert dict(urllib.parse.parse_qsl(request.body.decode())) == power.body
        assert not request.url.query


@pytest.mark.parametrize(
    "extra",
    [{"wait": 1}, {"wait": "true"}, {"timeout_s": 0}, {"timeout_s": 301}, {"timeout_s": "5"}],
    ids=str,
)
async def test_invalid_wait_arguments_send_nothing(
    harness: HarnessFactory, fake_pve: FakePVE, extra: dict[str, Any]
) -> None:
    h = _lifecycle(harness)
    result = await h.call("pve_stop_vm", _args(_guest(fake_pve, TOOLS[2]), **extra))
    assert result.is_error
    fake_pve.assert_no_requests()


# ---------------------------------------------------------------- refusals and failures


@EVERY
@pytest.mark.parametrize("allow", [{"allowed_nodes": ["pve2"]}, {"allowed_vmids": [999]}], ids=str)
async def test_disallowed_target_sends_nothing_and_is_audited_once(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tmp_path: Path,
    power: Power,
    allow: dict[str, Any],
) -> None:
    h = _lifecycle(harness, **allow)
    result = await h.call(power.tool, _args(_guest(fake_pve, power)))
    assert h.error_code(result) == "target_not_allowed"
    fake_pve.assert_no_requests()
    [record] = _records(tmp_path)
    assert (record["event"], record["outcome"]) == ("outcome", "denied")


@EVERY
async def test_a_task_of_another_guest_is_refused_and_not_recorded(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, power: Power
) -> None:
    h = _lifecycle(harness)
    guest = _guest(fake_pve, power)
    foreign = make_upid(guest.node, "vzdump", "999")
    fake_pve.inject(Json(foreign), method="POST")
    result = await h.call(power.tool, _args(guest, wait=True))
    assert h.error_code(result) == "upstream_invalid_data"
    assert result.structured_content is not None
    assert result.structured_content["error"]["outcome_unknown"] is True
    assert [r.method for r in fake_pve.requests] == ["POST"]
    assert foreign not in (tmp_path / "audit.jsonl").read_text()


@EVERY
async def test_post_timeout_is_sent_once_with_unknown_outcome(
    harness: HarnessFactory, fake_pve: FakePVE, power: Power
) -> None:
    h = _lifecycle(harness)
    guest = _guest(fake_pve, power)
    fake_pve.inject(Timeout("read"), method="POST")
    result = await h.call(power.tool, _args(guest))
    assert result.structured_content is not None
    assert result.structured_content["error"]["outcome_unknown"] is True
    assert [r.method for r in fake_pve.requests] == ["POST"]


async def test_rate_limited_call_sends_nothing(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path
) -> None:
    h = _lifecycle(harness, mutations_per_minute=1)
    guest = _guest(fake_pve, TOOLS[3])
    async with Client(h.server) as client:
        h.ok(await client.call_tool("pve_reboot_vm", _args(guest)))
        fake_pve.reset_requests()
        refused = await client.call_tool("pve_reboot_vm", _args(guest))
    assert h.error_code(refused) == "rate_limited"
    fake_pve.assert_no_requests()
    assert _records(tmp_path)[-1]["outcome"] == "rate_limited"


@pytest.mark.parametrize("failing", ["attempt", "outcome"])
async def test_audit_write_failure(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    monkeypatch: pytest.MonkeyPatch,
    failing: str,
) -> None:
    """D-07: no attempt record means no request; no outcome record keeps the real result."""
    emit = AuditLogger._emit

    def broken(self: AuditLogger, line: str, *, file_only: bool = False) -> None:
        if json.loads(line)["event"] == failing:
            raise InternalError("Audit log write failed.")  # noqa: TRY003
        emit(self, line, file_only=file_only)

    monkeypatch.setattr(AuditLogger, "_emit", broken)
    h = _lifecycle(harness)
    result = await h.call("pve_stop_vm", _args(_guest(fake_pve, TOOLS[2])))
    if failing == "attempt":
        assert result.is_error
        fake_pve.assert_no_requests()
    else:
        assert h.ok(result)["audit_degraded"] is True
        assert [r.method for r in fake_pve.requests] == ["POST"]
