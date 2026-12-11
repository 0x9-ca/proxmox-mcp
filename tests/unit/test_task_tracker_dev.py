"""Developer tests for task_tracker.py (T-080; SR-06, SR-30, T65-3)."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from mcp.client.client import Client
from pydantic import SecretStr
from tests.fakes.canary import SecretCanary
from tests.fakes.pve import FakePVE, Hang, make_upid, server_error

from proxmox_mcp import task_tracker
from proxmox_mcp.audit import AuditLogger
from proxmox_mcp.auth import ApiToken, TokenId
from proxmox_mcp.client import ProxmoxClient
from proxmox_mcp.config import Settings, Tier
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.errors import (
    InputValidationError,
    ProxmoxMCPError,
    UpstreamDataError,
    UpstreamTimeout,
)
from proxmox_mcp.policy import ToolEnv, ToolRegistry, create_server, register_enabled
from proxmox_mcp.server import ServerClient
from proxmox_mcp.task_tracker import (
    MAX_TIMEOUT_S,
    POLL_INTERVAL_S,
    TaskRef,
    TaskStarted,
    TaskTracker,
    classify_exit_text,
)
from proxmox_mcp.tools._support import api_client, tracker_for
from proxmox_mcp.validation import UPID, VMID, NodeName

NODE = NodeName("pve1")
STATUS_PATH = "/nodes/{node}/tasks/{upid}/status"
RAW_EXIT = "QQRAWEXITTEXT can't lock file for guest"


class FakeTime:
    """A clock that only advances when the tracker sleeps."""

    def __init__(self, *, frozen: bool = False) -> None:
        self.now = 1000.0
        self.slept: list[float] = []
        self.frozen = frozen

    def clock(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        assert len(self.slept) < 1000, "unbounded wait loop"
        self.slept.append(seconds)
        if not self.frozen:
            self.now += seconds

    @property
    def elapsed(self) -> float:
        return self.now - 1000.0


def _settings(canary: SecretCanary, **overrides: Any) -> Settings:
    return Settings.model_validate(
        {"base_url": "https://pve.test:8006", "token_id": canary.token_id, **overrides}
    )


@pytest.fixture
async def api(fake_pve: FakePVE, secret_canary: SecretCanary) -> AsyncIterator[ProxmoxClient]:
    token = ApiToken(
        token_id=TokenId(secret_canary.token_id), secret=SecretStr(secret_canary.secret)
    )
    settings = _settings(secret_canary, tier="lifecycle")  # some tests start tasks
    client = ProxmoxClient(settings, token, transport=fake_pve.transport)
    yield client
    await client.aclose()


def _tracker(api: ProxmoxClient, time: FakeTime, *, include: bool = False) -> TaskTracker:
    return TaskTracker(
        api,
        include_untrusted_text=include,
        correlation_id="cid-1",
        clock=time.clock,
        sleep=time.sleep,
    )


def _ref(fake: FakePVE, **task_kw: Any) -> TaskRef:
    task = fake.add_task("pve1", "qmstart", "100", **task_kw)
    return TaskRef.from_argument(task.upid, node=NODE)


# ---------------------------------------------------------------- SR-30 bounds


@pytest.mark.parametrize(
    ("kwargs", "seconds"),
    [
        ({}, 60),  # default
        ({"timeout_s": 10}, 10),
        ({"timeout_s": 11}, 11),
        ({"timeout_s": MAX_TIMEOUT_S}, 300),
        ({"timeout_s": 10_000}, 300),  # capped
    ],
)
async def test_never_finishing_task_is_bounded(
    api: ProxmoxClient, fake_pve: FakePVE, kwargs: dict[str, Any], seconds: int
) -> None:
    ref = _ref(fake_pve, polls_until_done=10**6)
    time = FakeTime()
    outcome = await _tracker(api, time).await_task(ref, **kwargs)
    assert outcome.timed_out is True
    assert (outcome.record.status, outcome.record.exitstatus) == ("running", None)
    polls = len(fake_pve.requests)
    assert polls == -(-seconds // 2)  # ceil(timeout / interval)
    assert time.slept == [POLL_INTERVAL_S] * (polls - 1)
    assert seconds - POLL_INTERVAL_S <= time.elapsed <= seconds


def test_interval_is_at_least_one_second() -> None:
    assert POLL_INTERVAL_S >= 1


async def test_stuck_clock_cannot_extend_the_wait(api: ProxmoxClient, fake_pve: FakePVE) -> None:
    ref = _ref(fake_pve, polls_until_done=10**6)
    outcome = await _tracker(api, FakeTime(frozen=True)).await_task(ref, 20)
    assert outcome.timed_out is True
    assert len(fake_pve.requests) == 10


async def test_slow_clock_jump_stops_early(api: ProxmoxClient, fake_pve: FakePVE) -> None:
    """Time spent in requests counts too: the deadline, not only the poll count, ends it."""
    ref = _ref(fake_pve, polls_until_done=10**6)
    time = FakeTime()

    async def slow_sleep(seconds: float) -> None:
        time.now += 25

    tracker = TaskTracker(
        api,
        include_untrusted_text=False,
        correlation_id="c",
        clock=time.clock,
        sleep=slow_sleep,
    )
    await tracker.await_task(ref, 60)
    assert len(fake_pve.requests) == 4  # at 0, 25, 50 and (one interval of grace) 75


async def test_returns_as_soon_as_the_task_stops(api: ProxmoxClient, fake_pve: FakePVE) -> None:
    ref = _ref(fake_pve, polls_until_done=3)
    time = FakeTime()
    outcome = await _tracker(api, time).await_task(ref, 60)
    assert outcome.timed_out is False
    assert (outcome.record.status, outcome.record.exitstatus) == ("stopped", "OK")
    assert (len(fake_pve.requests), len(time.slept)) == (4, 3)


async def test_failed_task_is_a_normal_result(api: ProxmoxClient, fake_pve: FakePVE) -> None:
    ref = _ref(fake_pve, exitstatus=RAW_EXIT)
    outcome = await _tracker(api, FakeTime()).await_task(ref)
    assert (outcome.timed_out, outcome.record.exitstatus) == (False, "error")
    assert outcome.record.untrusted_text is None


@pytest.mark.parametrize("seconds", [0, 1, 2])
async def test_short_timeout_polls_once(
    api: ProxmoxClient, fake_pve: FakePVE, seconds: int
) -> None:
    ref = _ref(fake_pve, polls_until_done=10**6)
    time = FakeTime()
    assert (await _tracker(api, time).await_task(ref, seconds)).timed_out is True
    assert (len(fake_pve.requests), time.slept) == (1, [])


@pytest.mark.parametrize("seconds", [-1, float("nan"), float("inf")])
async def test_invalid_timeout_sends_nothing(
    api: ProxmoxClient, fake_pve: FakePVE, seconds: float
) -> None:
    ref = _ref(fake_pve)
    with pytest.raises(ValueError, match="timeout_s"):
        await _tracker(api, FakeTime()).await_task(ref, seconds)
    fake_pve.assert_no_requests()


async def test_hung_first_request_is_cut_off(
    api: ProxmoxClient, fake_pve: FakePVE, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(task_tracker, "POLL_INTERVAL_S", 0.05)
    ref = _ref(fake_pve)
    fake_pve.inject(Hang(), path=STATUS_PATH)
    tracker = TaskTracker(api, include_untrusted_text=False, correlation_id="c")
    async with asyncio.timeout(5):  # fails the test, not the run, if nothing cuts it off
        with pytest.raises(UpstreamTimeout):
            await tracker.await_task(ref, 0.05)


async def test_hung_later_request_returns_the_last_status(
    api: ProxmoxClient, fake_pve: FakePVE, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(task_tracker, "POLL_INTERVAL_S", 0.05)
    ref = _ref(fake_pve, polls_until_done=10**6)
    time = FakeTime()

    async def sleep_then_hang(seconds: float) -> None:
        fake_pve.inject(Hang(), path=STATUS_PATH)

    tracker = TaskTracker(
        api,
        include_untrusted_text=False,
        correlation_id="c",
        clock=time.clock,
        sleep=sleep_then_hang,
    )
    async with asyncio.timeout(5):
        outcome = await tracker.await_task(ref, 0.2)
    assert (outcome.timed_out, outcome.record.status) == (True, "running")


async def test_request_failure_during_the_wait_propagates(
    api: ProxmoxClient, fake_pve: FakePVE
) -> None:
    ref = _ref(fake_pve, polls_until_done=10**6)
    time = FakeTime()

    async def sleep_then_fail(seconds: float) -> None:
        fake_pve.inject(server_error(), path=STATUS_PATH)

    tracker = TaskTracker(
        api,
        include_untrusted_text=False,
        correlation_id="c",
        clock=time.clock,
        sleep=sleep_then_fail,
    )
    with pytest.raises(ProxmoxMCPError):
        await tracker.await_task(ref, 60)
    assert len(fake_pve.requests) == 2


# ---------------------------------------------------------------- TaskRef (SR-06)


def test_from_upstream_accepts_the_guests_own_task() -> None:
    raw = make_upid("pve1", "qmstart", "100")
    ref = TaskRef.from_upstream(raw, node=NODE, vmid=VMID(100))
    assert (ref.upid.raw, ref.node) == (raw, "pve1")
    assert TaskRef.from_upstream(ref.upid, node=NODE, vmid=VMID(100)) == ref  # start_task's type


@pytest.mark.parametrize(
    "value",
    [
        make_upid("pve2", "qmstart", "100"),  # other node
        make_upid("pve1", "qmstart", "101"),  # other guest
        make_upid("pve1", "qmstart", ""),  # no guest
        make_upid("pve1", "vzdump", "100,101"),  # several guests
        make_upid("pve1", "qmstart", "99"),  # no valid VMID
        "UPID:pve1:../../x",
        None,
        7,
    ],
)
def test_from_upstream_refuses(value: object) -> None:
    with pytest.raises(UpstreamDataError):
        TaskRef.from_upstream(value, node=NODE, vmid=VMID(100))


def test_from_upstream_refuses_a_upid_that_output_would_clip() -> None:
    long = make_upid("pve1", "qmstart", "1" * 128, "u" * 128)
    with pytest.raises(UpstreamDataError):
        TaskRef.from_upstream(long, node=NODE, vmid=None)


def test_from_argument_and_direct_construction_validate() -> None:
    with pytest.raises(InputValidationError):
        TaskRef.from_argument(make_upid("pve2", "qmstart", "100"), node=NODE)
    forged = UPID(
        node=NODE, pid=1, pstart=1, starttime=1, task_type="x", task_id="", user="u", raw="../x"
    )
    with pytest.raises(InputValidationError):
        TaskRef(forged)


# ---------------------------------------------------------------- exit text (T65-3)


@pytest.mark.parametrize(
    ("value", "shown", "raw"),
    [
        (None, None, None),
        ("OK", "OK", None),
        ("WARNINGS: 3", "WARNINGS: 3", None),
        ("WARNINGS: 123456789", "WARNINGS: 123456789", None),
        ("WARNINGS: 1234567890", "error", "WARNINGS: 1234567890"),
        ("WARNINGS: 3\n", "error", "WARNINGS: 3\n"),
        ("WARNINGS: \u0663", "error", "WARNINGS: \u0663"),  # Arabic-Indic digit
        ("WARNINGS: ", "error", "WARNINGS: "),
        ("", "error", ""),
        ("ok", "error", "ok"),
        ("OK\n", "error", "OK\n"),
        (" OK", "error", " OK"),
        ("\uff2f\uff2b", "error", "\uff2f\uff2b"),  # fullwidth OK: NFKC would make it OK
        ("O\u200bK", "error", "O\u200bK"),
        ("unexpected status", "error", "unexpected status"),
    ],
)
def test_classify_exit_text(value: str | None, shown: str | None, raw: str | None) -> None:
    result = classify_exit_text(value)
    assert (result.shown, result.raw) == (shown, raw)


@pytest.mark.parametrize("value", [0, 1, True, ["OK"], {"exitstatus": "OK"}, 1.5])
def test_classify_exit_text_refuses_non_strings(value: object) -> None:
    with pytest.raises(UpstreamDataError):
        classify_exit_text(value)


# ---------------------------------------------------------------- follow (mutating tools)


async def test_follow_without_wait_sends_nothing(api: ProxmoxClient, fake_pve: FakePVE) -> None:
    ref = _ref(fake_pve)
    out = await _tracker(api, FakeTime()).follow(ref, wait=False)
    assert (out.task.upid, out.task.node) == (ref.upid.raw, "pve1")
    assert (out.task_status, out.timed_out, out.status_unavailable) == (None, False, False)
    fake_pve.assert_no_requests()


async def test_follow_with_wait(api: ProxmoxClient, fake_pve: FakePVE) -> None:
    ref = _ref(fake_pve, polls_until_done=1)
    out = await _tracker(api, FakeTime()).follow(ref, wait=True, timeout_s=30)
    assert out.task_status is not None
    assert (out.task_status.exitstatus, out.timed_out, out.status_unavailable) == (
        "OK",
        False,
        False,
    )


@pytest.mark.parametrize(
    "response",
    [{"status": "stopped", "exitstatus": 5}, {"status": RAW_EXIT}, None],
)
async def test_follow_never_fails_after_the_change_was_accepted(
    api: ProxmoxClient,
    fake_pve: FakePVE,
    caplog: pytest.LogCaptureFixture,
    response: object,
) -> None:
    caplog.set_level(logging.DEBUG)
    ref = _ref(fake_pve)
    fake_pve.set_json("GET", STATUS_PATH, response)
    out = await _tracker(api, FakeTime()).follow(ref, wait=True)
    assert (out.status_unavailable, out.task_status, out.task.upid) == (True, None, ref.upid.raw)
    assert "task status unavailable" in caplog.text
    assert "QQRAWEXITTEXT" not in caplog.text


def _start_registry() -> ToolRegistry:
    registry = ToolRegistry()

    @registry.tool(
        "pve_start_vm",
        tier=Tier.LIFECYCLE,
        description="Start a VM.",
        read_only=False,
        destructive=False,
        idempotent=True,
        open_world=False,
        targets={"node": "node", "vmid": "vmid"},
    )
    async def start_vm(env: ToolEnv, node: NodeName, vmid: VMID, wait: bool = False) -> TaskStarted:
        upid = await api_client(env).start_task(
            EndpointId.QEMU_START, correlation_id=env.correlation_id, node=node, vmid=vmid
        )
        ref = TaskRef.from_upstream(upid, node=node, vmid=vmid)
        return await tracker_for(env).follow(ref, wait=wait)

    return registry


@pytest.mark.parametrize("wait", [False, True])
async def test_documented_reuse_pattern_is_audited_with_its_upid(
    api: ProxmoxClient,
    fake_pve: FakePVE,
    secret_canary: SecretCanary,
    tmp_path: Path,
    wait: bool,
) -> None:
    settings = _settings(secret_canary, tier="lifecycle")
    server = create_server()
    audit_path = tmp_path / "audit.jsonl"
    register_enabled(
        server,
        settings,
        client=ServerClient(api, pve_version=None),
        audit=AuditLogger(
            tls_verify=True, token_id=secret_canary.token_id, path=audit_path, to_stderr=False
        ),
        registry=_start_registry(),
    )
    vm = next(g for g in (fake_pve.guest(v) for v in (100, 101)) if g.status == "stopped")
    async with Client(server) as client:
        result = await client.call_tool(
            "pve_start_vm", {"node": vm.node, "vmid": vm.vmid, "wait": wait}
        )
    assert not result.is_error, result.structured_content
    assert result.structured_content is not None
    upid = result.structured_content["task"]["upid"]
    assert upid in fake_pve.state.tasks
    assert (result.structured_content["task_status"] is not None) is wait
    records = [json.loads(line) for line in audit_path.read_text().splitlines()]
    assert records[-1]["outcome"] == "success"
    assert records[-1]["upid"] == upid
