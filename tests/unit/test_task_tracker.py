"""QA tests for the task tracker (T-085; SR-06, SR-30; T-090 C-14, C-17, G-2).

They complement ``test_task_tracker_dev.py`` (poll counts, exit-text table) and
``tests/tools/test_tasks_dev.py`` (``pve_wait_for_task``) with: time spent inside
requests, cancellation, the stop/timeout boundary, every kind of failure while a
mutating tool waits, and the limits of a UPID returned by Proxmox.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx2
import pytest
from mcp.client.client import Client
from pydantic import SecretStr
from tests.fakes.canary import SecretCanary
from tests.fakes.pve import (
    FakePVE,
    RawBody,
    Status,
    Timeout,
    forbidden,
    make_upid,
    node_unreachable,
    server_error,
    unauthorized,
)

from proxmox_mcp.audit import AuditLogger
from proxmox_mcp.auth import ApiToken, TokenId
from proxmox_mcp.client import ProxmoxClient
from proxmox_mcp.config import Settings, Tier
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.errors import InputValidationError, UpstreamDataError
from proxmox_mcp.policy import ToolEnv, ToolRegistry, create_server, register_enabled
from proxmox_mcp.server import ServerClient
from proxmox_mcp.task_tracker import (
    POLL_INTERVAL_S,
    TaskHandle,
    TaskRef,
    TaskStarted,
    TaskTracker,
)
from proxmox_mcp.tools._support import api_client, tracker_for
from proxmox_mcp.validation import VMID, NodeName, parse_upid

NODE = NodeName("pve1")
STATUS_PATH = "/nodes/{node}/tasks/{upid}/status"
NEVER = 10**6
Sleep = Callable[[float], Awaitable[None]]


class VirtualTime:
    """A clock advanced by sleeps and, through `Latency`, by requests."""

    def __init__(self) -> None:
        self.now = 0.0

    def clock(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        assert self.now < 10_000, "unbounded wait loop"
        self.now += seconds


class Latency:
    """Each matching request takes *seconds* of virtual time; notes when it was sent."""

    def __init__(self, time: VirtualTime, seconds: float) -> None:
        self.time, self.seconds = time, seconds
        self.sent_at: list[float] = []

    async def respond(self, request: httpx2.Request) -> httpx2.Response | None:
        self.sent_at.append(self.time.now)
        self.time.now += self.seconds
        return None


class Block:
    """Hold matching requests until `release` is set, then let the route answer."""

    def __init__(self) -> None:
        self.arrived = asyncio.Event()
        self.release = asyncio.Event()

    async def respond(self, request: httpx2.Request) -> httpx2.Response | None:
        self.arrived.set()
        await self.release.wait()
        return None


def _settings(canary: SecretCanary, **overrides: Any) -> Settings:
    return Settings.model_validate(
        {"base_url": "https://pve.test:8006", "token_id": canary.token_id, **overrides}
    )


@pytest.fixture
async def api(fake_pve: FakePVE, secret_canary: SecretCanary) -> AsyncIterator[ProxmoxClient]:
    token = ApiToken(
        token_id=TokenId(secret_canary.token_id), secret=SecretStr(secret_canary.secret)
    )
    client = ProxmoxClient(
        _settings(secret_canary, tier="lifecycle"),
        token,
        transport=fake_pve.transport,
        retry_delay=0,
    )
    yield client
    await client.aclose()


def _tracker(
    api: ProxmoxClient,
    time: VirtualTime,
    *,
    include: bool = False,
    sleep: Sleep | None = None,
) -> TaskTracker:
    return TaskTracker(
        api,
        include_untrusted_text=include,
        correlation_id="qa-1",
        clock=time.clock,
        sleep=sleep or time.sleep,
    )


def _ref(fake: FakePVE, **task_kw: Any) -> TaskRef:
    task = fake.add_task("pve1", "qmstart", "100", **task_kw)
    return TaskRef.from_argument(task.upid, node=NODE)


def _status_path(ref: TaskRef) -> str:
    return f"/nodes/pve1/tasks/{quote(ref.upid.raw, safe='')}/status"


# ---------------------------------------------------------------- bounds, SR-30


@pytest.mark.parametrize("latency", [0.5, 3.0, 17.0, 120.0])
async def test_time_spent_in_requests_counts_against_the_deadline(
    api: ProxmoxClient, fake_pve: FakePVE, latency: float
) -> None:
    ref = _ref(fake_pve, polls_until_done=NEVER)
    time = VirtualTime()
    slow = Latency(time, latency)
    fake_pve.inject(slow, path=STATUS_PATH)

    outcome = await _tracker(api, time).await_task(ref, 60)

    assert outcome.timed_out is True
    assert slow.sent_at
    assert max(slow.sent_at) < 60, "a request was started after the time was up"
    assert time.now <= 60 + max(latency, POLL_INTERVAL_S)
    assert set(fake_pve.request_paths) == {_status_path(ref)}
    assert {r.method for r in fake_pve.requests} == {"GET"}


@pytest.mark.parametrize(
    ("polls_until_done", "status", "timed_out"),
    [(4, "stopped", False), (5, "running", True)],
)
async def test_task_ending_on_the_last_poll_is_not_a_timeout(
    api: ProxmoxClient, fake_pve: FakePVE, polls_until_done: int, status: str, timed_out: bool
) -> None:
    # 10 s allows five polls: the fifth sees a task that needed four, not one that needed five.
    ref = _ref(fake_pve, polls_until_done=polls_until_done)
    outcome = await _tracker(api, VirtualTime()).await_task(ref, 10)
    assert (outcome.record.status, outcome.timed_out) == (status, timed_out)


async def test_follow_waits_for_the_callers_timeout_not_the_default(
    api: ProxmoxClient, fake_pve: FakePVE
) -> None:
    ref = _ref(fake_pve, polls_until_done=NEVER)
    time = VirtualTime()
    out = await _tracker(api, time).follow(ref, wait=True, timeout_s=10)
    assert (out.timed_out, out.status_unavailable) == (True, False)
    assert out.task_status is not None
    assert out.task_status.status == "running"
    assert time.now <= 10
    assert len(fake_pve.requests) == 5


# ---------------------------------------------------------------- cancellation, C-17


@pytest.mark.parametrize("method", ["await_task", "follow"])
@pytest.mark.parametrize("while_", ["sleeping", "first-request", "later-request"])
async def test_cancelling_a_wait_stops_polling(
    api: ProxmoxClient, fake_pve: FakePVE, method: str, while_: str
) -> None:
    ref = _ref(fake_pve, polls_until_done=NEVER)
    time = VirtualTime()
    block = Block()

    async def blocked_sleep(seconds: float) -> None:
        block.arrived.set()
        await block.release.wait()

    async def sleep_then_block_requests(seconds: float) -> None:
        fake_pve.inject(block, path=STATUS_PATH)
        await time.sleep(seconds)

    if while_ == "sleeping":
        tracker = _tracker(api, time, sleep=blocked_sleep)
    elif while_ == "first-request":
        fake_pve.inject(block, path=STATUS_PATH)
        tracker = _tracker(api, time)
    else:
        tracker = _tracker(api, time, sleep=sleep_then_block_requests)

    async def run() -> object:
        if method == "follow":
            return await tracker.follow(ref, wait=True, timeout_s=60)
        return await tracker.await_task(ref, 60)

    task = asyncio.create_task(run())
    async with asyncio.timeout(5):
        await block.arrived.wait()
    sent = len(fake_pve.requests)
    task.cancel()
    block.release.set()  # a wait that swallowed the cancellation could now carry on
    with pytest.raises(asyncio.CancelledError):  # not turned into status_unavailable
        async with asyncio.timeout(5):
            await task
    assert len(fake_pve.requests) == sent


# ---------------------------------------------------------------- failures after the change, G-2


_FAULTS = {
    "500": server_error(),
    "595": node_unreachable(),
    "401": unauthorized(),
    "403": forbidden(),
    "404": Status(404, "not found"),
    "connect-timeout": Timeout("connect"),
    "read-timeout": Timeout("read"),
    "html": RawBody("<html>proxy error</html>"),
}


@pytest.mark.parametrize("good_polls", [0, 2])
@pytest.mark.parametrize("fault", _FAULTS.values(), ids=_FAULTS.keys())
async def test_no_status_failure_turns_a_started_task_into_an_error(
    api: ProxmoxClient, fake_pve: FakePVE, fault: Any, good_polls: int
) -> None:
    ref = _ref(fake_pve, polls_until_done=NEVER)
    time = VirtualTime()
    sleeps = 0

    async def sleep(seconds: float) -> None:
        nonlocal sleeps
        sleeps += 1
        time.now += seconds
        if sleeps == good_polls:
            fake_pve.inject(fault, path=STATUS_PATH)

    if good_polls == 0:
        fake_pve.inject(fault, path=STATUS_PATH)

    out = await _tracker(api, time, sleep=sleep).follow(ref, wait=True, timeout_s=60)

    assert out.task.upid == ref.upid.raw
    assert (out.status_unavailable, out.task_status, out.timed_out) == (True, None, False)
    assert len(fake_pve.requests) > good_polls  # the fault really was hit


@pytest.mark.parametrize("include", [False, True])
async def test_follow_reports_a_failed_task_with_gated_exit_text(
    api: ProxmoxClient, fake_pve: FakePVE, include: bool
) -> None:
    raw = "QQEXIT unable to activate storage"
    ref = _ref(fake_pve, exitstatus=raw)
    out = await _tracker(api, VirtualTime(), include=include).follow(ref, wait=True)

    assert (out.status_unavailable, out.timed_out) == (False, False)
    assert out.task_status is not None
    assert out.task_status.exitstatus == "error"
    dumped = out.model_dump(mode="json")
    if include:
        assert dumped["task_status"]["untrusted_text"].pop("exitstatus") == raw
    assert "QQEXIT" not in json.dumps(dumped)


# ---------------------------------------------------------------- UPIDs from Proxmox, SR-06


@pytest.mark.parametrize("task_type", ["hastart", "hastop", "vzshutdown", "qmsnapshot"])
def test_from_upstream_does_not_pin_the_task_type(task_type: str) -> None:
    # HA-managed guests are believed to answer with ha* tasks (T-090 G-5).
    raw = make_upid("pve1", task_type, "100")
    assert TaskRef.from_upstream(raw, node=NODE, vmid=VMID(100)).upid.raw == raw


def _upid_of_length(length: int) -> str:
    user = "u" * 128
    pad = length - len(make_upid("pve1", "qmstart", "", user))
    raw = make_upid("pve1", "qmstart", "a" * pad, user)
    assert len(raw) == length
    return raw


def test_from_upstream_length_limit_is_the_output_string_limit() -> None:
    longest = _upid_of_length(256)
    ref = TaskRef.from_upstream(longest, node=NODE, vmid=None)
    assert TaskHandle(upid=ref.upid.raw, node="pve1").upid == longest
    with pytest.raises(UpstreamDataError):
        TaskRef.from_upstream(_upid_of_length(257), node=NODE, vmid=None)


@pytest.mark.parametrize(
    "bad",
    [
        make_upid("pve1", "qmstart", "101", "qqmarker@pve"),
        make_upid("pve2", "qmstart", "100", "qqmarker@pve"),
        "UPID:pve1:qqmarker/../../access",
    ],
)
@pytest.mark.parametrize("wait", [False, True])
async def test_rejected_upid_is_neither_polled_nor_echoed(
    api: ProxmoxClient,
    fake_pve: FakePVE,
    secret_canary: SecretCanary,
    tmp_path: Path,
    bad: str,
    wait: bool,
) -> None:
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

    server = create_server()
    audit_path = tmp_path / "audit.jsonl"
    register_enabled(
        server,
        _settings(secret_canary, tier="lifecycle"),
        client=ServerClient(api, pve_version=None),
        audit=AuditLogger(
            tls_verify=True, token_id=secret_canary.token_id, path=audit_path, to_stderr=False
        ),
        registry=registry,
    )
    fake_pve.set_json("POST", "/nodes/{node}/qemu/{vmid}/status/start", bad)

    async with Client(server) as client:
        result = await client.call_tool("pve_start_vm", {"node": "pve1", "vmid": 100, "wait": wait})

    assert result.is_error
    assert result.structured_content is not None
    assert result.structured_content["error"]["code"] == "upstream_invalid_data"
    assert [r.method for r in fake_pve.requests] == ["POST"]
    assert "qqmarker" not in json.dumps(result.structured_content)
    assert "qqmarker" not in audit_path.read_text()


# ---------------------------------------------------------------- T-256.3: length of a UPID argument


def test_from_argument_refuses_a_upid_over_256_at_input() -> None:
    # Kills: from_argument parsing with the shared 512 limit (a 257 to 512 UPID got through
    # and failed later as upstream_invalid_data, after a request).
    at_cap = _upid_of_length(256)
    assert TaskRef.from_argument(at_cap, node=NODE).upid.raw == at_cap
    for length in (257, 300):
        with pytest.raises(InputValidationError):
            TaskRef.from_argument(_upid_of_length(length), node=NODE)


def test_the_shared_parser_limit_stays_above_256_for_the_upstream_side() -> None:
    # Kills: lowering the shared parser limit to 256 (an over-256 upstream task row would then
    # fail the whole list instead of being left out whole). Only the argument side is tighter.
    longest = make_upid(
        "n" * 63, "t" * 64, "i" * 128, "u" * 128, pid=0xFFFFFFFF, pstart=0xFFFFFFFFF
    )
    assert 256 < len(longest) <= 512  # the grammar's own ceiling is below the shared limit
    assert parse_upid(longest).raw == longest
    # The upstream path still says "upstream data" (not "input") for it: it parses, then the
    # output-string check refuses it.
    with pytest.raises(UpstreamDataError):
        TaskRef.from_upstream(longest, node=NodeName("n" * 63), vmid=None)
    with pytest.raises(InputValidationError):
        TaskRef.from_argument(longest, node=NodeName("n" * 63))


# ---------------------------------------------------------------- T-256.3: status id from the UPID


@pytest.mark.parametrize("upstream_id", ["i" * 129, "i" * 5000, "999", None])
@pytest.mark.parametrize("method", ["status", "await_task", "follow"])
async def test_status_id_is_the_upids_never_the_upstream_value(
    api: ProxmoxClient, fake_pve: FakePVE, method: str, upstream_id: str | None
) -> None:
    # Kills: taking `id` from the upstream status body. An over-cap (or disagreeing) upstream
    # `id` failed a status read, and after a mutation turned an accepted change into
    # status_unavailable.
    ref = _ref(fake_pve)
    body: dict[str, Any] = {"status": "stopped", "exitstatus": "OK", "type": "qmstart"}
    if upstream_id is not None:
        body["id"] = upstream_id
    fake_pve.set_json("GET", _status_path(ref), body)
    tracker = _tracker(api, VirtualTime())
    if method == "status":
        record = await tracker.status(ref)
    elif method == "await_task":
        record = (await tracker.await_task(ref, 10)).record
    else:
        out = await tracker.follow(ref, wait=True, timeout_s=10)
        assert out.status_unavailable is False
        assert out.task_status is not None
        record = out.task_status
    assert record.id == ref.upid.task_id == "100"
    assert "i" * 129 not in json.dumps(record.model_dump(mode="json"))
