"""QA tests for the per-guest lock and concurrency cap (T-089; SR-30; T-090 C-11, C-12).

They complement ``test_guards_dev.py`` (``Policy.call`` with stand-in handlers) by
going through the MCP client with tools that really POST to the fake Proxmox, so
"refused" means: nothing on the wire.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx2
import pytest
from mcp.client.client import Client
from mcp.server.mcpserver import MCPServer
from mcp_types import CallToolResult
from pydantic import SecretStr
from tests.fakes.canary import SecretCanary
from tests.fakes.pve import FakePVE, Timeout, pve_response, server_error

from proxmox_mcp.audit import AuditLogger
from proxmox_mcp.auth import ApiToken, TokenId
from proxmox_mcp.client import ProxmoxClient
from proxmox_mcp.config import Settings, Tier
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.guards import MutationGuard
from proxmox_mcp.policy import ToolEnv, ToolRegistry, create_server, register_enabled
from proxmox_mcp.server import ServerClient
from proxmox_mcp.task_tracker import TaskRef, TaskStarted
from proxmox_mcp.tools._support import api_client, tracker_for
from proxmox_mcp.validation import VMID, NodeName

START = "pve_start_vm"
STOP = "pve_stop_vm"
CT_START = "pve_start_container"
STATUS = "pve_get_task_status"

_ENDPOINTS = {
    START: EndpointId.QEMU_START,
    STOP: EndpointId.QEMU_STOP,
    CT_START: EndpointId.LXC_START,
}


def _registry() -> ToolRegistry:
    registry = ToolRegistry()

    def declare(name: str, endpoint_id: EndpointId) -> None:
        @registry.tool(
            name,
            tier=Tier.LIFECYCLE,
            description="Test tool.",
            read_only=False,
            destructive=False,
            idempotent=False,
            open_world=False,
            targets={"node": "node", "vmid": "vmid"},
        )
        async def power(
            env: ToolEnv, node: NodeName, vmid: VMID, wait: bool = False
        ) -> TaskStarted:
            upid = await api_client(env).start_task(
                endpoint_id, correlation_id=env.correlation_id, node=node, vmid=vmid
            )
            ref = TaskRef.from_upstream(upid, node=node, vmid=vmid)
            return await tracker_for(env).follow(ref, wait=wait, timeout_s=2)

    for name, endpoint_id in _ENDPOINTS.items():
        declare(name, endpoint_id)

    @registry.tool(
        STATUS,
        tier=Tier.READ,
        description="Test tool.",
        read_only=True,
        destructive=False,
        idempotent=True,
        open_world=False,
        targets={"node": "node", "vmid": "vmid"},
    )
    async def read(env: ToolEnv, node: NodeName, vmid: VMID) -> dict[str, object]:
        await api_client(env).request(EndpointId.NODES, correlation_id=env.correlation_id)
        return {"ok": True}

    return registry


class Gate:
    """Holds each matching request until `open` lets it through, oldest first."""

    def __init__(self) -> None:
        self.waiting: list[asyncio.Event] = []

    async def respond(self, request: httpx2.Request) -> httpx2.Response | None:
        event = asyncio.Event()
        self.waiting.append(event)
        await event.wait()
        return None

    def open(self, count: int | None = None) -> None:
        for event in [e for e in self.waiting if not e.is_set()][:count]:
            event.set()


async def _until(condition: Callable[[], bool]) -> None:
    async with asyncio.timeout(5):
        while not condition():  # noqa: ASYNC110 - polls state owned by the code under test
            await asyncio.sleep(0.001)


@dataclass
class Rig:
    fake: FakePVE
    server: MCPServer[Any]
    audit_path: Path

    def posts(self) -> list[str]:
        return [r.path for r in self.fake.requests if r.method == "POST"]

    def hold_posts(self) -> Gate:
        gate = Gate()
        self.fake.inject(gate, method="POST")
        return gate

    async def call(
        self, vmid: int, tool: str = START, node: str = "pve1", **extra: Any
    ) -> CallToolResult:
        async with asyncio.timeout(5):  # a call wrongly let through would block on a gate
            async with Client(self.server) as client:
                return await client.call_tool(tool, {"node": node, "vmid": vmid, **extra})

    async def in_flight(self, vmid: int, **kw: Any) -> asyncio.Task[CallToolResult]:
        """A call whose POST has reached the (gated) server."""
        before = len(self.posts())
        task = asyncio.create_task(self.call(vmid, **kw))
        await _until(lambda: len(self.posts()) > before or task.done())
        assert not task.done(), task.result()
        return task

    def audit(self) -> list[dict[str, Any]]:
        return [json.loads(line) for line in self.audit_path.read_text().splitlines()]


def _code(result: CallToolResult) -> str | None:
    if not result.is_error:
        return None
    assert result.structured_content is not None
    return str(result.structured_content["error"]["code"])


@pytest.fixture
async def rig(fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path) -> AsyncIterator[Rig]:
    settings = Settings.model_validate(
        {
            "base_url": "https://pve.test:8006",
            "token_id": secret_canary.token_id,
            "tier": "lifecycle",
            "mutations_per_minute": 100,
            # Above the cap, so the client's own request limit (default 4) cannot stand in for it.
            "max_concurrent_requests": 16,
        }
    )
    token = ApiToken(
        token_id=TokenId(secret_canary.token_id), secret=SecretStr(secret_canary.secret)
    )
    api = ProxmoxClient(settings, token, transport=fake_pve.transport)

    # Any guest may be started or stopped any number of times: only the guard refuses here.
    def accept(request: httpx2.Request, params: dict[str, str]) -> httpx2.Response:
        task = fake_pve.add_task(params["node"], "qmstart", params["vmid"])
        return pve_response(task.upid)

    for path in ("qemu/{vmid}/status/start", "qemu/{vmid}/status/stop", "lxc/{vmid}/status/start"):
        fake_pve.add_route("POST", f"/nodes/{{node}}/{path}", accept)

    server = create_server()
    audit_path = tmp_path / "audit.jsonl"
    register_enabled(
        server,
        settings,
        client=ServerClient(api, pve_version=None),
        audit=AuditLogger(
            tls_verify=True, token_id=secret_canary.token_id, path=audit_path, to_stderr=False
        ),
        registry=_registry(),
        pre_mutation=[MutationGuard()],
    )
    yield Rig(fake_pve, server, audit_path)
    await api.aclose()


async def test_simultaneous_calls_for_one_guest_send_one_post(rig: Rig) -> None:
    gate = rig.hold_posts()
    tasks = [asyncio.create_task(rig.call(100)) for _ in range(8)]
    await _until(lambda: sum(t.done() for t in tasks) == 7)
    gate.open()
    results = await asyncio.gather(*tasks)

    assert sorted(_code(r) or "ok" for r in results) == ["ok"] + ["policy_denied"] * 7
    assert len(rig.posts()) == 1


async def test_simultaneous_calls_for_many_guests_never_exceed_the_cap(rig: Rig) -> None:
    gate = rig.hold_posts()
    tasks = [asyncio.create_task(rig.call(100 + i)) for i in range(10)]
    await _until(lambda: sum(t.done() for t in tasks) == 6)
    gate.open()
    results = await asyncio.gather(*tasks)

    assert sum(not r.is_error for r in results) == 4
    assert {_code(r) for r in results if r.is_error} == {"policy_denied"}
    assert len(rig.posts()) == 4


@pytest.mark.parametrize(("second", "node"), [(STOP, "pve1"), (CT_START, "pve2")])
async def test_one_guest_is_locked_across_tools(rig: Rig, second: str, node: str) -> None:
    gate = rig.hold_posts()
    first = await rig.in_flight(100)

    assert _code(await rig.call(100, tool=second, node=node)) == "policy_denied"
    assert len(rig.posts()) == 1
    gate.open()
    assert not (await first).is_error


async def test_each_finished_call_frees_exactly_one_slot(rig: Rig) -> None:
    gate = rig.hold_posts()
    held = [await rig.in_flight(100 + i) for i in range(4)]
    # Refusals take no slot and, for a guest refused by the cap, no lock either.
    for _ in range(3):
        assert _code(await rig.call(200)) == "policy_denied"
        assert _code(await rig.call(100)) == "policy_denied"

    gate.open(1)
    assert not (await held[0]).is_error
    replacement = await rig.in_flight(200)
    assert _code(await rig.call(201)) == "policy_denied"

    gate.open()
    for task in [*held[1:], replacement]:
        await _until(task.done)
        assert not task.result().is_error


async def test_a_refusal_is_audited_once_and_never_as_an_attempt(rig: Rig) -> None:
    gate = rig.hold_posts()
    first = await rig.in_flight(100)
    before = len(rig.audit())

    await rig.call(100, tool=STOP)

    (record,) = rig.audit()[before:]
    assert (record["event"], record["outcome"], record["tool"]) == ("outcome", "denied", STOP)
    gate.open()
    await first


@pytest.mark.parametrize("fault", [server_error(), Timeout("read")], ids=["500", "read-timeout"])
async def test_a_failed_post_frees_the_guest(rig: Rig, fault: Any) -> None:
    rig.fake.inject(fault, method="POST", times=5)
    # More failures than there are slots: a leaked slot or lock would refuse the later ones.
    for _ in range(5):
        assert _code(await rig.call(100)) not in (None, "policy_denied")
    assert not (await rig.call(100)).is_error
    assert len(rig.posts()) == 6


async def test_the_guest_stays_locked_while_the_call_waits_for_its_task(rig: Rig) -> None:
    gate = Gate()
    rig.fake.inject(gate, method="GET", path="/nodes/{node}/tasks/{upid}/status")
    waiting = asyncio.create_task(rig.call(100, wait=True))
    await _until(lambda: bool(gate.waiting))

    assert _code(await rig.call(100, tool=STOP)) == "policy_denied"
    assert len(rig.posts()) == 1

    gate.open()
    assert not (await waiting).is_error
    assert not (await rig.call(100, tool=STOP)).is_error


async def test_without_wait_a_still_running_task_does_not_hold_the_lock(rig: Rig) -> None:
    rig.fake.task_polls_until_done = 10**6
    assert not (await rig.call(100)).is_error
    assert not (await rig.call(100, tool=STOP)).is_error


async def test_reads_are_not_limited_by_the_guard(rig: Rig) -> None:
    gate = rig.hold_posts()
    held = [await rig.in_flight(100 + i) for i in range(4)]

    for vmid in (100, 200):  # a locked guest, and any guest while every slot is taken
        assert not (await rig.call(vmid, tool=STATUS)).is_error

    gate.open()
    await asyncio.gather(*held)
