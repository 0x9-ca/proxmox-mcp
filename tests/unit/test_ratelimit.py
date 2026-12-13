"""QA tests for the mutation rate limit and session budget (T-094; SR-17, SR-31).

`MutationRateLimiter` is checked directly with a fake clock, then through the MCP
call path, where "refused" must mean: no request, and one ``rate_limited`` audit
record.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import httpx2
import pytest
from mcp.client.client import Client
from mcp.server.mcpserver import MCPServer
from mcp_types import CallToolResult
from tests.fakes.pve import Delay, FakePVE, Status

from proxmox_mcp.audit import AuditLogger
from proxmox_mcp.config import Settings, Tier
from proxmox_mcp.errors import NotFound, RateLimited
from proxmox_mcp.policy import (
    MutationRateLimiter,
    ToolEnv,
    ToolRegistry,
    create_server,
    register_enabled,
)
from proxmox_mcp.pools import GuestSnapshot
from proxmox_mcp.validation import VMID, NodeName, build_path

TOKEN_ID = "mcp@pve!qa"  # noqa: S105 - token ID, not a secret
REBOOT = "pve_reboot_vm"
SHUTDOWN = "pve_shutdown_vm"
LIST = "pve_list_vms"
VM100 = {"node": "pve1", "vmid": 100}
VM101 = {"node": "pve1", "vmid": 101}


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def make_settings(**overrides: object) -> Settings:
    return Settings.model_validate(
        {
            "base_url": "https://pve.test:8006",
            "token_id": TOKEN_ID,
            "tier": "lifecycle",
            **overrides,
        }
    )


def admitted(limiter: MutationRateLimiter, attempts: int) -> int:
    """How many of *attempts* back-to-back calls the limiter lets through."""
    count = 0
    for _ in range(attempts):
        try:
            limiter.acquire()
        except RateLimited:
            continue
        count += 1
    return count


# ---------------------------------------------------------------- the limiter itself


def test_window_slides_one_slot_at_a_time() -> None:
    clock = Clock()
    limiter = MutationRateLimiter(3, 100, clock=clock)
    for at in (1000.0, 1030.0, 1050.0):
        clock.now = at
        limiter.acquire()

    clock.now = 1059.999
    assert admitted(limiter, 1) == 0
    clock.now = 1060.0  # only the call made at t=1000 has aged out
    assert admitted(limiter, 3) == 1
    clock.now = 1089.999
    assert admitted(limiter, 1) == 0
    clock.now = 1090.0  # now the one made at t=1030
    assert admitted(limiter, 3) == 1


def test_refused_calls_consume_neither_window_nor_budget() -> None:
    clock = Clock()
    limiter = MutationRateLimiter(1, 2, clock=clock)
    limiter.acquire()
    for at in (1010.0, 1030.0, 1059.0):
        clock.now = at
        assert admitted(limiter, 20) == 0

    clock.now = 1060.0
    assert admitted(limiter, 1) == 1
    assert limiter.used == 2


def test_session_budget_spans_windows_and_never_refills() -> None:
    clock = Clock()
    limiter = MutationRateLimiter(2, 3, clock=clock)
    assert admitted(limiter, 5) == 2
    clock.now += 60
    assert admitted(limiter, 5) == 1  # budget, not window, is now the limit
    clock.now += 10 * 365 * 86400
    assert admitted(limiter, 5) == 0


@pytest.mark.parametrize(("per_minute", "per_session"), [(0, 100), (10, 0), (0, 0)])
def test_zero_blocks_every_call_however_long_one_waits(per_minute: int, per_session: int) -> None:
    clock = Clock()
    limiter = MutationRateLimiter(per_minute, per_session, clock=clock)
    for _ in range(3):
        assert admitted(limiter, 3) == 0
        clock.now += 3600
    assert limiter.used == 0


def test_default_settings_give_ten_per_minute_and_one_hundred_per_session() -> None:
    clock = Clock()
    limiter = MutationRateLimiter.from_settings(make_settings(), clock=clock)
    per_window = []
    for _ in range(12):
        per_window.append(admitted(limiter, 15))
        clock.now += 60
    assert per_window == [10] * 10 + [0, 0]


# ---------------------------------------------------------------- through the MCP call path


class _Client:
    def __init__(self, http: httpx2.AsyncClient) -> None:
        self.http = http

    async def guest_snapshot(self, *, correlation_id: str | None = None) -> GuestSnapshot:
        raise NotImplementedError

    async def locate_guest(self, vmid: VMID) -> NodeName:
        raise NotFound()

    async def send(self, method: str, path: str) -> object:
        resp = await self.http.request(method, path)
        if resp.is_error:
            raise NotFound()
        return resp.json()["data"]


def _registry() -> ToolRegistry:
    registry = ToolRegistry()

    @registry.tool(
        LIST,
        tier=Tier.READ,
        description="List virtual machines.",
        read_only=True,
        destructive=False,
        idempotent=True,
        open_world=False,
    )
    async def list_vms(env: ToolEnv) -> dict[str, object]:
        data = await cast(_Client, env.client).send("GET", "/cluster/resources")
        return {"count": len(cast("list[object]", data))}

    _declare_power_tool(registry, REBOOT, "reboot")
    _declare_power_tool(registry, SHUTDOWN, "shutdown")
    return registry


def _declare_power_tool(registry: ToolRegistry, name: str, action: str) -> None:
    @registry.tool(
        name,
        tier=Tier.LIFECYCLE,
        description="Change the power state of a virtual machine.",
        read_only=False,
        destructive=False,
        idempotent=False,
        open_world=False,
        targets={"node": "node", "vmid": "vmid"},
    )
    async def power(env: ToolEnv, node: NodeName, vmid: VMID) -> dict[str, object]:
        path = build_path("/nodes/{node}/qemu/{vmid}/status/" + action, node=node, vmid=vmid)
        return {"upid": await cast(_Client, env.client).send("POST", path)}


@dataclass
class Rig:
    fake: FakePVE
    clock: Clock
    server: MCPServer[Any]
    audit_path: Path

    def records(self) -> list[dict[str, Any]]:
        if not self.audit_path.exists():
            return []
        return [json.loads(line) for line in self.audit_path.read_text().splitlines()]


class RigFactory:
    def __init__(self, fake: FakePVE, http: httpx2.AsyncClient, tmp_path: Path) -> None:
        self.fake, self.http, self.tmp_path = fake, http, tmp_path

    def __call__(self, **overrides: object) -> Rig:
        settings = make_settings(**overrides)
        clock = Clock()
        server = create_server()
        audit_path = self.tmp_path / "audit.jsonl"
        register_enabled(
            server,
            settings,
            client=_Client(self.http),
            audit=AuditLogger(tls_verify=True, token_id=TOKEN_ID, path=audit_path, to_stderr=False),
            registry=_registry(),
            clock=clock,
        )
        return Rig(self.fake, clock, server, audit_path)


@pytest.fixture
async def rig(fake_pve: FakePVE, tmp_path: Path) -> AsyncIterator[RigFactory]:
    async with fake_pve.client() as http:
        yield RigFactory(fake_pve, http, tmp_path)


def code(result: CallToolResult) -> str | None:
    """Error code of a result, or None if the call succeeded."""
    if not result.is_error:
        return None
    assert result.structured_content is not None
    return str(result.structured_content["error"]["code"])


async def test_call_over_the_limit_sends_nothing_until_the_window_moves(rig: RigFactory) -> None:
    r = rig(mutations_per_minute=3)
    async with Client(r.server) as c:
        assert [code(await c.call_tool(REBOOT, VM100)) for _ in range(3)] == [None] * 3
        assert len(r.fake.requests) == 3

        assert code(await c.call_tool(REBOOT, VM100)) == "rate_limited"
        r.clock.now += 59.999
        assert code(await c.call_tool(REBOOT, VM100)) == "rate_limited"
        assert len(r.fake.requests) == 3

        r.clock.now = 1060.0
        assert code(await c.call_tool(REBOOT, VM100)) is None
        assert len(r.fake.requests) == 4


async def test_refusal_is_audited_as_a_single_rate_limited_outcome(rig: RigFactory) -> None:
    r = rig(mutations_per_minute=1)
    async with Client(r.server) as c:
        await c.call_tool(REBOOT, VM100)
        before = len(r.records())
        refused = await c.call_tool(REBOOT, VM101)

    [record] = r.records()[before:]  # no "attempt": nothing was attempted
    assert refused.structured_content is not None
    expected = {
        "event": "outcome",
        "outcome": "rate_limited",
        "error_code": "rate_limited",
        "tool": REBOOT,
        "tier": "lifecycle",
        "args": VM101,
        "upid": None,
        "http_status": None,
        "correlation_id": refused.structured_content["error"]["correlation_id"],
    }
    assert {k: record[k] for k in expected} == expected


@pytest.mark.parametrize("key", ["mutations_per_minute", "mutations_per_session"])
async def test_zero_limit_disables_mutations_but_not_reads(rig: RigFactory, key: str) -> None:
    r = rig(**{key: 0})
    async with Client(r.server) as c:
        assert code(await c.call_tool(REBOOT, VM100)) == "rate_limited"
        r.clock.now += 3600
        assert code(await c.call_tool(SHUTDOWN, VM101)) == "rate_limited"
        r.fake.assert_no_requests()
        assert code(await c.call_tool(LIST, {})) is None
    assert [rec["outcome"] for rec in r.records()] == ["rate_limited", "rate_limited"]


async def test_session_budget_is_enforced_on_calls_across_windows(rig: RigFactory) -> None:
    r = rig(mutations_per_minute=10, mutations_per_session=2)
    async with Client(r.server) as c:
        for _ in range(2):
            assert code(await c.call_tool(REBOOT, VM100)) is None
            r.clock.now += 3600
        assert code(await c.call_tool(REBOOT, VM100)) == "rate_limited"
    assert len(r.fake.requests) == 2
    assert r.records()[-1]["outcome"] == "rate_limited"


async def test_quota_is_shared_by_all_tools_and_targets(rig: RigFactory) -> None:
    r = rig(mutations_per_minute=1)
    async with Client(r.server) as c:
        assert code(await c.call_tool(REBOOT, VM100)) is None
        assert code(await c.call_tool(SHUTDOWN, VM101)) == "rate_limited"
    assert len(r.fake.requests) == 1


async def test_reads_neither_spend_quota_nor_get_limited(rig: RigFactory) -> None:
    r = rig(mutations_per_minute=1, mutations_per_session=1)
    async with Client(r.server) as c:
        assert [code(await c.call_tool(LIST, {})) for _ in range(5)] == [None] * 5
        assert code(await c.call_tool(REBOOT, VM100)) is None
        assert code(await c.call_tool(LIST, {})) is None


async def test_allowlist_refusals_do_not_spend_quota(rig: RigFactory) -> None:
    r = rig(mutations_per_minute=1, mutations_per_session=1, allowed_vmids=["100"])
    async with Client(r.server) as c:
        assert [code(await c.call_tool(REBOOT, VM101)) for _ in range(5)] == [
            "target_not_allowed"
        ] * 5
        assert code(await c.call_tool(REBOOT, VM100)) is None


async def test_a_mutation_that_fails_upstream_still_spends_quota(rig: RigFactory) -> None:
    r = rig(mutations_per_minute=1)
    r.fake.inject(Status(500, "boom"), method="POST", times=1)
    async with Client(r.server) as c:
        assert code(await c.call_tool(REBOOT, VM100)) == "not_found"  # _Client's mapping
        assert code(await c.call_tool(REBOOT, VM100)) == "rate_limited"
    assert len(r.fake.requests) == 1


async def test_concurrent_calls_cannot_overrun_the_limit(rig: RigFactory) -> None:
    r = rig(mutations_per_minute=2)
    r.fake.inject(Delay(0.05), method="POST")  # keep the admitted calls in flight
    async with Client(r.server) as c:
        results = await asyncio.gather(*(c.call_tool(REBOOT, VM100) for _ in range(6)))
    assert sorted(str(code(res)) for res in results) == ["None"] * 2 + ["rate_limited"] * 4
    assert len(r.fake.requests) == 2
