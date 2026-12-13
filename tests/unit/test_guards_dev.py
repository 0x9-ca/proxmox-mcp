"""Developer tests for guards.py and the policy release mechanism (T-084; SR-18, SR-30)."""

# ruff: noqa: TRY003

from __future__ import annotations

import asyncio
import io
import json
from collections.abc import Awaitable, Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import httpx2
import pytest
from mcp.client.client import Client
from mcp_types import CallToolResult
from tests.fakes.canary import SecretCanary
from tests.fakes.pve import FakePVE, make_upid

from proxmox_mcp.audit import AuditLogger
from proxmox_mcp.config import Settings, Tier
from proxmox_mcp.errors import PolicyDenied, UpstreamTimeout
from proxmox_mcp.guards import DEFAULT_MAX_CONCURRENT, MutationGuard, mutation_cap
from proxmox_mcp.policy import (
    MutationRequest,
    Policy,
    PreMutationHook,
    Release,
    ToolEnv,
    ToolRegistry,
)
from proxmox_mcp.pools import GuestSnapshot
from proxmox_mcp.server import startup
from proxmox_mcp.target_guard import ConfirmEcho
from proxmox_mcp.tools import REGISTRY
from proxmox_mcp.validation import VMID, NodeName

TOKEN = "mcp@pve!qa"  # noqa: S105 - token ID, not a secret


class NoClient:
    async def guest_snapshot(self, *, correlation_id: str | None = None) -> GuestSnapshot:
        raise NotImplementedError

    async def locate_guest(self, vmid: VMID) -> NodeName:
        raise AssertionError("not needed without a node allowlist")


class Rig:
    """A policy with the guard and tools whose handlers block until told otherwise."""

    def __init__(self, tmp_path: Path, *extra: PreMutationHook, **settings: Any) -> None:
        self.audit_path = tmp_path / "audit.jsonl"
        self.gate = asyncio.Event()
        self.entered: list[tuple[str, int | None]] = []
        self.fail: Exception | None = None
        self.guard = MutationGuard()
        self.registry = ToolRegistry()

        async def body(node: NodeName, vmid: int | None) -> dict[str, object]:
            self.entered.append((str(node), vmid))
            await self.gate.wait()
            if self.fail is not None:
                raise self.fail
            return {"ok": True}

        def declare(name: str, tier: Tier, **kw: Any) -> Callable[[Any], Any]:
            return self.registry.tool(
                name,
                tier=tier,
                description="Test tool.",
                read_only=False,
                destructive=tier is Tier.DESTRUCTIVE,
                idempotent=False,
                open_world=False,
                **kw,
            )

        @declare("pve_reboot_vm", Tier.LIFECYCLE, targets={"node": "node", "vmid": "vmid"})
        async def reboot(env: ToolEnv, node: NodeName, vmid: VMID) -> dict[str, object]:
            return await body(node, int(vmid))

        @declare("pve_delete_vm", Tier.DESTRUCTIVE, targets={"node": "node", "vmid": "vmid"})
        async def delete(
            env: ToolEnv, node: NodeName, vmid: VMID, confirm: ConfirmEcho
        ) -> dict[str, object]:
            return await body(node, int(vmid))

        @declare("pve_start_vm", Tier.LIFECYCLE, targets={"node": "node"})
        async def node_only(env: ToolEnv, node: NodeName) -> dict[str, object]:
            return await body(node, None)

        self.policy = Policy(
            Settings.model_validate(
                {
                    "base_url": "https://pve.test:8006",
                    "token_id": TOKEN,
                    "tier": "destructive",
                    "mutations_per_minute": 100,
                    **settings,
                }
            ),
            client=NoClient(),
            audit=AuditLogger(
                tls_verify=True, token_id=TOKEN, path=self.audit_path, to_stderr=False
            ),
            pre_mutation=[self.guard, *extra],
        )

    def call(self, vmid: int, node: str = "pve1", tool: str = "pve_reboot_vm") -> Awaitable[Any]:
        spec = self.registry.get(tool)
        assert spec is not None
        kwargs: dict[str, object] = {"node": NodeName(node)}
        if "vmid" in spec.targets:
            kwargs["vmid"] = VMID(vmid)
        if "confirm" in spec.signature.parameters:
            kwargs["confirm"] = f"delete vm {vmid} on {node}"
        return self.policy.call(spec, kwargs, None)

    async def start(self, vmid: int, **kw: Any) -> asyncio.Task[CallToolResult]:
        """Start a call and wait until its handler is running (it then blocks on the gate)."""
        before = len(self.entered)
        task: asyncio.Task[CallToolResult] = asyncio.ensure_future(self.call(vmid, **kw))
        async with asyncio.timeout(5):
            while len(self.entered) == before:
                assert not task.done(), task.result()
                await asyncio.sleep(0)
        return task

    async def refused(self, vmid: int, **kw: Any) -> str:
        """Run a call that must be refused before its handler; return the message."""
        before = len(self.entered)
        async with asyncio.timeout(5):  # a call that gets through would block on the gate
            result: CallToolResult = await self.call(vmid, **kw)
        assert result.is_error
        assert result.structured_content is not None
        assert result.structured_content["error"]["code"] == "policy_denied"
        assert len(self.entered) == before
        return str(result.structured_content["error"]["message"])

    async def ok(self, vmid: int, **kw: Any) -> None:
        self.gate.set()
        async with asyncio.timeout(5):
            result: CallToolResult = await self.call(vmid, **kw)
        assert not result.is_error, result.structured_content

    def records(self) -> list[dict[str, Any]]:
        return [json.loads(line) for line in self.audit_path.read_text().splitlines()]


async def test_same_vmid_is_refused_on_any_node_and_audited(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    first = await rig.start(100)
    assert "this target" in await rig.refused(100)
    assert "this target" in await rig.refused(100, node="pve2")
    last = rig.records()[-1]
    assert (last["event"], last["outcome"]) == ("outcome", "denied")
    # A refused call must not free the holder's lock.
    await rig.refused(100)
    other = await rig.start(101)
    rig.gate.set()
    assert not (await first).is_error
    assert not (await other).is_error
    await rig.ok(100)
    assert rig.guard.active == 0


async def test_global_cap(tmp_path: Path) -> None:
    assert DEFAULT_MAX_CONCURRENT == 4
    rig = Rig(tmp_path)
    tasks = [await rig.start(100 + i) for i in range(4)]
    assert "Too many" in await rig.refused(200)
    assert rig.records()[-1]["outcome"] == "denied"
    rig.gate.set()
    for task in tasks:
        assert not (await task).is_error
    await rig.ok(200)


@pytest.mark.parametrize("error", [RuntimeError("boom"), UpstreamTimeout()])
async def test_released_on_handler_error(tmp_path: Path, error: Exception) -> None:
    rig = Rig(tmp_path)
    rig.fail = error
    rig.gate.set()
    assert (await rig.call(100)).is_error
    assert rig.guard.active == 0
    rig.fail = None
    await rig.ok(100)


async def test_released_on_cancel_and_timeout(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    task = await rig.start(100)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert rig.guard.active == 0
    with pytest.raises(TimeoutError):
        async with asyncio.timeout(0.05):
            await rig.call(100)
    assert len(rig.entered) == 2  # the second call got the lock before timing out
    await rig.ok(100)


@pytest.mark.parametrize("how", ["refuse", "cancel"])
async def test_released_when_a_later_hook_ends_the_call(tmp_path: Path, how: str) -> None:
    reached = asyncio.Event()

    async def later(request: MutationRequest) -> None:
        reached.set()
        if how == "refuse":
            raise UpstreamTimeout
        await asyncio.Event().wait()

    rig = Rig(tmp_path, later)
    task = asyncio.ensure_future(rig.call(100))
    async with asyncio.timeout(5):
        await reached.wait()
    if how == "cancel":
        assert rig.guard.active == 1
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    else:
        assert (await task).is_error
    assert rig.guard.active == 0


async def test_released_when_confirmation_or_audit_attempt_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = Rig(tmp_path)  # no elicitation: the destructive gate declines after the guard
    result: CallToolResult = await rig.call(100, tool="pve_delete_vm")
    assert result.is_error
    assert rig.records()[-1]["outcome"] == "declined"
    assert rig.guard.active == 0

    def broken(**kwargs: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(rig.policy.audit, "begin", broken)
    assert (await rig.call(100)).is_error
    assert rig.guard.active == 0


async def test_node_only_mutation_locks_the_node(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    task = await rig.start(0, tool="pve_start_vm")
    await rig.refused(0, tool="pve_start_vm")
    other = await rig.start(0, tool="pve_start_vm", node="pve2")
    rig.gate.set()
    await task
    await other


async def test_conflict_consumes_rate_budget(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    task = await rig.start(100)
    await rig.refused(100)
    assert rig.policy.rate_limiter.used == 2
    rig.gate.set()
    await task


async def test_release_is_idempotent(tmp_path: Path) -> None:
    taken: list[Release] = []
    guard = MutationGuard(max_concurrent=2)

    async def spy(request: MutationRequest) -> Release:
        taken.append(await guard(request))
        return taken[-1]

    rig = Rig(tmp_path)
    rig.policy.pre_mutation[1] = spy
    await rig.ok(100)
    rig.gate.clear()
    holder = await rig.start(100)
    taken[0]()  # stale second release must not free the new holder
    assert guard.active == 1
    await rig.refused(100)
    rig.gate.set()
    await holder


async def test_failing_release_keeps_result_and_runs_the_others(tmp_path: Path) -> None:
    async def bad(request: MutationRequest) -> Release:
        def release() -> None:
            raise RuntimeError("x")

        return release

    rig = Rig(tmp_path, bad)  # releases run in reverse order: the failing one first
    await rig.ok(100)
    assert rig.guard.active == 0


def test_cap_must_be_positive() -> None:
    with pytest.raises(ValueError, match=">= 1"):
        MutationGuard(0)


@pytest.mark.parametrize(("requests", "cap"), [(1, 1), (2, 1), (4, 3), (5, 4), (16, 4)])
async def test_server_cap_leaves_a_connection_for_reads(
    fake_pve: FakePVE, secret_canary: SecretCanary, requests: int, cap: int
) -> None:
    assert mutation_cap(requests) == cap
    env = {
        "PROXMOX_MCP_BASE_URL": "https://pve.test:8006",
        "PROXMOX_MCP_TOKEN_ID": "mcp@pve!read",
        "PROXMOX_MCP_TOKEN_SECRET": secret_canary.secret,
        "PROXMOX_MCP_MAX_CONCURRENT_REQUESTS": str(requests),
    }
    started = await startup(environ=env, transport=fake_pve.transport, stderr=io.StringIO())
    try:
        guard = started.policy.pre_mutation[1]
        spec = next(s for s in REGISTRY.specs if s.name == "pve_start_vm")

        def request(vmid: int) -> MutationRequest:
            return cast(
                MutationRequest, SimpleNamespace(spec=spec, args={"node": "n", "vmid": vmid})
            )

        for i in range(cap):
            await guard(request(100 + i))
        with pytest.raises(PolicyDenied, match="Too many"):
            await guard(request(200))
    finally:
        await started.aclose()


async def test_server_installs_guard_after_rate_limiter(
    fake_pve: FakePVE, secret_canary: SecretCanary
) -> None:
    env = {
        "PROXMOX_MCP_BASE_URL": "https://pve.test:8006",
        "PROXMOX_MCP_TOKEN_ID": "mcp@pve!read",
        "PROXMOX_MCP_TOKEN_SECRET": secret_canary.secret,
    }
    started = await startup(environ=env, transport=fake_pve.transport, stderr=io.StringIO())
    try:
        hooks = started.policy.pre_mutation
        assert hooks[0] is started.policy.rate_limiter
        assert isinstance(hooks[1], MutationGuard)
    finally:
        await started.aclose()


async def test_the_wired_server_locks_the_guest_against_suspend_resume_and_stop_task(
    fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path
) -> None:
    """Through `startup`, with no hand-appended guard: a reboot of guest 100 that is still
    being waited for refuses the three other ways of acting on that guest."""
    held = asyncio.Event()

    class HeldStatus:
        async def respond(self, request: httpx2.Request) -> None:
            held.set()
            await asyncio.Event().wait()

    env = {
        "PROXMOX_MCP_BASE_URL": "https://pve.test:8006",
        "PROXMOX_MCP_TOKEN_ID": "mcp@pve!read",
        "PROXMOX_MCP_TOKEN_SECRET": secret_canary.secret,
        "PROXMOX_MCP_TIER": "lifecycle",
        "PROXMOX_MCP_AUDIT_LOG_PATH": str(tmp_path / "audit.jsonl"),
    }
    fake_pve.guest(100).status = "running"
    upid = make_upid("pve1", "qmstart", "100", "mcp@pve!read")
    fake_pve.adopt_task(upid)
    fake_pve.inject(HeldStatus(), method="GET", path="/nodes/{node}/tasks/{upid}/status")
    started = await startup(environ=env, transport=fake_pve.transport, stderr=io.StringIO())
    try:
        async with Client(started.server) as client:
            vm = {"node": "pve1", "vmid": 100}
            reboot = asyncio.create_task(client.call_tool("pve_reboot_vm", {**vm, "wait": True}))
            async with asyncio.timeout(5):
                await held.wait()
            sent = len(fake_pve.requests)
            for tool, args in (
                ("pve_suspend_vm", vm),
                ("pve_resume_vm", vm),
                ("pve_stop_task", {"node": "pve1", "upid": upid}),
            ):
                result = await client.call_tool(tool, args)
                assert result.is_error, tool
                assert result.structured_content is not None
                assert result.structured_content["error"]["code"] == "policy_denied", tool
                assert len(fake_pve.requests) == sent, tool
            reboot.cancel()
            with pytest.raises(asyncio.CancelledError):
                await reboot
    finally:
        await started.aclose()
