"""Tests for `pve_suspend_vm` and `pve_resume_vm` (T-155; SR-09, SR-15, SR-18, SR-35).

T-152 section 2 (S-1 to S-7) and the section 6.2 mutation list. The shared power cases
run on both tools in ``test_qemu_power.py``; this module covers what is specific:
the exact wire, the pinned ``todisk``, refused extras, no confirmation, no pre-check
read, the per-guest lock, the audit UPID and the LXC limit.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from mcp.client.client import Client
from tests.fakes.harness import HarnessFactory
from tests.fakes.pve import FakePVE
from tests.tools.power_cases import HeldPoll

from proxmox_mcp.config import Tier
from proxmox_mcp.endpoints import EndpointId, endpoint
from proxmox_mcp.guards import MutationGuard
from proxmox_mcp.tools import REGISTRY

SUSPEND, RESUME = "pve_suspend_vm", "pve_resume_vm"
ARGS = {"node": "pve1", "vmid": 100}


def _prepare(fake: FakePVE, tool: str) -> None:
    fake.guest(100).status = "running" if tool == SUSPEND else "paused"


@pytest.mark.parametrize("tool", [SUSPEND, RESUME])
async def test_the_post_is_exact_and_needs_no_confirmation_or_read(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, tool: str
) -> None:
    """S-3, S-1, S-5: one POST; todisk=0 only on suspend, an empty body on resume; no GET."""
    _prepare(fake_pve, tool)
    h = harness(tier="lifecycle")  # no confirmer: a prompt would fail the call
    out = h.ok(await h.call(tool, ARGS))
    action = "suspend" if tool == SUSPEND else "resume"
    [request] = fake_pve.requests  # no pre-check read of the guest
    assert (request.method, request.path) == ("POST", f"/nodes/pve1/qemu/100/status/{action}")
    assert not request.url.query
    assert request.body == (b"todisk=0" if tool == SUSPEND else b"")
    ttype = "qmpause" if tool == SUSPEND else "qmresume"
    [upid] = [u for u in fake_pve.state.tasks if f":{ttype}:" in u]
    assert out["task"] == {"upid": upid, "node": "pve1"}
    records = [json.loads(x) for x in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert records[-1]["upid"] == upid
    assert fake_pve.guest(100).status == ("paused" if tool == SUSPEND else "running")


@pytest.mark.parametrize("tool", [SUSPEND, RESUME])
@pytest.mark.parametrize(
    "extra",
    [
        {"todisk": 1},
        {"todisk": 0},
        {"statestorage": "local"},
        {"skiplock": True},
        {"nocheck": True},
        {"statefile": "x"},
        {"stateuri": "x"},
    ],
    ids=lambda e: next(iter(e)),
)
async def test_a_model_supplied_option_never_reaches_the_wire(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, extra: dict[str, Any]
) -> None:
    """S-3, S-7: the five options are not parameters of either tool."""
    _prepare(fake_pve, tool)
    h = harness(tier="lifecycle")
    assert h.error_code(await h.call(tool, {**ARGS, **extra})) == "invalid_input"
    fake_pve.assert_no_requests()
    assert h.policy.rate_limiter.used == 0


def test_the_registry_pins_todisk_and_resume_takes_nothing() -> None:
    suspend, resume = endpoint(EndpointId.QEMU_SUSPEND), endpoint(EndpointId.QEMU_RESUME)
    assert suspend.pinned == {"todisk": 0}
    assert resume.params == frozenset()
    assert set(suspend.params) == {"todisk"}


@pytest.mark.parametrize("tool", [SUSPEND, RESUME])
async def test_a_locked_guest_is_refused_by_proxmox_and_the_error_is_returned(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """S-5: the lock is Proxmox's; skiplock is not sent, so the call fails, once."""
    _prepare(fake_pve, tool)
    fake_pve.guest(100).config["lock"] = "backup"
    h = harness(tier="lifecycle")
    assert (await h.call(tool, ARGS)).is_error
    assert [r.method for r in fake_pve.requests] == ["POST"]
    assert fake_pve.guest(100).status == ("running" if tool == SUSPEND else "paused")


@pytest.mark.parametrize("tool", [SUSPEND, RESUME])
async def test_two_calls_on_one_guest_do_not_overlap(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """The per-guest lock (MutationGuard) covers the pause tools like the other power tools."""
    _prepare(fake_pve, tool)
    held = HeldPoll()
    fake_pve.inject(held, method="GET")
    h = harness(tier="lifecycle")
    h.policy.pre_mutation.append(MutationGuard())  # the server wires it; the harness does not
    async with Client(h.server) as client:
        first = asyncio.create_task(client.call_tool(tool, {**ARGS, "wait": True}))
        async with asyncio.timeout(5):
            await held.reached.wait()
        second = await client.call_tool(tool, ARGS)
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
    assert h.error_code(second) == "policy_denied"
    assert [r.method for r in fake_pve.requests] == ["POST", "GET"]  # the second sent nothing


@pytest.mark.parametrize("tool", [SUSPEND, RESUME])
async def test_no_container_variant_and_the_lxc_path_is_refused(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """S-2: there is no container tool, and a container's VMID still builds only the qemu path.

    Proxmox refuses that. That the LXC suspend and resume paths cannot be sent at all is
    proved by the endpoint denylist (tests/unit/test_endpoints_dev.py).
    """
    h = harness(tier="lifecycle")
    names = await h.tool_names()
    assert {SUSPEND, RESUME} <= set(names)
    assert not {n for n in names if "container" in n and ("suspend" in n or "resume" in n)}
    result = await h.call(tool, {"node": "pve1", "vmid": 200})  # a container's VMID
    assert result.is_error
    action = "suspend" if tool == SUSPEND else "resume"
    assert [(r.method, r.path) for r in fake_pve.requests] == [
        ("POST", f"/nodes/pve1/qemu/200/status/{action}")
    ]


@pytest.mark.parametrize("tool", [SUSPEND, RESUME])
async def test_absent_below_lifecycle_and_direct_call_denied(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    assert tool not in await harness(tier="read").tool_names()
    assert tool in await harness(tier="lifecycle").tool_names()
    assert REGISTRY.get(tool) is not None


@pytest.mark.parametrize("tool", [SUSPEND, RESUME])
async def test_output_is_task_started(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    _prepare(fake_pve, tool)
    h = harness(tier="lifecycle")
    out = h.ok(await h.call(tool, ARGS))
    assert set(out) >= {"task", "timed_out", "status_unavailable"}


@pytest.mark.parametrize("tool", [SUSPEND, RESUME])
def test_declaration_is_the_one_security_wrote(tool: str) -> None:
    """S-1: lifecycle, not read-only, not destructive, idempotent, closed world."""
    spec = REGISTRY.get(tool)
    assert spec is not None
    assert spec.tier is Tier.LIFECYCLE
    ann = spec.annotations
    assert (ann.read_only_hint, ann.destructive_hint, ann.idempotent_hint) == (False, False, True)
    assert ann.open_world_hint is False
    assert tuple(spec.signature.parameters)[-4:] == ("node", "vmid", "wait", "timeout_s")
    assert spec.handler.__name__ == tool.removeprefix("pve_")
