"""SR-16, SR-17 on the real lifecycle tools (TEST_AUDIT M3 re-check 5).

``tests/unit/test_ratelimit.py`` proves the limiter with stand-in tools. These cases
drive the nine production tools, so a tool declared in a way that skips the limiter
(wrong tier) fails here. The confirmation gate applies to the ``destructive`` tier,
which has no tool before M4.
"""

from __future__ import annotations

from typing import Any

import pytest
from mcp.client.client import Client
from mcp_types import ElicitRequestParams, ElicitResult
from tests.fakes.harness import HarnessFactory
from tests.fakes.pve import FakePVE

VM = {"node": "pve1", "vmid": 100}
CT = {"node": "pve1", "vmid": 200}
CALLS: dict[str, dict[str, Any]] = {
    "pve_start_vm": {"node": "pve1", "vmid": 101},
    "pve_shutdown_vm": VM,
    "pve_stop_vm": VM,
    "pve_reboot_vm": VM,
    "pve_start_container": {"node": "pve2", "vmid": 201},
    "pve_shutdown_container": CT,
    "pve_stop_container": CT,
    "pve_reboot_container": CT,
    "pve_create_snapshot": {**VM, "guest_type": "qemu", "snapname": "qa_limit"},
}


@pytest.mark.parametrize("setting", ["mutations_per_minute", "mutations_per_session"])
async def test_zero_limit_blocks_every_lifecycle_tool_and_no_read(
    harness: HarnessFactory, fake_pve: FakePVE, setting: str
) -> None:
    h = harness(tier="lifecycle", **{setting: 0})
    async with Client(h.server) as client:
        for tool, args in CALLS.items():
            assert h.error_code(await client.call_tool(tool, args)) == "rate_limited", tool
        fake_pve.assert_no_requests()
        h.ok(await client.call_tool("pve_get_vm_status", VM))
        status = h.ok(await client.call_tool("pve_server_status", {}))
    assert status["rate_limits"]["mutations_enabled"] is False


async def test_one_budget_is_shared_by_all_lifecycle_tools(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = harness(tier="lifecycle", mutations_per_session=2)
    async with Client(h.server) as client:
        h.ok(await client.call_tool("pve_reboot_vm", CALLS["pve_reboot_vm"]))
        h.ok(await client.call_tool("pve_reboot_container", CALLS["pve_reboot_container"]))
        fake_pve.reset_requests()
        for tool, args in CALLS.items():
            assert h.error_code(await client.call_tool(tool, args)) == "rate_limited", tool
    fake_pve.assert_no_requests()


@pytest.mark.parametrize("mode", ["require", "client"])
@pytest.mark.parametrize("elicits", [False, True], ids=["no-elicitation", "elicitation"])
async def test_lifecycle_tools_need_no_confirmation(
    harness: HarnessFactory, fake_pve: FakePVE, mode: str, elicits: bool
) -> None:
    """``pve_stop_vm`` is hinted destructive but is lifecycle tier: no prompt, no refusal."""
    prompts: list[ElicitRequestParams] = []

    async def decline(context: Any, params: ElicitRequestParams) -> ElicitResult:
        prompts.append(params)
        return ElicitResult(action="decline")

    h = harness(tier="lifecycle", confirm_destructive=mode)
    kwargs: dict[str, Any] = {"elicitation_callback": decline} if elicits else {}
    async with Client(h.server, **kwargs) as client:
        h.ok(await client.call_tool("pve_stop_vm", VM))
    assert not prompts
    assert [r.method for r in fake_pve.requests] == ["POST"]
