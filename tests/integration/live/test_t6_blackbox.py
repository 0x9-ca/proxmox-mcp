"""Black-box checks kept from the v1.0.0 live audit (docs/qa/QSEC-v100-live-blackbox.md).

Token: the destructive token, so every one of the 40 tools is offered. Nothing here needs a guest
to be deleted and nothing on the node is changed (the one update sent is refused by Proxmox).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from tests.integration.live import _support as sup
from tests.integration.live._support import VM, err, err_code

# A refusal that is decided before anything is sent to Proxmox about the guest.
REFUSED_BEFORE_PROXMOX = {"target_not_allowed", "invalid_input", "policy_denied"}


def _arguments(schema: dict[str, Any], node: str, vmid: int) -> dict[str, Any]:
    """The required arguments of a guest tool, with harmless values for the others."""
    fixed: dict[str, Any] = {
        "node": node,
        "vmid": vmid,
        "guest_type": "qemu",
        "snapname": "livetmp",
        "confirm": "x",
    }
    args: dict[str, Any] = {}
    for name in schema.get("required", []):
        if name in fixed:
            args[name] = fixed[name]
        else:
            kind = schema["properties"][name].get("type")
            args[name] = 1 if kind == "integer" else "x"
    return args


async def test_every_guest_tool_refuses_a_guest_outside_the_allowlists(
    live: sup.LiveEnv, cfgdir: Path
) -> None:
    """No tool that names a guest reaches one outside the VMID range or on another node."""
    outside = live.vmid_base - 1
    async with sup.live_session(live, cfgdir, "destructive") as s:
        tools = [
            t for t in (await s.client.list_tools()).tools if "vmid" in t.input_schema["properties"]
        ]
        assert len(tools) >= 20, "the guest tools were not found"
        for tool in tools:
            if "vmid" not in tool.input_schema.get("required", []):
                continue  # a filter of a list tool, not a target
            for node, vmid in ((live.node, outside), ("elsewhere", live.vmid(0))):
                result = await s.client.call_tool(
                    tool.name, _arguments(tool.input_schema, node, vmid)
                )
                assert err_code(result) in REFUSED_BEFORE_PROXMOX, (tool.name, node, vmid)
        assert s.prompts == [], "a confirmation was asked for a guest outside the allowlists"
        records = s.audit()
    assert records, "refused mutations must be in the audit log"
    assert {r["outcome"] for r in records} == {"denied"}
    assert not [r for r in records if r["event"] == "attempt" or r["upid"]]


async def _stale_digest_error(s: sup.Session, vmid: int) -> dict[str, Any]:
    result = await s.call(
        "pve_update_vm_config",
        node=s.live.node,
        vmid=vmid,
        description="livetmp",
        digest="0" * 40,
        confirm=f"update vm {vmid} on {s.live.node}",
    )
    return err(result)


@pytest.mark.xfail(reason="QS-LIVE-6: error text is returned without the opt-in", strict=False)
async def test_an_upstream_error_carries_no_proxmox_text_by_default(
    live: sup.LiveEnv, cfgdir: Path
) -> None:
    """docs/TOOLS.md: Proxmox error text is never echoed; free text needs the opt-in."""
    vmid = live.vmid(0)
    async with sup.live_session(live, cfgdir, "destructive") as s:
        before = await sup.config_of(s, VM, vmid)
        error = await _stale_digest_error(s, vmid)
        assert await sup.config_of(s, VM, vmid) == before, "a refused update changed the guest"
    assert error["code"] == "upstream_error"
    assert error.get("correlation_id")
    assert not error.get("untrusted_text")
