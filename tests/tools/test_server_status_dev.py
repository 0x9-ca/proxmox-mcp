"""Developer tests for tools/server_status.py (T-064; SR-14, SR-27)."""

from __future__ import annotations

from tests.fakes.pve import FakePVE
from tests.tools.conftest import HarnessFactory

from proxmox_mcp import __version__
from proxmox_mcp.config import Settings
from proxmox_mcp.output import UNTRUSTED_NOTICE


async def test_defaults(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    def default(field: str) -> object:
        return Settings.model_fields[field].default

    h = harness()
    out = h.ok(await h.call("pve_server_status"))
    assert out == {
        "_notice": UNTRUSTED_NOTICE,
        "server": {"version": __version__, "pve_version": None},
        "security": {
            "tier": "read",
            "tls_verify": True,
            "confirm_destructive": "require",
            "include_untrusted_text": False,
        },
        "allowlists": {
            "nodes_restricted": False,
            "node_count": 0,
            "vmids_restricted": False,
            "vmid_range_count": 0,
            "pools_restricted": False,
            "pool_count": 0,
        },
        "rate_limits": {
            "mutations_enabled": True,
            "mutations_per_minute": default("mutations_per_minute"),
            "mutations_per_session": default("mutations_per_session"),
        },
        "limits": {"max_list_items": default("max_list_items")},
    }
    fake_pve.assert_no_requests()


async def test_restricted_lifecycle_server_reports_what_it_enforces(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """TEST_AUDIT M3 re-check 4: the posture reported is the one a mutating call meets."""
    h = harness(tier="lifecycle", allowed_nodes=["pve1"], allowed_vmids=[100, "200-299"])
    out = h.ok(await h.call("pve_server_status"))
    assert out["security"]["tier"] == "lifecycle"
    assert out["allowlists"] == {
        "nodes_restricted": True,
        "node_count": 1,
        "vmids_restricted": True,
        "vmid_range_count": 2,
        "pools_restricted": False,
        "pool_count": 0,
    }
    assert "pve_stop_vm" in await h.tool_names()
    refused = await h.call("pve_stop_vm", {"node": "pve1", "vmid": 101})
    assert h.error_code(refused) == "target_not_allowed"
    fake_pve.assert_no_requests()
