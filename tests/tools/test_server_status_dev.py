"""Developer tests for tools/server_status.py (T-064; SR-14, SR-27)."""

from __future__ import annotations

from tests.fakes.pve import FakePVE
from tests.tools.conftest import HarnessFactory

from proxmox_mcp import __version__
from proxmox_mcp.output import UNTRUSTED_NOTICE


async def test_defaults(harness: HarnessFactory, fake_pve: FakePVE) -> None:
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
        },
        "rate_limits": {
            "mutations_enabled": True,
            "mutations_per_minute": 10,
            "mutations_per_session": 100,
        },
        "limits": {"max_list_items": 500},
    }
    fake_pve.assert_no_requests()
