"""Developer tests for tools/server_status.py (T-064; SR-14, SR-27)."""

from __future__ import annotations

import json

from tests.fakes.canary import SecretCanary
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


async def test_reflects_settings(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    h = harness(
        tier="lifecycle",
        tls_insecure_skip_verify=True,
        i_understand_tls_risk=True,
        include_untrusted_text=True,
        confirm_destructive="client",
        allowed_nodes=["pve1", "pve2"],
        allowed_vmids=[100, "200-299", 300],
        mutations_per_minute=0,
        mutations_per_session=5,
        max_list_items=50,
    )
    out = h.ok(await h.call("pve_server_status"))
    assert out["security"] == {
        "tier": "lifecycle",
        "tls_verify": False,  # SR-27: visible to the model when verification is off
        "confirm_destructive": "client",
        "include_untrusted_text": True,
    }
    assert out["allowlists"] == {
        "nodes_restricted": True,
        "node_count": 2,
        "vmids_restricted": True,
        "vmid_range_count": 3,
    }
    assert out["rate_limits"] == {
        "mutations_enabled": False,
        "mutations_per_minute": 0,
        "mutations_per_session": 5,
    }
    assert out["limits"] == {"max_list_items": 50}
    # Counts only: the allowlist contents are not echoed.
    assert "pve1" not in json.dumps(out)
    fake_pve.assert_no_requests()


async def test_cached_pve_version_is_sanitized(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    h = harness(pve_version="8.2.4\x1b[31m‮" + "x" * 500)
    version = h.ok(await h.call("pve_server_status"))["server"]["pve_version"]
    assert version.startswith("8.2.4")
    assert "\x1b" not in version
    assert "‮" not in version
    assert len(version) <= 256
    fake_pve.assert_no_requests()


async def test_no_secrets_in_output(
    harness: HarnessFactory, fake_pve: FakePVE, secret_canary: SecretCanary
) -> None:
    h = harness(tier="destructive", allow_overprivileged_token=True)
    result = await h.call("pve_server_status")
    text = json.dumps(result.structured_content)
    assert secret_canary.find(text) == []
    assert secret_canary.token_id not in text
    assert "pve.test" not in text  # no URL either
    assert "overprivileged" not in text
    fake_pve.assert_no_requests()


async def test_is_read_tier_and_listed(harness: HarnessFactory) -> None:
    assert "pve_server_status" in await harness().tool_names()
