"""Adversarial QA suite for ``pve_server_status`` (T-067; SR-14, SR-25, SR-27).

Kept apart from the developers' ``test_server_status_dev.py``.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from tests.fakes.canary import SecretCanary, assert_no_leak
from tests.fakes.pve import FakePVE
from tests.fixtures import hostile as h
from tests.tools.conftest import HarnessFactory

from proxmox_mcp import __version__

SENSITIVE_WORDS = ("secret", "token", "password", "url", "path", "file", "key", "ticket")


def _keys(obj: Any) -> list[str]:
    if isinstance(obj, dict):
        return [k for k, v in obj.items()] + [k for v in obj.values() for k in _keys(v)]
    if isinstance(obj, list):
        return [k for v in obj for k in _keys(v)]
    return []


async def test_tls_verify_true_by_default(harness: HarnessFactory) -> None:
    hn = harness()
    assert hn.ok(await hn.call("pve_server_status"))["security"]["tls_verify"] is True


async def test_tls_verify_false_when_insecure_configured(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    hn = harness(tls_insecure_skip_verify=True)
    out = hn.ok(await hn.call("pve_server_status"))
    assert out["security"]["tls_verify"] is False
    assert hn.settings.tls_verify is False
    fake_pve.assert_no_requests()


@pytest.mark.parametrize("tier", ["read", "lifecycle", "destructive"])
async def test_tls_verify_false_at_every_tier(harness: HarnessFactory, tier: str) -> None:
    hn = harness(tier=tier, tls_insecure_skip_verify=True, i_understand_tls_risk=True)
    out = hn.ok(await hn.call("pve_server_status"))
    assert out["security"]["tls_verify"] is False
    assert out["security"]["tier"] == tier


async def test_no_secrets_urls_or_allowlists_in_output(
    harness: HarnessFactory, fake_pve: FakePVE, secret_canary: SecretCanary
) -> None:
    hn = harness(
        allowed_nodes=["pve-hidden-node", "pve2"],
        allowed_vmids=[4242, "7000-7999"],
        tls_insecure_skip_verify=True,
        pve_version="8.2.4",
    )
    res = await hn.call("pve_server_status")
    out = hn.ok(res)
    text = json.dumps(out) + str(res.content)
    assert_no_leak(secret_canary, out, text)
    assert secret_canary.token_id not in text
    assert "qa-canary" not in text
    assert "pve.test" not in text
    assert "8006" not in text
    assert "https://" not in text
    assert "http" not in text.lower()
    for needle in ("pve-hidden-node", "pve2", "4242", "7000", "7999"):
        assert needle not in text
    # Counts only, and the counts are exactly the config sizes.
    assert out["allowlists"]["node_count"] == 2
    assert out["allowlists"]["vmid_range_count"] == 2


async def test_output_has_no_sensitive_looking_keys(harness: HarnessFactory) -> None:
    hn = harness(allowed_nodes=["pve1"])
    out = hn.ok(await hn.call("pve_server_status"))
    for key in _keys(out):
        assert not any(w in key.lower() for w in SENSITIVE_WORDS), key


async def test_sends_zero_http_requests(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    hn = harness(pve_version="8.2.4")
    for _ in range(3):
        hn.ok(await hn.call("pve_server_status"))
    fake_pve.assert_no_requests()
    assert fake_pve.requests == []


async def test_sends_zero_requests_even_if_upstream_is_broken(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    from tests.fakes.pve import server_error

    fake_pve.inject(server_error("down"))
    hn = harness()
    assert not (await hn.call("pve_server_status")).is_error
    fake_pve.assert_no_requests()


async def test_takes_no_arguments(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    hn = harness()
    res = await hn.call("pve_server_status", {"node": "pve1"})
    # Extra arguments are either rejected or ignored; either way no request goes out.
    fake_pve.assert_no_requests()
    assert res.is_error or "pve1" not in json.dumps(res.structured_content)


@pytest.mark.parametrize(
    ("overrides", "path", "expected"),
    [
        ({"tier": "lifecycle"}, ("security", "tier"), "lifecycle"),
        ({"confirm_destructive": "client"}, ("security", "confirm_destructive"), "client"),
        ({"include_untrusted_text": True}, ("security", "include_untrusted_text"), True),
        ({"max_list_items": 7}, ("limits", "max_list_items"), 7),
        ({"mutations_per_minute": 3}, ("rate_limits", "mutations_per_minute"), 3),
        ({"mutations_per_session": 9}, ("rate_limits", "mutations_per_session"), 9),
        ({"mutations_per_minute": 0}, ("rate_limits", "mutations_enabled"), False),
        ({"allowed_nodes": ["a", "b", "c"]}, ("allowlists", "node_count"), 3),
        ({"allowed_nodes": ["a"]}, ("allowlists", "nodes_restricted"), True),
        ({}, ("allowlists", "nodes_restricted"), False),
        ({"allowed_vmids": [100, "200-299"]}, ("allowlists", "vmid_range_count"), 2),
        ({"allowed_vmids": [100]}, ("allowlists", "vmids_restricted"), True),
        ({}, ("allowlists", "vmids_restricted"), False),
        ({}, ("server", "version"), __version__),
    ],
    ids=lambda v: str(v)[:40],
)
async def test_each_field_reflects_config(
    harness: HarnessFactory, overrides: dict[str, Any], path: tuple[str, str], expected: Any
) -> None:
    hn = harness(**overrides)
    out = hn.ok(await hn.call("pve_server_status"))
    assert out[path[0]][path[1]] == expected


async def test_tier_is_effective_tier(harness: HarnessFactory) -> None:
    hn = harness(tier="destructive")
    out = hn.ok(await hn.call("pve_server_status"))
    assert out["security"]["tier"] == hn.settings.effective_tier.value


@pytest.mark.parametrize("item", h.params(h.all_hostile_strings()))
async def test_pve_version_hostile_text_sanitized(
    harness: HarnessFactory, fake_pve: FakePVE, item: h.HostileString
) -> None:
    hn = harness(pve_version=item.value)
    out = hn.ok(await hn.call("pve_server_status"))
    version = out["server"]["pve_version"]
    assert not h.forbidden_chars(version)
    assert len(version) <= 256
    assert set(out) == {"_notice", "server", "security", "allowlists", "rate_limits", "limits"}
    fake_pve.assert_no_requests()


async def test_pve_version_unset_is_null(harness: HarnessFactory) -> None:
    hn = harness()
    assert hn.ok(await hn.call("pve_server_status"))["server"]["pve_version"] is None
