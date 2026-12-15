"""A server from `create_server` takes tools only from the registry, once (T-249; SR-14, SR-33).

`add_tool` is public on the SDK server. A tool added after `register_enabled` would be
listed and callable outside the policy wrapper, the tier filter and the audit trail, so the
guard refuses it (fail closed) and the surface stays the registry's.
"""

from __future__ import annotations

from typing import Any

import pytest
from tests.fakes.harness import HarnessFactory
from tests.fakes.pve import FakePVE

from proxmox_mcp.errors import ConfigError
from proxmox_mcp.policy import create_server, register_enabled

LATE = "qq_late_tool"


def _late() -> dict[str, str]:
    return {"ran": "yes"}


@pytest.mark.parametrize("tier", ["read", "lifecycle", "destructive"])
async def test_late_tool_is_refused_and_cannot_be_listed_or_called(
    harness: HarnessFactory, fake_pve: FakePVE, tier: str
) -> None:
    h = harness(tier=tier)
    before = await h.tool_names()
    with pytest.raises(ConfigError):
        h.server.add_tool(_late, name=LATE)
    with pytest.raises(ConfigError):
        h.server.tool(name=LATE)(_late)
    assert await h.tool_names() == before
    result = await h.call(LATE, {})
    assert h.error_code(result) == "unknown_tool"
    fake_pve.assert_no_requests()


async def test_a_registered_name_cannot_be_replaced_late(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = harness(tier="read")
    with pytest.raises(ConfigError):
        h.server.add_tool(_late, name="pve_list_vms")
    result = await h.call("pve_server_status", {})
    assert not result.is_error


def test_a_tool_cannot_be_added_before_registration_either() -> None:
    server = create_server()
    with pytest.raises(ConfigError):
        server.add_tool(_late, name=LATE)


async def test_register_enabled_runs_once_per_server(harness: HarnessFactory) -> None:
    h = harness(tier="read")
    args: dict[str, Any] = {"client": h.policy.client, "audit": h.policy.audit}
    with pytest.raises(ConfigError):
        register_enabled(h.server, h.settings, **args)


async def test_a_failed_registration_cannot_be_retried(
    harness: HarnessFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    from proxmox_mcp.policy import Policy

    h = harness(tier="read")
    server = create_server()
    real = Policy.make_tool_function
    calls: list[int] = []

    def flaky(self: Policy, spec: Any) -> Any:
        calls.append(1)
        if len(calls) == 2:
            raise RuntimeError("boom")
        return real(self, spec)

    monkeypatch.setattr(Policy, "make_tool_function", flaky)
    args: dict[str, Any] = {"client": h.policy.client, "audit": h.policy.audit}
    with pytest.raises(RuntimeError):
        register_enabled(server, h.settings, **args)
    with pytest.raises(ConfigError):
        register_enabled(server, h.settings, **args)
