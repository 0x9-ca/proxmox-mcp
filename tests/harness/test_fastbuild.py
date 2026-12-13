"""The harness's build shortcut must not change what a test sees (T-204)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from mcp.client.client import Client
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.tools.base import Tool

from proxmox_mcp import client as client_module
from proxmox_mcp import tls
from proxmox_mcp.audit import AuditLogger
from proxmox_mcp.config import Settings
from proxmox_mcp.policy import create_server, register_enabled
from tests.fakes.canary import SecretCanary
from tests.fakes.fastbuild import fast_build
from tests.fakes.harness import HarnessFactory
from tests.fakes.pve import FakePVE


async def _surface(server: MCPServer[Any]) -> list[dict[str, Any]]:
    async with Client(server) as client:
        return [tool.model_dump() for tool in (await client.list_tools()).tools]


def _register(secret_canary: SecretCanary, tmp_path: Path) -> MCPServer[Any]:
    settings = Settings.model_validate(
        {
            "base_url": "https://pve.test:8006",
            "token_id": secret_canary.token_id,
            "tier": "destructive",
        }
    )
    server = create_server()
    register_enabled(
        server,
        settings,
        client=object(),  # type: ignore[arg-type]  # listing tools never reaches Proxmox
        audit=AuditLogger(
            tls_verify=True,
            token_id=secret_canary.token_id,
            path=tmp_path / "audit.jsonl",
            to_stderr=False,
        ),
    )
    return server


async def test_cached_build_lists_the_same_tools_as_an_uncached_one(
    secret_canary: SecretCanary, tmp_path: Path
) -> None:
    plain = await _surface(_register(secret_canary, tmp_path))
    with fast_build():
        first = _register(secret_canary, tmp_path)
        second = _register(secret_canary, tmp_path)
    assert plain  # not vacuous
    assert await _surface(first) == plain
    assert await _surface(second) == plain


async def test_a_cached_build_is_bound_to_its_own_policy(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Both servers share the tool metadata; each must still apply its own settings."""
    first = harness(allowed_nodes=["pve1"])
    second = harness(allowed_nodes=["pve2"])
    args = {"node": "pve1", "vmid": 100}
    assert second.error_code(await second.call("pve_get_vm_status", args)) == "target_not_allowed"
    fake_pve.assert_no_requests()
    await first.call("pve_get_vm_status", args)
    assert fake_pve.requests  # the first server's allowlist lets the same call through


def test_nothing_stays_patched_and_non_default_tls_is_not_cached() -> None:
    original = Tool.__dict__["from_function"]
    with fast_build():
        cached = vars(client_module)["build_ssl_context"](None, False)
        assert vars(client_module)["build_ssl_context"](None, False) is cached
        insecure = vars(client_module)["build_ssl_context"](None, True)
        assert insecure is not cached
        assert not insecure.check_hostname
        assert cached.check_hostname
    assert Tool.__dict__["from_function"] is original
    assert vars(client_module)["build_ssl_context"] is tls.build_ssl_context
