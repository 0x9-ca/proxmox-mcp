"""Fixtures for tool tests (T-050): the production tool registry on a fake Proxmox.

``harness(**settings)`` returns a `ToolHarness`: real `ProxmoxClient` on the fake
PVE's transport, the production `tools.REGISTRY` registered at the configured
tier, and ``call(tool, args)`` which goes through the MCP client, so input
validation, policy and output serialization are all exercised. Settings
overrides are `Settings` keys (``allowed_nodes=["pve1"]``, ``max_list_items=2``).
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from mcp.client.client import Client
from mcp.server.mcpserver import MCPServer
from mcp_types import CallToolResult
from pydantic import SecretStr
from tests.fakes.canary import SecretCanary
from tests.fakes.pve import FakePVE

from proxmox_mcp.audit import AuditLogger
from proxmox_mcp.auth import ApiToken, TokenId
from proxmox_mcp.client import ProxmoxClient
from proxmox_mcp.config import Settings
from proxmox_mcp.policy import Policy, create_server, register_enabled
from proxmox_mcp.server import ServerClient
from proxmox_mcp.tools import REGISTRY


@dataclass
class ToolHarness:
    fake: FakePVE
    settings: Settings
    server: MCPServer[Any]
    policy: Policy

    async def call(self, tool: str, args: dict[str, Any] | None = None) -> CallToolResult:
        async with Client(self.server) as client:
            return await client.call_tool(tool, args or {})

    async def tool_names(self) -> set[str]:
        async with Client(self.server) as client:
            return {t.name for t in (await client.list_tools()).tools}

    def ok(self, result: CallToolResult) -> dict[str, Any]:
        """Structured content of a successful result."""
        assert not result.is_error, result.structured_content
        assert result.structured_content is not None
        return dict(result.structured_content)

    def error_code(self, result: CallToolResult) -> str:
        assert result.is_error
        assert result.structured_content is not None
        err = result.structured_content["error"]
        assert isinstance(err, dict)
        return str(err["code"])


HarnessFactory = Callable[..., ToolHarness]


@pytest.fixture
async def harness(
    fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path
) -> AsyncIterator[HarnessFactory]:
    clients: list[ProxmoxClient] = []

    def build(*, pve_version: str | None = None, **overrides: Any) -> ToolHarness:
        settings = Settings.model_validate(
            {"base_url": "https://pve.test:8006", "token_id": secret_canary.token_id, **overrides}
        )
        token = ApiToken(
            token_id=TokenId(secret_canary.token_id), secret=SecretStr(secret_canary.secret)
        )
        api = ProxmoxClient(settings, token, transport=fake_pve.transport)
        clients.append(api)
        server = create_server()
        policy = register_enabled(
            server,
            settings,
            client=ServerClient(api, pve_version=pve_version),
            audit=AuditLogger(
                tls_verify=settings.tls_verify,
                token_id=secret_canary.token_id,
                path=tmp_path / "audit.jsonl",
                to_stderr=False,
            ),
            registry=REGISTRY,
        )
        return ToolHarness(fake_pve, settings, server, policy)

    yield build
    for api in clients:
        await api.aclose()
