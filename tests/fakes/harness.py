"""The MCP tool harness: the production tool registry on a fake Proxmox (T-050, WP-INF-1).

The ``harness`` fixture (defined in ``tests/conftest.py``, so every test directory
can use it) returns a factory. ``harness(**settings)`` builds a `ToolHarness`: real
`ProxmoxClient` on the fake PVE's transport, the production `tools.REGISTRY`
registered at the configured tier, and ``call(tool, args)`` which goes through the
MCP client, so input validation, policy and output serialization are all
exercised. Settings overrides are `Settings` keys (``allowed_nodes=["pve1"]``,
``max_list_items=2``).

With ``allowed_pools`` the fixture gives the fake token ``Pool.Audit`` on ``/pool``, so
every guest's ``pool`` is visible and a refusal is the server's own filter, not a hidden
pool. That is wider than the setup guide; delete ``fake.state.permissions["/pool"]`` to
test a token without the grant.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from mcp.client.client import Client
from mcp.server.mcpserver import MCPServer
from mcp_types import CallToolResult

from proxmox_mcp.config import Settings
from proxmox_mcp.policy import Policy
from tests.fakes.pve import FakePVE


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
