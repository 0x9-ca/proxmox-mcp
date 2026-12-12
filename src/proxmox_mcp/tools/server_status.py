"""``pve_server_status``: this server's own posture (T-064; SR-14, SR-27).

Makes **no request to Proxmox**. Everything comes from the frozen `Settings`
(startup-only, SR-14) and, for the Proxmox version, the string cached by the
startup connectivity check (`_support.cached_pve_version`). The output model
has no field for secrets: no token ID, no secret, no URL, no file paths. Fields
whose names look sensitive (for example the over-privileged-token override) are
refused by the `output.py` field check, so they cannot be added by accident.
"""

from __future__ import annotations

from typing import Annotated

from pydantic import Field

from proxmox_mcp import __version__
from proxmox_mcp.config import ConfirmMode, Tier
from proxmox_mcp.output import ShortStr, ToolOutput, UntrustedRecord
from proxmox_mcp.policy import REGISTRY, ToolEnv
from proxmox_mcp.tools._support import cached_pve_version

__all__ = [
    "AllowlistSummary",
    "Limits",
    "RateLimitSettings",
    "SecurityPosture",
    "ServerInfo",
    "ServerStatus",
]

Count = Annotated[int, Field(ge=0)]


class ServerInfo(UntrustedRecord):
    version: ShortStr
    """This server's version."""
    pve_version: ShortStr | None = None
    """Proxmox VE version seen at startup (untrusted upstream text, sanitized)."""


class SecurityPosture(UntrustedRecord):
    tier: Tier
    tls_verify: bool
    """False only when the operator disabled TLS verification (SR-27)."""
    confirm_destructive: ConfirmMode
    include_untrusted_text: bool


class AllowlistSummary(UntrustedRecord):
    """Counts only. The listed nodes and VMIDs are not echoed back."""

    nodes_restricted: bool
    node_count: Count
    vmids_restricted: bool
    vmid_range_count: Count
    pools_restricted: bool
    # Pools (SR-41) are counted like the other lists: the names are never echoed.
    pool_count: Count


class RateLimitSettings(UntrustedRecord):
    mutations_enabled: bool
    mutations_per_minute: Count
    mutations_per_session: Count


class Limits(UntrustedRecord):
    max_list_items: Count


class ServerStatus(ToolOutput):
    server: ServerInfo
    security: SecurityPosture
    allowlists: AllowlistSummary
    rate_limits: RateLimitSettings
    limits: Limits


@REGISTRY.tool(
    "pve_server_status",
    tier=Tier.READ,
    description=(
        "Report this server's version, capability tier, TLS verification, destructive "
        "confirmation mode, free-text setting, allowlist summary and rate-limit settings. "
        "Makes no request to Proxmox."
    ),
    read_only=True,
    destructive=False,
    idempotent=True,
    open_world=False,
)
async def server_status(env: ToolEnv) -> ServerStatus:
    s = env.settings
    return ServerStatus(
        server=ServerInfo(version=__version__, pve_version=cached_pve_version(env)),
        security=SecurityPosture(
            tier=s.effective_tier,
            tls_verify=s.tls_verify,
            confirm_destructive=s.confirm_destructive,
            include_untrusted_text=s.include_untrusted_text,
        ),
        allowlists=AllowlistSummary(
            nodes_restricted=s.allowed_nodes is not None,
            node_count=len(s.allowed_nodes or ()),
            vmids_restricted=s.allowed_vmids is not None,
            vmid_range_count=len(s.allowed_vmids or ()),
            pools_restricted=s.allowed_pools is not None,
            pool_count=len(s.allowed_pools or ()),
        ),
        rate_limits=RateLimitSettings(
            mutations_enabled=s.mutations_enabled,
            mutations_per_minute=s.mutations_per_minute,
            mutations_per_session=s.mutations_per_session,
        ),
        limits=Limits(max_list_items=s.max_list_items),
    )
