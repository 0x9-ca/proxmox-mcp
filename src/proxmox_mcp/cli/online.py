"""``proxmox-mcp doctor --online``: checks D-16 to D-22 (T-194; SR-46, SR-47).

The only requests are ``GET /version``, ``GET /access/permissions`` and
``GET /cluster/resources?type=vm``, all through the endpoint registry. The
first two are start-up steps 6 and 7 and are made by the server's own
`server.fetch_start_version`, `server.check_start_privileges` and
`server.enforce_start_privileges`, so a refusal has the server's exit status,
message and privilege lines. The third is advice: its failure never changes
the status of a start the server would make.

Nothing Proxmox wrote is printed, except what passed a validator: the version
as `privcheck` parses it, the ACL paths and privilege names of the server's own
privilege lines, VMIDs, and pool names that are a `validation.PoolId`. No guest
name, description or error text.
"""

from __future__ import annotations

import datetime
import shlex
from collections.abc import Mapping
from typing import TYPE_CHECKING, Final

from proxmox_mcp.auth import ApiToken, secret_fingerprint
from proxmox_mcp.cli.intent import Intent
from proxmox_mcp.client import ProxmoxClient
from proxmox_mcp.config import Settings, Tier
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.errors import AuthError, PermissionDenied, ProxmoxMCPError, TLSError
from proxmox_mcp.pools import GuestSnapshot
from proxmox_mcp.privcheck import TIER_PRIVILEGES, PrivilegeReport, parse_permissions
from proxmox_mcp.server import (
    StartupError,
    check_start_privileges,
    enforce_start_privileges,
    fetch_start_version,
)
from proxmox_mcp.storage_content import storage_warnings
from proxmox_mcp.tools import REGISTRY as TOOL_REGISTRY

if TYPE_CHECKING:
    from proxmox_mcp.cli.doctor import Report

__all__ = ["PRIVILEGE_TOOLS", "check_online", "listed"]

_SHOWN: Final = 20
_GUEST_READS: Final = (
    "pve_list_vms",
    "pve_list_containers",
    "pve_get_vm_status",
    "pve_get_vm_config",
    "pve_get_vm_metrics",
    "pve_get_vm_pending",
    "pve_get_container_status",
    "pve_get_container_config",
    "pve_get_container_metrics",
    "pve_get_container_pending",
    "pve_list_snapshots",
)
_CONFIG_UPDATES: Final = ("pve_update_vm_config", "pve_update_container_config")

PRIVILEGE_TOOLS: Final[Mapping[str, tuple[str, ...]]] = {
    "Sys.Audit": (
        "pve_list_nodes",
        "pve_get_node_status",
        "pve_get_cluster_status",
        "pve_create_backup",
    ),
    "Datastore.Audit": ("pve_list_storage", "pve_list_storage_content", "pve_list_backups"),
    "VM.Audit": (
        *_GUEST_READS,
        "pve_rollback_snapshot",
        "pve_delete_vm",
        "pve_delete_container",
        "pve_clone_vm",
        "pve_clone_container",
    ),
    "VM.PowerMgmt": (
        "pve_start_vm",
        "pve_shutdown_vm",
        "pve_stop_vm",
        "pve_reboot_vm",
        "pve_suspend_vm",
        "pve_resume_vm",
        "pve_start_container",
        "pve_shutdown_container",
        "pve_stop_container",
        "pve_reboot_container",
    ),
    "VM.Snapshot": ("pve_create_snapshot", "pve_delete_snapshot"),
    "VM.Snapshot.Rollback": ("pve_rollback_snapshot",),
    "VM.Allocate": ("pve_delete_vm", "pve_delete_container", "pve_clone_vm", "pve_clone_container"),
    "VM.Config.Options": _CONFIG_UPDATES,
    "VM.Config.CPU": _CONFIG_UPDATES,
    "VM.Config.Memory": _CONFIG_UPDATES,
}
"""The tools that fail, or show nothing, without each `TIER_PRIVILEGES` entry (D-19)."""

_SETUP: Final = "give the token the roles of its tier (docs/PROXMOX_SETUP.md)"
_TLS_FIX: Final = (
    "ca_bundle must hold the cluster CA (/etc/pve/pve-root-ca.pem), and the node certificate "
    "must name the host in base_url"
)
_REACH_FIX: Final = "check base_url and proxy, and that this machine can reach that port"


def listed(items: list[str]) -> str:
    """At most 20 of *items*, then how many are left."""
    more = f" (+{len(items) - _SHOWN} more)" if len(items) > _SHOWN else ""
    return ", ".join(items[:_SHOWN]) + more


async def check_online(
    report: Report,
    client: ProxmoxClient,
    settings: Settings,
    token: ApiToken,
    intent: Intent | None,
    today: datetime.date,
) -> None:
    """Start-up steps 6 and 7 against Proxmox, then the advice. Closes *client*."""
    try:
        try:
            version = await fetch_start_version(client)
        except StartupError as exc:
            if exc.error.http_status is not None:  # an HTTP answer: TLS was complete
                _tls_done(report, settings)
            _refused(report, settings, exc, token, intent, today)
            return
        _tls_done(report, settings)
        report.ok("D-17", "GET /version answered")
        try:
            privileges, permissions = await check_start_privileges(
                client, settings, str(token.token_id), version
            )
        except StartupError as exc:
            _refused(report, settings, exc, token, intent, today)
            return
        passed = _privileges(report, settings, privileges, token, intent, today)
        _tier_gap(report, settings, permissions)
        if passed:
            await _scope(report, client, settings)
            await _storages(report, client, settings)
    finally:
        await client.aclose()


def _tls_done(report: Report, settings: Settings) -> None:
    """D-16."""
    if settings.tls_insecure_skip_verify:
        report.info("D-16", "connected without verifying the certificate or the host name")
    else:
        report.ok(
            "D-16",
            f"TLS handshake and host name verified against {settings.trust_anchor}",
        )


def _refused(
    report: Report,
    settings: Settings,
    exc: StartupError,
    token: ApiToken,
    intent: Intent | None,
    today: datetime.date,
) -> None:
    """The server's refusal, word for word, then a hint (D-16, D-17, D-18, D-21)."""
    error = exc.error
    if isinstance(error, TLSError):
        check_id, fix = "D-16", _TLS_FIX
    else:
        check_id = "D-17" if exc.phase == "connect" else "D-18"
        if isinstance(error, AuthError):
            fix = f"on a node: pveum user token list {shlex.quote(settings.token_id.userid)}"
        elif isinstance(error, PermissionDenied):
            fix = _SETUP
        elif exc.phase == "connect":
            fix = _REACH_FIX
        else:
            fix = _SETUP
    report.fail(exc.exit_code, check_id, error.safe_message(), fix)
    if isinstance(error, AuthError):
        _unauthorized(report, token, intent, today)


def _unauthorized(
    report: Report, token: ApiToken, intent: Intent | None, today: datetime.date
) -> None:
    """D-21: what a 401 can mean, and what the local files say about it."""
    report.info(
        "D-21",
        "Proxmox answers 401 alike for an expired token, a disabled or expired user, and a "
        "wrong secret or token ID: it does not say which. A token that was removed and created "
        "again has a new secret.",
    )
    fingerprint = secret_fingerprint(token)
    if intent is None or intent.secret_fp is None:
        report.info(
            "D-21",
            f"no intent file records the issued secret's fingerprint, so a stale copy cannot be "
            f"ruled out (secret fp: {fingerprint})",
        )
    elif intent.secret_fp == fingerprint:
        # A match only compares two local files; Proxmox may hold a newer secret (T221-2).
        report.info(
            "D-21",
            "the secret has the fingerprint the intent file records, which does not show that "
            "Proxmox still holds it. A stale secret is a likely cause: the token may have been "
            "regenerated, or removed and added again, since this copy was saved (then run "
            "`proxmox-mcp token import` with the new secret, adding `--replace`). Otherwise "
            "check the expiry, the user and token_id",
        )
    else:
        report.info(
            "D-21",
            "the secret does not have the fingerprint the intent file records: a stale copy is "
            "the likely cause",
        )
    if intent is not None and intent.expires is not None and intent.expires < today:
        report.info("D-21", f"the intent file records that the token expired on {intent.expires}")


def _privileges(
    report: Report,
    settings: Settings,
    privileges: PrivilegeReport,
    token: ApiToken,
    intent: Intent | None,
    today: datetime.date,
) -> bool:
    """D-18: the server's verdict and its privilege lines. True if it would start."""
    passed = True
    try:
        enforce_start_privileges(privileges)
    except StartupError as exc:
        passed = False
        _refused(report, settings, exc, token, intent, today)
    refused = len(privileges.refused_findings)
    severity = report.severity
    warned = refused + len(privileges.warning_findings)
    for index, line in enumerate(privileges.log_lines()):
        level = (
            severity.FAIL if index < refused else severity.WARN if index < warned else severity.INFO
        )
        report.add("D-18", level, line)
    if passed:
        report.ok("D-18", f"connected: Proxmox VE {privileges.pve_version or 'unknown version'}")
    return passed


def _tier_gap(report: Report, settings: Settings, permissions: object) -> None:
    """D-19: privileges the tier needs that the token holds on no path."""
    held = frozenset[str]().union(*parse_permissions(permissions).values())
    needed = [p for t in Tier if settings.tier.allows(t) for p in sorted(TIER_PRIVILEGES[t.value])]
    missing = [p for p in needed if p not in held]
    for privilege in missing:
        tools = [
            name
            for name in PRIVILEGE_TOOLS[privilege]
            if (spec := TOOL_REGISTRY.get(name)) is not None
            and settings.tier.allows(spec.tier)
            and (spec.requires_switch is None or getattr(settings, spec.requires_switch) is True)
        ]
        report.warn(
            "D-19",
            f"tier {settings.tier.value} needs {privilege}, which the token holds on no path; "
            f"these tools will fail or show nothing: {', '.join(tools)}",
            _SETUP,
        )
    if not missing:
        report.ok("D-19", "the token holds every privilege its tier needs, on some path")


async def _storages(report: Report, client: ProxmoxClient, settings: Settings) -> None:
    """D-22: listed storages that hold backups and guest disks, or cannot be classified.

    Counts only, never a storage name. Silent with ``backup_tools`` and ``clone_tools`` off.
    """
    for warning in await storage_warnings(client, settings):
        report.warn("D-22", warning)


async def _scope(report: Report, client: ProxmoxClient, settings: Settings) -> None:
    """D-20: what the allowlists leave of the guests the token sees."""
    try:
        data = await client.request(EndpointId.CLUSTER_RESOURCES, params={"type": "vm"})
        snapshot = GuestSnapshot.from_upstream(data)
    except ProxmoxMCPError as exc:
        report.warn("D-20", f"no scope preview, the guest list was not read: {exc.safe_message()}")
        return
    visible = sorted(snapshot.vmids())
    in_scope = [v for v in visible if settings.vmid_allowed(v) and snapshot.admits(v, settings)]
    report.info(
        "D-20", f"guests the token sees: {len(visible)}; in the allowlists: {len(in_scope)}"
    )
    if not in_scope:
        return
    report.info("D-20", f"VMIDs in scope: {listed([str(v) for v in in_scope])}")
    entries = [snapshot.scoped(v, settings) for v in in_scope]
    pools = [e.pool for e in entries if e is not None and e.pool is not None]
    if pools:
        report.info("D-20", f"pools of those guests: {listed(sorted({str(p) for p in pools}))}")
    if len(pools) < len(in_scope):
        report.info(
            "D-20",
            f"guests in scope with no pool reported: {len(in_scope) - len(pools)} (Proxmox tells "
            "the pool only to a token with Pool.Audit on it)",
        )
