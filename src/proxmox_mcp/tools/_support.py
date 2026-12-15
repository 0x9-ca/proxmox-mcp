"""Helpers shared by the tool modules (T-050). This is not a tool module.

Tool handlers receive a `policy.ToolEnv` whose ``client`` is the narrow
`PolicyClient` protocol. Handlers that talk to Proxmox narrow it with
`api_client`; handlers that return lists build them with `build_page`, which
applies the order every list tool must follow:

1. the upstream value must be a list of objects (`upstream_records`);
2. the node/VMID/pool allowlists drop items first (SR-13, SR-41, `filter_by_allowlist`),
   so neither ``total`` nor the items reveal what the allowlist hides. With
   ``allowed_pools`` set a list of guest rows (``vmid_key``) needs the call's guest
   snapshot (``guests=``, from `pool_view`); without it `build_page` raises;
3. the list is capped at ``settings.max_list_items`` and ``truncated`` is set
   (SR-29);
4. each returned item has its node/VMID re-validated in **raw** form, before any
   sanitizing or normalizing (SR-06, T-031 V-4), then is built through
   `UntrustedRecord.from_upstream` (the output allowlist, SR-25).
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from proxmox_mcp.client import ProxmoxClient
from proxmox_mcp.config import Settings
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.errors import InternalError, PermissionDenied, ProxmoxMCPError, UpstreamDataError
from proxmox_mcp.output import NODE_ID_MAX, UntrustedRecord, cap_list
from proxmox_mcp.policy import ToolEnv, filter_by_allowlist
from proxmox_mcp.pools import GuestSnapshot, pool_view
from proxmox_mcp.task_tracker import TaskTracker
from proxmox_mcp.validation import VMID, NodeName, revalidate_upstream

__all__ = [
    "RecordPage",
    "api_client",
    "build_page",
    "cached_pve_version",
    "node_audit_visible",
    "pool_snapshot",
    "tracker_for",
    "upstream_mapping",
    "upstream_records",
]

_API_ATTR: Final = "api"
_PVE_VERSION_ATTR: Final = "pve_version"


async def pool_snapshot(env: ToolEnv) -> GuestSnapshot | None:
    """This call's guest snapshot when ``allowed_pools`` is set, else ``None`` (SR-41).

    The one read of ``/cluster/resources`` that every pool decision of the call shares.
    A list of guest rows passes the result to `build_page` / `filter_by_allowlist`
    as ``guests=``; those raise if it is missing while pools are set.
    """
    return await pool_view(env.guests, env.settings)


def api_client(env: ToolEnv) -> ProxmoxClient:
    """The `ProxmoxClient` behind ``env.client`` (`server.ServerClient` exposes it as ``.api``).

    Raises `InternalError` if the environment was assembled without one; that is
    a wiring bug, not a client error.
    """
    api = getattr(env.client, _API_ATTR, None)
    if not isinstance(api, ProxmoxClient):
        raise InternalError()
    return api


def tracker_for(env: ToolEnv) -> TaskTracker:
    """A `TaskTracker` for this call (see `task_tracker` for the reuse pattern)."""
    return TaskTracker(
        api_client(env),
        include_untrusted_text=env.settings.include_untrusted_text,
        correlation_id=env.correlation_id,
        on_started=env.record_upid,
    )


async def node_audit_visible(env: ToolEnv, node: NodeName) -> bool | None:
    """Whether the token sees other users' tasks on *node*: one fresh probe, never cached.

    Proxmox lists another user's tasks only to a caller holding ``Sys.Audit`` on the node, and
    guards the node status read with the same privilege, so that read is an exact probe:

    * ``True``: the read worked, the task list is complete;
    * ``False``: Proxmox refused it (403), the task list shows the token's own tasks only;
    * ``None``: any other failure (timeout, 5xx, 401, a body that is no object): unknown.

    Only ``True`` lets a caller answer "no backup runs". The probe is one ``GET`` for the
    node of the call, with no parameter; it is sent on every call so that a revoked grant
    shows at once. The answer is never cached.
    """
    try:
        data = await api_client(env).request(
            EndpointId.NODE_STATUS, correlation_id=env.correlation_id, node=node
        )
    except PermissionDenied:
        return False
    except ProxmoxMCPError:
        return None
    return True if isinstance(data, Mapping) else None


def cached_pve_version(env: ToolEnv) -> str | None:
    """The Proxmox version string cached at startup (no request is made), if known."""
    value = getattr(env.client, _PVE_VERSION_ATTR, None)
    return value if isinstance(value, str) else None


def upstream_mapping(data: object) -> Mapping[str, object]:
    """*data* must be a JSON object; anything else is `UpstreamDataError`."""
    if not isinstance(data, Mapping):
        raise UpstreamDataError()
    return data


def upstream_records(data: object) -> list[Mapping[str, object]]:
    """*data* must be a list of JSON objects; anything else is `UpstreamDataError`."""
    if not isinstance(data, list):
        raise UpstreamDataError()
    records: list[Mapping[str, object]] = []
    for item in data:
        if not isinstance(item, Mapping):
            raise UpstreamDataError()
        records.append(item)
    return records


_log = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class RecordPage[R: UntrustedRecord]:
    """One allowlist-filtered, capped page of output records (SR-13, SR-29)."""

    items: list[R]
    total: int
    """Items that passed the allowlists, before the cap, including the rows left out for an
    over-cap identifier: with ``truncated`` false, a ``total`` above the rows listed means
    rows were left out."""
    truncated: bool
    dropped: int = 0
    """Rows left out whole because an identifier was over its cap (never edited, T-256)."""


def build_page[R: UntrustedRecord](
    data: object,
    model: type[R],
    settings: Settings,
    *,
    node_key: str | None = None,
    vmid_key: str | None = None,
    guests: GuestSnapshot | None = None,
    left_out_before: int = 0,
) -> RecordPage[R]:
    """Turn an upstream list into a `RecordPage` of *model* records.

    *left_out_before* is the number of rows the caller already left out whole for an
    over-cap identifier, after its own allowlist decision. They count in ``total`` and
    ``dropped`` and in the one log line (a count, never a value).

    *node_key* / *vmid_key* name the upstream field holding the item's node or
    VMID. When given, the allowlist uses it and every returned item's value is
    re-validated raw (`UpstreamDataError` on failure, a security event) and put
    back unchanged. With no allowlist set the value is still validated, so a
    malformed identifier is never passed on.

    *guests* is the call's snapshot (`pool_snapshot`). It is required whenever
    ``allowed_pools`` is set and *vmid_key* is given: the row is then kept only if its
    guest is in an allowed pool and, with *node_key*, on the node the row says
    (SR-41, P-9).
    """
    records = upstream_records(data)
    kept = filter_by_allowlist(
        records,
        settings,
        node_of=(lambda r: r.get(node_key)) if node_key is not None else None,
        vmid_of=(lambda r: r.get(vmid_key)) if vmid_key is not None else None,
        guests=guests,
    )
    max_items = settings.max_list_items
    cap_list([], max_items)  # validates the cap
    items: list[R] = []
    dropped = 0
    scanned = 0
    for record in kept:
        if len(items) >= max_items:
            break
        scanned += 1
        if node_key is not None and over_cap(record.get(node_key), NODE_ID_MAX):
            # Not a node name: the row is left out, after the allowlist decision.
            dropped += 1
            continue
        checked: dict[str, object] = dict(record)
        if node_key is not None:
            checked[node_key] = str(revalidate_upstream(NodeName, record.get(node_key)))
        if vmid_key is not None:
            checked[vmid_key] = int(revalidate_upstream(VMID, record.get(vmid_key)))
        row = model.from_upstream_or_drop(
            checked, include_untrusted_text=settings.include_untrusted_text
        )
        if row is None:
            dropped += 1
        else:
            items.append(row)
    left_out = left_out_before + dropped
    if left_out:
        _log.info("rows left out for an over-cap identifier: %d", left_out)
    return RecordPage(
        items=items,
        total=len(kept) + left_out_before,
        truncated=scanned < len(kept),
        dropped=left_out,
    )


def over_cap(value: object, max_len: int) -> bool:
    """A string longer than *max_len*: too long to be that identifier. Such a row is left out."""
    return isinstance(value, str) and len(value) > max_len
