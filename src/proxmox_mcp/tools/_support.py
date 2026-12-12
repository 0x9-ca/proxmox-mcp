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

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from proxmox_mcp.client import ProxmoxClient
from proxmox_mcp.config import Settings
from proxmox_mcp.errors import InternalError, UpstreamDataError
from proxmox_mcp.output import UntrustedRecord, cap_list
from proxmox_mcp.policy import ToolEnv, filter_by_allowlist
from proxmox_mcp.pools import GuestSnapshot, pool_view
from proxmox_mcp.task_tracker import TaskTracker
from proxmox_mcp.validation import VMID, NodeName, revalidate_upstream

__all__ = [
    "RecordPage",
    "api_client",
    "build_page",
    "cached_pve_version",
    "not_implemented",
    "pool_snapshot",
    "tracker_for",
    "upstream_mapping",
    "upstream_records",
]

_API_ATTR: Final = "api"
_PVE_VERSION_ATTR: Final = "pve_version"


def not_implemented(tool: str) -> InternalError:
    """The error a declared-but-unwritten tool raises (M6 T-153 stubs).

    A stub is registered at its final tier with its final declaration, so the
    surface goldens can be signed once (T-152 C-9), but it must do nothing: the
    handler calls this *first* and raises the result, before it reads ``env`` and
    so before any request. The message is a fixed literal. Each tool story
    deletes its stub body and this call.
    """
    return InternalError(f"{tool} is declared but not implemented in this build.")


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


@dataclass(frozen=True, slots=True)
class RecordPage[R: UntrustedRecord]:
    """One allowlist-filtered, capped page of output records (SR-13, SR-29)."""

    items: list[R]
    total: int
    """Items that passed the allowlists, before the cap."""
    truncated: bool


def build_page[R: UntrustedRecord](
    data: object,
    model: type[R],
    settings: Settings,
    *,
    node_key: str | None = None,
    vmid_key: str | None = None,
    guests: GuestSnapshot | None = None,
) -> RecordPage[R]:
    """Turn an upstream list into a `RecordPage` of *model* records.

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
    capped = cap_list(kept, settings.max_list_items)
    items: list[R] = []
    for record in capped["items"]:
        checked: dict[str, object] = dict(record)
        if node_key is not None:
            checked[node_key] = str(revalidate_upstream(NodeName, record.get(node_key)))
        if vmid_key is not None:
            checked[vmid_key] = int(revalidate_upstream(VMID, record.get(vmid_key)))
        items.append(
            model.from_upstream(checked, include_untrusted_text=settings.include_untrusted_text)
        )
    return RecordPage(items=items, total=capped["total"], truncated=capped["truncated"])
