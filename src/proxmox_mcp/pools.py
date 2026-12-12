"""Pool-scoped allowlist: the per-call guest snapshot (T-154, SR-41, T-152 section 1).

``allowed_pools`` is a third allowlist beside ``allowed_nodes`` and ``allowed_vmids``.
Which pool a guest is in is not configuration, it is Proxmox state, so it is read
from Proxmox on **every call** and never kept (P-6).

Where the pool comes from (P-5)
-------------------------------
Only the ``pool`` field of the guest's row in ``GET /cluster/resources?type=vm``
(`GuestSnapshot`). No ``/pools`` call, no new endpoint, no new privilege.

The snapshot
------------
A `CallGuests` is made at the start of one tool call (`policy.Policy`) and handed
to the handlers through `policy.ToolEnv.guests`. Its first `CallGuests.snapshot`
makes **one** read; the target check, the list filter and the node cross-check of
that call all use it. `CallGuests.renew` forgets it, so the next `snapshot` is a new
read (the re-check before a mutation, P-10). Nothing outlives the call: no TTL, no
cache on `Policy`, the client or `Settings`.

Fail closed (P-7)
-----------------
Nothing here ever turns "cannot tell" into "allowed":

* the read fails -> the mapped error propagates, never a fallback to "node and
  VMID only";
* no row for the VMID, a row without ``pool``, a ``pool`` that is not a valid
  `PoolId` (a nested ``a/b`` pool is legal Proxmox state, but is not in any allowed
  pool), or one that is not in the set -> `TargetNotAllowed` (one answer for all of
  them, so the reply does not say whether a guest exists outside the scope), with the
  fixed message: never the pool, the configured pools or any other attribute;
* two rows for one VMID -> `UpstreamDataError` for a target, dropped from a list.

A pool value that fails `PoolId` is **not** flagged as a security event (P-4).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from proxmox_mcp.errors import InternalError, TargetNotAllowed, UpstreamDataError
from proxmox_mcp.validation import VMID, NodeName, PoolId, revalidate_upstream

if TYPE_CHECKING:
    from proxmox_mcp.config import Settings
    from proxmox_mcp.policy import PolicyClient

__all__ = [
    "CallGuests",
    "GuestEntry",
    "GuestSnapshot",
]

_NODE_FIELD: Final = "node"
_POOL_FIELD: Final = "pool"


@dataclass(frozen=True, slots=True)
class GuestEntry:
    """The node and the pool of one guest, from the same ``/cluster/resources`` row."""

    node: NodeName
    pool: PoolId | None
    """``None``: the row has no pool, or a value that is not a valid pool ID."""


class GuestSnapshot:
    """The ``type=vm`` rows of one ``/cluster/resources`` answer, by VMID (never kept)."""

    __slots__ = ("_rows",)

    def __init__(self, rows: Mapping[int, tuple[Mapping[object, object], ...]]) -> None:
        self._rows = dict(rows)

    @classmethod
    def from_upstream(cls, data: object) -> GuestSnapshot:
        """Build from the ``data`` of ``GET /cluster/resources?type=vm``.

        Anything but a list is `UpstreamDataError`. A row that is not an object, or whose
        ``vmid`` is not an integer, is ignored (as `ServerClient.locate_guest` always did).
        """
        if not isinstance(data, list):
            raise UpstreamDataError()
        rows: dict[int, list[Mapping[object, object]]] = {}
        for item in data:
            if not isinstance(item, Mapping):
                continue
            vmid = item.get("vmid")
            if isinstance(vmid, int) and not isinstance(vmid, bool):
                rows.setdefault(vmid, []).append(item)
        return cls({k: tuple(v) for k, v in rows.items()})

    def lookup(self, vmid: int) -> GuestEntry | None:
        """The entry of guest *vmid*; ``None`` if the token sees no such guest.

        More than one row for the VMID is ambiguous: `UpstreamDataError` (T65-7). The node
        is re-validated raw (SR-06, `UpstreamDataError` on failure); the pool is not an
        error when it is invalid (P-4), it is just no allowed pool.
        """
        rows = self._rows.get(int(vmid), ())
        if not rows:
            return None
        if len(rows) > 1:
            raise UpstreamDataError()
        row = rows[0]
        node = revalidate_upstream(NodeName, row.get(_NODE_FIELD))
        raw_pool = row.get(_POOL_FIELD)
        pool: PoolId | None
        try:
            pool = PoolId(raw_pool) if isinstance(raw_pool, str) else None
        except ValueError:
            pool = None
        return GuestEntry(node=node, pool=pool)

    def require(self, vmid: int, settings: Settings, *, node: str | None = None) -> GuestEntry:
        """The entry of *vmid* if the guest is in scope, else `TargetNotAllowed`.

        In scope means: a row exists, its pool is in ``allowed_pools``, and, when *node*
        is given (the ``node`` argument of the call), the row's node is that node. The
        node allowlist is checked on the row's node too, so a VMID-only target is located
        with this same read.
        """
        entry = self.lookup(vmid)
        if entry is None or not settings.pool_allowed(entry.pool):
            raise TargetNotAllowed()
        if node is not None and entry.node != node:
            raise TargetNotAllowed()
        if not settings.node_allowed(entry.node):
            raise TargetNotAllowed()
        return entry

    def admits(
        self, vmid: object, settings: Settings, *, node: object = None, pin_node: bool = False
    ) -> bool:
        """Whether a list row of guest *vmid* may be shown (False on anything unclear).

        With *pin_node* the row's own *node* must equal the snapshot's: a per-node list
        (``/nodes/{n}/qemu``) carries no pool, and a row that Proxmox lists on another
        node than the snapshot says is dropped. A duplicate, a missing guest or a bad value
        drops the row, it never raises.
        """
        try:
            entry = self.lookup(int(VMID(vmid)))
            if entry is None or not settings.pool_allowed(entry.pool):
                return False
            if pin_node and entry.node != NodeName(node):
                return False
        except (ValueError, UpstreamDataError):
            return False
        return True


class CallGuests:
    """Hands out the guest snapshot of one tool call: lazy, memoized, per call only."""

    __slots__ = ("_client", "_correlation_id", "_snapshot")

    def __init__(self, client: PolicyClient, correlation_id: str | None = None) -> None:
        self._client = client
        self._correlation_id = correlation_id
        self._snapshot: GuestSnapshot | None = None

    async def snapshot(self) -> GuestSnapshot:
        """The call's snapshot; the first use reads ``/cluster/resources``, later uses reuse it."""
        if self._snapshot is None:
            self._snapshot = await self._client.guest_snapshot(correlation_id=self._correlation_id)
        return self._snapshot

    def renew(self) -> None:
        """Forget the snapshot: the next `snapshot` reads again (P-10, before a mutation)."""
        self._snapshot = None


async def pool_view(guests: CallGuests | None, settings: Settings) -> GuestSnapshot | None:
    """What a list handler passes to `build_page` / `filter_by_allowlist`.

    ``None`` when ``allowed_pools`` is unset (nothing to check, no read). With pools set,
    the call's snapshot; a call without a `CallGuests` is a wiring bug and raises
    `InternalError` rather than listing guests the pool list never saw (P-9).
    """
    if settings.allowed_pools is None:
        return None
    if guests is None:
        raise InternalError()
    return await guests.snapshot()
