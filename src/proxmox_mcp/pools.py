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
* the pool is decided first (T-154 F-1): a guest with no row in an allowed pool is
  `TargetNotAllowed` whatever else is wrong with its rows (duplicate rows, a malformed
  node); only for a guest that is in scope do two rows for one VMID, or a malformed
  node, give `UpstreamDataError` (a target) or drop the row (a list).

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


def _pool_of(row: Mapping[object, object]) -> PoolId | None:
    """The pool of a row: ``None`` if it has none or one that is not a valid pool ID (P-4)."""
    raw = row.get(_POOL_FIELD)
    try:
        return PoolId(raw) if isinstance(raw, str) else None
    except ValueError:
        return None


def _entry(row: Mapping[object, object]) -> GuestEntry:
    return GuestEntry(node=revalidate_upstream(NodeName, row.get(_NODE_FIELD)), pool=_pool_of(row))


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

    def vmids(self) -> tuple[int, ...]:
        """Every VMID with a row, in or out of scope (``doctor``'s scope preview only)."""
        return tuple(self._rows)

    def lookup(self, vmid: int) -> GuestEntry | None:
        """The entry of guest *vmid*; ``None`` if the token sees no such guest.

        For `ServerClient.locate_guest` only (no pool decision). More than one row for the
        VMID is ambiguous: `UpstreamDataError` (T65-7). The node is re-validated raw (SR-06).
        Pool decisions go through `scoped`, which looks at the pool first.
        """
        rows = self._rows.get(int(vmid), ())
        if not rows:
            return None
        if len(rows) > 1:
            raise UpstreamDataError()
        return _entry(rows[0])

    def is_locked(self, vmid: int) -> bool:
        """True unless the guest's one row shows no lock (T-258: a backup holds one).

        Fails closed: any ``lock`` value but an absent, null or empty one counts as a lock,
        whatever its type. No row, or more than one, is `UpstreamDataError`. Pool and node
        decisions are not made here (`require`).
        """
        rows = self._rows.get(int(vmid), ())
        if len(rows) != 1:
            raise UpstreamDataError()
        lock = rows[0].get("lock")
        return not (lock is None or lock == "")

    def row(self, vmid: int) -> Mapping[object, object]:
        """The one row of *vmid*; no row, or more than one, is `UpstreamDataError` (T-257).

        The caller has already decided scope (`require`); this is for reading the row's own
        fields (``type``, ``status``, ``template``, ``maxdisk``).
        """
        rows = self._rows.get(int(vmid), ())
        if len(rows) != 1:
            raise UpstreamDataError()
        return rows[0]

    def has_row(self, vmid: int) -> bool:
        """True if the token sees any row for *vmid* (T-257: is the new number free?).

        No pool, node or allowlist decision; the answer says only that a row exists. A guest
        the token cannot see has no row, which Proxmox's own atomic refusal then covers.
        """
        return bool(self._rows.get(int(vmid), ()))

    def holds_lock(self, vmid: int) -> bool:
        """True if any row of *vmid* shows a lock (T-257: the new-number row, if there is one).

        Unlike `is_locked`, no row is no lock and several rows are read together, so the
        new-number check never raises for a number that has rows.
        """
        return any(r.get("lock") not in (None, "") for r in self._rows.get(int(vmid), ()))

    def scoped(self, vmid: int, settings: Settings) -> GuestEntry | None:
        """The entry of guest *vmid* if a row of it is in an allowed pool, else ``None``.

        The pool is decided **first** (T-154 F-1): a guest with no row, or none in an
        allowed pool, is ``None`` whatever else is wrong with its rows, so a duplicated or
        malformed row of an out-of-scope guest answers like any other out-of-scope guest and
        the error never says that it exists. Only when a row is in scope does a second row
        for the VMID make the answer `UpstreamDataError` (T65-7), and only then is the node
        re-validated raw (SR-06).
        """
        rows = self._rows.get(int(vmid), ())
        if not any(settings.pool_allowed(_pool_of(row)) for row in rows):
            return None
        if len(rows) > 1:
            raise UpstreamDataError()
        return _entry(rows[0])

    def require(self, vmid: int, settings: Settings, *, node: str | None = None) -> GuestEntry:
        """The entry of *vmid* if the guest is in scope, else `TargetNotAllowed`.

        In scope means: a row exists, its pool is in ``allowed_pools``, and, when *node*
        is given (the ``node`` argument of the call), the row's node is that node. The
        node allowlist is checked on the row's node too, so a VMID-only target is located
        with this same read.
        """
        entry = self.scoped(vmid, settings)
        if entry is None:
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

        The guest's node in the snapshot must pass ``allowed_nodes``, whatever node the row
        is listed under, as `require` demands for the call that fetches it (T-160).

        With *pin_node* the row's own *node* must equal the snapshot's: a per-node list
        (``/nodes/{n}/qemu``) carries no pool, and a row that Proxmox lists on another
        node than the snapshot says is dropped. A duplicate, a missing guest or a bad value
        drops the row, it never raises.
        """
        try:
            entry = self.scoped(int(VMID(vmid)), settings)
            if entry is None or not settings.node_allowed(entry.node):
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
