"""Per-guest lock and global cap for mutating calls (T-084; SR-18, SR-30).

`MutationGuard` is a ``pre_mutation`` hook, appended after the rate limiter
(P-1). It refuses, with `PolicyDenied` and so a ``denied`` audit record and no
request, when:

* another mutating call in flight targets the same guest, or
* the cap on mutating calls in flight is reached. The server sets it with
  `mutation_cap`, so that one upstream connection stays free for reads.

It never queues: a waiting call would run later against a guest whose state has
changed. On success the hook returns a release function, which `Policy.call`
runs when the call ends in any way (result, error, timeout, cancellation, or a
refusal by a later hook or the confirmation gate).

Lock key
--------
The VMID alone, not ``(node, vmid)``: VMIDs are unique in the cluster (QEMU and
LXC share them), so a call naming a different node, e.g. just after a
migration, is still the same guest. A mutating tool without a VMID target locks
its node instead. A clone locks the source and the new guest number, both as ``vmid=<n>``
(T-257); the keys are taken together, in one step with no ``await``, so there is no lock order
to get wrong. Refusing ``new_vmid == vmid`` is the clone tool's own precheck, before this runs.

Scope
-----
The lock covers the tool call, not the Proxmox task it may start: a call that
returns a UPID without waiting releases the guest. Proxmox's own guest lock
covers the running task. The state is per server process.

Rate limit
----------
The limiter runs first, so a call refused here has already used one unit of the
mutation budget (SR-17). This is intended: a client that keeps retrying a busy
guest is throttled, and the limiter needs no refund path.
"""

# PolicyDenied messages are server-authored literals (errors.py design).
# ruff: noqa: TRY003

from __future__ import annotations

from typing import Final

from proxmox_mcp.errors import PolicyDenied
from proxmox_mcp.policy import MutationRequest, Release

__all__ = ["DEFAULT_MAX_CONCURRENT", "MutationGuard", "mutation_cap"]

DEFAULT_MAX_CONCURRENT: Final = 4


def mutation_cap(max_concurrent_requests: int) -> int:
    """The mutation cap for a client limited to *max_concurrent_requests* (T-090 F-2).

    One below the request limit, at least 1 and at most `DEFAULT_MAX_CONCURRENT`.
    """
    return max(1, min(DEFAULT_MAX_CONCURRENT, max_concurrent_requests - 1))


def _lock_keys(request: MutationRequest) -> frozenset[str]:
    # Mutating tools declare required targets only (policy declaration rules), so
    # every target is in ``args``; a missing one raises and the call is refused.
    targets = request.spec.targets.items()
    # The new guest of a clone (T-257) is locked in the same namespace, so that no other tool
    # can act on a guest of that number while the clone call runs.
    keys = {f"vmid={request.args[p]}" for p, kind in targets if kind in ("vmid", "new_vmid")}
    # A guest named by a derived argument (a task ID, SR-42 K-8) is locked under the
    # same key as every other tool uses for it, not under its node.
    for param, extract in request.spec.derived_vmids.items():
        try:
            vmid = extract(request.arguments[param])
        except Exception as exc:  # already refused at step 2; never lock on a guess
            raise PolicyDenied() from exc
        if vmid is not None:
            keys.add(f"vmid={vmid}")
    return frozenset(keys) or frozenset(
        f"node={request.args[p]}" for p, kind in targets if kind == "node"
    )


class MutationGuard:
    """One in-flight mutation per guest and at most *max_concurrent* in total.

    Acquisition has no ``await``, so on one event loop the check and the take
    cannot be interleaved.
    """

    def __init__(self, max_concurrent: int = DEFAULT_MAX_CONCURRENT) -> None:
        if max_concurrent < 1:
            raise ValueError("max_concurrent must be >= 1")
        self._max = max_concurrent
        self._held: set[str] = set()
        self._active = 0

    @property
    def active(self) -> int:
        """Mutating calls currently in flight."""
        return self._active

    async def __call__(self, request: MutationRequest) -> Release:
        keys = _lock_keys(request)
        if keys & self._held:
            raise PolicyDenied("Another operation on this target is in progress.")
        if self._active >= self._max:
            raise PolicyDenied("Too many operations are in progress; try again later.")
        self._held |= keys
        self._active += 1
        released = False

        def release() -> None:
            nonlocal released
            if released:  # a second call must not free a later holder's lock
                return
            released = True
            self._held.difference_update(keys)
            self._active -= 1

        return release
