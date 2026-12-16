"""``pve_create_backup`` (T-258; SR-09, SR-12, SR-17, SR-18, SR-35, SR-41, security rulings 3).

BK-02, BK-04, BK-05, BK-06, BK-07, BK-09 to BK-14 and BK-16 of the acceptance list. Each
test names the mutation it kills. "Zero requests" means no request at all; "no POST" means
the guard may have read (the guest snapshot, the storage list) but wrote nothing.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx2
import pytest
from mcp.client.client import Client
from tests.fakes.canary import LeakChecker, SecretCanary
from tests.fakes.harness import HarnessFactory, ToolHarness
from tests.fakes.pve import FakePVE, Json, Status, Timeout

from proxmox_mcp.errors import TierNotEnabled
from proxmox_mcp.guards import MutationGuard
from proxmox_mcp.policy import MutationRequest
from proxmox_mcp.tools import REGISTRY

NODE = "pve1"
STORE = "bk"
TOOL = "pve_create_backup"
ARGS: dict[str, Any] = {"node": NODE, "vmid": 100, "storage": STORE}
VZ = f"/nodes/{NODE}/vzdump"
STORAGES = f"/nodes/{NODE}/storage"
CONTENT = f"/nodes/{NODE}/storage/{STORE}/content"
TASKS = f"/nodes/{NODE}/tasks"
RES = "/cluster/resources"
GIB = 1024**3
BUSY_TEXT = "A backup is already running on this node. Try again when it has finished."


def bk_row(**over: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "storage": STORE,
        "type": "dir",
        "content": "backup",
        "active": 1,
        "enabled": 1,
        "shared": 0,
        "total": 100 * GIB,
        "used": 10 * GIB,
        "avail": 90 * GIB,
    }
    row.update(over)
    return {k: v for k, v in row.items() if v is not _GONE}


class _Gone:
    """Marks a field to leave out of a storage row; its repr is stable across workers."""

    def __repr__(self) -> str:
        return "GONE"


_GONE: Any = _Gone()


def add_storage(fake: FakePVE, **over: Any) -> None:
    """Put the backup storage on the node, replacing one of the same name."""
    rows = [r for r in fake.state.storage[NODE] if r["storage"] != STORE]
    fake.state.storage[NODE] = [*rows, bk_row(**over)]


def backups(fake: FakePVE, vmid: int, count: int, storage: str = STORE) -> None:
    """Add *count* backups of *vmid* to *storage* (volume IDs as Proxmox names them)."""
    key = (NODE, storage)
    have = fake.state.storage_content.setdefault(key, [])
    for i in range(count):
        have.append(
            {
                "volid": (
                    f"{storage}:backup/vzdump-qemu-{vmid}-2026_12_{i + 1:02d}-03_00_00.vma.zst"
                ),
                "content": "backup",
                "vmid": vmid,
                "format": "vma.zst",
                "size": GIB,
                "ctime": 1_780_000_000 + i,
            }
        )


def on(harness: HarnessFactory, fake: FakePVE, **extra: Any) -> ToolHarness:
    """A lifecycle server with the switch on, and the backup storage on the node."""
    add_storage(fake)
    return harness(tier="lifecycle", backup_tools=True, allowed_storages=[STORE, "bk2"], **extra)


def posts(fake: FakePVE) -> list[Any]:
    return fake.calls("POST")


def audit(tmp_path: Path) -> list[dict[str, Any]]:
    path = tmp_path / "audit.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


# ---------------------------------------------------------------- registration (BK-02)


async def test_absent_and_unknown_with_the_switch_off(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant: the registration gate dropped from the declaration."""
    h = harness(tier="lifecycle", allowed_storages=[STORE])
    assert TOOL not in await h.tool_names()
    result = await h.call(TOOL, ARGS)
    assert h.error_code(result) == "unknown_tool"
    fake_pve.assert_no_requests()


async def test_the_declaration_names_the_switch() -> None:
    spec = REGISTRY.get(TOOL)
    assert spec is not None
    assert spec.requires_switch == "backup_tools"
    assert spec.tier.value == "lifecycle"
    assert (spec.annotations.read_only_hint, spec.annotations.destructive_hint) == (False, False)
    assert (spec.annotations.idempotent_hint, spec.annotations.open_world_hint) == (False, False)


@pytest.mark.parametrize(
    ("tier", "listed"), [("read", False), ("lifecycle", True), ("destructive", True)]
)
async def test_listed_from_lifecycle_up_when_the_switch_is_on(
    harness: HarnessFactory, fake_pve: FakePVE, tier: str, listed: bool
) -> None:
    """Mutant: the tool registered at tier read."""
    h = harness(tier=tier, backup_tools=True, allowed_storages=[STORE])
    assert (TOOL in await h.tool_names()) is listed


async def test_a_call_by_name_at_tier_read_does_nothing(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = harness(tier="read", backup_tools=True, allowed_storages=[STORE])
    result = await h.call(TOOL, ARGS)
    assert h.error_code(result) == "unknown_tool"
    fake_pve.assert_no_requests()
    spec = REGISTRY.get(TOOL)
    assert spec is not None
    with pytest.raises(TierNotEnabled):  # the second line of defence, should a gate bug list it
        h.policy.check_tier(spec)


# ---------------------------------------------------------------- the wire (BK-04)


@pytest.mark.parametrize(("vmid", "kind"), [(100, "qemu"), (200, "lxc")])
async def test_the_body_is_exactly_five_keys(
    harness: HarnessFactory, fake_pve: FakePVE, vmid: int, kind: str
) -> None:
    """Mutants: a pin dropped; a key added; the VMID sent as a list or with other digits."""
    assert fake_pve.guest(vmid).kind == kind
    h = on(harness, fake_pve)
    h.ok(await h.call(TOOL, {**ARGS, "vmid": vmid}))
    (post,) = posts(fake_pve)
    assert post.path == VZ
    assert post.form() == {
        "vmid": [str(vmid)],
        "storage": [STORE],
        "mode": ["snapshot"],
        "remove": ["0"],
        "compress": ["zstd"],
    }
    assert post.params == {}  # nothing in the query string either


# ---------------------------------------------------------------- the guest ID (BK-05)

BAD_VMIDS = [
    "all", "", "100,101", "100 101", "100;101", [100], [100, 101], {"a": 1}, -100, 0, 99,
    1_000_000_000, 100.0, 100.5, True, False, None, " 100", "100 ", "100\n", "100", "0100",
    "\u0661\u0660\u0660", "1e2", "0x64", "pool", "all=1",
]  # fmt: skip


@pytest.mark.parametrize("value", BAD_VMIDS, ids=repr)
async def test_a_guest_id_that_is_not_one_plain_integer_sends_nothing(
    harness: HarnessFactory, fake_pve: FakePVE, value: Any
) -> None:
    """Mutants: the VMID typed as a string, or as a union with a list."""
    h = on(harness, fake_pve)
    fake_pve.reset_requests()
    result = await h.call(TOOL, {**ARGS, "vmid": value})
    assert result.is_error
    fake_pve.assert_no_requests()
    assert h.policy.rate_limiter.used == 0


async def test_a_missing_guest_id_sends_nothing(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    h = on(harness, fake_pve)
    fake_pve.reset_requests()
    assert (await h.call(TOOL, {"node": NODE, "storage": STORE})).is_error
    fake_pve.assert_no_requests()


# ---------------------------------------------------------------- not parameters (BK-06)

NOT_PARAMETERS = [
    "all", "pool", "remove", "mode", "compress", "exclude", "dumpdir", "tmpdir", "script",
    "job-id", "prune-backups", "notes-template", "protected", "bwlimit", "performance", "ionice",
    "mailto", "mailnotification", "notification-mode", "notification-policy",
    "notification-target", "stdexcludes", "zstd", "pigz", "lockwait", "stopwait", "quiet",
    "fleecing", "pbs-change-detection-mode", "maxfiles", "guest_type", "force", "skiplock",
]  # fmt: skip


@pytest.mark.parametrize("key", NOT_PARAMETERS)
@pytest.mark.parametrize("value", [1, 0, "x", True])
async def test_any_other_argument_is_refused_as_unknown(
    harness: HarnessFactory, fake_pve: FakePVE, key: str, value: Any
) -> None:
    """Mutants: unknown keys passed through; a caller key allowed to win over a pin."""
    h = on(harness, fake_pve)
    fake_pve.reset_requests()
    result = await h.call(TOOL, {**ARGS, key: value})
    assert h.error_code(result) == "invalid_input"
    fake_pve.assert_no_requests()
    assert h.policy.rate_limiter.used == 0


# ---------------------------------------------------------------- the guest binds (BK-07, BK-09)


async def test_a_guest_outside_allowed_vmids_is_refused_with_zero_requests(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant: the target check removed (the path has no guest: only this binds it)."""
    h = on(harness, fake_pve, allowed_vmids=[101])
    fake_pve.reset_requests()
    assert h.error_code(await h.call(TOOL, ARGS)) == "target_not_allowed"
    fake_pve.assert_no_requests()
    assert h.error_code(await h.call(TOOL, {**ARGS, "vmid": 102})) == "target_not_allowed"
    fake_pve.assert_no_requests()


async def test_a_node_outside_allowed_nodes_is_refused_with_zero_requests(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve, allowed_nodes=["pve2"])
    fake_pve.reset_requests()
    assert h.error_code(await h.call(TOOL, ARGS)) == "target_not_allowed"
    fake_pve.assert_no_requests()


async def test_a_guest_on_another_node_than_the_one_given_is_refused(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant: the node of the guest row is not compared with the node argument (no pools)."""
    h = on(harness, fake_pve)
    assert fake_pve.guest(102).node == "pve2"
    assert h.error_code(await h.call(TOOL, {**ARGS, "vmid": 102})) == "target_not_allowed"
    assert posts(fake_pve) == []


async def test_a_guest_that_does_not_exist_is_refused_like_one_out_of_scope(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    result = await h.call(TOOL, {**ARGS, "vmid": 4242})
    assert h.error_code(result) == "target_not_allowed"
    assert posts(fake_pve) == []


POOLS = {100: "prod", 101: "prod", 102: "dev", 200: "prod"}


def pooled(fake: FakePVE) -> None:
    for vmid, pool in POOLS.items():
        fake.guest(vmid).pool = pool


async def test_a_guest_outside_the_pools_is_refused_with_no_post(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    pooled(fake_pve)
    h = on(harness, fake_pve, allowed_pools=["prod"])
    assert h.error_code(await h.call(TOOL, {**ARGS, "vmid": 102, "node": "pve2"})) == (
        "target_not_allowed"
    )
    assert posts(fake_pve) == []
    h.ok(await h.call(TOOL, ARGS))  # in the pool: served
    assert len(posts(fake_pve)) == 1


async def test_a_guest_that_leaves_the_pool_before_the_request_is_not_backed_up(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """P-10. Mutant: the re-check before the request skipped for this tool."""
    pooled(fake_pve)
    h = on(harness, fake_pve, allowed_pools=["prod"])
    moved: list[str] = []

    async def move(request: MutationRequest) -> None:
        if not moved:
            moved.append("x")
            fake_pve.guest(100).pool = "dev"  # while the call waits at the guard

    h.policy.pre_mutation.append(move)
    assert h.error_code(await h.call(TOOL, ARGS)) == "target_not_allowed"
    assert posts(fake_pve) == []


class DuringReads:
    """A fake behaviour that changes the guest on the last read before the request, then lets
    the read through. The task-list read is the last one the handler makes."""

    def __init__(self, change: Callable[[], None]) -> None:
        self._change = change
        self.fired = 0

    async def respond(self, request: httpx2.Request) -> httpx2.Response | None:
        self.fired += 1
        self._change()
        return None


def change_during_reads(fake: FakePVE, change: Callable[[], None]) -> DuringReads:
    behaviour = DuringReads(change)
    fake.inject(behaviour, method="GET", path=TASKS)
    return behaviour


async def test_a_guest_moved_out_of_its_pool_during_the_reads_is_not_backed_up(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """T-258.1, flow with `allowed_pools` set: policy renews the snapshot before the handler,
    so the handler's own snapshot is as old as its storage, count and task reads. The guest
    leaves the pool during them. Mutant: the handler does not renew and require the guest
    again just before the vzdump request."""
    pooled(fake_pve)
    h = on(harness, fake_pve, allowed_pools=["prod"])
    moved = change_during_reads(fake_pve, lambda: setattr(fake_pve.guest(100), "pool", "dev"))
    assert h.error_code(await h.call(TOOL, ARGS)) == "target_not_allowed"
    assert moved.fired == 1  # the change really happened in the middle of the reads
    assert posts(fake_pve) == []


async def test_a_guest_moved_off_the_node_during_the_reads_is_not_backed_up_with_pools(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """T-258.1, flow with `allowed_pools` set, the node half of the same target check.
    Mutant: the renewed check skipped."""
    pooled(fake_pve)
    h = on(harness, fake_pve, allowed_pools=["prod"])
    change_during_reads(fake_pve, lambda: setattr(fake_pve.guest(100), "node", "pve2"))
    assert h.error_code(await h.call(TOOL, ARGS)) == "target_not_allowed"
    assert posts(fake_pve) == []


async def test_a_guest_locked_during_the_reads_is_not_backed_up_with_pools(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """T-258.1, flow with `allowed_pools` set: the lock is required again as well.
    Mutant: the renewed lock check skipped."""
    pooled(fake_pve)
    h = on(harness, fake_pve, allowed_pools=["prod"])
    change_during_reads(fake_pve, lambda: fake_pve.guest(100).config.update(lock="backup"))
    assert h.error_code(await h.call(TOOL, ARGS)) == "backup_busy"
    assert posts(fake_pve) == []


async def test_a_guest_locked_during_the_reads_is_not_backed_up_without_pools(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """T-258.1, flow without `allowed_pools`: nothing renews the snapshot at all (the flow
    the Sprint 5 review could not see). The pool is not a criterion here, so the change the
    renewed check can still catch is the lock. Mutant: no renew before the request."""
    h = on(harness, fake_pve)
    assert h.settings.allowed_pools is None
    change_during_reads(fake_pve, lambda: fake_pve.guest(100).config.update(lock="backup"))
    assert h.error_code(await h.call(TOOL, ARGS)) == "backup_busy"
    assert posts(fake_pve) == []


async def test_a_guest_moved_off_the_node_during_the_reads_is_not_backed_up_without_pools(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """T-258.1, flow without `allowed_pools`: the node of the row is compared again.
    Mutant: the handler keeps the first snapshot."""
    h = on(harness, fake_pve)
    change_during_reads(fake_pve, lambda: setattr(fake_pve.guest(100), "node", "pve2"))
    assert h.error_code(await h.call(TOOL, ARGS)) == "target_not_allowed"
    assert posts(fake_pve) == []


async def test_a_guest_that_vanishes_during_the_reads_is_not_backed_up_without_pools(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """T-258.1, flow without `allowed_pools`. Mutant: the renewed check skipped."""
    h = on(harness, fake_pve)

    def vanish() -> None:
        del fake_pve.state.guests[100]

    change_during_reads(fake_pve, vanish)
    assert h.error_code(await h.call(TOOL, ARGS)) == "target_not_allowed"
    assert posts(fake_pve) == []


async def test_an_unchanged_guest_is_still_backed_up_after_the_renewed_check(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """The renewed read is a read, not a refusal: an unchanged guest still gets exactly one POST,
    on both flows."""
    pooled(fake_pve)
    for extra in ({}, {"allowed_pools": ["prod"]}):
        fake_pve.reset_requests()
        h = on(harness, fake_pve, **extra)
        h.ok(await h.call(TOOL, ARGS))
        assert len(posts(fake_pve)) == 1


async def test_pools_and_the_guest_node_must_agree_with_the_node_argument(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    pooled(fake_pve)
    fake_pve.guest(102).pool = "prod"  # in the pool, but on pve2
    h = on(harness, fake_pve, allowed_pools=["prod"])
    assert h.error_code(await h.call(TOOL, {**ARGS, "vmid": 102})) == "target_not_allowed"
    assert posts(fake_pve) == []


# ---------------------------------------------------------------- the storage (BK-10)


async def test_an_unlisted_storage_is_refused_with_zero_requests(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant: the storage precheck dropped."""
    h = on(harness, fake_pve)
    fake_pve.reset_requests()
    result = await h.call(TOOL, {**ARGS, "storage": "local"})
    assert h.error_code(result) == "target_not_allowed"
    fake_pve.assert_no_requests()
    assert h.policy.rate_limiter.used == 0


BAD_CONTENT = [
    "backups", "xbackup", "Backup", "BACKUP", "backup ", " backup", "images,rootdir", "iso",
    "", ",", "backup,,iso", "backup;iso", None, 5, True, ["backup"], "x" * 300,
]  # fmt: skip


@pytest.mark.parametrize("content", BAD_CONTENT, ids=repr)
async def test_a_storage_without_backup_content_is_refused(
    harness: HarnessFactory, fake_pve: FakePVE, content: Any
) -> None:
    """Mutants: substring match; a missing or unparsable list treated as allowed."""
    h = on(harness, fake_pve)
    add_storage(fake_pve, content=content)
    result = await h.call(TOOL, ARGS)
    assert h.error_code(result) == "storage_not_usable"
    assert posts(fake_pve) == []


async def test_a_missing_content_field_is_refused(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    add_storage(fake_pve, content=_GONE)
    assert h.error_code(await h.call(TOOL, ARGS)) == "storage_not_usable"
    assert posts(fake_pve) == []


@pytest.mark.parametrize(
    "content", ["backup", "iso,backup", "backup,images", "images,backup,rootdir"]
)
async def test_a_storage_with_the_exact_backup_entry_is_accepted(
    harness: HarnessFactory, fake_pve: FakePVE, content: str
) -> None:
    h = on(harness, fake_pve)
    add_storage(fake_pve, content=content)
    h.ok(await h.call(TOOL, ARGS))
    assert len(posts(fake_pve)) == 1


@pytest.mark.parametrize("active", [0, False, None, "1", "yes", 2, _GONE])
async def test_an_inactive_storage_is_refused(
    harness: HarnessFactory, fake_pve: FakePVE, active: Any
) -> None:
    """Mutant: ``active`` tested for truth instead of 1."""
    h = on(harness, fake_pve)
    add_storage(fake_pve, active=active)
    assert h.error_code(await h.call(TOOL, ARGS)) == "storage_not_usable"
    assert posts(fake_pve) == []


async def test_a_storage_that_is_not_on_the_node_is_refused(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    fake_pve.state.storage[NODE] = [
        r for r in fake_pve.state.storage[NODE] if r["storage"] != STORE
    ]
    assert h.error_code(await h.call(TOOL, ARGS)) == "storage_not_usable"
    assert posts(fake_pve) == []


async def test_two_rows_for_one_storage_are_refused(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    fake_pve.state.storage[NODE].append(bk_row())
    assert h.error_code(await h.call(TOOL, ARGS)) == "storage_not_usable"
    assert posts(fake_pve) == []


@pytest.mark.parametrize(
    "over",
    [
        {"total": _GONE}, {"avail": _GONE}, {"total": None}, {"avail": None}, {"total": "100"},
        {"avail": "90"}, {"total": True}, {"avail": True}, {"total": 0}, {"total": -1},
        {"avail": -1}, {"avail": 101 * GIB}, {"total": 1.5 * GIB}, {"avail": [5]},
    ],
    ids=repr,
)  # fmt: skip
async def test_a_storage_without_readable_size_fields_is_refused(
    harness: HarnessFactory, fake_pve: FakePVE, over: dict[str, Any]
) -> None:
    """Mutant: missing size fields read as 'plenty of space'."""
    h = on(harness, fake_pve)
    add_storage(fake_pve, **over)
    assert h.error_code(await h.call(TOOL, ARGS)) == "storage_not_usable"
    assert posts(fake_pve) == []


@pytest.mark.parametrize(
    ("avail", "allowed"),
    [(0, False), (4 * GIB, False), (5 * GIB - 1, False), (5 * GIB, True), (5 * GIB + 1, True)],
)
async def test_free_space_below_five_percent_is_refused_and_the_boundary_is_allowed(
    harness: HarnessFactory, fake_pve: FakePVE, avail: int, allowed: bool
) -> None:
    """Mutants: <= instead of <; another percentage; the rule dropped."""
    h = on(harness, fake_pve)
    add_storage(fake_pve, total=100 * GIB, avail=avail)
    result = await h.call(TOOL, ARGS)
    if allowed:
        h.ok(result)
        assert len(posts(fake_pve)) == 1
    else:
        assert h.error_code(result) == "storage_not_usable"
        assert posts(fake_pve) == []


async def test_a_failing_storage_read_stops_the_call(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    fake_pve.inject(Status(500, "boom"), method="GET", path=STORAGES)
    assert (await h.call(TOOL, ARGS)).is_error
    assert posts(fake_pve) == []
    fake_pve.clear_injections()
    fake_pve.set_json("GET", STORAGES, {"not": "a list"})
    assert (await h.call(TOOL, ARGS)).is_error
    assert posts(fake_pve) == []


async def test_the_tool_decides_the_content_type_through_the_shared_helper(
    harness: HarnessFactory, fake_pve: FakePVE, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BK-17, consumer one. Mutant: the tool parses ``content`` on its own."""
    from proxmox_mcp.tools import backup as module

    asked: list[str] = []

    def refuse(row: Any, kind: str) -> bool:
        asked.append(kind)
        return False

    h = on(harness, fake_pve)
    monkeypatch.setattr(module, "storage_offers", refuse)
    assert h.error_code(await h.call(TOOL, ARGS)) == "storage_not_usable"
    assert asked == ["backup"]
    assert posts(fake_pve) == []


# ---------------------------------------------------------------- the per-guest cap (BK-11)


async def test_the_default_cap_is_five(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    h = on(harness, fake_pve)
    backups(fake_pve, 100, 4)
    h.ok(await h.call(TOOL, ARGS))
    fake_pve.reset_requests()
    backups(fake_pve, 100, 1)  # five now
    assert h.error_code(await h.call(TOOL, ARGS)) == "backup_limit_reached"
    assert posts(fake_pve) == []


@pytest.mark.parametrize(
    ("cap", "have", "allowed"),
    [(3, 2, True), (3, 3, False), (3, 4, False), (1, 0, True), (1, 1, False)],
)
async def test_refuse_at_the_cap_and_allow_below_it(
    harness: HarnessFactory, fake_pve: FakePVE, cap: int, have: int, allowed: bool
) -> None:
    """Mutants: > instead of >=; the cap ignored; the setting not read."""
    h = on(harness, fake_pve, backup_max_per_guest=cap)
    backups(fake_pve, 100, have)
    result = await h.call(TOOL, ARGS)
    if allowed:
        h.ok(result)
    else:
        assert h.error_code(result) == "backup_limit_reached"
        assert posts(fake_pve) == []


async def test_backups_of_other_guests_and_other_storages_are_not_counted(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutants: count every row; count rows of other storages (the storage argument unused)."""
    h = on(harness, fake_pve, backup_max_per_guest=2)
    backups(fake_pve, 100, 1)
    backups(fake_pve, 101, 9)
    backups(fake_pve, 200, 9)
    fake_pve.state.storage[NODE].append(bk_row(storage="bk2"))
    backups(fake_pve, 100, 9, storage="bk2")
    h.ok(await h.call(TOOL, ARGS))
    assert len(posts(fake_pve)) == 1


async def test_the_count_asks_for_this_guest_and_this_storage_only(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    h.ok(await h.call(TOOL, ARGS))
    (read,) = fake_pve.calls("GET", CONTENT)
    assert read.params == {"content": "backup", "vmid": "100"}


async def test_a_failing_or_malformed_list_read_refuses_the_call(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant: a failed count read treated as zero backups (fail open)."""
    h = on(harness, fake_pve)
    fake_pve.inject(Status(500, "boom"), method="GET", path=CONTENT)
    assert (await h.call(TOOL, ARGS)).is_error
    assert posts(fake_pve) == []
    fake_pve.clear_injections()
    fake_pve.set_json("GET", CONTENT, {"not": "a list"})
    assert (await h.call(TOOL, ARGS)).is_error
    assert posts(fake_pve) == []
    fake_pve.clear_injections()
    fake_pve.set_json("GET", CONTENT, None)
    assert (await h.call(TOOL, ARGS)).is_error
    assert posts(fake_pve) == []


async def test_rows_that_are_not_backups_of_this_guest_do_not_count(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve, backup_max_per_guest=1)
    fake_pve.state.storage_content[(NODE, STORE)] = [
        {"volid": f"{STORE}:iso/x.iso", "content": "backup", "vmid": 100},
        {"volid": "garbage", "content": "backup", "vmid": 100},
        {"volid": f"{STORE}:backup/vzdump-qemu-100-2026_12_01-03_00_00.vma.zst", "content": "iso"},
    ]
    h.ok(await h.call(TOOL, ARGS))


# ---------------------------------------------------------------- one at a time (BK-12)


def busy(
    fake: FakePVE, *, task_id: str = "100", user: str = "other@pve", ttype: str = "vzdump"
) -> None:
    fake.add_task(NODE, ttype, task_id, user=user, polls_until_done=10**6)


async def refused_busy(h: ToolHarness, fake: FakePVE) -> None:
    result = await h.call(TOOL, ARGS)
    assert h.error_code(result) == "backup_busy"
    assert result.structured_content is not None
    assert result.structured_content["error"]["message"] == BUSY_TEXT
    assert posts(fake) == []


@pytest.mark.parametrize(
    "task_id", ["100", "101", "999", ""], ids=["same", "other", "far", "list job"]
)
@pytest.mark.parametrize("user", ["other@pve", "root@pam", "mcp@pve!tok"])
async def test_a_running_backup_of_any_guest_by_any_user_refuses(
    harness: HarnessFactory, fake_pve: FakePVE, task_id: str, user: str
) -> None:
    """Mutants: only the same VMID counts; only own tasks count; the empty ID skipped."""
    h = on(harness, fake_pve)
    busy(fake_pve, task_id=task_id, user=user)
    await refused_busy(h, fake_pve)


async def test_a_finished_or_other_kind_of_task_does_not_refuse(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    fake_pve.add_task(NODE, "vzdump", "100", polls_until_done=0)  # finished
    busy(fake_pve, ttype="qmstart")
    busy(fake_pve, ttype="vzclone")
    out = h.ok(await h.call(TOOL, ARGS))
    assert out["warnings"] == []


async def test_a_locked_guest_row_refuses_with_the_same_text(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant: the lock check skipped."""
    h = on(harness, fake_pve)
    fake_pve.guest(100).config["lock"] = "backup"
    await refused_busy(h, fake_pve)


@pytest.mark.parametrize("lock", ["backup", "snapshot", "x", 1, True, ["backup"], {"a": 1}])
async def test_any_non_empty_lock_value_refuses(
    harness: HarnessFactory, fake_pve: FakePVE, lock: Any
) -> None:
    """Mutant: only the string 'backup' counts; a non-string lock read as no lock."""
    h = on(harness, fake_pve)
    fake_pve.guest(100).config["lock"] = lock
    await refused_busy(h, fake_pve)


@pytest.mark.parametrize("lock", [None, ""])
async def test_an_empty_lock_is_no_lock(
    harness: HarnessFactory, fake_pve: FakePVE, lock: Any
) -> None:
    h = on(harness, fake_pve)
    fake_pve.guest(100).config["lock"] = lock
    h.ok(await h.call(TOOL, ARGS))


async def test_the_lock_of_another_guest_does_not_refuse(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    fake_pve.guest(101).config["lock"] = "backup"
    h.ok(await h.call(TOOL, ARGS))


async def test_the_running_task_read_asks_for_the_running_tasks(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    h.ok(await h.call(TOOL, ARGS))
    (read,) = fake_pve.calls("GET", TASKS)
    assert read.params == {"source": "all", "limit": "500", "start": "0"}


UNAVAILABLE = [
    pytest.param(Status(500, "boom"), id="error"),
    pytest.param(Status(595, "No route to host"), id="unreachable"),
    pytest.param(Status(403, "Permission check failed"), id="forbidden"),
    pytest.param(Json(None), id="null body"),
    pytest.param(Json({"not": "a list"}), id="object body"),
    pytest.param(Json("text"), id="string body"),
    pytest.param(Json([1, "x", None]), id="rows that are not objects"),
]


@pytest.mark.parametrize("behaviour", UNAVAILABLE)
async def test_an_unreadable_task_list_goes_ahead_with_the_one_warning(
    harness: HarnessFactory, fake_pve: FakePVE, behaviour: Any
) -> None:
    """The one fail-open decision (ruling 3.2 step 4).

    Mutants: a read failure treated as 'none running' without the warning; a read failure
    that refuses; the warning added when the read worked.
    """
    h = on(harness, fake_pve)
    fake_pve.inject(behaviour, method="GET", path=TASKS)
    out = h.ok(await h.call(TOOL, ARGS))
    assert out["warnings"] == ["busy_check_unavailable"]
    assert len(posts(fake_pve)) == 1


async def test_a_readable_list_carries_no_warning(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    assert h.ok(await h.call(TOOL, ARGS))["warnings"] == []
    fake_pve.set_json("GET", TASKS, [])
    assert h.ok(await h.call(TOOL, ARGS))["warnings"] == []


async def test_a_lock_still_refuses_when_the_task_list_is_unreadable(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """The call goes ahead only if the lock check passed. Mutant: the warning path skips it."""
    h = on(harness, fake_pve)
    fake_pve.guest(100).config["lock"] = "backup"
    fake_pve.inject(Status(500, "boom"), method="GET", path=TASKS)
    await refused_busy(h, fake_pve)


async def test_a_running_backup_is_seen_among_rows_that_are_not_objects(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """A partly unusable list does not hide a running backup."""
    h = on(harness, fake_pve)
    running = {
        "upid": f"UPID:{NODE}:00005001:00ABCDEF:6757B041:vzdump:100:other@pve:",
        "node": NODE,
        "type": "vzdump",
        "status": "RUNNING",
    }
    fake_pve.set_json("GET", TASKS, [1, running, "x"])
    await refused_busy(h, fake_pve)


@pytest.mark.parametrize(
    "row",
    [
        {"upid": "garbage", "type": "vzdump", "status": "RUNNING"},
        {"upid": "garbage", "type": "vzdump"},
        {"type": "vzdump", "status": "RUNNING"},
    ],
    ids=["bad upid", "no status", "no upid"],
)
async def test_a_running_row_that_says_vzdump_refuses_even_with_an_unparsable_id(
    harness: HarnessFactory, fake_pve: FakePVE, row: dict[str, Any]
) -> None:
    h = on(harness, fake_pve)
    fake_pve.set_json("GET", TASKS, [row])
    await refused_busy(h, fake_pve)


async def test_a_running_row_without_a_type_field_is_judged_by_its_task_id(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant: only the row's own type field is read, not the type inside the UPID."""
    h = on(harness, fake_pve)
    row = {"upid": f"UPID:{NODE}:00005001:00ABCDEF:6757B041:vzdump::root@pam:", "node": NODE}
    fake_pve.set_json("GET", TASKS, [row])
    await refused_busy(h, fake_pve)


async def test_a_backup_that_has_ended_in_the_list_does_not_refuse(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    ended = {
        "upid": f"UPID:{NODE}:00005001:00ABCDEF:6757B041:vzdump:100:other@pve:",
        "node": NODE,
        "type": "vzdump",
        "status": "OK",
        "endtime": 1_780_000_000,
    }
    fake_pve.set_json("GET", TASKS, [ended])
    h.ok(await h.call(TOOL, ARGS))


async def test_a_refusal_for_busy_releases_the_slot_and_uses_one_unit_of_quota(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    h.policy.pre_mutation.append(MutationGuard())
    busy(fake_pve)
    await refused_busy(h, fake_pve)
    assert h.policy.rate_limiter.used == 1
    fake_pve.state.tasks.clear()
    h.ok(await h.call(TOOL, ARGS))  # the lock was released
    assert h.policy.rate_limiter.used == 2


# ---------------------------------------------------------------- the blind token (live check)
#
# Fixture, from the live run: a token without Sys.Audit on the node. For it the node status
# read answers 403 and the task list shows only its own rows; a running list job (empty task
# ID) of another user is absent. A token with Sys.Audit sees the same job.

STATUS = f"/nodes/{NODE}/status"
STATUS_B = "/nodes/pve2/status"
BLIND_TEXT = (
    "This token cannot see other users' tasks on this node, so a running backup cannot be "
    "ruled out. Grant the token Sys.Audit on the node (see the setup guide) or start the "
    "backup in the web interface."
)


def list_job(fake: FakePVE) -> None:
    """A running list or all-guests job of another user (empty task ID)."""
    busy(fake, task_id="", user="root@pam")


async def refused_blind(h: ToolHarness, fake: FakePVE, args: dict[str, Any] = ARGS) -> None:
    before = len(posts(fake))
    result = await h.call(TOOL, args)
    assert h.error_code(result) == "backup_check_blind"
    assert result.structured_content is not None
    assert result.structured_content["error"]["message"] == BLIND_TEXT
    assert len(posts(fake)) == before  # nothing that changes anything was sent


async def test_a_blind_token_is_refused_although_the_list_looks_idle(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """The live fixture. Mutants: the probe removed; a 403 read as success; the probe after
    the POST; a 403 read as 'unknown' (a warning instead of the refusal)."""
    h = on(harness, fake_pve)
    h.policy.pre_mutation.append(MutationGuard())
    list_job(fake_pve)
    fake_pve.blind_nodes.add(NODE)
    fake_pve.reset_requests()
    await refused_blind(h, fake_pve)
    assert len(fake_pve.calls("GET", STATUS)) == 1
    assert fake_pve.calls("POST") == []
    # the slot is released, and the same call goes ahead once the token sees the node
    fake_pve.blind_nodes.clear()
    fake_pve.state.tasks.clear()
    h.ok(await h.call(TOOL, ARGS))


async def test_a_blind_token_is_refused_even_when_the_task_list_cannot_be_read(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """The probe decides first. Mutant: the refusal only when the list read worked."""
    h = on(harness, fake_pve)
    fake_pve.blind_nodes.add(NODE)
    fake_pve.inject(Status(500, "boom"), method="GET", path=TASKS)
    await refused_blind(h, fake_pve)


async def test_a_sighted_token_still_sees_the_list_job_and_asks_once(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant: the busy answer lost behind the probe; the probe sent twice."""
    h = on(harness, fake_pve)
    list_job(fake_pve)
    fake_pve.reset_requests()
    await refused_busy(h, fake_pve)
    assert len(fake_pve.calls("GET", STATUS)) == 1


PROBE_FAILS = [
    pytest.param(Status(500, "boom"), id="error"),
    pytest.param(Status(595, "No route to host"), id="unreachable"),
    pytest.param(Status(401, "authentication failure"), id="unauthorised"),
    pytest.param(Timeout("read"), id="timeout"),
    pytest.param(Json(None), id="null body"),
    pytest.param(Json("text"), id="string body"),
    pytest.param(Json([1, 2]), id="list body"),
]


@pytest.mark.parametrize("behaviour", PROBE_FAILS)
async def test_a_failed_probe_with_a_readable_empty_list_goes_ahead_with_the_warning(
    harness: HarnessFactory, fake_pve: FakePVE, behaviour: Any
) -> None:
    """Mutants: a probe failure read as 'visible' with no warning; a probe failure that
    refuses; any non-403 failure treated as blind."""
    h = on(harness, fake_pve)
    fake_pve.inject(behaviour, method="GET", path=STATUS)
    fake_pve.set_json("GET", TASKS, [])
    out = h.ok(await h.call(TOOL, ARGS))
    assert out["warnings"] == ["busy_check_unavailable"]
    assert len(posts(fake_pve)) == 1


async def test_a_failed_probe_and_a_failed_list_read_give_the_one_warning_once(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """The existing unreadable case, now also through the probe. Mutant: the warning twice."""
    h = on(harness, fake_pve)
    fake_pve.inject(Status(500, "boom"), method="GET", path=STATUS)
    fake_pve.inject(Status(500, "boom"), method="GET", path=TASKS)
    out = h.ok(await h.call(TOOL, ARGS))
    assert out["warnings"] == ["busy_check_unavailable"]
    assert len(posts(fake_pve)) == 1


async def test_a_failed_probe_does_not_hide_a_running_backup_the_list_shows(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant: the list ignored after a probe failure."""
    h = on(harness, fake_pve)
    fake_pve.inject(Status(500, "boom"), method="GET", path=STATUS)
    list_job(fake_pve)
    await refused_busy(h, fake_pve)


async def test_a_successful_probe_carries_no_warning(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant: the warning added whenever the probe ran."""
    h = on(harness, fake_pve)
    assert h.ok(await h.call(TOOL, ARGS))["warnings"] == []


async def test_the_probe_is_per_node_and_per_call(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Blind on one node does not refuse a call for another. Mutants: the probe sent to a fixed
    or other node; the result remembered across calls."""
    fake_pve.state.storage["pve2"] = [bk_row()]
    h = on(harness, fake_pve)
    other = {"node": "pve2", "vmid": 102, "storage": STORE}
    fake_pve.blind_nodes.add(NODE)
    fake_pve.reset_requests()
    await refused_blind(h, fake_pve)
    h.ok(await h.call(TOOL, other))
    assert len(fake_pve.calls("GET", STATUS)) == 1
    assert len(fake_pve.calls("GET", STATUS_B)) == 1
    # no memory: the node turns blind, then sighted, and each call is judged afresh
    fake_pve.blind_nodes.clear()
    fake_pve.blind_nodes.add("pve2")
    h.ok(await h.call(TOOL, ARGS))
    await refused_blind(h, fake_pve, other)
    fake_pve.blind_nodes.clear()
    h.ok(await h.call(TOOL, other))
    assert len(fake_pve.calls("GET", STATUS)) == 2
    assert len(fake_pve.calls("GET", STATUS_B)) == 3


async def test_the_probe_comes_before_the_task_list_and_the_post(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutants: the probe after the task-list read; the probe after the POST."""
    h = on(harness, fake_pve)
    fake_pve.reset_requests()
    h.ok(await h.call(TOOL, ARGS))
    order = [(r.method, r.path) for r in fake_pve.requests]
    assert order.index(("GET", STATUS)) < order.index(("GET", TASKS)) < order.index(("POST", VZ))


async def test_the_probe_sends_no_parameter(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    h = on(harness, fake_pve)
    h.ok(await h.call(TOOL, ARGS))
    (probe,) = fake_pve.calls("GET", STATUS)
    assert probe.params == {}


async def test_a_blind_refusal_is_audited_as_denied_with_no_proxmox_text(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path
) -> None:
    h = on(harness, fake_pve)
    fake_pve.blind_nodes.add(NODE)
    await refused_blind(h, fake_pve)
    last = audit(tmp_path)[-1]
    assert last["outcome"] == "denied"
    assert last["error_code"] == "backup_check_blind"
    assert "Sys.Audit" not in json.dumps(last)


# BK-13: the lock and the quota


class HeldPost:
    """Holds the first POST until released, then lets the route answer it."""

    def __init__(self) -> None:
        self.reached = asyncio.Event()
        self.release = asyncio.Event()

    async def respond(self, request: httpx2.Request) -> httpx2.Response | None:
        self.reached.set()
        await self.release.wait()
        return None


async def test_a_second_call_for_the_same_guest_is_refused_while_the_first_runs(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant: the guest not a lock key (the vmid target dropped)."""
    held = HeldPost()
    h = on(harness, fake_pve)
    h.policy.pre_mutation.append(MutationGuard())
    fake_pve.inject(held, method="POST", times=1)
    async with Client(h.server) as client:
        first = asyncio.create_task(client.call_tool(TOOL, ARGS))
        async with asyncio.timeout(5):
            await held.reached.wait()
        refused = await client.call_tool(TOOL, ARGS)
        assert h.error_code(refused) == "policy_denied"
        held.release.set()
        h.ok(await first)
    assert len(posts(fake_pve)) == 1


async def test_a_second_guest_on_the_node_is_not_refused_by_the_lock(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    held = HeldPost()
    h = on(harness, fake_pve)
    h.policy.pre_mutation.append(MutationGuard())
    fake_pve.inject(held, method="POST", times=1)
    async with Client(h.server) as client:
        first = asyncio.create_task(client.call_tool(TOOL, ARGS))
        async with asyncio.timeout(5):
            await held.reached.wait()
        other = await client.call_tool(TOOL, {**ARGS, "vmid": 101})
        held.release.set()
        h.ok(other)
        h.ok(await first)
    assert len(posts(fake_pve)) == 2


async def test_each_call_uses_one_unit_of_the_mutation_quota(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    h.ok(await h.call(TOOL, ARGS))
    assert h.policy.rate_limiter.used == 1
    h.ok(await h.call(TOOL, {**ARGS, "vmid": 101}))
    assert h.policy.rate_limiter.used == 2


async def test_the_mutation_quota_bounds_a_backup_storm(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve, mutations_per_minute=1)
    h.ok(await h.call(TOOL, ARGS))
    assert h.error_code(await h.call(TOOL, {**ARGS, "vmid": 101})) == "rate_limited"
    assert len(posts(fake_pve)) == 1


# BK-14: results and audit


async def test_success_names_the_guest_the_storage_and_the_task(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path
) -> None:
    h = on(harness, fake_pve)
    out = h.ok(await h.call(TOOL, ARGS))
    upid = out["task"]["upid"]
    assert upid in fake_pve.state.tasks
    assert upid.startswith(f"UPID:{NODE}:")
    assert ":vzdump:100:" in upid
    assert out["task"] == {"upid": upid, "node": NODE, "vmid": 100, "storage": STORE}
    assert (out["task_status"], out["timed_out"], out["status_unavailable"]) == (None, False, False)
    assert out["warnings"] == []
    attempt, outcome = audit(tmp_path)
    assert (attempt["event"], outcome["event"], outcome["outcome"]) == (
        "attempt",
        "outcome",
        "success",
    )
    assert outcome["upid"] == upid
    assert outcome["args"]["storage"] == STORE
    assert attempt["args"]["storage"] == STORE
    assert (attempt["tool"], attempt["tier"]) == (TOOL, "lifecycle")
    assert "100" in json.dumps(attempt)
    assert NODE in json.dumps(attempt)


async def test_wait_returns_the_status_with_no_second_mutation(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    out = h.ok(await h.call(TOOL, {**ARGS, "wait": True, "timeout_s": 1}))
    assert out["task_status"]["status"] == "stopped"
    assert out["task_status"]["exitstatus"] == "OK"
    assert len(posts(fake_pve)) == 1


async def test_a_job_that_fails_is_a_normal_result_with_the_task_id_and_no_retry(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """The storage's keep-last limit: the job fails, nothing is removed, nothing is retried."""
    fake_pve.vzdump_exitstatus = "job errors"
    h = on(harness, fake_pve)
    out = h.ok(await h.call(TOOL, {**ARGS, "wait": True, "timeout_s": 1}))
    assert out["task_status"]["status"] == "stopped"
    assert out["task_status"]["exitstatus"] == "error"
    assert "job errors" not in json.dumps(out)  # the raw text only behind the opt-in
    assert out["task"]["upid"] in fake_pve.state.tasks
    assert len(posts(fake_pve)) == 1
    assert fake_pve.calls("DELETE") == []


async def test_a_wait_that_times_out_returns_running_with_the_task_id(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.task_polls_until_done = 10**6
    h = on(harness, fake_pve)
    out = h.ok(await h.call(TOOL, {**ARGS, "wait": True, "timeout_s": 1}))
    assert out["timed_out"] is True
    assert out["task_status"]["status"] == "running"
    assert out["task"]["upid"] in fake_pve.state.tasks


async def test_the_raw_exit_text_is_shown_only_with_the_opt_in_and_masked(
    harness: HarnessFactory, fake_pve: FakePVE, secret_canary: SecretCanary, leak_check: LeakChecker
) -> None:
    """Redaction before clipping: the server's own secret inside Proxmox text never shows."""
    fake_pve.vzdump_exitstatus = f"job errors: {secret_canary.secret} " + "x" * 400
    off = on(harness, fake_pve)
    result = await off.call(TOOL, {**ARGS, "wait": True, "timeout_s": 1})
    assert "job errors" not in json.dumps(off.ok(result))
    h = harness(
        tier="lifecycle", backup_tools=True, allowed_storages=[STORE], include_untrusted_text=True
    )
    shown = h.ok(await h.call(TOOL, {**ARGS, "vmid": 101, "wait": True, "timeout_s": 1}))
    text = shown["task_status"]["untrusted_text"]["exitstatus"]
    assert text.startswith("job errors")
    leak_check.check(result, shown)


async def test_no_volume_name_and_no_storage_side_text_reaches_the_output_or_the_audit(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, leak_check: LeakChecker
) -> None:
    """Canary through the storage comment and path, the content rows and the error text."""
    canary = "QZX-CANARY-4471"
    add_storage(fake_pve, comment=canary, path=f"/mnt/{canary}", nodes=canary)
    fake_pve.state.storage_content[(NODE, STORE)] = [
        {
            "volid": f"{STORE}:backup/vzdump-qemu-100-2026_12_01-03_00_00.vma.zst",
            "content": "backup",
            "vmid": 100,
            "notes": canary,
        }
    ]
    h = harness(tier="lifecycle", backup_tools=True, allowed_storages=[STORE])
    out = h.ok(await h.call(TOOL, ARGS))
    assert canary not in json.dumps(out)
    assert "vzdump-qemu" not in json.dumps(out)
    assert ".vma" not in json.dumps(out)
    # a failure in Proxmox: its text does not reach the output without the opt-in, nor the audit
    fake_pve.inject(Status(500, canary), method="POST", path=VZ)
    failed = await h.call(TOOL, {**ARGS, "vmid": 101})
    assert failed.is_error
    assert canary not in json.dumps(failed.structured_content)
    assert canary not in (tmp_path / "audit.jsonl").read_text()
    leak_check.check(failed, out)


async def test_a_permission_refusal_from_proxmox_is_mapped_by_the_normal_path(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    fake_pve.inject(
        Status(403, "Permission check failed (/storage/bk, Datastore.AllocateSpace)"),
        method="POST",
        path=VZ,
    )
    result = await h.call(TOOL, ARGS)
    assert h.error_code(result) == "permission_denied"
    assert len(posts(fake_pve)) == 1  # never retried


async def test_a_task_of_another_guest_in_the_answer_is_refused(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path
) -> None:
    other = f"UPID:{NODE}:00005001:00ABCDEF:6757B041:vzdump:999:root@pam:"
    fake_pve.inject(Json(other), method="POST", path=VZ)
    h = on(harness, fake_pve)
    result = await h.call(TOOL, ARGS)
    assert h.error_code(result) == "upstream_invalid_data"
    assert other not in json.dumps(result.structured_content)
    assert other not in (tmp_path / "audit.jsonl").read_text()


# ---------------------------------------------------------------- the description (BK-16)


def test_the_description_says_what_the_ruling_requires() -> None:
    spec = REGISTRY.get(TOOL)
    assert spec is not None
    text = spec.description
    for needle in (
        "Nothing is pruned or deleted.",
        "If the storage already holds the maximum number of backups for this guest, the task "
        "fails.",
        "cannot be stopped through this server",
        "wait only limits how long this call waits",
        "not shut down",
        "freeze",
        "file systems",
        "suspend mode",
        "backup_max_per_guest",
        "one backup at a time",
        "on Proxmox 9",
        "clock sync",
        "snapshot mode",
        "zstd",
    ):
        assert needle in text, needle
    assert "may" in text.split("clock sync")[0].rsplit(".", 1)[-1]  # conditional wording
    assert "is not stopped or paused" not in text
    assert "not stopped or paused" not in text
    assert len(text) <= 1024
    assert text.isascii()


# ---------------------------------------------------------------- the stop tool (BK-15)

NO_STOP_TEXT = (
    "Backup and clone tasks cannot be stopped by this server. Stop the task in the Proxmox "
    "web interface, or wait for it to finish."
)


def own_upid(task_type: str, vmid: str = "100", token: str | None = None) -> str:
    user = token if token is not None else "mcp@pve!qa-canary"
    return f"UPID:{NODE}:00005001:00ABCDEF:6757B041:{task_type}:{vmid}:{user}:"


@pytest.mark.parametrize("task_type", ["vzdump", "qmclone", "vzclone"])
@pytest.mark.parametrize("vmid", ["100", "200"])
async def test_a_backup_or_clone_task_of_this_token_is_refused_with_the_fixed_text(
    harness: HarnessFactory, fake_pve: FakePVE, task_type: str, vmid: str
) -> None:
    """Mutants: the types added to the stoppable set; the fixed text not used."""
    h = harness(tier="lifecycle", backup_tools=True, allowed_storages=[STORE])
    fake_pve.reset_requests()
    result = await h.call("pve_stop_task", {"node": NODE, "upid": own_upid(task_type, vmid)})
    assert result.is_error
    assert result.structured_content is not None
    assert result.structured_content["error"]["message"] == NO_STOP_TEXT
    assert fake_pve.calls("DELETE") == []


@pytest.mark.parametrize(
    "task_type", ["vzdump2", "vzdumpx", "xvzdump", "VZDUMP", "qmclone2", "vzclon"]
)
async def test_the_refusal_text_is_an_exact_match_on_the_type(
    harness: HarnessFactory, fake_pve: FakePVE, task_type: str
) -> None:
    """Near misses are refused too, but not with the fixed text: the match is not by prefix."""
    h = harness(tier="lifecycle", backup_tools=True, allowed_storages=[STORE])
    result = await h.call("pve_stop_task", {"node": NODE, "upid": own_upid(task_type)})
    assert result.is_error
    assert result.structured_content is not None
    assert result.structured_content["error"]["message"] != NO_STOP_TEXT
    assert fake_pve.calls("DELETE") == []


async def test_the_start_and_stop_tools_still_stop_what_they_stopped_before(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = harness(tier="lifecycle", backup_tools=True, allowed_storages=[STORE])
    task = fake_pve.add_task(
        NODE, "qmstart", "100", user="mcp@pve!qa-canary", polls_until_done=10**6
    )
    h.ok(await h.call("pve_stop_task", {"node": NODE, "upid": task.upid}))
    assert len(fake_pve.calls("DELETE")) == 1


@pytest.mark.parametrize("task_type", ["vzdump", "qmclone", "vzclone"])
async def test_a_task_without_one_guest_is_refused_before_the_type_is_looked_at(
    harness: HarnessFactory, fake_pve: FakePVE, task_type: str
) -> None:
    """A list or all-guests backup job has no guest in its ID: refused, nothing sent."""
    h = harness(tier="lifecycle", backup_tools=True, allowed_storages=[STORE])
    result = await h.call("pve_stop_task", {"node": NODE, "upid": own_upid(task_type, "")})
    assert result.is_error
    assert fake_pve.calls("DELETE") == []


# ------------------------------------------- the renewed check, common set-up and `wait` (T-277 c)
# The common set-up is a guest ID list (`allowed_vmids`) and no pool list. Policy loads the
# guest snapshot before the handler there too, so only the handler's own renewal makes the check
# before the request a fresh one. Each test below uses the list and `wait=True`, so it fails for
# both mutants: "renew only without a guest ID list" and "renew only without `wait`".
WAIT_ARGS: dict[str, Any] = {**ARGS, "wait": True}


async def test_a_guest_locked_during_the_reads_is_not_backed_up_with_an_id_list_and_wait(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutants: renewal skipped when `allowed_vmids` is set; renewal skipped when `wait` is set."""
    h = on(harness, fake_pve, allowed_vmids=[100, 101])
    change_during_reads(fake_pve, lambda: fake_pve.guest(100).config.update(lock="backup"))
    assert h.error_code(await h.call(TOOL, WAIT_ARGS)) == "backup_busy"
    assert posts(fake_pve) == []


async def test_a_guest_moved_off_the_node_in_the_reads_is_not_backed_up_with_an_id_list_and_wait(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Same two mutants, the node half of the target check."""
    h = on(harness, fake_pve, allowed_vmids=[100, 101])
    change_during_reads(fake_pve, lambda: setattr(fake_pve.guest(100), "node", "pve2"))
    assert h.error_code(await h.call(TOOL, WAIT_ARGS)) == "target_not_allowed"
    assert posts(fake_pve) == []


async def test_a_guest_that_vanishes_during_the_reads_is_not_backed_up_with_an_id_list_and_wait(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Same two mutants, the guest gone."""
    h = on(harness, fake_pve, allowed_vmids=[100, 101])

    def vanish() -> None:
        del fake_pve.state.guests[100]

    change_during_reads(fake_pve, vanish)
    assert h.error_code(await h.call(TOOL, WAIT_ARGS)) == "target_not_allowed"
    assert posts(fake_pve) == []
