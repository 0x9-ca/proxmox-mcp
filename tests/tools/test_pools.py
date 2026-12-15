"""Pool-scoped allowlists (T-154, SR-41, SR-12, SR-13; T-152 section 1, P-1 to P-13).

Everything runs on the fake PVE. Which pool a guest is in is the ``pool`` of its
``/cluster/resources`` row; the fake sets it from ``Guest.pool``. What these tests
cannot show (does a real PVE 8/9 put ``pool`` on that row for a token with an ACL on
``/pool/<p>``) is IMP-001, left to the live check T-162.

The security tests carry a mutation proof in the T-154 commit message: the line that
makes each one fail when broken.
"""

from __future__ import annotations

import gc
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from mcp.client.client import Client
from mcp_types import CallToolResult, ElicitRequestParams, ElicitResult
from tests.fakes.pve import FakePVE, Status, Timeout, forbidden, oversized, unauthorized
from tests.tools.conftest import HarnessFactory, ToolHarness
from tests.tools.test_destroy_dev import APPROVE, DELETE_VM, audit, destructive

from proxmox_mcp.config import Settings
from proxmox_mcp.errors import InternalError, TargetNotAllowed, UpstreamDataError
from proxmox_mcp.policy import MutationRequest, ToolEnv, filter_by_allowlist
from proxmox_mcp.pools import CallGuests, GuestSnapshot
from proxmox_mcp.tools import REGISTRY
from proxmox_mcp.tools._support import build_page
from proxmox_mcp.tools.qemu_read import VmSummary, list_vms
from proxmox_mcp.tools.storage import list_storage_content
from proxmox_mcp.tools.tasks import list_tasks

RES = "/cluster/resources"
POOLS = {100: "prod", 101: "prod", 102: "dev", 200: "prod"}  # 201 is in no pool
"""The default guests of the fake: 100 101 on pve1, 102 on pve2, 200 on pve1, 201 on pve2."""


def pooled(fake: FakePVE, pools: dict[int, str | None] | None = None) -> FakePVE:
    for vmid, pool in (POOLS if pools is None else pools).items():
        fake.guest(vmid).pool = pool
    return fake


def guest_requests(fake: FakePVE) -> list[str]:
    """Paths of every request other than the ``/cluster/resources`` snapshot read."""
    return [r.path for r in fake.requests if r.path != RES]


def reads(fake: FakePVE) -> int:
    return len(fake.calls("GET", RES))


def err(result: CallToolResult) -> dict[str, Any]:
    assert result.is_error, result.structured_content
    assert result.structured_content is not None
    return dict(result.structured_content["error"])


def refused(h: ToolHarness, result: CallToolResult, code: str = "target_not_allowed") -> None:
    assert h.error_code(result) == code
    text = json.dumps(result.structured_content).lower()
    for word in ("prod", "dev", "pool", "mcp", "build01"):  # the fixed message names none
        assert word not in text, word


VM100 = {"node": "pve1", "vmid": 100}
VM_DEV = {"node": "pve2", "vmid": 102}  # in pool "dev"
CT_NOPOOL = {"node": "pve2", "vmid": 201}  # in no pool

GUEST_READS: list[tuple[str, dict[str, Any], dict[str, Any]]] = [
    # tool, allowed arguments (pool "prod"), refused arguments (not in "prod")
    ("pve_get_vm_status", VM100, VM_DEV),
    ("pve_get_vm_config", VM100, VM_DEV),
    ("pve_get_container_status", {"node": "pve1", "vmid": 200}, CT_NOPOOL),
    ("pve_get_container_config", {"node": "pve1", "vmid": 200}, CT_NOPOOL),
    (
        "pve_list_snapshots",
        {**VM100, "guest_type": "qemu"},
        {**VM_DEV, "guest_type": "qemu"},
    ),
    ("pve_get_vm_metrics", VM100, VM_DEV),
    ("pve_get_vm_pending", VM100, VM_DEV),
    ("pve_get_container_metrics", {"node": "pve1", "vmid": 200}, CT_NOPOOL),
    ("pve_get_container_pending", {"node": "pve1", "vmid": 200}, CT_NOPOOL),
]
LIFECYCLE: list[tuple[str, dict[str, Any], dict[str, Any]]] = [
    ("pve_start_vm", {"node": "pve1", "vmid": 101}, VM_DEV),
    ("pve_stop_vm", VM100, VM_DEV),
    ("pve_shutdown_vm", VM100, VM_DEV),
    ("pve_reboot_vm", VM100, VM_DEV),
    ("pve_start_container", {"node": "pve1", "vmid": 200}, CT_NOPOOL),
    ("pve_stop_container", {"node": "pve1", "vmid": 200}, CT_NOPOOL),
    ("pve_shutdown_container", {"node": "pve1", "vmid": 200}, CT_NOPOOL),
    ("pve_reboot_container", {"node": "pve1", "vmid": 200}, CT_NOPOOL),
    (
        "pve_create_snapshot",
        {**VM100, "guest_type": "qemu", "snapname": "pool_t"},
        {**VM_DEV, "guest_type": "qemu", "snapname": "pool_t"},
    ),
    ("pve_suspend_vm", VM100, VM_DEV),
    ("pve_resume_vm", VM100, VM_DEV),
]


# Pool.Audit on the fake (T-206, T-162 (a))


@pytest.mark.parametrize("mcp_pool_audit", [False, True])
async def test_proxmox_shows_a_pool_only_to_a_token_with_pool_audit_on_it(
    harness: HarnessFactory, fake_pve: FakePVE, mcp_pool_audit: bool
) -> None:
    """The T162-1 symptom: guest role on the pool but no MCPPoolAudit refuses every guest."""
    h = harness(allowed_pools=["prod"])
    pooled(fake_pve)
    guest_role = {"VM.Audit": 1, **({"Pool.Audit": 1} if mcp_pool_audit else {})}
    fake_pve.state.permissions = {"/pool/prod": guest_role}  # no /pool entry
    listed = h.ok(await h.call("pve_list_vms"))
    status = await h.call("pve_get_vm_status", VM100)
    if mcp_pool_audit:
        assert sorted(v["vmid"] for v in listed["vms"]) == [100, 101]
        h.ok(status)
    else:
        assert (listed["vms"], listed["total"]) == ([], 0)
        refused(h, status)


# targets (P-1, P-4, P-5, P-7)  # noqa: ERA001


@pytest.mark.parametrize(("tool", "ok_args", "_other"), GUEST_READS, ids=lambda v: str(v)[:24])
async def test_guest_in_an_allowed_pool_is_served_after_one_snapshot_read(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, ok_args: dict[str, Any], _other: Any
) -> None:
    h = harness(allowed_pools=["prod"])
    pooled(fake_pve)
    h.ok(await h.call(tool, ok_args))
    assert reads(fake_pve) == 1  # P-6: one read per read call, not one per check
    assert fake_pve.requests[0].params == {"type": "vm"}  # F-13: the type is always sent
    assert len(guest_requests(fake_pve)) == 1


@pytest.mark.parametrize(("tool", "_ok", "bad_args"), GUEST_READS, ids=lambda v: str(v)[:24])
async def test_guest_in_another_pool_or_none_is_refused_before_any_request_to_it(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, _ok: Any, bad_args: dict[str, Any]
) -> None:
    h = harness(allowed_pools=["prod"])
    pooled(fake_pve)
    refused(h, await h.call(tool, bad_args))
    assert guest_requests(fake_pve) == []
    assert reads(fake_pve) == 1


@pytest.mark.parametrize(("tool", "ok_args", "bad_args"), LIFECYCLE, ids=lambda v: str(v)[:24])
async def test_mutation_outside_the_pools_is_denied_and_audited_once(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tmp_path: Path,
    tool: str,
    ok_args: dict[str, Any],
    bad_args: dict[str, Any],
) -> None:
    h = harness(tier="lifecycle", allowed_pools=["prod"])
    pooled(fake_pve)
    fake_pve.guest(200).status = "stopped" if tool == "pve_start_container" else "running"
    if tool == "pve_resume_vm":
        fake_pve.guest(100).status = "paused"
    refused(h, await h.call(tool, bad_args))
    assert guest_requests(fake_pve) == []
    records = audit(tmp_path)
    assert [(r["event"], r["outcome"]) for r in records] == [("outcome", "denied")]  # no attempt
    assert h.policy.rate_limiter.used == 0  # no quota used (P-7)
    # P-12: and in the pool the same tool is served.
    h.ok(await h.call(tool, ok_args))


@pytest.mark.parametrize(("tool", "ok_args", "_bad"), LIFECYCLE, ids=lambda v: str(v)[:24])
async def test_a_mutation_reads_the_pool_twice_before_the_one_request(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, ok_args: dict[str, Any], _bad: Any
) -> None:
    """P-6 cost (2 reads per mutation) and P-10 order: read, read, then the request."""
    h = harness(tier="lifecycle", allowed_pools=["prod"])
    pooled(fake_pve)
    fake_pve.guest(200).status = "stopped" if tool == "pve_start_container" else "running"
    if tool == "pve_resume_vm":
        fake_pve.guest(100).status = "paused"
    h.ok(await h.call(tool, ok_args))
    paths = [r.path for r in fake_pve.requests]
    assert paths[:2] == [RES, RES]
    assert RES not in paths[2:]
    assert fake_pve.requests[2].method in ("GET", "POST")  # the tool's own requests follow


@pytest.mark.parametrize(
    "pool",
    [
        "Prod",  # case
        "PROD",
        "pro",  # prefix of the allowed name
        "prod2",  # allowed name is a prefix of it
        "xprod",
        "prod/web",  # nested pool: not "prod" (F-12)
        "prod/",
        "prod ",
        " prod",
        "prod\n",
        "\uff50\uff52\uff4f\uff44",  # fullwidth: NFKC would make it "prod" (SR-06)
        "pr\u043ed",  # Cyrillic o
        "",
        "p" * 65,
        "../prod",
        123,
        ["prod"],
        {"prod": 1},
        True,
        None,
    ],
)
async def test_pool_name_is_matched_exactly(
    harness: HarnessFactory, fake_pve: FakePVE, pool: Any
) -> None:
    h = harness(allowed_pools=["prod"])
    fake_pve.guest(100).pool = pool  # the fake keeps whatever it is given
    if pool is None:
        fake_pve.guest(100).pool = None
    result = await h.call("pve_get_vm_status", VM100)
    # Proxmox's own odd value is "not in an allowed pool", never a security event (P-4):
    assert h.error_code(result) == "target_not_allowed"
    assert guest_requests(fake_pve) == []


def test_exact_name_is_the_only_match() -> None:
    """The match is on the config side too: the stored set holds the exact validated names."""
    s = Settings.model_validate(
        {"base_url": "https://pve.test:8006", "token_id": "mcp@pve!read", "allowed_pools": ["prod"]}
    )
    assert s.pool_allowed("prod")
    assert not any(s.pool_allowed(v) for v in ("Prod", "pro", "prod2", "prod/a", None, 1, b"prod"))


async def test_any_of_the_listed_pools_admits_and_every_other_list_still_applies(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """P-1: any-of within allowed_pools, intersection with nodes and VMIDs."""
    pooled(fake_pve)
    fake_pve.guest(201).pool = "dev"
    h = harness(allowed_pools=["prod", "dev"])
    h.ok(await h.call("pve_get_vm_status", VM100))  # prod
    h.ok(await h.call("pve_get_vm_status", VM_DEV))  # dev
    h = harness(allowed_pools=["prod", "dev"], allowed_nodes=["pve1"])
    h.ok(await h.call("pve_get_vm_status", VM100))
    assert h.error_code(await h.call("pve_get_vm_status", VM_DEV)) == "target_not_allowed"  # node
    h = harness(allowed_pools=["prod", "dev"], allowed_vmids=["100-101"])
    h.ok(await h.call("pve_get_vm_status", VM100))
    assert h.error_code(await h.call("pve_get_vm_status", VM_DEV)) == "target_not_allowed"  # vmid
    # and a pool that fits alone does not widen the other lists (never a union):
    fake_pve.guest(102).pool = "prod"
    h = harness(allowed_pools=["prod"], allowed_vmids=[100])
    assert h.error_code(await h.call("pve_get_vm_status", VM_DEV)) == "target_not_allowed"
    h = harness(allowed_pools=["prod"], allowed_nodes=["pve1"])
    assert h.error_code(await h.call("pve_get_vm_status", VM_DEV)) == "target_not_allowed"


async def test_a_vmid_outside_its_list_makes_no_snapshot_read(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    pooled(fake_pve)
    h = harness(allowed_pools=["prod"], allowed_vmids=[100])
    assert h.error_code(await h.call("pve_get_vm_status", VM_DEV)) == "target_not_allowed"
    fake_pve.assert_no_requests()


async def test_the_node_argument_must_be_the_guests_node(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """P-7 (SHOULD): the row's node differs from the call's node -> target_not_allowed."""
    pooled(fake_pve)
    h = harness(allowed_pools=["prod"])
    assert h.error_code(await h.call("pve_get_vm_status", {"node": "pve2", "vmid": 100})) == (
        "target_not_allowed"
    )
    assert guest_requests(fake_pve) == []


async def test_a_guest_the_token_cannot_see_is_refused_like_an_out_of_scope_one(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """No row -> target_not_allowed (not not_found): the reply does not tell what exists."""
    pooled(fake_pve)
    h = harness(allowed_pools=["prod"])
    out_of_scope = await h.call("pve_get_vm_status", VM_DEV)
    missing = await h.call("pve_get_vm_status", {"node": "pve1", "vmid": 4242})
    assert h.error_code(missing) == h.error_code(out_of_scope) == "target_not_allowed"
    a, b = err(missing), err(out_of_scope)
    assert {k: v for k, v in a.items() if k != "correlation_id"} == {
        k: v for k, v in b.items() if k != "correlation_id"
    }


async def test_a_vmid_only_target_is_located_with_the_same_read(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """A task of a guest with allowed_nodes set: node and pool come from one read (P-5)."""
    pooled(fake_pve)
    task = fake_pve.add_task("pve1", "qmstart", "100")
    h = harness(allowed_pools=["prod"], allowed_nodes=["pve1"])
    h.ok(await h.call("pve_get_task_status", {"node": "pve1", "upid": task.upid}))
    assert reads(fake_pve) == 1


# ---------------------------------------------------------------- fail closed (P-7)


FAILURES: list[tuple[str, Callable[[FakePVE], object], str]] = [
    ("500", lambda f: f.inject(Status(500, "boom"), path=RES), "upstream_error"),
    ("403", lambda f: f.inject(forbidden(), path=RES), "permission_denied"),
    ("401", lambda f: f.inject(unauthorized(), path=RES), "auth_failed"),
    ("timeout", lambda f: f.inject(Timeout("read"), path=RES), "upstream_timeout"),
    ("too-large", lambda f: f.inject(oversized(10 * 1024 * 1024), path=RES), "response_too_large"),
    ("not-a-list", lambda f: f.set_json("GET", RES, {"vmid": 100}), "upstream_invalid_data"),
    ("null", lambda f: f.set_json("GET", RES, None), "upstream_invalid_data"),
    ("string", lambda f: f.set_json("GET", RES, "ok"), "upstream_invalid_data"),
]


@pytest.mark.parametrize(("name", "plant", "code"), FAILURES, ids=[f[0] for f in FAILURES])
@pytest.mark.parametrize("tool", ["pve_get_vm_status", "pve_reboot_vm", "pve_list_vms"])
async def test_a_failed_snapshot_read_never_becomes_an_allow(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    name: str,
    plant: Callable[[FakePVE], object],
    code: str,
) -> None:
    pooled(fake_pve)
    plant(fake_pve)
    h = harness(tier="lifecycle", allowed_pools=["prod"])
    result = await h.call(tool, {} if tool == "pve_list_vms" else VM100)
    assert result.is_error, f"{name}: failed read was treated as an allow"
    assert h.error_code(result) in {code, "upstream_error"}, name
    assert guest_requests(fake_pve) == []  # no request to the guest, no fallback to node+VMID
    assert len(fake_pve.requests) <= 2  # the read (and at most one retry of it), nothing else


async def test_two_rows_for_one_vmid_are_invalid_data(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    pooled(fake_pve)
    row = {"vmid": 100, "node": "pve1", "type": "qemu", "pool": "prod"}
    fake_pve.set_json("GET", RES, [row, {**row, "node": "pve2"}])
    h = harness(allowed_pools=["prod"])
    assert h.error_code(await h.call("pve_get_vm_status", VM100)) == "upstream_invalid_data"
    assert guest_requests(fake_pve) == []


@pytest.mark.parametrize(
    "row",
    [
        {"vmid": 100, "node": "pve1", "type": "qemu"},  # no pool
        {"vmid": 100, "node": "pve1", "type": "qemu", "pool": None},
        {"vmid": 100, "node": "pve1", "type": "qemu", "pool": ""},
        {"vmid": 100, "node": "pve1", "type": "qemu", "pool": 7},
        {"vmid": "100", "node": "pve1", "type": "qemu", "pool": "prod"},  # not an integer VMID
        {"vmid": True, "node": "pve1", "type": "qemu", "pool": "prod"},
        {"vmid": 100.0, "node": "pve1", "type": "qemu", "pool": "prod"},
    ],
)
async def test_unusable_rows_never_admit(
    harness: HarnessFactory, fake_pve: FakePVE, row: dict[str, Any]
) -> None:
    fake_pve.set_json("GET", RES, [row, "junk", 5, None])
    h = harness(allowed_pools=["prod"])
    assert h.error_code(await h.call("pve_get_vm_status", VM100)) == "target_not_allowed"
    assert guest_requests(fake_pve) == []


async def test_a_hostile_node_in_the_row_is_invalid_data(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.set_json(
        "GET", RES, [{"vmid": 100, "node": "pve1/../x", "type": "qemu", "pool": "prod"}]
    )
    h = harness(allowed_pools=["prod"])
    assert h.error_code(await h.call("pve_get_vm_status", VM100)) == "upstream_invalid_data"
    assert guest_requests(fake_pve) == []


# ---------------------------------------------------------------- never cached (P-6, P-8)


async def test_a_guest_moved_between_two_calls_is_decided_by_the_second_read(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    pooled(fake_pve)
    h = harness(allowed_pools=["prod"])
    h.ok(await h.call("pve_get_vm_status", VM100))
    fake_pve.guest(100).pool = "dev"  # moved out
    assert h.error_code(await h.call("pve_get_vm_status", VM100)) == "target_not_allowed"
    fake_pve.guest(100).pool = "prod"  # and back in
    h.ok(await h.call("pve_get_vm_status", VM100))
    assert reads(fake_pve) == 3  # one read per call, none reused
    fake_pve.guest(102).pool = "prod"  # moved in
    h.ok(await h.call("pve_get_vm_status", VM_DEV))


async def test_nothing_that_outlives_a_call_remembers_a_guest_or_pool(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    pooled(fake_pve)
    h = harness(tier="lifecycle", allowed_pools=["prod"])
    h.ok(await h.call("pve_get_vm_status", VM100))
    h.ok(await h.call("pve_list_vms"))
    h.ok(await h.call("pve_reboot_vm", VM100))
    gc.collect()
    keepers = [h.policy, h.policy.client, h.settings, h.policy.audit, h.policy.rate_limiter]
    for owner in keepers:
        for name in vars(owner):
            value = vars(owner)[name]
            assert not isinstance(value, GuestSnapshot | CallGuests), (type(owner), name)


def test_the_snapshot_is_not_cached_in_the_source() -> None:
    """P-6 as a source gate: no TTL, no lru_cache, no module-level state in the pool code."""
    root = Path(__file__).parents[2] / "src" / "proxmox_mcp"
    for name in ("pools.py", "policy.py", "server.py"):
        text = (root / name).read_text(encoding="utf-8")
        for banned in ("lru_cache", "functools.cache", "@cache", "_POOL_CACHE", "ttl"):
            assert banned not in text, (name, banned)


# ---- the re-check before the request (P-10)


@pytest.mark.parametrize("mode", ["legacy", "auto"])
async def test_a_guest_that_leaves_the_pool_while_the_human_decides_is_not_deleted(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, mode: str
) -> None:
    """The one protection for "delete vm 101" accepted while 101 sat in the allowed pool."""
    pooled(fake_pve)
    h = destructive(harness, allowed_pools=["prod"])
    moves: list[str] = []

    async def approve_after_move(context: Any, params: ElicitRequestParams) -> ElicitResult:
        fake_pve.guest(101).pool = "dev"  # an admin moves it while the question is open
        moves.append(params.message)
        return APPROVE

    async with Client(h.server, mode=mode, elicitation_callback=approve_after_move) as client:
        result = await client.call_tool(DELETE_VM.tool, DELETE_VM.args)
    assert moves, "the human was asked"
    assert h.error_code(result) == "target_not_allowed"
    assert fake_pve.calls("DELETE") == []
    assert guest_requests(fake_pve) == []  # not even the pre-check reads of the guest
    assert 101 in fake_pve.state.guests
    assert [(r["event"], r["outcome"]) for r in audit(tmp_path)][-1] == ("outcome", "denied")
    assert "attempt" not in [r["event"] for r in audit(tmp_path)]
    assert h.policy.rate_limiter.used == 1  # it passed the limiter before the question


async def test_the_answered_call_of_the_2026_era_is_checked_again_from_the_start(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    pooled(fake_pve)
    h = destructive(harness, allowed_pools=["prod"])
    states: list[str] = []

    async def answer(context: Any, params: ElicitRequestParams) -> ElicitResult:
        states.append("asked")
        fake_pve.guest(101).pool = None
        return APPROVE

    async with Client(h.server, mode="auto", elicitation_callback=answer) as client:
        result = await client.call_tool(DELETE_VM.tool, DELETE_VM.args)
    assert h.error_code(result) == "target_not_allowed"
    assert states == ["asked"]
    assert fake_pve.calls("DELETE") == []


async def test_a_failed_recheck_read_stops_the_mutation(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path
) -> None:
    pooled(fake_pve)
    h = harness(tier="lifecycle", allowed_pools=["prod"])

    async def break_pve(request: MutationRequest) -> None:
        fake_pve.inject(Status(500, "boom"), path=RES)

    h.policy.pre_mutation.append(break_pve)
    assert h.call is not None
    result = await h.call("pve_reboot_vm", VM100)
    assert result.is_error
    assert guest_requests(fake_pve) == []
    assert "attempt" not in [r["event"] for r in audit(tmp_path)]


async def test_recheck_released_the_guard_slot(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    """A denied re-check leaves no held mutation guard behind (a retry is not 'conflict')."""
    pooled(fake_pve)
    h = harness(tier="lifecycle", allowed_pools=["prod"])
    flip: list[str] = ["dev"]

    async def mover(request: MutationRequest) -> None:
        if flip:
            fake_pve.guest(100).pool = flip.pop()

    h.policy.pre_mutation.append(mover)
    assert h.error_code(await h.call("pve_reboot_vm", VM100)) == "target_not_allowed"
    fake_pve.guest(100).pool = "prod"
    h.ok(await h.call("pve_reboot_vm", VM100))


# ---- tasks: by ID and node-level (P-12, P-13)


async def test_tasks_of_guests_outside_the_pools_are_refused_by_id(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    pooled(fake_pve)
    mine = fake_pve.add_task("pve1", "qmstart", "100")
    other = fake_pve.add_task("pve2", "qmstart", "102")
    h = harness(allowed_pools=["prod"])
    for tool, extra in (
        ("pve_get_task_status", {}),
        ("pve_get_task_log", {"start": 0, "limit": 10}),
    ):
        h.ok(await h.call(tool, {"node": "pve1", "upid": mine.upid, **extra}))
        fake_pve.reset_requests()
        refused(h, await h.call(tool, {"node": "pve2", "upid": other.upid, **extra}))
        assert guest_requests(fake_pve) == []
    fake_pve.reset_requests()
    refused(h, await h.call("pve_wait_for_task", {"node": "pve2", "upid": other.upid}))
    assert guest_requests(fake_pve) == []


async def test_a_node_level_task_is_refused_while_pools_are_set(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """P-13: a task with no guest has no pool."""
    pooled(fake_pve)
    node_task = fake_pve.add_task("pve1", "aptupdate", "")
    multi = fake_pve.add_task("pve1", "vzdump", "100,101")
    assert harness().ok(
        await harness().call("pve_get_task_status", {"node": "pve1", "upid": node_task.upid})
    )
    h = harness(allowed_pools=["prod"])
    for task in (node_task, multi):
        fake_pve.reset_requests()
        refused(h, await h.call("pve_get_task_status", {"node": "pve1", "upid": task.upid}))
        assert fake_pve.requests == []  # refused before the snapshot read too


# ---------------------------------------------------------------- list tools (P-9)


async def test_cluster_wide_guest_lists_show_only_the_pool_and_total_counts_the_kept(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    pooled(fake_pve)
    h = harness(allowed_pools=["prod"])
    vms = h.ok(await h.call("pve_list_vms"))
    assert sorted(v["vmid"] for v in vms["vms"]) == [100, 101]
    assert vms["total"] == 2
    cts = h.ok(await h.call("pve_list_containers"))
    assert [c["vmid"] for c in cts["containers"]] == [200]
    assert cts["total"] == 1
    assert "dev" not in json.dumps(vms)
    assert "build01" not in json.dumps(vms)


async def test_per_node_guest_lists_are_cut_by_the_snapshot(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Per-node rows have no pool: the VMID is looked up in the call's snapshot."""
    pooled(fake_pve)
    h = harness(allowed_pools=["prod"])
    out = h.ok(await h.call("pve_list_vms", {"node": "pve1"}))
    assert sorted(v["vmid"] for v in out["vms"]) == [100, 101]
    assert out["total"] == 2
    out = h.ok(await h.call("pve_list_vms", {"node": "pve2"}))
    assert out["vms"] == []
    assert out["total"] == 0
    out = h.ok(await h.call("pve_list_containers", {"node": "pve2"}))
    assert out["containers"] == []  # 201 has no pool
    assert reads(fake_pve) == 3  # one per call


async def test_a_per_node_row_the_snapshot_places_on_another_node_is_dropped(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    pooled(fake_pve)
    # the snapshot says 100 is on pve2; /nodes/pve1/qemu still lists it
    rows = [{"vmid": 100, "node": "pve2", "type": "qemu", "pool": "prod"}]
    fake_pve.set_json("GET", RES, rows)
    h = harness(allowed_pools=["prod"])
    assert h.ok(await h.call("pve_list_vms", {"node": "pve1"}))["vms"] == []


async def test_a_pool_scoped_list_fails_closed_without_the_snapshot(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """P-9: a handler that is not given the pool source raises, it does not list."""
    h = harness(allowed_pools=["prod"])
    env = ToolEnv(client=h.policy.client, settings=h.settings, tool="t", correlation_id="c")
    for handler in (list_vms, list_tasks, list_storage_content):
        kwargs: dict[str, Any] = {"node": "pve1"}
        if handler is list_storage_content:
            kwargs["storage"] = "local-lvm"
        with pytest.raises(InternalError):
            await handler(env, **kwargs)


def test_filter_by_allowlist_raises_instead_of_skipping_the_pool_check(
    harness: HarnessFactory,
) -> None:
    h = harness(allowed_pools=["prod"])
    rows = [{"vmid": 100}, {"vmid": 102}]
    with pytest.raises(InternalError):
        filter_by_allowlist(rows, h.settings, vmid_of=lambda r: r["vmid"])
    with pytest.raises(InternalError):
        build_page(rows, VmSummary, h.settings, vmid_key="vmid")
    # no vmid_of: nothing guest-bound, nothing to check (nodes, storage lists)
    assert filter_by_allowlist(rows, h.settings) == rows
    # without pools the new argument changes nothing
    h2 = harness()
    assert filter_by_allowlist(rows, h2.settings, vmid_of=lambda r: r["vmid"]) == rows


SNAP = GuestSnapshot.from_upstream(
    [
        {"vmid": 100, "node": "pve1", "pool": "prod"},
        {"vmid": 101, "node": "pve1", "pool": "dev"},
        {"vmid": 102, "node": "pve1"},
        {"vmid": 103, "node": "pve1", "pool": "prod"},
        {"vmid": 103, "node": "pve2", "pool": "prod"},  # twice: ambiguous
        {"vmid": 104, "node": "pve2", "pool": "prod/web"},
    ]
)


def test_helper_decisions_on_a_snapshot(harness: HarnessFactory) -> None:
    h = harness(allowed_pools=["prod"])
    rows = [{"vmid": v, "node": "pve1"} for v in (100, 101, 102, 103, 104, 105, "100", None, True)]
    kept = filter_by_allowlist(
        rows, h.settings, node_of=lambda r: r["node"], vmid_of=lambda r: r["vmid"], guests=SNAP
    )
    assert [r["vmid"] for r in kept] == [100]
    # a row of 100 listed on pve2 while the snapshot says pve1 is dropped when the node is pinned
    moved = [{"vmid": 100, "node": "pve2"}]
    assert (
        filter_by_allowlist(
            moved, h.settings, node_of=lambda r: r["node"], vmid_of=lambda r: r["vmid"], guests=SNAP
        )
        == []
    )
    assert (
        filter_by_allowlist(
            moved,
            h.settings,
            node_of=lambda r: r["node"],
            vmid_of=lambda r: r["vmid"],
            guests=SNAP,
            pin_node=False,
        )
        == moved
    )


async def test_task_list_keeps_only_tasks_of_pool_guests(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    pooled(fake_pve)
    fake_pve.add_task("pve1", "qmstop", "101")
    fake_pve.add_task("pve1", "qmstart", "102")  # guest 102 is in "dev"
    fake_pve.add_task("pve1", "vzdump", "100,101")  # multi-guest
    h = harness(allowed_pools=["prod"])
    out = h.ok(await h.call("pve_list_tasks", {"node": "pve1"}))
    ids = sorted(t["id"] for t in out["tasks"])
    assert ids == ["100", "101", "200"]  # node-level (aptupdate) and multi-guest are dropped
    assert out["total"] == 3
    assert reads(fake_pve) == 1
    # the explicit VMID is a target: out of pool is refused before the list is read
    fake_pve.reset_requests()
    refused(h, await h.call("pve_list_tasks", {"node": "pve1", "vmid": 102}))
    assert guest_requests(fake_pve) == []
    fake_pve.reset_requests()
    h.ok(await h.call("pve_list_tasks", {"node": "pve1", "vmid": 100}))
    assert reads(fake_pve) == 1  # target check and row filter share one read


async def test_running_tasks_are_cut_by_pool_too(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    pooled(fake_pve)
    kept = fake_pve.add_task("pve1", "qmreboot", "101", polls_until_done=10**6).upid
    fake_pve.add_task("pve1", "qmreboot", "102", polls_until_done=10**6)  # guest in "dev"
    h = harness(allowed_pools=["prod"])
    out = h.ok(await h.call("pve_list_tasks", {"node": "pve1"}))
    assert [t["upid"] for t in out["tasks"] if t["status"] == "running"] == [kept]
    assert "102" not in [t["id"] for t in out["tasks"]]
    assert out["total"] == len(out["tasks"])


async def test_a_task_of_a_guest_that_moved_node_is_still_listed(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """A task ran on the node it is listed under; the guest may live elsewhere now."""
    pooled(fake_pve)
    fake_pve.guest(100).node = "pve2"
    h = harness(allowed_pools=["prod"])
    out = h.ok(await h.call("pve_list_tasks", {"node": "pve1"}))
    assert "100" in [t["id"] for t in out["tasks"]]


_CONTENT = {"node": "pve1", "storage": "local-lvm"}


async def test_list_rows_of_a_guest_that_left_the_allowed_nodes_are_dropped(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """T-160: lists agree with the get routes, which refuse a guest outside `allowed_nodes`."""
    pooled(fake_pve)
    moved = fake_pve.add_task("pve1", "qmstart", "100").upid
    kept = fake_pve.add_task("pve1", "qmstart", "101").upid
    fake_pve.guest(100).node = "pve2"
    h = harness(allowed_pools=["prod"], allowed_nodes=["pve1"], max_list_items=1)
    out = h.ok(await h.call("pve_list_tasks", {"node": "pve1"}))
    assert [t["upid"] for t in out["tasks"]] == [kept]  # the hidden row takes no room
    h.ok(await h.call("pve_get_task_status", {"node": "pve1", "upid": kept}))
    refused(h, await h.call("pve_get_task_status", {"node": "pve1", "upid": moved}))
    refused(h, await h.call("pve_list_tasks", {"node": "pve1", "vmid": 100}))

    h = harness(allowed_pools=["prod"], allowed_nodes=["pve1"])
    out = h.ok(await h.call("pve_list_storage_content", _CONTENT))
    assert sorted(v["vmid"] for v in out["volumes"]) == [101, 200]  # 100 is on pve2 now
    assert out["total"] == 2


async def test_a_moved_guest_stays_listed_when_its_node_is_still_allowed(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """The control: the row's node and the guest's node need not be the same one."""
    pooled(fake_pve)
    moved = fake_pve.add_task("pve1", "qmstart", "100").upid
    fake_pve.guest(100).node = "pve2"
    for lists in ({}, {"allowed_nodes": ["pve1", "pve2"]}):
        h = harness(allowed_pools=["prod"], **lists)
        out = h.ok(await h.call("pve_list_tasks", {"node": "pve1"}))
        assert moved in [t["upid"] for t in out["tasks"]]
        h.ok(await h.call("pve_get_task_status", {"node": "pve1", "upid": moved}))
        out = h.ok(await h.call("pve_list_storage_content", _CONTENT))
        assert 100 in [v["vmid"] for v in out["volumes"]]


async def test_without_pools_the_lists_and_the_get_agree_on_a_moved_guest(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """No pool list, no snapshot: the get routes judge the task's node, so the list does too."""
    moved = fake_pve.add_task("pve1", "qmstart", "100").upid
    fake_pve.guest(100).node = "pve2"
    h = harness(allowed_nodes=["pve1"])
    out = h.ok(await h.call("pve_list_tasks", {"node": "pve1"}))
    assert moved in [t["upid"] for t in out["tasks"]]
    h.ok(await h.call("pve_get_task_status", {"node": "pve1", "upid": moved}))
    assert reads(fake_pve) == 0


async def test_storage_content_is_cut_by_pool(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    pooled(fake_pve)
    fake_pve.state.storage_content[("pve1", "local-lvm")].append(
        {"volid": "local-lvm:orphan", "content": "images", "size": 1}  # guest content, no vmid
    )
    h = harness(allowed_pools=["prod"])
    out = h.ok(await h.call("pve_list_storage_content", {"node": "pve1", "storage": "local-lvm"}))
    assert sorted(v["vmid"] for v in out["volumes"]) == [100, 101, 200]
    assert out["total"] == 3
    fake_pve.guest(101).pool = "dev"
    out = h.ok(await h.call("pve_list_storage_content", {"node": "pve1", "storage": "local-lvm"}))
    assert sorted(v["vmid"] for v in out["volumes"]) == [100, 200]
    # not guest-owned content (ISO, templates) is not pool-scoped
    out = h.ok(await h.call("pve_list_storage_content", {"node": "pve1", "storage": "local"}))
    assert len(out["volumes"]) == 2
    # an explicit VMID in another pool is refused
    fake_pve.reset_requests()
    refused(
        h,
        await h.call(
            "pve_list_storage_content", {"node": "pve1", "storage": "local-lvm", "vmid": 101}
        ),
    )
    assert guest_requests(fake_pve) == []


# ---------------------------------------------------------------- not guest-bound (P-3, P-12)


async def test_node_and_storage_reads_are_not_pool_scoped_and_make_no_snapshot_read(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    pooled(fake_pve)
    h = harness(allowed_pools=["prod"])
    for tool, args in (
        ("pve_list_nodes", {}),
        ("pve_get_node_status", {"node": "pve1"}),
        ("pve_get_cluster_status", {}),
        ("pve_list_storage", {"node": "pve1"}),
        ("pve_server_status", {}),
    ):
        h.ok(await h.call(tool, args))
    assert reads(fake_pve) == 0


async def test_without_pools_nothing_new_is_read(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Unset = no pool restriction and no extra request (the v1.0 behaviour is unchanged)."""
    h = harness(tier="lifecycle")
    h.ok(await h.call("pve_get_vm_status", VM100))
    h.ok(await h.call("pve_reboot_vm", VM100))
    h.ok(await h.call("pve_list_tasks", {"node": "pve1"}))
    assert reads(fake_pve) == 0


async def test_server_status_reports_the_count_not_the_names(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = harness(allowed_pools=["alpha", "beta", "alpha"])
    out = h.ok(await h.call("pve_server_status"))["allowlists"]
    assert (out["pools_restricted"], out["pool_count"]) == (True, 2)
    assert "alpha" not in json.dumps(out)
    assert "beta" not in json.dumps(out)
    out = h.ok(await harness().call("pve_server_status"))["allowlists"]
    assert (out["pools_restricted"], out["pool_count"]) == (False, 0)
    assert fake_pve.requests == []


# ---------------------------------------------------------------- the treatment table (P-12)

_TABLE = json.loads(
    (Path(__file__).parents[1] / "fixtures" / "pool_treatment.json").read_text(encoding="ascii")
)


def test_every_tool_has_a_hand_written_pool_treatment() -> None:
    groups = {k: set(v) for k, v in _TABLE.items() if k != "_comment"}
    union: set[str] = set().union(*groups.values())
    assert sum(len(v) for v in groups.values()) == len(union), "a tool is in two groups"
    assert union == {s.name for s in REGISTRY.specs}, "a new tool needs a row (P-12)"


def test_the_declaration_of_each_tool_matches_its_group() -> None:
    from proxmox_mcp.config import Tier

    for name in _TABLE["guest_target"]:
        spec = REGISTRY.get(name)
        assert spec is not None
        required = [
            p for p, k in spec.targets.items() if k == "vmid" and p not in spec.optional_targets
        ]
        assert required or spec.derived_vmids, f"{name}: a guest tool with no required guest"
    for name in _TABLE["guest_target_recheck"]:
        spec = REGISTRY.get(name)
        assert spec is not None
        assert spec.tier is not Tier.READ, name
        assert any(k == "vmid" for k in spec.targets.values()) or spec.derived_vmids, name
    for name in _TABLE["list_filtered"]:
        spec = REGISTRY.get(name)
        assert spec is not None
        assert spec.tier is Tier.READ, name
        assert not [
            p for p, k in spec.targets.items() if k == "vmid" and p not in spec.optional_targets
        ], name
    for name in _TABLE["not_guest_bound"]:
        spec = REGISTRY.get(name)
        assert spec is not None
        assert "vmid" not in spec.targets.values(), name
        assert not spec.derived_vmids, name
    for name in _TABLE["task_by_id"]:
        spec = REGISTRY.get(name)
        assert spec is not None
        assert spec.derived_vmids, name


def test_a_vmid_only_target_must_also_pass_the_node_allowlist() -> None:
    """`require` is the one place a VMID without a node argument is located (P-5)."""
    snap = GuestSnapshot.from_upstream(
        [
            {"vmid": 100, "node": "pve1", "pool": "prod"},
            {"vmid": 101, "node": "pve2", "pool": "prod"},
        ]
    )
    settings = Settings.model_validate(
        {
            "base_url": "https://pve.test:8006",
            "token_id": "mcp@pve!read",
            "allowed_pools": ["prod"],
            "allowed_nodes": ["pve1"],
        }
    )
    assert snap.require(100, settings).node == "pve1"
    with pytest.raises(TargetNotAllowed):
        snap.require(101, settings)  # in the pool, but on a node outside allowed_nodes
    with pytest.raises(TargetNotAllowed):
        snap.require(102, settings)  # no such guest


# ---- T-154 F-1: the pool is decided before duplicates and malformed rows


def _rows(*extra: dict[str, Any]) -> list[dict[str, Any]]:
    base = {"type": "qemu", "vmid": 100, "node": "pve1", "pool": "prod"}
    return [base, *extra]


OUT_OF_SCOPE_ROWS: list[tuple[str, list[dict[str, Any]]]] = [
    (
        "plain",
        [{"type": "qemu", "vmid": 102, "node": "pve2", "pool": "dev"}],
    ),
    (
        "duplicated",
        [
            {"type": "qemu", "vmid": 102, "node": "pve2", "pool": "dev"},
            {"type": "qemu", "vmid": 102, "node": "pve1", "pool": "dev"},
        ],
    ),
    (
        "duplicated-one-without-pool",
        [
            {"type": "qemu", "vmid": 102, "node": "pve2", "pool": "dev"},
            {"type": "qemu", "vmid": 102, "node": "pve1"},
        ],
    ),
    ("bad-node", [{"type": "qemu", "vmid": 102, "node": "pve2/../x", "pool": "dev"}]),
    ("no-node", [{"type": "qemu", "vmid": 102, "pool": "dev"}]),
    ("no-pool-bad-node", [{"type": "qemu", "vmid": 102, "node": "a b"}]),
    (
        "duplicated-bad-node-nested-pool",
        [
            {"type": "qemu", "vmid": 102, "node": "x y", "pool": "prod/web"},
            {"type": "qemu", "vmid": 102, "node": "x y", "pool": "prod/web"},
        ],
    ),
]


@pytest.mark.parametrize(("name", "rows"), OUT_OF_SCOPE_ROWS, ids=[n for n, _ in OUT_OF_SCOPE_ROWS])
async def test_an_out_of_scope_guest_answers_the_same_whatever_is_wrong_with_its_rows(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    caplog: pytest.LogCaptureFixture,
    name: str,
    rows: list[dict[str, Any]],
) -> None:
    """F-1: a hidden guest must not turn into `upstream_invalid_data` (existence oracle)."""
    fake_pve.set_json("GET", RES, _rows(*rows))
    h = harness(allowed_pools=["prod"])
    caplog.clear()
    result = await h.call("pve_get_vm_status", VM_DEV)
    refused(h, result)
    assert guest_requests(fake_pve) == []
    # the log says the same as for a guest that is simply not there: no invalid-data event
    assert {getattr(r, "error_code", None) for r in caplog.records} == {"target_not_allowed"}
    plain = await h.call("pve_get_vm_status", {"node": "pve1", "vmid": 4242})  # no row at all
    a, b = err(result), err(plain)
    assert {k: v for k, v in a.items() if k != "correlation_id"} == {
        k: v for k, v in b.items() if k != "correlation_id"
    }


@pytest.mark.parametrize(("name", "rows"), OUT_OF_SCOPE_ROWS, ids=[n for n, _ in OUT_OF_SCOPE_ROWS])
async def test_a_mutation_of_such_a_guest_is_denied_not_an_upstream_error(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tmp_path: Path,
    name: str,
    rows: list[dict[str, Any]],
) -> None:
    fake_pve.set_json("GET", RES, _rows(*rows))
    h = harness(tier="lifecycle", allowed_pools=["prod"])
    refused(h, await h.call("pve_reboot_vm", VM_DEV))
    assert guest_requests(fake_pve) == []
    assert [(r["event"], r["outcome"]) for r in audit(tmp_path)] == [("outcome", "denied")]


@pytest.mark.parametrize(("name", "rows"), OUT_OF_SCOPE_ROWS, ids=[n for n, _ in OUT_OF_SCOPE_ROWS])
async def test_such_a_guest_is_dropped_from_lists_without_an_error(
    harness: HarnessFactory, fake_pve: FakePVE, name: str, rows: list[dict[str, Any]]
) -> None:
    fake_pve.set_json("GET", RES, _rows(*rows))
    h = harness(allowed_pools=["prod"])
    out = h.ok(await h.call("pve_list_vms"))
    assert [v["vmid"] for v in out["vms"]] == [100]  # only the in-scope row of the base list
    assert out["total"] == 1


@pytest.mark.parametrize(
    "rows",
    [
        # in scope twice: ambiguous
        [
            {"type": "qemu", "vmid": 102, "node": "pve2", "pool": "prod"},
            {"type": "qemu", "vmid": 102, "node": "pve1", "pool": "prod"},
        ],
        # one row in scope, one outside: still two rows for an in-scope guest
        [
            {"type": "qemu", "vmid": 102, "node": "pve2", "pool": "prod"},
            {"type": "qemu", "vmid": 102, "node": "pve1", "pool": "dev"},
        ],
        # in scope, malformed node
        [{"type": "qemu", "vmid": 102, "node": "pve2/../x", "pool": "prod"}],
    ],
    ids=["twice", "one-in-one-out", "bad-node"],
)
async def test_a_guest_in_scope_with_bad_rows_is_still_invalid_data(
    harness: HarnessFactory, fake_pve: FakePVE, rows: list[dict[str, Any]]
) -> None:
    fake_pve.set_json("GET", RES, rows)
    h = harness(allowed_pools=["prod"])
    assert h.error_code(await h.call("pve_get_vm_status", VM_DEV)) == "upstream_invalid_data"
    assert guest_requests(fake_pve) == []


def test_scoped_decides_the_pool_before_the_rest() -> None:
    settings = Settings.model_validate(
        {"base_url": "https://pve.test:8006", "token_id": "mcp@pve!read", "allowed_pools": ["prod"]}
    )
    hidden = GuestSnapshot.from_upstream(
        [{"vmid": 101, "node": "bad node", "pool": "dev"}, {"vmid": 101, "pool": "dev"}]
    )
    assert hidden.scoped(101, settings) is None
    with pytest.raises(TargetNotAllowed):
        hidden.require(101, settings)
    assert hidden.admits(101, settings) is False
    shown = GuestSnapshot.from_upstream([{"vmid": 101, "node": "bad node", "pool": "prod"}])
    with pytest.raises(UpstreamDataError):
        shown.scoped(101, settings)


@pytest.mark.parametrize("opt_in", [False, True], ids=["opt-in-off", "opt-in-on"])
async def test_an_upstream_error_before_the_handler_follows_include_untrusted_text(
    harness: HarnessFactory, fake_pve: FakePVE, opt_in: bool
) -> None:
    """SR-24: Proxmox text in an error from the pool read needs the opt-in, as any other."""
    h = harness(allowed_pools=["prod"], include_untrusted_text=opt_in)
    pooled(fake_pve)
    marker = "upstream-marker-5c1e"
    fake_pve.inject(Status(500, f"bad {marker}", errors={"vmid": marker}), path=RES)
    result = await h.call("pve_get_vm_status", VM100)
    assert result.is_error
    error = result.structured_content["error"]
    if opt_in:
        assert marker in json.dumps(error["untrusted_text"])
        assert marker not in json.dumps({k: v for k, v in error.items() if k != "untrusted_text"})
    else:
        assert marker not in json.dumps(error)
