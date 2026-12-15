"""QA (T-160): pool allowlists across every guest-bound tool (SR-12, SR-13, SR-41).

``test_pools.py`` shows the mechanism on a sample of tools. The metrics, pending, suspend,
resume, config-update, delete, rollback and snapshot-delete tools had no pool test. Here
each tool that names a guest is listed by hand, and the list is checked against
``pool_treatment.json``, so a new tool cannot slip past.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from mcp.client.client import Client
from mcp_types import CallToolResult, ElicitRequestParams
from tests.fakes.pve import FakePVE, make_upid
from tests.tools.conftest import HarnessFactory, ToolHarness
from tests.tools.test_destroy_dev import APPROVE, audit, destructive
from tests.tools.test_pools import RES, guest_requests

from proxmox_mcp.policy import MutationRequest

VM = {"node": "pve1", "vmid": 100}
CT = {"node": "pve1", "vmid": 200}
VM_SNAP = {**VM, "guest_type": "qemu"}
CT_SNAP = {**CT, "guest_type": "lxc"}

Args = Callable[[FakePVE, ToolHarness], dict[str, Any]]


def plain(base: dict[str, Any], **extra: Any) -> tuple[int, Args]:
    return base["vmid"], lambda _f, _h: {**base, **extra}


def task(**extra: Any) -> tuple[int, Args]:
    def build(fake: FakePVE, _h: ToolHarness) -> dict[str, Any]:
        return {"node": "pve1", "upid": fake.add_task("pve1", "qmstart", "100").upid, **extra}

    return 100, build


def own_task() -> tuple[int, Args]:
    """A running task of the server's own token, which `pve_stop_task` may stop."""

    def build(fake: FakePVE, h: ToolHarness) -> dict[str, Any]:
        upid = make_upid("pve1", "qmstart", "100", h.settings.token_id)
        fake.adopt_task(upid)
        return {"node": "pve1", "upid": upid}

    return 100, build


def confirm(base: dict[str, Any], text: str, **extra: Any) -> tuple[int, Args]:
    return plain(base, confirm=text, **extra)


READS: dict[str, tuple[int, Args]] = {
    "pve_get_vm_status": plain(VM),
    "pve_get_vm_config": plain(VM),
    "pve_get_vm_metrics": plain(VM),
    "pve_get_vm_pending": plain(VM),
    "pve_get_container_status": plain(CT),
    "pve_get_container_config": plain(CT),
    "pve_get_container_metrics": plain(CT),
    "pve_get_container_pending": plain(CT),
    "pve_list_snapshots": plain(VM_SNAP),
    "pve_get_task_status": task(),
    "pve_get_task_log": task(start=0, limit=10),
    "pve_wait_for_task": task(timeout_s=2),
}
LIFECYCLE: dict[str, tuple[int, Args]] = {
    "pve_start_vm": plain(VM),
    "pve_stop_vm": plain(VM),
    "pve_shutdown_vm": plain(VM),
    "pve_reboot_vm": plain(VM),
    "pve_suspend_vm": plain(VM),
    "pve_resume_vm": plain(VM),
    "pve_start_container": plain(CT),
    "pve_stop_container": plain(CT),
    "pve_shutdown_container": plain(CT),
    "pve_reboot_container": plain(CT),
    "pve_create_snapshot": plain(VM_SNAP, snapname="qa_pool"),
    "pve_stop_task": own_task(),
    # T-258: registered only with the backup switch, which `setup` turns on
    "pve_create_backup": plain(VM, storage="local"),
}
DESTRUCTIVE: dict[str, tuple[int, Args]] = {
    "pve_update_vm_config": confirm(VM, "update vm 100 on pve1", description="qa"),
    "pve_update_container_config": confirm(CT, "update container 200 on pve1", description="qa"),
    "pve_delete_vm": confirm(VM, "delete vm 100 on pve1"),
    "pve_delete_container": confirm(CT, "delete container 200 on pve1"),
    "pve_rollback_snapshot": confirm(
        VM_SNAP, "rollback qemu 100 on pve1 to pre_upgrade", snapname="pre_upgrade"
    ),
    "pve_delete_snapshot": confirm(
        CT_SNAP, "delete snapshot clean of lxc 200 on pve1", snapname="clean"
    ),
    # T-257: registered only with the clone switch, which `setup` turns on; the new guest joins
    # the one listed pool, on a storage that offers the content type the copy needs
    "pve_clone_vm": confirm(
        VM, "clone qemu 100 on pve1 to 150", new_vmid=150, storage="local-lvm", pool="prod"
    ),
    "pve_clone_container": confirm(
        CT, "clone lxc 200 on pve1 to 250", new_vmid=250, storage="local-lvm", pool="prod"
    ),
}
MUTATING = {**LIFECYCLE, **DESTRUCTIVE}
GUEST_TOOLS = {**READS, **MUTATING}

_TABLE = json.loads(
    (Path(__file__).parents[1] / "fixtures" / "pool_treatment.json").read_text(encoding="ascii")
)


def test_the_qa_matrix_covers_every_guest_bound_tool() -> None:
    expected = {
        name
        for group in ("guest_target", "task_by_id", "guest_target_recheck")
        for name in _TABLE[group]
    }
    assert set(GUEST_TOOLS) == expected


async def invoke(
    h: ToolHarness,
    tool: str,
    args: dict[str, Any],
    meanwhile: Callable[[], None] | None = None,
    mode: str = "auto",
) -> CallToolResult:
    """One call by an elicitation-capable client; *meanwhile* runs while the human decides."""

    async def answer(context: Any, params: ElicitRequestParams) -> Any:
        if meanwhile is not None:
            meanwhile()
        return APPROVE

    async with Client(h.server, mode=mode, elicitation_callback=answer) as client:
        return await client.call_tool(tool, args)


def setup(
    harness: HarnessFactory, fake: FakePVE, tool: str, **lists: Any
) -> tuple[ToolHarness, int, dict[str, Any]]:
    vmid, build = GUEST_TOOLS[tool]
    h = destructive(
        harness,
        allowed_pools=["prod"],
        backup_tools=True,
        clone_tools=True,
        allowed_storages=["local", "local-lvm"],
        **lists,
    )
    fake.guest(vmid).pool = "prod"
    if (tool.startswith("pve_delete_") and "snapshot" not in tool) or tool == "pve_clone_container":
        fake.guest(vmid).status = "stopped"  # a running guest is refused for its state
    args = build(fake, h)
    fake.reset_requests()
    return h, vmid, args


def move_out(fake: FakePVE, vmid: int, pool: str | None) -> None:
    fake.guest(vmid).pool = pool


def migrate(fake: FakePVE, vmid: int) -> None:
    fake.guest(vmid).node = "pve2"


# ---------------------------------------------------------------- intersection, every tool

OUTSIDE: dict[str, tuple[dict[str, Any], Callable[[FakePVE, int], None]]] = {
    "other-pool": ({}, lambda f, v: move_out(f, v, "dev")),
    "no-pool": ({}, lambda f, v: move_out(f, v, None)),
    "vmid-list": ({"allowed_vmids": [999]}, lambda f, v: None),
    # pool and VMID fit, the guest now lives on a node outside the list
    "node-list": ({"allowed_nodes": ["pve1"]}, migrate),
}


@pytest.mark.parametrize("scenario", OUTSIDE)
@pytest.mark.parametrize("tool", GUEST_TOOLS)
async def test_a_guest_outside_any_one_list_is_refused_with_nothing_sent_to_it(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, tool: str, scenario: str
) -> None:
    lists, spoil = OUTSIDE[scenario]
    h, vmid, args = setup(harness, fake_pve, tool, **lists)
    spoil(fake_pve, vmid)
    result = await invoke(h, tool, args)
    assert h.error_code(result) == "target_not_allowed"
    assert guest_requests(fake_pve) == []
    assert h.policy.rate_limiter.used == 0
    expected = [("outcome", "denied")] if tool in MUTATING else []
    assert [(r["event"], r["outcome"]) for r in audit(tmp_path)] == expected


@pytest.mark.parametrize("tool", GUEST_TOOLS)
async def test_the_same_call_reaches_the_guest_when_it_passes_all_three_lists(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """The control for the matrix above: the refusals there are the lists, not bad arguments."""
    vmid = GUEST_TOOLS[tool][0]
    # the new numbers of the clone tools must pass the guest list too
    h, _, args = setup(
        harness, fake_pve, tool, allowed_vmids=[vmid, 150, 250], allowed_nodes=["pve1"]
    )
    result = await invoke(h, tool, args)
    if result.is_error:  # a state refusal of the fake is fine, a policy refusal is not
        assert h.error_code(result) not in {"target_not_allowed", "policy_denied", "invalid_input"}
    assert guest_requests(fake_pve), "no request was made for the guest"


# ---------------------------------------------------------------- the change before the request

CHANGES: dict[str, tuple[dict[str, Any], Callable[[FakePVE, int], None]]] = {
    "leaves-pool": ({}, lambda f, v: move_out(f, v, "dev")),
    "loses-pool": ({}, lambda f, v: move_out(f, v, None)),
    "migrates": ({"allowed_nodes": ["pve1"]}, migrate),
}


async def assert_stopped_at_the_recheck(
    h: ToolHarness, fake: FakePVE, tmp_path: Path, result: CallToolResult
) -> None:
    assert h.error_code(result) == "target_not_allowed"
    assert guest_requests(fake) == []
    assert len(fake.calls("GET", RES)) == 2  # first check, then the re-check
    events = [(r["event"], r["outcome"]) for r in audit(tmp_path)]
    assert events[-1] == ("outcome", "denied")
    assert "attempt" not in [event for event, _ in events]
    assert h.policy.rate_limiter.used == 1


@pytest.mark.parametrize("change", CHANGES)
@pytest.mark.parametrize("tool", MUTATING)
async def test_every_mutation_is_stopped_if_the_guest_changes_after_the_check(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, tool: str, change: str
) -> None:
    lists, spoil = CHANGES[change]
    h, vmid, args = setup(harness, fake_pve, tool, **lists)

    async def hook(request: MutationRequest) -> None:
        spoil(fake_pve, vmid)

    h.policy.pre_mutation.append(hook)
    await assert_stopped_at_the_recheck(h, fake_pve, tmp_path, await invoke(h, tool, args))


@pytest.mark.parametrize("mode", ["legacy", "auto"])
@pytest.mark.parametrize("change", CHANGES)
@pytest.mark.parametrize("tool", DESTRUCTIVE)
async def test_every_destructive_tool_rechecks_after_the_human_answered(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tmp_path: Path,
    tool: str,
    change: str,
    mode: str,
) -> None:
    """Both protocol flows: in the legacy one the call waits inside the handler, so the
    snapshot read before the question is the one still in hand when the answer comes."""
    lists, spoil = CHANGES[change]
    h, vmid, args = setup(harness, fake_pve, tool, **lists)
    asked: list[bool] = []

    def decide() -> None:
        asked.append(True)
        spoil(fake_pve, vmid)

    result = await invoke(h, tool, args, meanwhile=decide, mode=mode)
    assert asked, "the human was not asked"
    await assert_stopped_at_the_recheck(h, fake_pve, tmp_path, result)


# ---------------------------------------------------------------- caps and totals under pools

LISTS: dict[str, tuple[str, dict[str, Any], str]] = {
    "vms": ("pve_list_vms", {}, "vms"),
    "vms-on-node": ("pve_list_vms", {"node": "pve1"}, "vms"),
    "containers": ("pve_list_containers", {}, "containers"),
    "resources": ("pve_list_cluster_resources", {"type": "vm"}, "resources"),
    "tasks": ("pve_list_tasks", {"node": "pve1"}, "tasks"),
    "content": ("pve_list_storage_content", {"node": "pve1", "storage": "local-lvm"}, "volumes"),
}


def row_vmid(row: dict[str, Any]) -> str:
    return str(row.get("vmid") or row.get("id") or "")


@pytest.mark.parametrize("which", LISTS)
async def test_hidden_rows_take_no_room_under_the_cap_and_are_not_counted(
    harness: HarnessFactory, fake_pve: FakePVE, which: str
) -> None:
    """Only the guest listed last is in scope; a cap of one must still show it."""
    tool, args, key = LISTS[which]
    plain_h = harness()
    everything = plain_h.ok(await plain_h.call(tool, args))[key]
    last = row_vmid([r for r in everything if row_vmid(r).isdigit()][-1])
    assert row_vmid(everything[0]) != last, "the test needs a hidden row ahead of the shown one"
    for vmid, guest in fake_pve.state.guests.items():
        guest.pool = "prod" if str(vmid) == last else "dev"
    mine = [r for r in everything if row_vmid(r) == last]

    h = harness(allowed_pools=["prod"], max_list_items=1)
    out = h.ok(await h.call(tool, args))
    assert [row_vmid(r) for r in out[key]] == [last]
    assert (out["total"], out["truncated"]) == (len(mine), len(mine) > 1)


# ---------------------------------------------------------------- hidden rows with bad values


@pytest.mark.parametrize(
    ("tool", "args", "path", "key"),
    [
        ("pve_list_vms", {"node": "pve1"}, "/nodes/pve1/qemu", "vms"),
        ("pve_list_cluster_resources", {"type": "vm"}, RES, "resources"),
    ],
    ids=["vms-on-node", "resources"],
)
async def test_bad_values_in_a_hidden_guests_row_do_not_fail_a_pool_scoped_list(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    args: dict[str, Any],
    path: str,
    key: str,
) -> None:
    """The T-154 F-1 rule for values: a row the pool hides is never parsed."""
    good = {"type": "qemu", "vmid": 100, "node": "pve1", "pool": "prod"}
    bad = {**good, "vmid": 102, "pool": "dev", "mem": "not-a-number"}
    fake_pve.set_json("GET", path, [bad, good])
    if path != RES:  # the per-node list has no pool; the snapshot still needs both rows
        fake_pve.set_json(
            "GET", RES, [good, {"type": "qemu", "vmid": 102, "node": "pve1", "pool": "dev"}]
        )
    h = harness(allowed_pools=["prod"])
    out = h.ok(await h.call(tool, args))
    assert ([r["vmid"] for r in out[key]], out["total"]) == ([100], 1)
    # the control: the same value in a row that is shown is refused
    fake_pve.clear_injections()
    fake_pve.set_json("GET", path, [{**good, "mem": "not-a-number"}])
    if path != RES:
        fake_pve.set_json("GET", RES, [good])
    assert h.error_code(await h.call(tool, args)) == "upstream_invalid_data"


# ---------------------------------------------------------------- list and get must agree


async def test_every_listed_task_can_be_fetched_when_a_guest_has_left_the_allowed_nodes(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    for guest in fake_pve.state.guests.values():
        guest.pool = "prod"
    migrate(fake_pve, 100)  # its tasks on pve1 stay in the pve1 task list
    h = harness(allowed_pools=["prod"], allowed_nodes=["pve1"])
    listed = h.ok(await h.call("pve_list_tasks", {"node": "pve1"}))["tasks"]
    assert listed
    for row in listed:
        h.ok(await h.call("pve_get_task_status", {"node": "pve1", "upid": row["upid"]}))
