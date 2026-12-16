"""``pve_clone_vm`` and ``pve_clone_container`` (T-257; security rulings 4, acceptance CL-02 and
CL-04 to CL-12, CL-16, CL-17 and CL-19).

Each test names the mutation it kills. "Zero requests" means no request at all; "no POST" means
the checks may have read (the guest snapshot, the storage list, the source config) but changed
nothing. The read-back, the result and the confirmation are in ``test_clone_result.py``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from tests.fakes.harness import HarnessFactory, ToolHarness
from tests.fakes.pve import FakePVE, Guest, Json, NextidFree, Status, Timeout

from proxmox_mcp.client import SDN_USE_DENIED_TEXT
from proxmox_mcp.errors import TargetNotAllowed
from proxmox_mcp.target_guard import expected_confirm
from proxmox_mcp.tools import REGISTRY
from proxmox_mcp.tools import clone as module

NODE = "pve1"
VM = "pve_clone_vm"
CT = "pve_clone_container"
STORE = "local-lvm"
GIB = 1024**3
RES = "/cluster/resources"
TASKS = f"/nodes/{NODE}/tasks"
STORAGES = f"/nodes/{NODE}/storage"
BASE: dict[str, dict[str, Any]] = {
    VM: {"node": NODE, "vmid": 101, "new_vmid": 150, "storage": STORE},
    CT: {"node": NODE, "vmid": 200, "new_vmid": 250, "storage": STORE},
}
CLONE_PATH = {VM: f"/nodes/{NODE}/qemu/101/clone", CT: f"/nodes/{NODE}/lxc/200/clone"}
CONFIG_PATH = {VM: f"/nodes/{NODE}/qemu/101/config", CT: f"/nodes/{NODE}/lxc/200/config"}
BOTH = pytest.mark.parametrize("tool", [VM, CT])
BUSY_TEXT = "The guest is busy: a clone or another task holds it. Try again later."


class _Gone:
    """Marks a field to leave out; its repr is stable across workers."""

    def __repr__(self) -> str:
        return "GONE"


_GONE: Any = _Gone()


def on(harness: HarnessFactory, fake: FakePVE, **extra: Any) -> ToolHarness:
    """A destructive server with the switch on; the source container is stopped.

    The confirmation is the harness client's own (the echo is still checked by policy).
    """
    fake.guest(200).status = "stopped"
    settings: dict[str, Any] = {
        "tier": "destructive",
        "confirm_destructive": "client",
        "clone_tools": True,
        "allowed_storages": [STORE, "vmstore", "ctstore"],
        "allowed_vmids": ["100-299"],
    }
    settings.update(extra)
    return harness(**settings)


def on_pool(harness: HarnessFactory, fake: FakePVE, **extra: Any) -> ToolHarness:
    """`on`, with the pool list `dev` as well as the guest list, and both sources in `dev`.

    A `pool` argument is accepted only with a pool list (it is refused without one); a test of
    what a pool argument does runs here.
    """
    for source in (101, 200):
        fake.guest(source).pool = "dev"
    return on(harness, fake, allowed_pools=["dev"], **extra)


def storage_row(name: str = STORE, **over: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "storage": name,
        "type": "dir",
        "content": "images,rootdir",
        "active": 1,
        "enabled": 1,
        "shared": 0,
        "total": 100 * GIB,
        "used": 10 * GIB,
        "avail": 90 * GIB,
    }
    row.update(over)
    return {k: v for k, v in row.items() if v is not _GONE}


def add_storage(fake: FakePVE, name: str = STORE, **over: Any) -> None:
    """Put the storage *name* on the node, replacing one of the same name."""
    rows = [r for r in fake.state.storage[NODE] if r["storage"] != name]
    fake.state.storage[NODE] = [*rows, storage_row(name, **over)]


def args_for(tool: str, **over: Any) -> dict[str, Any]:
    """The call arguments with the echo made for them; ``_GONE`` leaves a key out."""
    a = {**BASE[tool], **over}
    a = {k: v for k, v in a.items() if v is not _GONE}
    if "confirm" not in a:
        a["confirm"] = expected_confirm(tool, a)
    return a


async def clone(h: ToolHarness, tool: str, **over: Any) -> Any:
    return await h.call(tool, args_for(tool, **over))


def posts(fake: FakePVE) -> list[Any]:
    return fake.calls("POST")


def audit(tmp_path: Path) -> list[dict[str, Any]]:
    path = tmp_path / "audit.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def message(h: ToolHarness, result: Any) -> str:
    assert result.is_error
    return str(result.structured_content["error"]["message"])


# ---------------------------------------------------------------- registration (CL-02)


@BOTH
async def test_absent_and_unknown_with_the_switch_off(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """Mutant: the registration gate dropped from the declaration."""
    h = harness(tier="destructive", allowed_storages=[STORE], allowed_vmids=[100])
    assert tool not in await h.tool_names()
    assert h.error_code(await clone(h, tool)) == "unknown_tool"
    fake_pve.assert_no_requests()


@BOTH
async def test_the_declaration_names_the_switch_and_the_destructive_tier(tool: str) -> None:
    """Mutants: another switch; a lower tier; a wrong annotation."""
    spec = REGISTRY.get(tool)
    assert spec is not None
    assert spec.requires_switch == "clone_tools"
    assert spec.tier.value == "destructive"
    assert (spec.annotations.read_only_hint, spec.annotations.destructive_hint) == (False, True)
    assert (spec.annotations.idempotent_hint, spec.annotations.open_world_hint) == (False, False)


@pytest.mark.parametrize(
    ("tier", "listed"), [("read", False), ("lifecycle", False), ("destructive", True)]
)
async def test_listed_at_the_destructive_tier_only(
    harness: HarnessFactory, fake_pve: FakePVE, tier: str, listed: bool
) -> None:
    """Mutant: a clone tool registered at a lower tier."""
    h = harness(tier=tier, clone_tools=True, allowed_storages=[STORE], allowed_vmids=[100])
    names = await h.tool_names()
    assert (VM in names, CT in names) == (listed, listed)


async def test_the_switch_adds_only_the_two_clone_tools(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant: the switch also registers a read tool or turns on the backup switch."""
    base = await harness(tier="destructive").tool_names()
    h = harness(tier="destructive", clone_tools=True, allowed_storages=[STORE], allowed_vmids=[100])
    assert await h.tool_names() - base == {VM, CT}


async def test_with_both_switches_the_union_of_the_three_new_tools_registers(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """CL-02, both switches (no golden). A later backup tool joins the backup side."""
    base = await harness(tier="destructive").tool_names()
    h = harness(
        tier="destructive",
        clone_tools=True,
        backup_tools=True,
        allowed_storages=[STORE],
        allowed_vmids=[100],
    )
    added = await h.tool_names() - base
    assert {VM, CT, "pve_list_backups"} <= added
    assert added - {VM, CT, "pve_list_backups"} <= {"pve_create_backup"}


async def test_the_backup_switch_alone_does_not_register_the_clone_tools(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = harness(tier="destructive", backup_tools=True, allowed_storages=[STORE])
    names = await h.tool_names()
    assert VM not in names
    assert CT not in names


# ---------------------------------------------------------------- the one clone request (CL-04)


async def test_the_vm_request_is_exactly_the_five_keys(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutants: a key added (`target`, `snapname`, `bwlimit`, `format`, `description`); the
    pin dropped; the pool or name left out when given."""
    fake_pve.state.permissions.setdefault("/pool", {})["Pool.Audit"] = 1
    h = on_pool(harness, fake_pve)
    out = h.ok(await clone(h, VM, pool="dev", name="web-copy"))
    (post,) = posts(fake_pve)
    assert (post.method, post.path, post.query) == ("POST", CLONE_PATH[VM], [])
    assert post.form() == {
        "newid": ["150"],
        "storage": [STORE],
        "pool": ["dev"],
        "name": ["web-copy"],
        "full": ["1"],
    }
    assert out["task"]["upid"] in fake_pve.state.tasks


async def test_the_container_request_has_no_name_and_no_hostname(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutants: a hostname key; the VM's `name` sent for a container."""
    fake_pve.state.permissions.setdefault("/pool", {})["Pool.Audit"] = 1
    h = on_pool(harness, fake_pve)
    h.ok(await clone(h, CT, pool="dev"))
    (post,) = posts(fake_pve)
    assert post.path == CLONE_PATH[CT]
    assert post.form() == {"newid": ["250"], "storage": [STORE], "pool": ["dev"], "full": ["1"]}


@BOTH
async def test_the_pool_and_the_name_are_left_out_when_not_given(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    h = on(harness, fake_pve)
    h.ok(await clone(h, tool))
    (post,) = posts(fake_pve)
    assert set(post.form()) == {"newid", "storage", "full"}
    assert post.form()["full"] == ["1"]


@BOTH
@pytest.mark.parametrize(
    "extra",
    [
        {"full": 0}, {"full": False}, {"target": "pve2"}, {"snapname": "s1"}, {"bwlimit": 1},
        {"format": "qcow2"}, {"description": "x"}, {"hostname": "h"}, {"newid": 160},
        {"vmid_list": [1]}, {"skiplock": True}, {"force": True}, {"all": True},
    ],
    ids=lambda e: next(iter(e)),
)  # fmt: skip
async def test_no_other_key_can_leave_the_server(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, extra: dict[str, Any]
) -> None:
    """Mutant: an unknown argument passed through to the request (the schema is closed)."""
    h = on(harness, fake_pve)
    result = await clone(h, tool, **extra)
    assert h.error_code(result) == "invalid_input"
    fake_pve.assert_no_requests()


async def test_a_container_has_no_name_argument(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    """Ruling 4.3 / D-04. Mutant: `name` accepted by the container tool."""
    h = on(harness, fake_pve)
    assert h.error_code(await clone(h, CT, name="x")) == "invalid_input"
    fake_pve.assert_no_requests()


@pytest.mark.parametrize("name", ["", "a b", "x" * 200, "bad/name", "-x", "a;b", "ä", "../x"])
async def test_a_bad_vm_name_is_refused_before_any_request(
    harness: HarnessFactory, fake_pve: FakePVE, name: str
) -> None:
    """Mutant: the name rule dropped from the parameter type."""
    h = on(harness, fake_pve)
    assert h.error_code(await clone(h, VM, name=name)) == "invalid_input"
    fake_pve.assert_no_requests()


# ---------------------------------------------------------------- the source (CL-07, CL-11)


@BOTH
async def test_a_source_on_another_node_is_refused_with_no_further_request(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """Mutant: the node of the row not compared with the node argument."""
    h = on(harness, fake_pve, allowed_nodes=["pve1", "pve2"])
    other = {VM: 102, CT: 201}[tool]
    result = await clone(h, tool, vmid=other)
    assert h.error_code(result) == "target_not_allowed"
    assert [(r.method, r.path) for r in fake_pve.requests] == [("GET", RES)]


@BOTH
async def test_a_node_outside_the_node_list_is_refused(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    h = on(harness, fake_pve, allowed_nodes=["pve2"])
    assert h.error_code(await clone(h, tool)) == "target_not_allowed"
    fake_pve.assert_no_requests()


@BOTH
async def test_a_source_outside_the_vmid_list_is_refused_with_zero_requests(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    h = on(harness, fake_pve, allowed_vmids=["102-109", "150", "250"])
    assert h.error_code(await clone(h, tool)) == "target_not_allowed"
    fake_pve.assert_no_requests()


@BOTH
async def test_a_source_outside_the_pool_list_is_refused_and_a_listed_one_is_cloned(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """Mutant: the pool of the source not checked."""
    source = {VM: 101, CT: 200}[tool]
    h = on(harness, fake_pve, allowed_pools=["dev"], allowed_vmids=None)
    assert h.error_code(await clone(h, tool, pool="dev")) == "target_not_allowed"  # no pool
    assert posts(fake_pve) == []
    fake_pve.guest(source).pool = "prod"
    assert h.error_code(await clone(h, tool, pool="dev")) == "target_not_allowed"
    assert posts(fake_pve) == []
    fake_pve.guest(source).pool = "dev"
    h.ok(await clone(h, tool, pool="dev"))
    assert len(posts(fake_pve)) == 1


async def test_the_tool_of_the_other_kind_is_refused(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant: the row's `type` not compared with the tool's kind."""
    h = on(harness, fake_pve)
    assert h.error_code(await clone(h, VM, vmid=200)) == "target_not_allowed"
    assert h.error_code(await clone(h, CT, vmid=101)) == "target_not_allowed"
    assert posts(fake_pve) == []


async def test_a_template_is_cloned(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    """Ruling 4.4: a template source is allowed. Mutant: templates refused."""
    fake_pve.guest(101).config["template"] = 1
    h = on(harness, fake_pve)
    h.ok(await clone(h, VM))
    assert len(posts(fake_pve)) == 1


async def test_a_running_vm_is_cloned(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    """Ruling 4.4: a running QEMU source is allowed (a live copy). Mutant: refused."""
    assert fake_pve.guest(100).status == "running"
    h = on(harness, fake_pve)
    h.ok(await clone(h, VM, vmid=100))
    assert len(posts(fake_pve)) == 1


async def test_a_stopped_container_is_cloned(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    h = on(harness, fake_pve)
    h.ok(await clone(h, CT))
    assert len(posts(fake_pve)) == 1


@pytest.mark.parametrize("status", ["running", "paused", "unknown", "", None, 0, True, ["stopped"]])
async def test_a_container_that_is_not_stopped_is_refused_before_any_request(
    harness: HarnessFactory, fake_pve: FakePVE, status: Any
) -> None:
    """Ruling 4.4: `source_running`, whatever the storage, one read only.

    Mutants: only the string `running` refused; a missing or odd status read as stopped; the
    check moved after the config read; the check dropped.
    """
    h = on(harness, fake_pve)
    fake_pve.guest(200).status = status
    result = await clone(h, CT)
    assert h.error_code(result) == "source_running"
    assert message(h, result) == "Stop the container first; a running container is not cloned."
    assert [(r.method, r.path) for r in fake_pve.requests] == [("GET", RES)]


@pytest.mark.parametrize("lock", ["backup", "snapshot", "clone", "x", 1, True, ["a"], {"a": 1}])
@BOTH
async def test_a_locked_source_is_busy(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, lock: Any
) -> None:
    """CL-10 and CL-11. Mutants: only some lock names count; a non-string lock read as none;
    the lock check dropped."""
    h = on(harness, fake_pve)
    fake_pve.guest({VM: 101, CT: 200}[tool]).config["lock"] = lock
    result = await clone(h, tool)
    assert h.error_code(result) == "clone_busy"
    assert message(h, result) == BUSY_TEXT
    assert [(r.method, r.path) for r in fake_pve.requests] == [("GET", RES)]


@BOTH
@pytest.mark.parametrize("lock", [None, ""])
async def test_an_empty_lock_is_no_lock(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, lock: Any
) -> None:
    h = on(harness, fake_pve)
    fake_pve.guest({VM: 101, CT: 200}[tool]).config["lock"] = lock
    h.ok(await clone(h, tool))


async def test_the_lock_of_another_guest_does_not_refuse(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    fake_pve.guest(100).config["lock"] = "backup"
    h.ok(await clone(h, VM))


# ---------------------------------------------------------------- the new VMID (CL-08)


@BOTH
@pytest.mark.parametrize(
    "value",
    [[150, 151], "150,151", "150-151", "all", "150/../151", 150.5, "150", True, None, 99, 0, -1,
     1_000_000_000, {"a": 1}, "", "\uff11\uff15\uff10"],
    ids=repr,
)  # fmt: skip
async def test_new_vmid_is_exactly_one_integer(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, value: Any
) -> None:
    """SR-18. Mutants: a list, a range or a string accepted; a bool read as 1."""
    h = on(harness, fake_pve)
    result = await h.call(tool, {**BASE[tool], "new_vmid": value, "confirm": "x"})
    assert h.error_code(result) == "invalid_input"
    fake_pve.assert_no_requests()


@BOTH
async def test_a_new_vmid_outside_the_vmid_list_is_refused_with_zero_requests(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """Pre-review Q5. Mutant: `new_vmid` not checked against the list (only the source)."""
    h = on(harness, fake_pve, allowed_vmids=["100-249", "250-299"])
    assert h.error_code(await clone(h, tool, new_vmid=300)) == "target_not_allowed"
    fake_pve.assert_no_requests()
    assert h.policy.rate_limiter.used == 0


@BOTH
async def test_the_source_as_new_vmid_is_refused_with_zero_requests(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """Mutant: `new_vmid == vmid` not refused (Proxmox would answer with a task of its own)."""
    h = on(harness, fake_pve)
    result = await clone(h, tool, new_vmid=BASE[tool]["vmid"])
    assert h.error_code(result) == "target_not_allowed"
    fake_pve.assert_no_requests()
    assert h.policy.rate_limiter.used == 0


@BOTH
async def test_a_new_number_that_is_taken_gets_the_text_of_not_available(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """Ruling 4.2 item 2. Mutants: the existence check dropped; a different text."""
    h = on(harness, fake_pve)
    taken = await clone(h, tool, new_vmid=102)
    assert h.error_code(taken) == "target_not_allowed"
    outside = on(harness, fake_pve, allowed_vmids=["100-149", "250"])
    refused = await clone(outside, tool, new_vmid=160)
    assert message(h, taken) == message(outside, refused)
    assert posts(fake_pve) == []
    assert [(r.method, r.path) for r in fake_pve.requests].count(("GET", RES)) == 1


@pytest.mark.parametrize("status", ["stopped", "running"])
async def test_a_vm_clone_onto_a_number_held_by_a_visible_container_is_refused_with_no_post(
    harness: HarnessFactory, fake_pve: FakePVE, status: str
) -> None:
    """The visible cross-kind case (Sprint 6 pre-check backlog, T-267): the new number is held by
    a container the token can see, so the guest list shows a row and the refusal comes before any
    request that changes anything, with the same text as every other unusable number.

    Mutants: the new-number check compares only rows of the tool's own kind (a container row is
    ignored, the VM clone goes out); the check dropped.
    """
    fake_pve.state.guests[150] = Guest(150, NODE, "lxc", status, {"hostname": "held"})
    h = on(harness, fake_pve)
    taken = await clone(h, VM, new_vmid=150)
    assert h.error_code(taken) == "target_not_allowed"
    assert posts(fake_pve) == []  # zero POSTs: nothing that changes anything was sent
    outside = on(harness, fake_pve, allowed_vmids=["100-149", "250"])
    assert message(h, taken) == message(outside, await clone(outside, VM, new_vmid=160))
    assert "150" not in message(h, taken)


@BOTH
async def test_a_new_number_whose_row_is_locked_is_busy(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """Ruling 4.2 item 1: the new-number row's lock. Mutant: only the source row is read."""
    h = on(harness, fake_pve)
    fake_pve.guest(102).config["lock"] = "clone"
    result = await clone(h, tool, new_vmid=102)
    assert h.error_code(result) == "clone_busy"
    assert posts(fake_pve) == []


@BOTH
@pytest.mark.parametrize("lock", [None, "clone", "backup"], ids=["unlocked", "clone", "backup"])
async def test_a_new_number_outside_the_pool_list_answers_the_same_whatever_its_lock(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, lock: str | None
) -> None:
    """Review F-2: a locked guest outside the allowed pools must not be told apart from an
    unlocked one. Mutant: the lock is reported for a row the allowlists do not admit."""
    fake_pve.guest({VM: 101, CT: 200}[tool]).pool = "dev"
    fake_pve.guest(102).pool = "prod"  # not in the list
    if lock is not None:
        fake_pve.guest(102).config["lock"] = lock
    h = on(harness, fake_pve, allowed_pools=["dev"], allowed_vmids=None)
    result = await clone(h, tool, new_vmid=102, pool="dev")
    assert h.error_code(result) == "target_not_allowed"
    assert message(h, result) == TargetNotAllowed().safe_message()
    assert posts(fake_pve) == []


@BOTH
async def test_a_locked_new_number_inside_the_pool_list_is_still_busy(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    fake_pve.guest({VM: 101, CT: 200}[tool]).pool = "dev"
    fake_pve.guest(102).pool = "dev"
    fake_pve.guest(102).config["lock"] = "clone"
    h = on(harness, fake_pve, allowed_pools=["dev"], allowed_vmids=None)
    result = await clone(h, tool, new_vmid=102, pool="dev")
    assert h.error_code(result) == "clone_busy"


async def test_a_pool_is_required_when_pools_are_restricted_and_must_be_listed(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutants: pool optional under `allowed_pools`; pool not checked against the list."""
    fake_pve.guest(101).pool = "dev"
    h = on(harness, fake_pve, allowed_pools=["dev", "test"], allowed_vmids=None)
    assert h.error_code(await clone(h, VM)) == "target_not_allowed"
    assert h.error_code(await clone(h, VM, pool="prod")) == "target_not_allowed"
    assert h.error_code(await clone(h, VM, pool="dev/x")) in {"invalid_input", "target_not_allowed"}
    fake_pve.assert_no_requests()
    h.ok(await clone(h, VM, pool="test"))
    assert len(posts(fake_pve)) == 1


@pytest.mark.parametrize("pool", ["", "a b", "x" * 300, "dev;x", ["dev"], 5, True])
async def test_a_bad_pool_value_is_refused_before_any_request(
    harness: HarnessFactory, fake_pve: FakePVE, pool: Any
) -> None:
    h = on(harness, fake_pve)
    assert h.error_code(await clone(h, VM, pool=pool)) == "invalid_input"
    fake_pve.assert_no_requests()


# ----------------------------------------------------------- call-time list checks (CL-01)


@BOTH
@pytest.mark.parametrize(
    "gone",
    [
        {"allowed_storages": None},
        {"allowed_vmids": None},
        {"clone_tools": False},
    ],
    ids=["no-storage-list", "no-guest-list", "switch-off"],
)
async def test_a_call_time_check_refuses_what_startup_would_have_refused(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, gone: dict[str, Any]
) -> None:
    """CL-01, call-time half. The settings are changed after start-up, as a wiring bug would.

    Mutants: the guest-list check, the storage-list check or the switch check dropped from
    the pre-check (``storage_allowed`` is true for every storage when no list is set).
    """
    h = on(harness, fake_pve)
    h.policy.settings = h.settings.model_copy(update=gone)
    assert h.error_code(await clone(h, tool)) == "target_not_allowed"
    fake_pve.assert_no_requests()


async def test_the_pool_list_alone_is_a_guest_list(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve, allowed_pools=["dev"], allowed_vmids=None)
    fake_pve.guest(101).pool = "dev"
    h.policy.settings = h.settings.model_copy(update={"allowed_vmids": None})
    h.ok(await clone(h, VM, pool="dev"))


# ---------------------------------------------------------------- the storage (CL-12)


@BOTH
async def test_a_storage_that_is_not_listed_is_refused_with_zero_requests(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    h = on(harness, fake_pve)
    assert h.error_code(await clone(h, tool, storage="local")) == "target_not_allowed"
    fake_pve.assert_no_requests()


@BOTH
@pytest.mark.parametrize("storage", ["", "a b", "x" * 300, "../x", "local-lvm;x", ["local-lvm"], 5])
async def test_a_bad_storage_value_is_refused_before_any_request(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, storage: Any
) -> None:
    h = on(harness, fake_pve)
    assert h.error_code(await clone(h, tool, storage=storage)) == "invalid_input"
    fake_pve.assert_no_requests()


BAD_CONTENT = [
    "image", "xrootdir", "Images", "images ", " images", "backup,iso", "",
    ",", "images,,rootdir", "images;rootdir", None, 5, True, ["images"], "x" * 300,
]  # fmt: skip
NOT_USABLE = [(VM, c) for c in [*BAD_CONTENT, "rootdir"]] + [
    (CT, c) for c in [*BAD_CONTENT, "images"]
]


@pytest.mark.parametrize(("tool", "content"), NOT_USABLE, ids=repr)
async def test_a_storage_without_the_right_content_kind_is_refused(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, content: Any
) -> None:
    """Images for a VM, rootdir for a container, exact entry. Mutants: substring match; the
    other tool's kind accepted; a missing or unparsable list read as allowed."""
    h = on(harness, fake_pve)
    add_storage(fake_pve, content=content)
    result = await clone(h, tool)
    assert h.error_code(result) == "storage_not_usable"
    assert posts(fake_pve) == []


async def test_the_content_kind_of_each_tool_is_its_own(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutants: the two kinds swapped; `images,rootdir` required for both."""
    h = on(harness, fake_pve)
    add_storage(fake_pve, "vmstore", content="images")
    add_storage(fake_pve, "ctstore", content="rootdir")
    assert h.error_code(await clone(h, VM, storage="ctstore")) == "storage_not_usable"
    assert h.error_code(await clone(h, CT, storage="vmstore")) == "storage_not_usable"
    assert posts(fake_pve) == []
    h.ok(await clone(h, VM, storage="vmstore"))
    h.ok(await clone(h, CT, storage="ctstore"))
    assert len(posts(fake_pve)) == 2


USABLE = [
    (VM, "images"), (VM, "iso,images,rootdir"), (VM, "backup,images"),
    (CT, "rootdir"), (CT, "iso,images,rootdir"), (CT, "backup,rootdir"),
]  # fmt: skip


@pytest.mark.parametrize(("tool", "content"), USABLE, ids=repr)
async def test_a_storage_with_the_exact_entry_is_accepted(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, content: str
) -> None:
    h = on(harness, fake_pve)
    add_storage(fake_pve, content=content)
    h.ok(await clone(h, tool))
    assert len(posts(fake_pve)) == 1


@BOTH
@pytest.mark.parametrize("active", [0, False, None, "1", "yes", 2, _GONE])
async def test_an_inactive_storage_is_refused(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, active: Any
) -> None:
    """Mutant: ``active`` tested for truth instead of exactly 1."""
    h = on(harness, fake_pve)
    add_storage(fake_pve, active=active)
    assert h.error_code(await clone(h, tool)) == "storage_not_usable"
    assert posts(fake_pve) == []


async def test_a_storage_that_is_not_on_the_node_is_refused(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    fake_pve.state.storage[NODE] = [
        r for r in fake_pve.state.storage[NODE] if r["storage"] != STORE
    ]
    assert h.error_code(await clone(h, VM)) == "storage_not_usable"
    assert posts(fake_pve) == []


async def test_two_rows_for_one_storage_are_refused(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    fake_pve.state.storage[NODE].append(storage_row())
    assert h.error_code(await clone(h, VM)) == "storage_not_usable"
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
    """Mutant: missing size fields read as plenty of space."""
    h = on(harness, fake_pve)
    add_storage(fake_pve, **over)
    assert h.error_code(await clone(h, VM)) == "storage_not_usable"
    assert posts(fake_pve) == []


async def test_a_failing_storage_read_stops_the_call(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    fake_pve.inject(Status(500, "boom"), method="GET", path=STORAGES)
    assert (await clone(h, VM)).is_error
    assert posts(fake_pve) == []
    fake_pve.clear_injections()
    fake_pve.set_json("GET", STORAGES, {"not": "a list"})
    assert (await clone(h, VM)).is_error
    assert posts(fake_pve) == []


async def test_the_tool_decides_the_content_kind_through_the_one_reader(
    harness: HarnessFactory, fake_pve: FakePVE, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The consumer of the shared storage reader (BK-17). Mutant: the tool parses `content` itself.

    ``storage_offers`` here is the thin local copy until the shared one is merged.
    """
    asked: list[str] = []

    def refuse(row: Any, kind: str) -> bool:
        asked.append(kind)
        return False

    h = on(harness, fake_pve)
    monkeypatch.setattr(module, "storage_offers", refuse)
    assert h.error_code(await clone(h, VM)) == "storage_not_usable"
    assert h.error_code(await clone(h, CT)) == "storage_not_usable"
    assert asked == ["images", "rootdir"]
    assert posts(fake_pve) == []


# ---- the size rule: the larger of maxdisk and the disk sum, plus 5 percent of the total


def sized(fake: FakePVE, *, total: int = 100 * GIB, extra: dict[str, Any] | None = None) -> None:
    """VM 101: one 32 GiB disk (the default), a 100 GiB storage. Required: 32 + 5 GiB."""
    add_storage(fake, total=total, avail=total)
    if extra:
        fake.guest(101).config.update(extra)


@pytest.mark.parametrize(
    ("avail", "allowed"),
    [(0, False), (36 * GIB, False), (37 * GIB - 1, False), (37 * GIB, True), (37 * GIB + 1, True)],
)
async def test_the_boundary_of_disk_plus_five_percent_of_the_total(
    harness: HarnessFactory, fake_pve: FakePVE, avail: int, allowed: bool
) -> None:
    """Mutants: `>` instead of `>=`; no reserve; another percentage; the reserve of avail."""
    h = on(harness, fake_pve)
    add_storage(fake_pve, total=100 * GIB, avail=avail)
    result = await clone(h, VM)
    if allowed:
        h.ok(result)
    else:
        assert h.error_code(result) == "storage_not_usable"
        assert posts(fake_pve) == []


async def test_the_larger_of_maxdisk_and_the_sum_counts(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutants: only maxdisk; only the sum; the smaller of the two; the sum of one disk."""
    h = on(harness, fake_pve)
    # Two disks, 32 + 20 GiB; maxdisk (one disk) 32 GiB. Required: 52 + 5 GiB.
    fake_pve.guest(101).config["scsi1"] = "local-lvm:vm-101-disk-1,size=20G"
    add_storage(fake_pve, total=100 * GIB, avail=57 * GIB - 1)
    assert h.error_code(await clone(h, VM)) == "storage_not_usable"
    add_storage(fake_pve, total=100 * GIB, avail=57 * GIB)
    h.ok(await clone(h, VM, new_vmid=151))
    # maxdisk larger than the sum: 80 GiB. Required: 85 GiB.
    fake_pve.guest(101).runtime["maxdisk"] = 80 * GIB
    add_storage(fake_pve, total=100 * GIB, avail=85 * GIB - 1)
    assert h.error_code(await clone(h, VM)) == "storage_not_usable"
    add_storage(fake_pve, total=100 * GIB, avail=85 * GIB)
    h.ok(await clone(h, VM, new_vmid=152))


@pytest.mark.parametrize(
    "disk",
    [
        "local-lvm:vm-101-disk-1,size=abc", "local-lvm:vm-101-disk-1,size=",
        "local-lvm:vm-101-disk-1",
        "local-lvm:vm-101-disk-1,size=1X", "local-lvm:vm-101-disk-1,size=-5G",
        "local-lvm:vm-101-disk-1,size=5G,size=6G", "/dev/sdb,size=5G", "none",
        "local-lvm:vm-101-disk-1,size=5G,,x=1", 7, None, ["x"],
    ],
    ids=repr,
)  # fmt: skip
async def test_a_disk_whose_size_cannot_be_read_refuses(
    harness: HarnessFactory, fake_pve: FakePVE, disk: Any
) -> None:
    """Ruling 4.5. Mutants: an unreadable disk skipped; counted as zero."""
    h = on(harness, fake_pve)
    fake_pve.guest(101).config["scsi1"] = disk
    assert h.error_code(await clone(h, VM)) == "storage_not_usable"
    assert posts(fake_pve) == []


async def test_disks_that_a_clone_does_not_copy_are_not_counted_or_refused(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """A CD-ROM, an unused disk and the cloud-init drive. Mutant: every `ide`, `unused` or `scsi`
    key counted, or a CD-ROM without size refused."""
    h = on(harness, fake_pve)
    cfg = fake_pve.guest(101).config
    cfg["ide2"] = "local:iso/debian.iso,media=cdrom"
    cfg["ide0"] = "local-lvm:vm-101-cloudinit,media=cdrom"
    cfg["unused0"] = "local-lvm:vm-101-disk-5"
    add_storage(fake_pve, total=100 * GIB, avail=37 * GIB)
    h.ok(await clone(h, VM))


@pytest.mark.parametrize("key", ["efidisk0", "tpmstate0", "virtio1", "sata0", "ide1"])
async def test_every_disk_kind_of_a_vm_is_counted(
    harness: HarnessFactory, fake_pve: FakePVE, key: str
) -> None:
    """Mutants: the key class missing a disk kind (EFI and TPM disks are copied too)."""
    h = on(harness, fake_pve)
    fake_pve.guest(101).config[key] = "local-lvm:vm-101-disk-9,size=10G"
    add_storage(fake_pve, total=100 * GIB, avail=42 * GIB - 1)  # 32 + 10 + 5 GiB
    assert h.error_code(await clone(h, VM)) == "storage_not_usable"
    add_storage(fake_pve, total=100 * GIB, avail=47 * GIB)
    h.ok(await clone(h, VM))


@pytest.mark.parametrize(
    ("size", "bytes_"),
    [("512", 512), ("1K", 1024), ("1M", 1024**2), ("32G", 32 * GIB), ("1T", 1024**4),
     ("1.5G", int(1.5 * GIB)), ("0.1G", -(-GIB // 10))],
)  # fmt: skip
def test_disk_sizes_are_parsed_with_their_units(size: str, bytes_: int) -> None:
    """Mutants: a unit factor off by one step; the fraction dropped; floor instead of ceiling."""
    volumes = module.guest_volumes({"scsi0": f"local-lvm:vm-1-disk-0,size={size}"}, "qemu")
    assert volumes == [("scsi0", "local-lvm", bytes_)]


async def test_container_disks_are_the_rootfs_and_the_mount_points(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutants: only `rootfs` counted; a bind mount counted or refused."""
    h = on(harness, fake_pve)
    cfg = fake_pve.guest(200).config
    cfg["mp0"] = "local-lvm:vm-200-disk-1,mp=/data,size=20G"
    cfg["mp1"] = "/srv/share,mp=/share"
    add_storage(fake_pve, total=100 * GIB, avail=33 * GIB - 1)  # 8 + 20 + 5 GiB
    assert h.error_code(await clone(h, CT)) == "storage_not_usable"
    add_storage(fake_pve, total=100 * GIB, avail=33 * GIB)
    h.ok(await clone(h, CT))


@pytest.mark.parametrize("maxdisk", [_GONE, None, "8", True, -1, 8.5])
@BOTH
async def test_a_row_without_a_readable_maxdisk_refuses(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, maxdisk: Any
) -> None:
    """Ruling 4.5: no size fields refuses. Mutant: a missing maxdisk read as zero."""
    h = on(harness, fake_pve)
    guest = fake_pve.guest({VM: 101, CT: 200}[tool])
    original = type(guest).list_record

    def record(self: Any) -> dict[str, Any]:
        rec = original(self)
        if self is guest:
            if maxdisk is _GONE:
                rec.pop("maxdisk", None)
            else:
                rec["maxdisk"] = maxdisk
        return rec

    type(guest).list_record = record  # type: ignore[method-assign]
    try:
        assert h.error_code(await clone(h, tool)) == "storage_not_usable"
    finally:
        type(guest).list_record = original  # type: ignore[method-assign]
    assert posts(fake_pve) == []


async def test_the_source_config_is_read_once_and_a_failed_read_stops_the_call(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    h.ok(await clone(h, VM))
    assert len(fake_pve.calls("GET", CONFIG_PATH[VM])) == 1
    fake_pve.reset_requests()
    fake_pve.inject(Status(500, "boom"), method="GET", path=CONFIG_PATH[VM])
    assert (await clone(h, VM, new_vmid=151)).is_error
    assert posts(fake_pve) == []
    fake_pve.clear_injections()
    fake_pve.set_json("GET", CONFIG_PATH[VM], ["not", "an", "object"])
    assert (await clone(h, VM, new_vmid=152)).is_error
    assert posts(fake_pve) == []


# ---------------------------------------------------------------- one clone at a time (CL-10)


def running_clone(
    fake: FakePVE, *, task_id: str = "101", user: str = "other@pve", ttype: str = "qmclone"
) -> None:
    fake.add_task(NODE, ttype, task_id, user=user, polls_until_done=10**6)


@pytest.mark.parametrize("user", ["other@pve", "root@pam", "mcp@pve!tok"])
async def test_a_running_clone_of_the_source_by_any_user_refuses(
    harness: HarnessFactory, fake_pve: FakePVE, user: str
) -> None:
    """Ruling 4.2 item 1. Mutants: only own tasks count; the check dropped."""
    h = on(harness, fake_pve)
    running_clone(fake_pve, user=user)
    result = await clone(h, VM)
    assert h.error_code(result) == "clone_busy"
    assert message(h, result) == BUSY_TEXT
    assert posts(fake_pve) == []


async def test_a_running_container_clone_of_the_source_refuses(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    running_clone(fake_pve, task_id="200", ttype="vzclone")
    assert h.error_code(await clone(h, CT)) == "clone_busy"
    assert posts(fake_pve) == []


@pytest.mark.parametrize(
    ("ttype", "task_id"),
    [("qmclone", "100"), ("qmclone", "150"), ("qmstart", "101"), ("vzdump", "101"),
     ("vzclone", "101"), ("qmclone", ""), ("qmclone", "1011")],
)  # fmt: skip
async def test_other_running_tasks_do_not_refuse(
    harness: HarnessFactory, fake_pve: FakePVE, ttype: str, task_id: str
) -> None:
    """The ID must be the source's and the type must be the tool's. Mutants: any running clone
    refuses; the ID compared as a prefix; the type not compared."""
    h = on(harness, fake_pve)
    running_clone(fake_pve, task_id=task_id, ttype=ttype)
    out = h.ok(await clone(h, VM))
    assert out["warnings"] == ["network_copied"]


def listed_task(ttype: str, task_id: str, *, status: str | None = "RUNNING") -> dict[str, Any]:
    """A running-task row as Proxmox lists it, with its UPID."""
    row: dict[str, Any] = {
        "upid": f"UPID:{NODE}:00005001:00ABCDEF:6757B041:{ttype}:{task_id}:other@pve:",
        "node": NODE,
        "type": ttype,
        "id": task_id,
        "user": "other@pve",
        "starttime": 1_780_000_000,
    }
    if status is not None:
        row["status"] = status
    return row


@pytest.mark.parametrize(
    ("ttype", "task_id"),
    [("qmclone", "1011"), ("qmclone", "10"), ("qmclone", "1"), ("qmclone", "x101"),
     ("qmclone", "101x"), ("qmclone", "0101"), ("qmstart", "101"), ("vzclone", "101"),
     ("qmclone", "100"), ("qmclone", "")],
)  # fmt: skip
async def test_a_listed_task_that_is_not_a_clone_of_the_source_does_not_refuse(
    harness: HarnessFactory, fake_pve: FakePVE, ttype: str, task_id: str
) -> None:
    """The row is judged by its own type and ID, not by the filter the request asked for.

    Mutants: the ID matched as a prefix or a substring; the ID not compared; the type not
    compared.
    """
    h = on(harness, fake_pve)
    fake_pve.set_json("GET", TASKS, [listed_task(ttype, task_id)])
    out = h.ok(await clone(h, VM))
    assert "busy_check_unavailable" not in out["warnings"]


@pytest.mark.parametrize("status", ["OK", "error", "stopped", 0])
async def test_a_listed_task_with_an_end_state_does_not_refuse(
    harness: HarnessFactory, fake_pve: FakePVE, status: Any
) -> None:
    """Mutant: the end state of the row not read (every matching row counts as running)."""
    h = on(harness, fake_pve)
    fake_pve.set_json("GET", TASKS, [listed_task("qmclone", "101", status=status)])
    h.ok(await clone(h, VM))
    fake_pve.clear_injections()
    fake_pve.set_json(
        "GET", TASKS, [{**listed_task("qmclone", "101", status=None), "endtime": 1_780_000_100}]
    )
    h.ok(await clone(h, VM, new_vmid=151))


async def test_a_listed_running_clone_of_the_source_refuses_by_its_own_fields(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    fake_pve.set_json("GET", TASKS, [listed_task("qmclone", "101", status=None)])
    assert h.error_code(await clone(h, VM)) == "clone_busy"


async def test_a_finished_clone_does_not_refuse(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    h = on(harness, fake_pve)
    fake_pve.add_task(NODE, "qmclone", "101", polls_until_done=0)
    h.ok(await clone(h, VM))


async def test_the_task_read_asks_for_the_source_guest_and_every_user(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    h.ok(await clone(h, VM))
    (read,) = fake_pve.calls("GET", TASKS)
    assert read.params == {"vmid": "101", "source": "all", "limit": "500", "start": "0"}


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
    """The one fail-open decision (ruling 4.2 item 1 and 3.2 step 4).

    Mutants: an unreadable list read as none running, without the warning; an unreadable list
    that refuses; the warning added when the read worked.
    """
    h = on(harness, fake_pve)
    fake_pve.inject(behaviour, method="GET", path=TASKS)
    out = h.ok(await clone(h, VM))
    assert out["warnings"] == ["busy_check_unavailable", "network_copied"]
    assert len(posts(fake_pve)) == 1


# The live observation: a token without Sys.Audit on the node. Its status read answers 403 and
# its task list shows its own rows only, so another user's running clone of the source is
# hidden. The clone busy check is advisory (Proxmox's lock rows and its atomic duplicate
# refusal are the controls), so the call goes ahead, and carries the warning.

STATUS = f"/nodes/{NODE}/status"


async def test_a_blind_token_goes_ahead_with_the_warning_first(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutants: the warning dropped on a 403; a 403 read as success; the call refused."""
    h = on(harness, fake_pve)
    running_clone(fake_pve)  # another user's running clone of the source: hidden
    fake_pve.blind_nodes.add(NODE)
    fake_pve.reset_requests()
    out = h.ok(await clone(h, VM))
    assert out["warnings"] == ["busy_check_unavailable", "network_copied"]
    assert len(fake_pve.calls("GET", STATUS)) == 1
    assert len(posts(fake_pve)) == 1


async def test_a_blind_token_still_sees_its_own_running_clone(
    harness: HarnessFactory, fake_pve: FakePVE, secret_canary: Any
) -> None:
    """Mutant: the task list skipped when the probe is refused."""
    h = on(harness, fake_pve)
    running_clone(fake_pve, user=secret_canary.token_id)
    fake_pve.blind_nodes.add(NODE)
    assert h.error_code(await clone(h, VM)) == "clone_busy"
    assert posts(fake_pve) == []


async def test_a_sighted_token_sees_the_running_clone_and_asks_once(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant: the busy answer lost behind the probe; the probe sent twice."""
    h = on(harness, fake_pve)
    running_clone(fake_pve)
    fake_pve.reset_requests()
    assert h.error_code(await clone(h, VM)) == "clone_busy"
    assert len(fake_pve.calls("GET", STATUS)) == 1
    assert posts(fake_pve) == []


@pytest.mark.parametrize(
    "behaviour",
    [
        pytest.param(Status(500, "boom"), id="error"),
        pytest.param(Status(595, "No route to host"), id="unreachable"),
        pytest.param(Timeout("read"), id="timeout"),
        pytest.param(Json(None), id="null body"),
        pytest.param(Json("text"), id="string body"),
    ],
)
async def test_a_failed_probe_with_a_readable_list_gives_the_warning(
    harness: HarnessFactory, fake_pve: FakePVE, behaviour: Any
) -> None:
    """Mutant: a probe failure read as 'visible' with no warning."""
    h = on(harness, fake_pve)
    fake_pve.inject(behaviour, method="GET", path=STATUS)
    out = h.ok(await clone(h, VM))
    assert out["warnings"] == ["busy_check_unavailable", "network_copied"]


async def test_the_warning_is_given_once_when_the_probe_and_the_list_both_fail(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant: the warning inserted twice."""
    h = on(harness, fake_pve)
    fake_pve.inject(Status(500, "boom"), method="GET", path=STATUS)
    fake_pve.inject(Status(500, "boom"), method="GET", path=TASKS)
    out = h.ok(await clone(h, VM))
    assert out["warnings"] == ["busy_check_unavailable", "network_copied"]


async def test_the_probe_is_for_the_node_of_the_call_and_comes_before_the_task_list(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutants: the probe sent to another node; the probe after the task-list read or the POST;
    the result remembered across calls (the second call is judged afresh)."""
    h = on(harness, fake_pve)
    fake_pve.blind_nodes.add("pve2")  # not this call's node: no effect
    fake_pve.reset_requests()
    out = h.ok(await clone(h, VM))
    assert "busy_check_unavailable" not in out["warnings"]
    assert fake_pve.calls("GET", "/nodes/pve2/status") == []
    order = [(r.method, r.path) for r in fake_pve.requests]
    clone_post = ("POST", CLONE_PATH[VM])
    assert order.index(("GET", STATUS)) < order.index(("GET", TASKS)) < order.index(clone_post)
    fake_pve.blind_nodes.add(NODE)
    out = h.ok(await clone(h, VM, new_vmid=151))
    assert out["warnings"][0] == "busy_check_unavailable"


async def test_the_container_tool_uses_the_same_probe(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    fake_pve.blind_nodes.add(NODE)
    out = h.ok(await clone(h, CT))
    assert out["warnings"][0] == "busy_check_unavailable"


async def test_a_readable_list_carries_no_unavailable_warning(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    fake_pve.set_json("GET", TASKS, [])
    assert "busy_check_unavailable" not in h.ok(await clone(h, VM))["warnings"]


async def test_a_lock_still_refuses_when_the_task_list_is_unreadable(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    fake_pve.guest(101).config["lock"] = "clone"
    fake_pve.inject(Status(500, "boom"), method="GET", path=TASKS)
    assert h.error_code(await clone(h, VM)) == "clone_busy"
    assert posts(fake_pve) == []


async def test_a_running_clone_is_seen_among_rows_that_are_not_objects(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """A partly unusable list does not hide a running clone."""
    h = on(harness, fake_pve)
    running = {
        "upid": f"UPID:{NODE}:00005001:00ABCDEF:6757B041:qmclone:101:other@pve:",
        "node": NODE,
        "type": "qmclone",
        "id": "101",
        "user": "other@pve",
        "starttime": 1_780_000_000,
    }
    fake_pve.set_json("GET", TASKS, [7, running, "x"])
    assert h.error_code(await clone(h, VM)) == "clone_busy"


async def test_a_row_that_says_clone_is_seen_although_its_upid_does_not_parse(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant: only the UPID read for type and ID."""
    h = on(harness, fake_pve)
    fake_pve.set_json(
        "GET", TASKS, [{"upid": "garbage", "type": "qmclone", "id": "101", "status": "RUNNING"}]
    )
    assert h.error_code(await clone(h, VM)) == "clone_busy"


# ------------------------------------------------------- warnings from the one read (CL-16)

CANARY = "QQCANARY-hostile-text-4711"


@pytest.mark.parametrize(
    ("config", "expected"),
    [
        ({}, ["network_copied"]),
        ({"onboot": 1}, ["onboot_copied", "network_copied"]),
        ({"onboot": "1"}, ["onboot_copied", "network_copied"]),
        ({"onboot": 0}, ["network_copied"]),
        ({"onboot": "0"}, ["network_copied"]),
        ({"onboot": ""}, ["network_copied"]),
        ({"protection": "0"}, ["network_copied"]),
        ({"onboot": None}, ["network_copied"]),
        ({"protection": 1}, ["protected_copy", "network_copied"]),
        ({"protection": "1"}, ["protected_copy", "network_copied"]),
        ({"protection": 0}, ["network_copied"]),
        ({"onboot": 1, "protection": 1}, ["onboot_copied", "protected_copy", "network_copied"]),
        ({"onboot": "yes"}, ["onboot_copied", "network_copied"]),
    ],
    ids=repr,
)
async def test_the_fixed_warnings_of_a_vm(
    harness: HarnessFactory, fake_pve: FakePVE, config: dict[str, Any], expected: list[str]
) -> None:
    """Mutants: a flag read from the wrong key; `0` read as set; a warning dropped."""
    h = on(harness, fake_pve)
    cfg = fake_pve.guest(101).config
    cfg.update(config)
    out = h.ok(await clone(h, VM))
    assert out["warnings"] == expected


async def test_no_network_device_gives_no_network_warning(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant: the warning always added; a `net` prefix match on an unrelated key."""
    h = on(harness, fake_pve)
    cfg = fake_pve.guest(101).config
    cfg.pop("net0")
    cfg["netboot"] = "x"
    assert h.ok(await clone(h, VM))["warnings"] == []


async def test_a_container_always_warns_of_the_duplicate_host_name(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant: the warning only for a source with a host name or a network."""
    h = on(harness, fake_pve)
    assert h.ok(await clone(h, CT))["warnings"] == ["duplicate_hostname", "network_copied"]
    fake_pve.guest(200).config.pop("net0")
    fake_pve.guest(200).config.pop("hostname")
    assert h.ok(await clone(h, CT, new_vmid=251))["warnings"] == ["duplicate_hostname"]


async def test_the_warnings_come_from_the_one_config_read(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """CL-16: no extra read. Mutant: a second config read for the warnings."""
    h = on(harness, fake_pve)
    fake_pve.guest(101).config.update({"onboot": 1, "protection": 1})
    h.ok(await clone(h, VM))
    assert [(r.method, r.path) for r in fake_pve.requests] == [
        ("GET", RES),  # the call's own check
        ("GET", RES),  # the handler's check on a new read (the answer may have taken minutes)
        ("GET", STORAGES),
        ("GET", CONFIG_PATH[VM]),
        ("GET", STATUS),  # the probe: can the token see other users' tasks on the node
        ("GET", TASKS),
        ("GET", "/cluster/nextid"),  # T-267: the free-number read, last before the request
        ("POST", CLONE_PATH[VM]),
    ]


async def test_hostile_text_in_the_source_never_reaches_the_result_or_the_audit(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path
) -> None:
    """CL-16 canary. The hostile name, description, host name and tags of the source."""
    cfg = fake_pve.guest(101).config
    cfg.update({"name": CANARY, "description": CANARY, "tags": CANARY, "onboot": 1})
    fake_pve.guest(200).config.update({"hostname": CANARY, "description": CANARY})
    h = on(harness, fake_pve, include_untrusted_text=True)
    results = [await clone(h, VM), await clone(h, CT)]
    for result in results:
        assert CANARY not in json.dumps(h.ok(result))
    assert CANARY not in (tmp_path / "audit.jsonl").read_text()


# ---------------------------------------------------------------- the permission refusal (CL-17)


@BOTH
async def test_the_network_permission_refusal_has_a_fixed_hint_and_one_post(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, tool: str
) -> None:
    """Mutants: the hint dropped; Proxmox's wording echoed; the call retried."""
    fake_pve.require_sdn_use = True
    h = on(harness, fake_pve)
    result = await clone(h, tool)
    assert h.error_code(result) == "permission_denied"
    assert message(h, result) == SDN_USE_DENIED_TEXT
    assert "setup guide, clone network role" in SDN_USE_DENIED_TEXT
    assert "localnetwork" not in json.dumps(result.structured_content)
    assert len(posts(fake_pve)) == 1
    assert result.structured_content["error"].get("outcome_unknown") is None


async def test_a_guest_without_a_network_device_is_not_refused(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.require_sdn_use = True
    fake_pve.guest(101).config.pop("net0")
    h = on(harness, fake_pve)
    h.ok(await clone(h, VM))


async def test_with_the_privilege_the_clone_is_accepted(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.require_sdn_use = True
    fake_pve.state.permissions = {
        "/vms": {"VM.Audit": 1},
        "/sdn/zones/localnetwork/vmbr0": {"SDN.Use": 1},
    }
    h = on(harness, fake_pve)
    h.ok(await clone(h, VM))


async def test_another_refusal_keeps_the_generic_text(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant: every 403 of a clone given the network hint."""
    fake_pve.inject(Status(403, "Permission check failed (/vms/101, VM.Clone)"), method="POST")
    h = on(harness, fake_pve)
    result = await clone(h, VM)
    assert h.error_code(result) == "permission_denied"
    assert message(h, result) != SDN_USE_DENIED_TEXT
    assert "VM.Clone" not in json.dumps(result.structured_content)


@pytest.mark.parametrize(
    "reason",
    [
        "Permission check failed (/pool/SDN.Use, VM.Allocate)",
        "Permission check failed (/pool/x, SDN.Use)",
        "Permission check failed (/vms/101, VM.Clone|SDN.Use)",
        "Permission check failed (/storage/SDN.Use, Datastore.AllocateSpace)",
        "Permission check failed (/nodes/pve1/sdn/zones/z/b, SDN.Use)",
        "Permission check failed (/sdn, SDN.Audit) SDN.Use",
        "SDN.Use Permission check failed (/pool/dev, VM.Allocate)",
        "Permission check failed (/sdn/zones/z/b, VM.Allocate)",
        "Permission check failed (/sdn/zones/z/b, NotSDN.Use)",
    ],
    ids=[
        "pool-named-sdn-use",
        "pool-path-with-sdn-use-privilege",
        "guest-path-alternatives",
        "storage-named-sdn-use",
        "sdn-in-the-middle",
        "text-after-the-list",
        "text-before",
        "sdn-path-other-privilege",
        "privilege-name-contains-it",
    ],
)
async def test_the_network_hint_needs_an_sdn_path_and_the_privilege_in_its_list(
    harness: HarnessFactory, fake_pve: FakePVE, reason: str
) -> None:
    """Review F-5: a pool, storage or guest name that carries `SDN.Use` cannot choose the hint.
    Mutant: the hint chosen by the substring in any 403."""
    fake_pve.inject(Status(403, reason), method="POST")
    h = on(harness, fake_pve)
    result = await clone(h, VM)
    assert h.error_code(result) == "permission_denied"
    assert message(h, result) != SDN_USE_DENIED_TEXT


@pytest.mark.parametrize(
    "reason",
    [
        "Permission check failed (/sdn/zones/localnetwork/vmbr0, SDN.Use)",
        "Permission check failed (/sdn/zones/z/vnet1, SDN.Use|SDN.Allocate)",
    ],
)
async def test_the_network_hint_is_given_for_the_proxmox_form(
    harness: HarnessFactory, fake_pve: FakePVE, reason: str
) -> None:
    fake_pve.inject(Status(403, reason), method="POST")
    h = on(harness, fake_pve)
    result = await clone(h, VM)
    assert message(h, result) == SDN_USE_DENIED_TEXT


# ---------------------------------------------------------------- a number the token cannot see
#
# Live check: the guest list hides a guest the token holds no VM.Audit on, so the pre-check
# lets its number through, the POST goes out and Proxmox refuses it at once with HTTP 500 and a
# status-line text that names the number and says it exists. Nothing is changed. The tools map
# that one shape (status exactly 500, the phrase `already exists`, the caller's own number as a
# whole number) to the answer for every other unusable number. Recorded forms: a VM, on PVE 8.4
# and PVE 9.3 (the status-line text is the same on both). The container form was NOT recorded
# by the lab: the container tool is tested with the VM form, since the rule reads only the phrase
# and the number; the lab must record the container wording.

HIDDEN = 102
RECORDED = "unable to create VM {n}: config file already exists"  # {n} is the number
TAKEN_TEXT = TargetNotAllowed().safe_message()


def hide(fake: FakePVE, vmid: int = HIDDEN) -> None:
    """The token holds no VM.Audit on this guest, so /cluster/resources has no row for it."""
    fake.state.permissions[f"/vms/{vmid}"] = {}


def blind(fake: FakePVE) -> None:
    """The free-number read (T-267) says "free" for every number, as if it could not see the guest.

    The tests below are for the second control, the mapping of Proxmox's refusal of the clone
    request itself; the pre-check that comes first is in ``test_clone_nextid.py``."""
    fake.inject(NextidFree(), method="GET", path="/cluster/nextid")


@BOTH
@pytest.mark.parametrize("lock", [None, "clone"], ids=["unlocked", "locked"])
@pytest.mark.parametrize("scope", ["vmids", "pools"])
async def test_a_hidden_taken_number_gets_the_text_of_not_available(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, lock: str | None, scope: str
) -> None:
    """BUG 2. Mutants: the mapping removed; the outcome-unknown text left active; Proxmox text or
    the number shown; a second request after the refusal."""
    hide(fake_pve)
    blind(fake_pve)
    if lock is not None:
        fake_pve.guest(HIDDEN).config["lock"] = lock
    extra: dict[str, Any] = {}
    over: dict[str, Any] = {"new_vmid": HIDDEN}
    if scope == "pools":
        fake_pve.guest({VM: 101, CT: 200}[tool]).pool = "dev"
        fake_pve.guest(HIDDEN).pool = "prod"
        extra = {"allowed_pools": ["dev"], "allowed_vmids": None}
        over["pool"] = "dev"
    h = on(harness, fake_pve, include_untrusted_text=True, **extra)
    result = await clone(h, tool, **over)
    assert h.error_code(result) == "target_not_allowed"
    error = result.structured_content["error"]
    assert error["message"] == TAKEN_TEXT
    assert set(error) == {"category", "code", "message", "correlation_id"}  # no outcome_unknown
    text = json.dumps(result.structured_content)
    assert not any(word in text for word in ("exist", "unable", "config file"))
    assert str(HIDDEN) not in error["message"]
    assert len(posts(fake_pve)) == 1  # exactly one request that changes anything: refused


async def test_the_answer_is_the_one_a_visible_taken_number_gets(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = on(harness, fake_pve)
    visible = await clone(h, VM, new_vmid=HIDDEN)  # a visible row: refused before any POST
    assert posts(fake_pve) == []
    hide(fake_pve)
    hidden = await clone(h, VM, new_vmid=HIDDEN)
    assert h.error_code(visible) == h.error_code(hidden) == "target_not_allowed"
    assert message(h, visible) == message(h, hidden)


FREE = 150  # a number nobody holds, in the allowed range
NEAR_MISSES = [
    pytest.param(400, RECORDED, FREE, id="status-400"),
    pytest.param(595, RECORDED, FREE, id="status-595"),
    pytest.param(502, RECORDED, FREE, id="status-502"),
    pytest.param(501, RECORDED, FREE, id="status-501"),
    pytest.param(500, RECORDED.replace("{n}", "151"), FREE, id="other-number"),
    pytest.param(500, RECORDED.replace("{n}", "1500"), FREE, id="number-then-digit"),
    pytest.param(500, RECORDED.replace("{n}", "2150"), FREE, id="digit-then-number"),
    pytest.param(500, RECORDED.replace("{n}", "1501"), FREE, id="digit-after"),
    pytest.param(500, RECORDED.replace("{n}", "1001"), 100, id="100-in-1001"),
    pytest.param(500, RECORDED.replace("{n}", "100"), 1000, id="1000-vs-100"),
    pytest.param(500, "unable to create VM {n}: config file does not exist", FREE, id="no-phrase"),
    pytest.param(500, "unable to create VM {n}: config file Already Exists", FREE, id="case"),
    pytest.param(500, "unable to create VM {n}: config file already exist", FREE, id="phrase"),
    pytest.param(500, "unable to create VM: config file already exists", FREE, id="no-number"),
    pytest.param(500, "storage 'x' already exists", FREE, id="phrase-only"),
    pytest.param(500, "unable to create VM {n}", FREE, id="number-only"),
    pytest.param(500, "", FREE, id="empty-reason"),
    pytest.param(500, "boom", FREE, id="other-500"),
]


@pytest.mark.parametrize(("status", "reason", "new_vmid"), NEAR_MISSES)
async def test_a_refusal_that_is_not_the_exact_shape_stays_an_upstream_error(
    harness: HarnessFactory, fake_pve: FakePVE, status: int, reason: str, new_vmid: int
) -> None:
    """BUG 2 near-misses. Mutants: the status test dropped (any status); the number test
    dropped; the number matched as a substring; the phrase test dropped; the phrase made
    case-blind."""
    if new_vmid == 100:  # the source's neighbour: a free number needs the guest moved off it
        del fake_pve.state.guests[100]
    fake_pve.inject(Status(status, reason.replace("{n}", str(new_vmid))), method="POST")
    h = on(harness, fake_pve, allowed_vmids=["100-1100"])
    result = await clone(h, VM, new_vmid=new_vmid)
    assert result.is_error
    error = result.structured_content["error"]
    assert error["code"] == "upstream_error"
    assert error["http_status"] == status
    assert error.get("outcome_unknown") is (True if status != 400 else None)
    assert len(posts(fake_pve)) == 1


async def test_the_match_reads_the_sanitized_reason_not_the_body(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant: the raw response body (or another errors key) matched instead of the reason."""
    fake_pve.inject(
        Status(500, "boom", errors={"newid": RECORDED.format(n=FREE)}),
        method="POST",
        path=CLONE_PATH[VM],
    )
    h = on(harness, fake_pve)
    result = await clone(h, VM, new_vmid=FREE)
    assert h.error_code(result) == "upstream_error"
    assert len(posts(fake_pve)) == 1


@pytest.mark.parametrize(
    "reason",
    [
        RECORDED.format(n=FREE),
        f"VM {FREE} already exists on node 'pve1'",
        "x" * 40 + f" CT {FREE} already exists",
    ],
    ids=["recorded", "short", "padded"],
)
async def test_other_wordings_with_the_phrase_and_the_number_map_too(
    harness: HarnessFactory, fake_pve: FakePVE, reason: str
) -> None:
    """The rule is the phrase plus the caller's own number, not one recorded sentence."""
    fake_pve.inject(Status(500, reason), method="POST", path=CLONE_PATH[VM])
    h = on(harness, fake_pve)
    assert h.error_code(await clone(h, VM, new_vmid=FREE)) == "target_not_allowed"
    assert len(posts(fake_pve)) == 1


async def test_the_audit_line_of_the_mapped_refusal_has_no_proxmox_text(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path
) -> None:
    """Mutant: the reason stored in the audit record."""
    hide(fake_pve)
    blind(fake_pve)
    h = on(harness, fake_pve)
    await clone(h, VM, new_vmid=HIDDEN)
    last = audit(tmp_path)[-1]
    assert last["error_code"] == "target_not_allowed"
    assert last["outcome"] == "denied"
    assert last["args"]["new_vmid"] == HIDDEN
    dump = json.dumps(last)
    assert not any(word in dump for word in ("exists", "unable", "config file"))


async def test_the_mapped_error_drops_the_proxmox_exception_from_its_chain(
    harness: HarnessFactory, fake_pve: FakePVE, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mutant: `raise ... from None` replaced by a plain raise or a chained one."""
    from proxmox_mcp import policy
    from proxmox_mcp.errors import to_client_error

    seen: list[BaseException] = []
    real = to_client_error

    def spy(exc: BaseException, **kw: Any) -> Any:
        seen.append(exc)
        return real(exc, **kw)

    monkeypatch.setattr(policy, "to_client_error", spy, raising=True)
    hide(fake_pve)
    blind(fake_pve)
    h = on(harness, fake_pve)
    await clone(h, VM, new_vmid=HIDDEN)
    (err,) = [e for e in seen if type(e).__name__ == "NewNumberTaken"]
    assert err.__cause__ is None
    assert err.__suppress_context__ is True


# ---------------------------------------------------------------- the audit record (CL-19)


@BOTH
async def test_the_audit_record_has_both_guests_the_pool_the_storage_and_the_upid(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, tool: str
) -> None:
    """Mutants: `new_vmid`, `pool` or `storage` left out of the audited arguments; no UPID."""
    fake_pve.state.permissions.setdefault("/pool", {})["Pool.Audit"] = 1
    h = on_pool(harness, fake_pve)
    out = h.ok(await clone(h, tool, pool="dev"))
    outcome = audit(tmp_path)[-1]
    a = BASE[tool]
    assert outcome["outcome"] == "success"
    assert outcome["args"] == {
        "node": NODE,
        "vmid": a["vmid"],
        "new_vmid": a["new_vmid"],
        "storage": STORE,
        "pool": "dev",
    }
    assert outcome["upid"] == out["task"]["upid"]
