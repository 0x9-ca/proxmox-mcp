"""The last checks before a clone or a backup request hold in every flow (T-267, T-258.1).

The free-number read of the clone tools and the renewed guest check of the backup tool are
each the last step before a request that changes something. Their own test files run them in
one set-up: a guest ID list, no ``pool``, no ``name``, no ``wait``, a token that sees the node's
tasks. A change that leaves the check out in another set-up (a pool list, a ``pool`` or ``name``
argument, ``wait``, a token without sight of the node's tasks) passed every test before this
file. Each case below runs the refusal and the go-ahead in one of those set-ups; the go-ahead
shows the set-up itself is usable, so the refusal is the check's.

Mutants killed: the free-number read skipped under ``allowed_pools``; skipped when ``pool`` is
given; skipped when ``name`` is given; skipped for a token that cannot see the node's tasks; the
guest snapshot of the backup not renewed under a guest ID list; not renewed with ``wait``.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import pytest
from tests.fakes.harness import HarnessFactory
from tests.fakes.pve import FakePVE, Guest
from tests.tools import test_backup_create as backup
from tests.tools.test_clone import CT, NODE, TAKEN_TEXT, VM, clone, hide, on, posts

NEXTID = "/cluster/nextid"
SOURCE = {VM: 101, CT: 200}
FREE = {VM: 150, CT: 250}  # nobody holds them, inside the allowed range
HELD = 160  # a guest of the other kind that the token cannot see


def _nothing(fake: FakePVE, tool: str) -> None:
    del fake, tool


def _source_in_pool(fake: FakePVE, tool: str) -> None:
    fake.guest(SOURCE[tool]).pool = "dev"


def _blind(fake: FakePVE, tool: str) -> None:
    del tool
    fake.blind_nodes.add(NODE)


@dataclass(frozen=True)
class Flow:
    """One set-up of the clone tools: settings, extra arguments, a change to the fake."""

    id: str
    settings: dict[str, Any] = field(default_factory=dict)
    arguments: dict[str, Any] = field(default_factory=dict)
    prepare: Callable[[FakePVE, str], None] = _nothing
    tools: tuple[str, ...] = (VM, CT)


FLOWS = [
    Flow(
        "pool-list",
        settings={"allowed_pools": ["dev"], "allowed_vmids": None},
        arguments={"pool": "dev"},
        prepare=_source_in_pool,
    ),
    Flow("pool-argument-under-a-guest-list", arguments={"pool": "dev"}),
    Flow("name-argument", arguments={"name": "copy-1"}, tools=(VM,)),
    Flow("wait", arguments={"wait": True}),
    Flow("token-without-sight-of-node-tasks", prepare=_blind),
]
CASES = [pytest.param(flow, tool, id=f"{flow.id}-{tool}") for flow in FLOWS for tool in flow.tools]


def _hold_hidden(fake: FakePVE, tool: str) -> None:
    """A guest of the OTHER kind under `HELD`, with no row in the guest list."""
    kind = "lxc" if tool == VM else "qemu"
    config = {"hostname": "held"} if kind == "lxc" else {"name": "held"}
    fake.state.guests[HELD] = Guest(HELD, NODE, kind, "stopped", config)  # type: ignore[arg-type]
    hide(fake, HELD)


@pytest.mark.parametrize(("flow", "tool"), CASES)
async def test_a_number_held_by_a_hidden_guest_is_refused_before_any_post_in_every_flow(
    harness: HarnessFactory, fake_pve: FakePVE, flow: Flow, tool: str
) -> None:
    flow.prepare(fake_pve, tool)
    _hold_hidden(fake_pve, tool)
    h = on(harness, fake_pve, **flow.settings)
    result = await clone(h, tool, new_vmid=HELD, **flow.arguments)
    assert h.error_code(result) == "target_not_allowed"
    assert result.structured_content["error"]["message"] == TAKEN_TEXT
    assert posts(fake_pve) == []  # the read is the control, not Proxmox's own refusal
    assert [r.params for r in fake_pve.calls("GET", NEXTID)] == [{"vmid": str(HELD)}]


@pytest.mark.parametrize(("flow", "tool"), CASES)
async def test_a_free_number_goes_ahead_after_one_read_in_every_flow(
    harness: HarnessFactory, fake_pve: FakePVE, flow: Flow, tool: str
) -> None:
    flow.prepare(fake_pve, tool)
    _hold_hidden(fake_pve, tool)
    h = on(harness, fake_pve, **flow.settings)
    out = h.ok(await clone(h, tool, new_vmid=FREE[tool], **flow.arguments))
    assert out["task"]["new_vmid"] == FREE[tool]
    assert [r.params for r in fake_pve.calls("GET", NEXTID)] == [{"vmid": str(FREE[tool])}]
    assert len(posts(fake_pve)) == 1


# ---------------------------------------------------------------- the backup's renewed check

BACKUP_FLOWS = [
    pytest.param({"allowed_vmids": [100]}, {}, id="guest-list"),
    pytest.param({"allowed_vmids": ["100-199"], "allowed_nodes": [backup.NODE]}, {}, id="lists"),
    pytest.param({}, {"wait": True}, id="wait"),
    pytest.param({"allowed_vmids": [100]}, {"wait": True}, id="guest-list-and-wait"),
]


@pytest.mark.parametrize(("settings", "arguments"), BACKUP_FLOWS)
async def test_a_guest_locked_during_the_reads_is_not_backed_up_in_every_flow(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    settings: dict[str, Any],
    arguments: dict[str, Any],
) -> None:
    h = backup.on(harness, fake_pve, **settings)
    locked = backup.change_during_reads(
        fake_pve, lambda: fake_pve.guest(100).config.update(lock="backup")
    )
    result = await h.call(backup.TOOL, {**backup.ARGS, **arguments})
    assert h.error_code(result) == "backup_busy"
    assert locked.fired == 1  # the change happened between the first check and the request
    assert backup.posts(fake_pve) == []


@pytest.mark.parametrize(("settings", "arguments"), BACKUP_FLOWS)
async def test_an_unchanged_guest_is_backed_up_in_every_flow(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    settings: dict[str, Any],
    arguments: dict[str, Any],
) -> None:
    h = backup.on(harness, fake_pve, **settings)
    h.ok(await h.call(backup.TOOL, {**backup.ARGS, **arguments}))
    assert len(backup.posts(fake_pve)) == 1
