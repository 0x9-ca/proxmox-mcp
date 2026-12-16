"""The last checks before a clone or a backup request hold in every flow (T-267, T-258.1).

The free-number read of the clone tools and the renewed guest check of the backup tool are
each the last step before a request that changes something. Their own test files run them in
one set-up: a guest ID list, no ``pool``, no ``name``, no ``wait``, a token that sees the node's
tasks. A change that leaves the check out in another set-up (a pool list, a ``pool`` or ``name``
argument, ``wait``, a token without sight of the node's tasks) passed every test before this
file. Each case below runs the refusal and the go-ahead in one of those set-ups; the go-ahead
shows the set-up itself is usable, so the refusal is the check's.

Mutants killed: the free-number read skipped under ``allowed_pools``; skipped with both lists
set; skipped under a node list; skipped when ``pool`` is given; skipped when ``name`` is given;
skipped for a token that cannot see the node's tasks; the same, each, with the read's failure or
a wrong answer treated as free (fail-open) in one set-up only; the refusal of a held number given
another code or text in one set-up only; the guest snapshot of the backup not renewed under a
guest ID list; not renewed with ``wait``.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import pytest
from tests.fakes.harness import HarnessFactory
from tests.fakes.pve import FakePVE, Guest, Json, Status, Timeout
from tests.tools import test_backup_create as backup
from tests.tools.test_clone import CT, NODE, TAKEN_TEXT, VM, clone, hide, on, posts
from tests.tools.test_clone_result import APPROVE, ask, confirmer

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
    Flow(
        "both-lists",
        settings={"allowed_pools": ["dev"]},
        arguments={"pool": "dev"},
        prepare=_source_in_pool,
    ),
    Flow("node-list", settings={"allowed_nodes": [NODE]}),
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
@pytest.mark.parametrize(
    ("fault", "code"),
    [
        (Status(500, "boom"), "upstream_error"),
        (Status(502, "bad gateway"), "upstream_error"),
        (Timeout(), "upstream_timeout"),
        (Json("999"), "upstream_invalid_data"),
        (Json(None), "upstream_invalid_data"),
    ],
    ids=["500", "502", "timeout", "another-number", "nothing"],
)
async def test_a_read_that_fails_or_is_not_the_number_sends_no_clone_in_every_flow(
    harness: HarnessFactory, fake_pve: FakePVE, flow: Flow, tool: str, fault: Any, code: str
) -> None:
    """Mutants: in one set-up only, a failed read, a timeout or an answer that is not the number
    is taken as free (the clone goes out). An answer that is not the number is the upstream-data
    error in every set-up (T-275.1); a taken number is `target_not_allowed` (the test below)."""
    flow.prepare(fake_pve, tool)
    fake_pve.inject(fault, method="GET", path=NEXTID)
    h = on(harness, fake_pve, **flow.settings)
    result = await clone(h, tool, new_vmid=FREE[tool], **flow.arguments)
    assert h.error_code(result) == code
    assert posts(fake_pve) == []


@pytest.mark.parametrize(("flow", "tool"), CASES)
async def test_every_refusal_of_a_new_number_is_one_answer_in_every_flow(
    harness: HarnessFactory, fake_pve: FakePVE, flow: Flow, tool: str
) -> None:
    """Held by a hidden guest, held by a visible guest, outside the lists, and the source's own
    number give one code and one text in each set-up. Mutant: in one set-up only, the refusal at
    the read has a code or text of its own."""
    flow.prepare(fake_pve, tool)
    _hold_hidden(fake_pve, tool)
    fake_pve.state.guests[170] = Guest(170, NODE, "lxc", "stopped", {"hostname": "seen"})
    h = on(harness, fake_pve, **flow.settings)
    answers = set()
    # Under a pool list alone no number range bounds the new number: 900 is not outside anything.
    outside = [] if "allowed_vmids" in flow.settings else [900]
    for number in (HELD, 170, SOURCE[tool], *outside):
        result = await clone(h, tool, new_vmid=number, **flow.arguments)
        answers.add((h.error_code(result), result.structured_content["error"]["message"]))
    assert answers == {("target_not_allowed", TAKEN_TEXT)}
    assert posts(fake_pve) == []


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


@pytest.mark.parametrize("tool", [VM, CT])
async def test_the_read_runs_after_a_question_that_a_person_answered(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """The confirmation mode that puts a question (not the client's own): the question is put
    for a held number too, and the read still refuses it after the answer, with no POST.

    This pins the order (question, read, the one request). No mutant of the read alone differs
    by confirmation mode: the read is in the handler, which the mode does not reach."""
    _hold_hidden(fake_pve, tool)
    h = confirmer(on(harness, fake_pve))
    result, asked = await ask(h, tool, APPROVE, new_vmid=HELD)
    assert h.error_code(result) == "target_not_allowed"
    assert result.structured_content["error"]["message"] == TAKEN_TEXT
    assert len(asked) == 1
    assert posts(fake_pve) == []
    assert [r.params for r in fake_pve.calls("GET", NEXTID)] == [{"vmid": str(HELD)}]
    result, asked = await ask(h, tool, APPROVE, new_vmid=FREE[tool])
    h.ok(result)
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
