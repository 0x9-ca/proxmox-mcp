"""Every refusal of a new number gets one answer, and a caller cannot choose a second one (T-267).

The free-number read runs before the clone request. A number that is held by a guest the token
cannot see is refused at the read. If a caller could pick an argument that makes Proxmox refuse
the clone request itself, a free number would then get another answer than a held one, and the
pair of answers would tell the two apart without a guest being made. The `pool` argument was
such a choice when no pool list is set: it is not checked against anything there. It is now
refused before any request, with the one text every other unusable number gets.

Each test names the mutation it kills. "No request" means the fake saw nothing at all.
"""

from __future__ import annotations

from typing import Any

import pytest
from tests.fakes.harness import HarnessFactory
from tests.fakes.pve import FakePVE, Guest
from tests.tools.test_clone import (
    BOTH,
    CT,
    NODE,
    TAKEN_TEXT,
    VM,
    clone,
    hide,
    message,
    on,
    posts,
)

HELD = 160  # a guest of the other kind that the token cannot see
FREE = {VM: 150, CT: 250}  # nobody holds them, inside the allowed range
SOURCE = {VM: 101, CT: 200}


def hold_hidden(fake: FakePVE, tool: str) -> None:
    """A guest of the OTHER kind under `HELD`, with no row in the guest list."""
    kind = "lxc" if tool == VM else "qemu"
    config = {"hostname": "held"} if kind == "lxc" else {"name": "held"}
    fake.state.guests[HELD] = Guest(HELD, NODE, kind, "stopped", config)  # type: ignore[arg-type]
    hide(fake, HELD)


@BOTH
@pytest.mark.parametrize(
    "pool", ["dev", "nosuchpool", "x" * 64], ids=["listed-like", "absent", "long"]
)
async def test_a_pool_argument_without_a_pool_list_is_refused_before_any_request(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, pool: str
) -> None:
    """Mutants: the argument check dropped (the pool goes to Proxmox unchecked); the check only
    on one of the two tools; the check only for a pool that exists."""
    fake_pve.guest(SOURCE[tool]).pool = "dev"
    h = on(harness, fake_pve)  # a guest list, no pool list
    result = await clone(h, tool, pool=pool)
    assert h.error_code(result) == "target_not_allowed"
    assert message(h, result) == TAKEN_TEXT
    fake_pve.assert_no_requests()
    assert h.policy.rate_limiter.used == 0


@BOTH
async def test_no_pool_argument_still_clones_under_a_guest_list(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """The go-ahead beside the refusal above. Mutant: every clone refused without a pool list."""
    h = on(harness, fake_pve)
    out = h.ok(await clone(h, tool))
    assert out["task"]["pool"] is None
    assert len(posts(fake_pve)) == 1


@BOTH
async def test_a_pool_argument_under_a_pool_list_and_a_guest_list_is_still_accepted(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """Both lists set: the pool must be listed, and a listed one goes ahead. Mutant: the argument
    check refuses a pool whenever a guest list exists."""
    fake_pve.guest(SOURCE[tool]).pool = "dev"
    h = on(harness, fake_pve, allowed_pools=["dev"])
    out = h.ok(await clone(h, tool, pool="dev"))
    assert out["task"]["pool"] == "dev"
    assert len(posts(fake_pve)) == 1


@BOTH
@pytest.mark.parametrize(
    "refusal",
    [(500, "pool 'nosuchpool' does not exist"), (403, "Permission check failed"), (400, "bad")],
    ids=["no-such-pool", "no-right", "bad-request"],
)
async def test_a_refused_clone_request_cannot_tell_a_held_number_from_a_free_one(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, refusal: tuple[int, str]
) -> None:
    """The set-up in which Proxmox refuses the clone request whatever the number: with a guest
    list and no pool list the caller chose `pool` freely. Held and free numbers now get the same
    code and the same text, and no clone request goes out for either.

    Mutants: the argument check dropped (the held number is refused at the read, the free one
    at the request, with another code); the check moved behind the read (the read already went
    out for the held number)."""
    hold_hidden(fake_pve, tool)
    fake_pve.clone_refusal = refusal
    h = on(harness, fake_pve)
    held = await clone(h, tool, new_vmid=HELD, pool="nosuchpool")
    free = await clone(h, tool, new_vmid=FREE[tool], pool="nosuchpool")
    assert h.error_code(held) == h.error_code(free) == "target_not_allowed"
    assert message(h, held) == message(h, free) == TAKEN_TEXT
    assert posts(fake_pve) == []
    fake_pve.assert_no_requests()


@BOTH
async def test_every_refusal_of_a_new_number_has_one_code_and_one_text(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """Held by a hidden guest, held by a visible guest, outside the guest list, the source's own
    number, and a pool argument without a pool list: one code, one text, in every case.

    Mutant: any one of those refusals gets a text or a code of its own (for instance the pool
    refusal worded as a pool problem)."""
    hold_hidden(fake_pve, tool)
    fake_pve.state.guests[170] = Guest(170, NODE, "lxc", "stopped", {"hostname": "seen"})
    h = on(harness, fake_pve)
    cases: list[dict[str, Any]] = [
        {"new_vmid": HELD},
        {"new_vmid": 170},
        {"new_vmid": 900},
        {"new_vmid": SOURCE[tool]},
        {"new_vmid": FREE[tool], "pool": "dev"},
        {"new_vmid": HELD, "pool": "dev"},
    ]
    seen = set()
    for case in cases:
        result = await clone(h, tool, **case)
        seen.add((h.error_code(result), message(h, result)))
    assert seen == {("target_not_allowed", TAKEN_TEXT)}
    assert posts(fake_pve) == []
