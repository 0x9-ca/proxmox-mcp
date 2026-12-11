"""QA tests for ``pve_rollback_snapshot`` and ``pve_delete_snapshot`` (T-107; SR-07, SR-09, SR-16).

``test_destroy_dev.py`` covers the approved and declined calls, the exact request
(``start=0``, no ``force``), closed parameters, annotations, the protection
pre-check and upstream failures of the change. Not repeated here.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from mcp.client.client import Client
from mcp_types import CallToolResult, InputRequiredResult
from tests.fakes.harness import HarnessFactory
from tests.fakes.pve import FakePVE
from tests.fixtures import hostile
from tests.tools.test_destroy import assert_refused_by_schema
from tests.tools.test_destroy_dev import (
    DELSNAP_CT,
    DELSNAP_VM,
    MODES,
    ROLLBACK_CT,
    ROLLBACK_VM,
    Case,
    audit,
    call,
    cases,
    destructive,
    error,
    sent,
)

from proxmox_mcp.policy import MutationRequest
from proxmox_mcp.tools import REGISTRY
from proxmox_mcp.validation import VMID, GuestType, NodeName, SnapshotName

SNAPSHOT_CASES = [ROLLBACK_VM, ROLLBACK_CT, DELSNAP_VM, DELSNAP_CT]
BOTH_TOOLS = [ROLLBACK_VM, DELSNAP_VM]


def names(fake: FakePVE, vmid: int) -> list[str]:
    return [s["name"] for s in fake.guest(vmid).snapshots]


# ---------------------------------------------------------------- tier: (SR-11)


@cases(BOTH_TOOLS)
async def test_direct_call_at_tier_lifecycle_asks_and_sends_nothing(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, case: Case
) -> None:
    """Registration is not the only gate: policy re-checks the tier on every call."""
    h = destructive(harness, tier="lifecycle", confirm_destructive="client")
    asked: list[str] = []

    async def approving(request: MutationRequest) -> bool | InputRequiredResult:
        asked.append(request.spec.name)
        return True

    h.policy.confirmer = approving
    spec = REGISTRY.get(case.tool)
    assert spec is not None
    kwargs: dict[str, Any] = {
        "node": NodeName(case.args["node"]),
        "guest_type": GuestType(case.args["guest_type"]),
        "vmid": VMID(case.args["vmid"]),
        "snapname": SnapshotName(case.args["snapname"]),
        "confirm": case.args["confirm"],
    }
    result = await h.policy.call(spec, kwargs, None)
    assert isinstance(result, CallToolResult)
    assert h.error_code(result) == "tier_not_enabled"
    assert asked == []
    assert h.policy.rate_limiter.used == 0
    fake_pve.assert_no_requests()
    assert [r["outcome"] for r in audit(tmp_path)] == ["denied"]


# ---------------------------------------------------------------- confirmation: (SR-16)


@MODES
@cases(SNAPSHOT_CASES)
async def test_client_without_elicitation_is_refused_by_default(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, case: Case, mode: str
) -> None:
    h = destructive(harness)
    before = names(fake_pve, case.args["vmid"])
    async with Client(h.server, mode=mode) as client:
        result = await client.call_tool(case.tool, case.args)
    assert error(result)["code"] == "declined"
    fake_pve.assert_no_requests()
    assert names(fake_pve, case.args["vmid"]) == before
    assert [r["outcome"] for r in audit(tmp_path)] == ["declined"]


@cases([ROLLBACK_VM, ROLLBACK_CT])
async def test_client_mode_skips_the_question_but_not_the_checks(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, case: Case
) -> None:
    h = destructive(harness, confirm_destructive="client", mutations_per_minute=100)
    wrong = {**case.args, "confirm": "yes"}
    assert h.error_code(await h.call(case.tool, wrong)) == "invalid_input"
    fake_pve.assert_no_requests()

    guest = fake_pve.guest(case.args["vmid"])
    guest.config["protection"] = 1
    assert h.error_code(await h.call(case.tool, case.args)) == "policy_denied"
    assert sent(fake_pve) == [("GET", case.reads[0])]

    del guest.config["protection"]
    fake_pve.reset_requests()
    h.ok(await h.call(case.tool, case.args))
    assert sent(fake_pve) == case.requests
    assert fake_pve.requests[-1].form() == {"start": ["0"]}
    assert audit(tmp_path)[-1]["confirmation"] == "client"


# ---------------------------------------------------------------- identifiers: (SR-07)


@pytest.mark.parametrize(
    "value",
    [pytest.param(i.value, id=i.id) for i in hostile.invalid_identifiers("snapshot")],
)
@cases(BOTH_TOOLS)
async def test_hostile_snapname_never_reaches_the_prompt_or_proxmox(
    harness: HarnessFactory, fake_pve: FakePVE, case: Case, value: str
) -> None:
    """The echo is rebuilt around the hostile name, so only the name's type can refuse it."""
    h = destructive(harness)
    confirm = case.args["confirm"].replace(case.args["snapname"], value)[:128]
    asked: list[str] = []
    args = {**case.args, "snapname": value, "confirm": confirm}
    result = await call(h, case, args=args, asked=asked)
    assert_refused_by_schema(result, "snapname")
    assert asked == []
    assert h.policy.rate_limiter.used == 0
    fake_pve.assert_no_requests()


@pytest.mark.parametrize("value", ["QEMU", "vm", "qemu/100", "../qemu", "lxc "])
@cases(BOTH_TOOLS)
async def test_guest_type_is_exactly_qemu_or_lxc(
    harness: HarnessFactory, fake_pve: FakePVE, case: Case, value: str
) -> None:
    h = destructive(harness)
    confirm = case.args["confirm"].replace("qemu", value)
    args = {**case.args, "guest_type": value, "confirm": confirm}
    assert_refused_by_schema(await call(h, case, args=args), "guest_type")
    fake_pve.assert_no_requests()


# ---------------------------------------------------------------- the right target


def _echo(tool: str, **changes: Any) -> str:
    a = {"guest_type": "qemu", "vmid": 100, "node": "pve1", "snapname": "pre_upgrade", **changes}
    if tool == "pve_rollback_snapshot":
        return "rollback {guest_type} {vmid} on {node} to {snapname}".format(**a)
    return "delete snapshot {snapname} of {guest_type} {vmid} on {node}".format(**a)


@pytest.mark.parametrize(
    "other",
    [{"snapname": "clean"}, {"vmid": 101}, {"node": "pve2"}, {"guest_type": "lxc"}, "sibling"],
    ids=["snapname", "vmid", "node", "guest_type", "sibling-tool"],
)
@cases(BOTH_TOOLS)
async def test_echo_for_another_operation_is_refused(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, case: Case, other: Any
) -> None:
    if other == "sibling":
        sibling = DELSNAP_VM if case is ROLLBACK_VM else ROLLBACK_VM
        confirm = _echo(sibling.tool)
    else:
        confirm = _echo(case.tool, **other)
    asked: list[str] = []
    result = await call(
        destructive(harness), case, args={**case.args, "confirm": confirm}, asked=asked
    )
    assert error(result)["code"] == "invalid_input"
    assert asked == []
    fake_pve.assert_no_requests()
    assert [r["outcome"] for r in audit(tmp_path)] == ["denied"]
    assert confirm not in (tmp_path / "audit.jsonl").read_text()


@cases(BOTH_TOOLS)
async def test_both_allowlists_admit_only_the_listed_guest(
    harness: HarnessFactory, fake_pve: FakePVE, case: Case
) -> None:
    """Node and VMID must both be listed; one of the two is not enough (SR-12)."""
    h = destructive(harness, allowed_nodes=["pve1"], allowed_vmids=[100])
    for changes in ({"vmid": 101}, {"node": "pve2"}):
        args = {**case.args, **changes, "confirm": _echo(case.tool, **changes)}
        assert error(await call(h, case, args=args))["code"] == "target_not_allowed"
    fake_pve.assert_no_requests()
    h.ok(await call(h, case))
    assert sent(fake_pve) == case.requests


@pytest.mark.parametrize(
    ("case", "path"),
    [
        (ROLLBACK_VM, "/nodes/pve1/lxc/100/config"),
        (DELSNAP_VM, "/nodes/pve1/lxc/100/snapshot/pre_upgrade"),
    ],
    ids=["rollback", "delete"],
)
async def test_wrong_guest_type_touches_no_snapshot(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, case: Case, path: str
) -> None:
    """The LXC route is used as given; there is no fallback to the QEMU guest of that ID."""
    before = names(fake_pve, 100)
    args = {**case.args, "guest_type": "lxc", "confirm": _echo(case.tool, guest_type="lxc")}
    err = error(await call(destructive(harness), case, args=args))
    assert err["code"] == "upstream_error"
    assert [r.path for r in fake_pve.requests] == [path]
    assert names(fake_pve, 100) == before
    assert audit(tmp_path)[-1]["outcome"] == "error"


# ---------------------------------------------------------------- longest valid identifiers


@pytest.mark.xfail(
    strict=True,
    reason="product bug: ConfirmEcho max_length=128 is shorter than the longest canonical string",
)
@cases(BOTH_TOOLS)
async def test_longest_valid_target_can_be_confirmed(
    harness: HarnessFactory, fake_pve: FakePVE, case: Case
) -> None:
    longest = {"node": "n" * 63, "vmid": 999999999, "snapname": "s" * 40}
    args = {**case.args, **longest, "confirm": _echo(case.tool, **longest)}
    asked: list[str] = []
    await call(destructive(harness), case, args=args, asked=asked)
    assert len(asked) == 1  # accepted as valid input: the human is asked
