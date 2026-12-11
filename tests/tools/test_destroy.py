"""QA tests for ``pve_delete_vm`` and ``pve_delete_container`` (T-108; SR-09, SR-12, SR-16).

``test_destroy_dev.py`` covers the approved and declined calls, the exact query
parameters, closed parameters, annotations, the status and protection pre-checks,
single allowlists and upstream failures of the DELETE. Not repeated here.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx2
import pytest
from mcp.client.client import Client
from mcp_types import CallToolResult, InputRequiredResult
from tests.fakes.harness import HarnessFactory
from tests.fakes.pve import FakePVE
from tests.fixtures import hostile
from tests.tools.test_destroy_dev import (
    DELETE_CT,
    DELETE_VM,
    DELETES,
    MODES,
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
from proxmox_mcp.validation import VMID, NodeName


def assert_refused_by_schema(result: CallToolResult, field: str) -> None:
    """Refused by the type of *field*, before any tool code: a schema error, not a policy one."""
    assert result.is_error
    assert result.structured_content is None
    text = "".join(getattr(c, "text", "") for c in result.content)
    assert f"\n{field}\n" in text, text[:300]


def _echo(case: Case, **changes: Any) -> str:
    noun = "vm" if case.tool == "pve_delete_vm" else "container"
    a = {**case.args, **changes}
    return f"delete {noun} {a['vmid']} on {a['node']}"


# ---------------------------------------------------------------- tier: (SR-11)


@cases(DELETES)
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
    kwargs = {
        "node": NodeName(case.args["node"]),
        "vmid": VMID(case.args["vmid"]),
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
@cases(DELETES)
async def test_client_without_elicitation_is_refused_by_default(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, case: Case, mode: str
) -> None:
    h = destructive(harness)
    async with Client(h.server, mode=mode) as client:
        result = await client.call_tool(case.tool, case.args)
    assert error(result)["code"] == "declined"
    fake_pve.assert_no_requests()
    assert case.args["vmid"] in fake_pve.state.guests
    assert [r["outcome"] for r in audit(tmp_path)] == ["declined"]


@cases(DELETES)
async def test_client_mode_still_refuses_a_running_guest(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, case: Case
) -> None:
    fake_pve.guest(case.args["vmid"]).status = "running"
    h = destructive(harness, confirm_destructive="client")
    assert h.error_code(await h.call(case.tool, case.args)) == "policy_denied"
    assert sent(fake_pve) == [("GET", case.reads[0])]
    assert case.args["vmid"] in fake_pve.state.guests
    assert audit(tmp_path)[-1]["confirmation"] == "client"


# ---------------------------------------------------------------- identifiers and target


@pytest.mark.parametrize(
    ("field", "value"),
    [
        pytest.param(kind, i.value, id=f"{kind}-{i.id}")
        for kind in ("node", "vmid")
        for i in hostile.invalid_identifiers(kind, include_overlong=False)
    ],
)
async def test_hostile_target_never_reaches_the_prompt_or_proxmox(
    harness: HarnessFactory, fake_pve: FakePVE, field: str, value: Any
) -> None:
    """Both tools share one handler signature, so the corpus runs on the VM tool only."""
    h = destructive(harness)
    args = {**DELETE_VM.args, field: value}
    args["confirm"] = f"delete vm {args['vmid']} on {args['node']}"[:128]
    asked: list[str] = []
    result = await call(h, DELETE_VM, args=args, asked=asked)
    assert_refused_by_schema(result, field)
    assert asked == []
    assert h.policy.rate_limiter.used == 0
    fake_pve.assert_no_requests()


@pytest.mark.parametrize("wrong", ["vmid", "node", "sibling-tool", "missing"])
@cases(DELETES)
async def test_echo_for_another_deletion_is_refused(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, case: Case, wrong: str
) -> None:
    other = DELETE_CT if case is DELETE_VM else DELETE_VM
    args = dict(case.args)
    if wrong == "vmid":
        args["confirm"] = _echo(case, vmid=case.args["vmid"] + 1)
    elif wrong == "node":
        args["confirm"] = _echo(case, node="pve3")
    elif wrong == "sibling-tool":
        args["confirm"] = _echo(other, node=args["node"], vmid=args["vmid"])
    else:
        del args["confirm"]
    asked: list[str] = []
    result = await call(destructive(harness), case, args=args, asked=asked)
    if wrong == "missing":
        assert_refused_by_schema(result, "confirm")
    else:
        assert error(result)["code"] == "invalid_input"
    assert asked == []
    fake_pve.assert_no_requests()


@cases(DELETES)
async def test_both_allowlists_admit_only_the_listed_guest(
    harness: HarnessFactory, fake_pve: FakePVE, case: Case
) -> None:
    """Node and VMID must both be listed; one of the two is not enough (SR-12)."""
    node, vmid = case.args["node"], case.args["vmid"]
    h = destructive(harness, allowed_nodes=[node], allowed_vmids=[vmid])
    for changes in ({"vmid": vmid + 1}, {"node": "pve3"}):
        args = {**case.args, **changes, "confirm": _echo(case, **changes)}
        assert error(await call(h, case, args=args))["code"] == "target_not_allowed"
    fake_pve.assert_no_requests()
    h.ok(await call(h, case))
    assert sent(fake_pve) == case.requests


@pytest.mark.parametrize(
    ("case", "changes"),
    [
        pytest.param(DELETE_VM, {"vmid": 201, "node": "pve2"}, id="vm-tool-on-a-container"),
        pytest.param(DELETE_CT, {"vmid": 101, "node": "pve1"}, id="container-tool-on-a-vm"),
        pytest.param(DELETE_VM, {"node": "pve2"}, id="vm-on-another-node"),
    ],
)
async def test_a_guest_not_at_the_named_place_is_not_deleted(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tmp_path: Path,
    case: Case,
    changes: dict[str, Any],
) -> None:
    """No lookup by VMID alone and no fallback to the other guest kind."""
    args = {**case.args, **changes, "confirm": _echo(case, **changes)}
    guest = fake_pve.guest(args["vmid"])
    guest.status = "stopped"
    kind = "qemu" if case is DELETE_VM else "lxc"
    err = error(await call(destructive(harness), case, args=args))
    assert err["code"] == "upstream_error"
    assert "outcome_unknown" not in err
    assert sent(fake_pve) == [
        ("GET", f"/nodes/{args['node']}/{kind}/{args['vmid']}/status/current")
    ]
    assert fake_pve.state.guests[args["vmid"]] is guest
    assert audit(tmp_path)[-1]["outcome"] == "error"


# ---------------------------------------------------------------- Proxmox refuses the DELETE


@pytest.mark.parametrize("change", ["protect", "start"])
@cases(DELETES)
async def test_proxmox_refusal_after_the_pre_checks_is_reported(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, case: Case, change: str
) -> None:
    """The pre-checks are not atomic (P-4): the guest changes just before the DELETE."""
    guest = fake_pve.guest(case.args["vmid"])

    class ChangeThenPassOn:
        async def respond(self, request: httpx2.Request) -> httpx2.Response | None:
            if change == "protect":
                guest.config["protection"] = 1
            else:
                guest.status = "running"
            return None  # the fake's own DELETE route answers

    fake_pve.inject(ChangeThenPassOn(), method="DELETE")
    result = await call(destructive(harness), case)
    err = error(result)
    assert (err["code"], err["outcome_unknown"]) == ("upstream_error", True)
    assert sent(fake_pve) == case.requests
    assert fake_pve.state.guests[case.args["vmid"]] is guest
    outcome = audit(tmp_path)[-1]
    assert (outcome["outcome"], outcome["http_status"], outcome["upid"]) == ("error", 500, None)
    # Proxmox's reason text is not part of the server-authored message or the audit.
    reason = "is protected" if change == "protect" else "destroy failed"
    server_text = {k: v for k, v in err.items() if k != "untrusted_text"}
    assert reason not in str(server_text)
    assert reason not in (tmp_path / "audit.jsonl").read_text()


# ---------------------------------------------------------------- longest valid identifiers


async def test_longest_valid_target_can_be_confirmed(harness: HarnessFactory) -> None:
    args = {"node": "n" * 63, "vmid": 999999999}
    args["confirm"] = _echo(DELETE_CT, **args)
    asked: list[str] = []
    await call(destructive(harness), DELETE_CT, args=args, asked=asked)
    assert len(asked) == 1
