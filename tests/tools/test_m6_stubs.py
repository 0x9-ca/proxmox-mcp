"""The eight M6 stub tools (T-153; T-152 sections 5.4 and C-9; SR-09, SR-10, SR-15, SR-32).

T-153 registers `pve_suspend_vm`, `pve_resume_vm`, `pve_stop_task`, the two metrics tools,
the two pending tools and `pve_list_cluster_resources` with their **final** declarations
(tier, hints, parameters, descriptions) so that the surface goldens are signed once, but
their bodies refuse to run. This module proves, for every stub:

* it is declared at the tier and with the hints Security wrote;
* a direct call at its own tier is refused as ``internal_error`` with the fixed
  "not implemented" message, and **no request** reaches Proxmox (fail closed);
* a strict xfail marks "the tool does its job". Each tool story deletes its stub, removes
  its name from ``M6_STUBS`` (tests/security/test_abuse_cases.py) and from the table below,
  and writes real tests; the strict xfail fails the moment the tool starts to work, so a
  finished tool cannot keep it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pytest
from tests.fakes.harness import HarnessFactory
from tests.fakes.pve import FakePVE, make_upid
from tests.security.test_abuse_cases import M6_STUBS

from proxmox_mcp.config import Tier
from proxmox_mcp.tools import REGISTRY

_TOKEN_ID = "mcp@pve!qa-canary"  # noqa: S105 - the harness's token ID, not a secret
_VM = {"node": "pve1", "vmid": 100}


@dataclass(frozen=True)
class Stub:
    tool: str
    tier: Tier
    hints: tuple[bool, bool, bool]
    """readOnlyHint, destructiveHint, idempotentHint (openWorldHint is always False)."""
    args: dict[str, Any]
    params: tuple[str, ...]


STUBS = (
    Stub("pve_suspend_vm", Tier.LIFECYCLE, (False, False, True), _VM,
         ("node", "vmid", "wait", "timeout_s")),
    Stub("pve_resume_vm", Tier.LIFECYCLE, (False, False, True), _VM,
         ("node", "vmid", "wait", "timeout_s")),
    Stub("pve_stop_task", Tier.LIFECYCLE, (False, True, True),
         {"node": "pve1", "upid": make_upid("pve1", "qmstart", "100", _TOKEN_ID)},
         ("node", "upid")),
    Stub("pve_get_vm_metrics", Tier.READ, (True, False, True), _VM,
         ("node", "vmid", "timeframe", "cf")),
    Stub("pve_get_container_metrics", Tier.READ, (True, False, True), {**_VM, "vmid": 200},
         ("node", "vmid", "timeframe", "cf")),
    Stub("pve_get_vm_pending", Tier.READ, (True, False, True), _VM, ("node", "vmid")),
    Stub("pve_get_container_pending", Tier.READ, (True, False, True), {**_VM, "vmid": 200},
         ("node", "vmid")),
    Stub("pve_list_cluster_resources", Tier.READ, (True, False, True), {"type": "vm"},
         ("type", "node")),
)  # fmt: skip
BY_NAME = {s.tool: s for s in STUBS}
IDS = [s.tool for s in STUBS]


def test_the_stub_table_is_the_set_the_other_suites_skip() -> None:
    assert {s.tool for s in STUBS} == M6_STUBS
    assert len(STUBS) == len(M6_STUBS) == 8


@pytest.mark.parametrize("stub", STUBS, ids=IDS)
def test_declaration_is_the_one_security_wrote(stub: Stub) -> None:
    spec = REGISTRY.get(stub.tool)
    assert spec is not None
    assert spec.tier is stub.tier
    ann = spec.annotations
    assert (ann.read_only_hint, ann.destructive_hint, ann.idempotent_hint) == stub.hints
    assert ann.open_world_hint is False
    assert tuple(spec.signature.parameters) == stub.params
    assert spec.mutating is (stub.tier is not Tier.READ)


@pytest.mark.parametrize("stub", STUBS, ids=IDS)
async def test_a_stub_refuses_to_run_and_sends_no_request(
    harness: HarnessFactory, fake_pve: FakePVE, stub: Stub
) -> None:
    h = harness(tier=stub.tier.value)
    result = await h.call(stub.tool, stub.args)
    assert h.error_code(result) == "internal_error"
    assert result.structured_content is not None
    message = str(result.structured_content["error"]["message"])
    assert message == f"{stub.tool} is declared but not implemented in this build."
    fake_pve.assert_no_requests()


@pytest.mark.parametrize(
    "stub", [s for s in STUBS if s.tier is not Tier.READ], ids=lambda s: s.tool
)
async def test_a_stub_is_absent_below_its_tier(harness: HarnessFactory, stub: Stub) -> None:
    below = "read" if stub.tier is Tier.LIFECYCLE else "lifecycle"
    assert stub.tool not in await harness(tier=below).tool_names()
    assert stub.tool in await harness(tier=stub.tier.value).tool_names()


@pytest.mark.parametrize(
    "stub",
    [
        pytest.param(
            s, id=s.tool, marks=pytest.mark.xfail(strict=True, reason="M6 stub: its story removes")
        )
        for s in STUBS
    ],
)
async def test_the_tool_does_its_job(harness: HarnessFactory, stub: Stub) -> None:
    """Placeholder for each tool story's real tests: fails (xfail) while the tool is a stub."""
    h = harness(tier=stub.tier.value, mutations_per_minute=60)
    h.ok(await h.call(stub.tool, stub.args))
