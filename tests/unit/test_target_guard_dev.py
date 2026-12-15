"""Developer tests for target_guard.py and its declaration rules (T-116, D-02).

The echo is a wrong-target guard, not a security control; these tests are about
its exactness and that a destructive tool cannot be declared without it.
"""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import TypeAdapter

from proxmox_mcp.config import Tier
from proxmox_mcp.errors import InputValidationError
from proxmox_mcp.policy import ToolDeclarationError, ToolEnv, ToolRegistry
from proxmox_mcp.target_guard import (
    CONFIRM_FORMATS,
    ConfirmEcho,
    check_confirm,
    expected_confirm,
)
from proxmox_mcp.validation import VMID, GuestType, NodeName, SnapshotName

ARGS: dict[str, object] = {
    "node": NodeName("pve1"),
    "guest_type": GuestType.QEMU,
    "vmid": VMID(105),
    "snapname": SnapshotName("pre_up"),
}


@pytest.mark.parametrize(
    ("tool", "expected"),
    [
        ("pve_rollback_snapshot", "rollback qemu 105 on pve1 to pre_up"),
        ("pve_delete_snapshot", "delete snapshot pre_up of qemu 105 on pve1"),
        ("pve_delete_vm", "delete vm 105 on pve1"),
        ("pve_delete_container", "delete container 105 on pve1"),
        ("pve_update_vm_config", "update vm 105 on pve1"),
        ("pve_update_container_config", "update container 105 on pve1"),
    ],
)
def test_canonical_strings(tool: str, expected: str) -> None:
    assert expected_confirm(tool, ARGS) == expected
    check_confirm(tool, ARGS, expected)


@pytest.mark.parametrize(
    "given",
    [
        "Delete vm 105 on pve1",
        "delete vm 105 on PVE1",
        "delete vm 105 on pve1 ",
        " delete vm 105 on pve1",
        "delete vm 105 on pve1\n",
        "delete  vm 105 on pve1",
        "delete vm \uff11\uff10\uff15 on pve1",  # fullwidth digits: equal only after NFKC
        "delete vm 105 on pve1\u200b",
        "delete vm 106 on pve1",
        "delete container 105 on pve1",
        "",
        None,
        b"delete vm 105 on pve1",
    ],
)
def test_only_an_exact_match_passes(given: object) -> None:
    with pytest.raises(InputValidationError) as info:
        check_confirm("pve_delete_vm", ARGS, given)
    assert "105" not in info.value.safe_message()


def _declare(
    handler: Any, name: str = "pve_delete_vm", tier: Tier = Tier.DESTRUCTIVE
) -> ToolRegistry:
    registry = ToolRegistry()
    registry.tool(
        name,
        tier=tier,
        description="Test tool.",
        read_only=False,
        destructive=tier is Tier.DESTRUCTIVE,
        idempotent=False,
        open_world=False,
        targets={"node": "node", "vmid": "vmid"},
    )(handler)
    return registry


async def good(env: ToolEnv, node: NodeName, vmid: VMID, confirm: ConfirmEcho) -> None: ...


async def missing(env: ToolEnv, node: NodeName, vmid: VMID) -> None: ...


async def plain_str(env: ToolEnv, node: NodeName, vmid: VMID, confirm: str) -> None: ...


async def defaulted(
    env: ToolEnv, node: NodeName, vmid: VMID, confirm: ConfirmEcho = ""
) -> None: ...


async def unchecked_snapname(
    env: ToolEnv,
    node: NodeName,
    guest_type: GuestType,
    vmid: VMID,
    snapname: str,
    confirm: ConfirmEcho,
) -> None: ...


def test_a_destructive_tool_with_the_echo_declares() -> None:
    assert _declare(good).specs


@pytest.mark.parametrize(
    ("handler", "name", "tier", "match"),
    [
        (missing, "pve_delete_vm", Tier.DESTRUCTIVE, "ConfirmEcho"),
        (plain_str, "pve_delete_vm", Tier.DESTRUCTIVE, "ConfirmEcho"),
        (defaulted, "pve_delete_vm", Tier.DESTRUCTIVE, "ConfirmEcho"),
        (good, "pve_start_vm", Tier.DESTRUCTIVE, "canonical string"),
        (unchecked_snapname, "pve_delete_snapshot", Tier.DESTRUCTIVE, "canonical string"),
        (good, "pve_delete_vm", Tier.LIFECYCLE, "reserved"),
    ],
)
def test_declaration_rules(handler: Any, name: str, tier: Tier, match: str) -> None:
    with pytest.raises(ToolDeclarationError, match=match):
        _declare(handler, name, tier)


def _longest(kind: type[NodeName] | type[SnapshotName]) -> str:
    """The longest value the validator accepts."""
    accepted = []
    for length in range(1, 1024):
        try:
            accepted.append(kind("a" * length))
        except InputValidationError:
            continue
    return str(max(accepted, key=len))


@pytest.mark.parametrize("tool", sorted(CONFIRM_FORMATS))
def test_the_longest_canonical_string_fits(tool: str) -> None:
    longest: dict[str, object] = {
        "node": _longest(NodeName),
        "snapname": _longest(SnapshotName),
        "vmid": VMID(VMID.MAX),
        "new_vmid": VMID(VMID.MAX),
        "guest_type": max(GuestType, key=lambda g: len(g.value)),
    }
    expected = expected_confirm(tool, longest)
    assert TypeAdapter(ConfirmEcho).validate_python(expected) == expected
