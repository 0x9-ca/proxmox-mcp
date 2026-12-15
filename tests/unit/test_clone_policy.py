"""The ``new_vmid`` target kind: declaration rules, allowlist and lock key (T-257, CL-08, CL-09).

Policy half of the clone tools, with stand-in handlers: no clone tool is needed here. Each test
names the mutation it kills.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import pytest

from proxmox_mcp.config import Settings, Tier
from proxmox_mcp.errors import PolicyDenied, TargetNotAllowed
from proxmox_mcp.guards import MutationGuard, _lock_keys
from proxmox_mcp.policy import (
    MutationRequest,
    Policy,
    ToolDeclarationError,
    ToolEnv,
    ToolRegistry,
)
from proxmox_mcp.target_guard import ConfirmEcho
from proxmox_mcp.validation import VMID, NodeName

NAME = "pve_clone_vm"


def _registry() -> ToolRegistry:
    return ToolRegistry(allowed_names={NAME})


def _declare(
    registry: ToolRegistry, *, targets: Mapping[str, Any] | None = None, **annotations: Any
) -> None:
    async def handler(
        env: ToolEnv, node: NodeName, vmid: VMID, new_vmid: VMID, confirm: ConfirmEcho
    ) -> dict[str, object]:
        del env, node, vmid, new_vmid, confirm
        return {}

    del annotations
    registry.tool(
        NAME,
        tier=Tier.DESTRUCTIVE,
        description="Test tool.",
        read_only=False,
        destructive=True,
        idempotent=False,
        open_world=False,
        targets=targets or {"node": "node", "vmid": "vmid", "new_vmid": "new_vmid"},
    )(handler)


def _settings(**extra: Any) -> Settings:
    return Settings.model_validate(
        {
            "base_url": "https://pve.test:8006",
            "token_id": "mcp@pve!clone",
            "tier": "destructive",
            **extra,
        }
    )


def _request(spec: Any, settings: Settings, **args: object) -> MutationRequest:
    return MutationRequest(
        spec=spec,
        args=args,
        target="",
        correlation_id="c" * 8,
        settings=settings,
        client_supports_elicitation=False,
    )


# ---------------------------------------------------------------- declaration


def test_a_new_vmid_target_is_declared_with_the_vmid_type() -> None:
    registry = _registry()
    _declare(registry)
    spec = registry.get(NAME)
    assert spec is not None
    assert spec.targets == {"node": "node", "vmid": "vmid", "new_vmid": "new_vmid"}


def test_a_vmid_parameter_must_be_a_declared_target() -> None:
    """Mutant: the rule that every VMID-typed parameter is declared stops covering new_vmid."""
    registry = _registry()
    with pytest.raises(ToolDeclarationError, match="must be declared in targets"):
        _declare(registry, targets={"node": "node", "vmid": "vmid"})


def test_the_new_vmid_target_must_be_typed_vmid() -> None:
    registry = _registry()

    async def handler(
        env: ToolEnv, node: NodeName, vmid: VMID, new_vmid: int, confirm: ConfirmEcho
    ) -> dict[str, object]:
        del env, node, vmid, new_vmid, confirm
        return {}

    with pytest.raises(ToolDeclarationError, match="must be typed VMID"):
        registry.tool(
            NAME,
            tier=Tier.DESTRUCTIVE,
            description="Test tool.",
            read_only=False,
            destructive=True,
            idempotent=False,
            open_world=False,
            targets={"node": "node", "vmid": "vmid", "new_vmid": "new_vmid"},
        )(handler)


def test_the_new_vmid_target_must_be_one_scalar() -> None:
    """SR-18. Mutant: the collection check skipped for the new kind."""
    registry = _registry()

    async def handler(
        env: ToolEnv, node: NodeName, vmid: VMID, new_vmid: list[VMID], confirm: ConfirmEcho
    ) -> dict[str, object]:
        del env, node, vmid, new_vmid, confirm
        return {}

    with pytest.raises(ToolDeclarationError, match="single value"):
        registry.tool(
            NAME,
            tier=Tier.DESTRUCTIVE,
            description="Test tool.",
            read_only=False,
            destructive=True,
            idempotent=False,
            open_world=False,
            targets={"node": "node", "vmid": "vmid", "new_vmid": "new_vmid"},
        )(handler)


def test_the_new_vmid_target_cannot_be_optional() -> None:
    """A mutation has required targets only (SR-18)."""
    registry = _registry()

    async def handler(
        env: ToolEnv,
        node: NodeName,
        vmid: VMID,
        confirm: ConfirmEcho,
        new_vmid: VMID | None = None,
    ) -> dict[str, object]:
        del env, node, vmid, new_vmid, confirm
        return {}

    with pytest.raises(ToolDeclarationError, match="required targets only"):
        registry.tool(
            NAME,
            tier=Tier.DESTRUCTIVE,
            description="Test tool.",
            read_only=False,
            destructive=True,
            idempotent=False,
            open_world=False,
            targets={"node": "node", "vmid": "vmid", "new_vmid": "new_vmid"},
        )(handler)


# ---------------------------------------------------------------- allowlist


async def test_the_new_vmid_is_checked_against_allowed_vmids() -> None:
    """Mutant: the new target kind skipped by `check_targets`."""
    registry = _registry()
    _declare(registry)
    spec = registry.get(NAME)
    assert spec is not None
    settings = _settings(allowed_vmids=["100-110"])
    policy = Policy(settings, client=None, audit=None)  # type: ignore[arg-type]
    args = {"node": "pve1", "vmid": 100}
    await policy.check_targets(spec, {**args, "new_vmid": 105})
    for outside in (99, 111, 200):
        with pytest.raises(TargetNotAllowed):
            await policy.check_targets(spec, {**args, "new_vmid": outside})


async def test_the_new_vmid_is_not_a_guest_that_exists() -> None:
    """With pools set the source is looked up, the new number is not: no snapshot is needed
    for it. Mutant: the new number passed through the pool snapshot (`require`) as a guest."""
    registry = _registry()
    _declare(registry)
    spec = registry.get(NAME)
    assert spec is not None
    settings = _settings(allowed_pools=["lab"])

    class Client:
        async def guest_snapshot(self, **_: object) -> Any:
            from proxmox_mcp.pools import GuestSnapshot

            return GuestSnapshot.from_upstream(
                [{"type": "qemu", "vmid": 100, "node": "pve1", "pool": "lab"}]
            )

    policy = Policy(settings, client=Client(), audit=None)  # type: ignore[arg-type]
    await policy.check_targets(spec, {"node": "pve1", "vmid": 100, "new_vmid": 150})


# ---------------------------------------------------------------- the lock key


def test_both_guest_numbers_are_lock_keys() -> None:
    """Mutant: lock only the source."""
    registry = _registry()
    _declare(registry)
    spec = registry.get(NAME)
    assert spec is not None
    request = _request(spec, _settings(), node="pve1", vmid=100, new_vmid=150)
    assert _lock_keys(request) == frozenset({"vmid=100", "vmid=150"})


async def test_a_call_naming_either_number_is_refused_while_one_runs() -> None:
    """The new number shares the namespace of every other guest tool.

    Mutants: lock only the source; give the new number its own key namespace."""
    registry = _registry()
    _declare(registry)
    spec = registry.get(NAME)
    assert spec is not None
    guard = MutationGuard(4)
    first = _request(spec, _settings(), node="pve1", vmid=100, new_vmid=150)
    release = await guard(first)
    assert release is not None
    for vmid, new in ((100, 160), (120, 100), (150, 170), (130, 150)):
        other = _request(spec, _settings(), node="pve1", vmid=vmid, new_vmid=new)
        with pytest.raises(PolicyDenied, match="in progress"):
            await guard(other)
    free = _request(spec, _settings(), node="pve1", vmid=120, new_vmid=160)
    again = await guard(free)
    assert again is not None
    again()
    release()
    reopened = await guard(_request(spec, _settings(), node="pve1", vmid=100, new_vmid=150))
    assert reopened is not None
    reopened()
