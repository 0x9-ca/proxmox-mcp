"""Golden tier matrix (T-111; SR-09, SR-10, SR-14, SR-18).

``tests/fixtures/tier_tools.json`` lists the tool names of each tier by hand. Unlike the
``tools/list`` goldens it is never regenerated from ``src/``, so regenerating a golden
cannot move a tool to a lower tier unnoticed.

Covered elsewhere and not repeated: the annotation table for all tools and the goldens
(``test_mcp_surface.py``), unknown arguments and closed schemas for every tool
(``tests/unit/test_strict_arguments_dev.py``, SR-09 steps 1 to 3), and the exact change
each mutating tool makes (``test_abuse_cases.py`` control, SR-09 step 5).
"""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest
from mcp.client.client import Client
from mcp.shared.exceptions import MCPError
from tests.fakes.canary import SecretCanary
from tests.fakes.harness import HarnessFactory
from tests.fakes.pve import FakePVE
from tests.security.test_abuse_cases import CALLS, DESTRUCTIVE, Human

from proxmox_mcp.config import Settings
from proxmox_mcp.confirm import ElicitationConfirmer
from proxmox_mcp.server import startup

TIERS: dict[str, list[str]] = json.loads(
    (Path(__file__).parents[1] / "fixtures" / "tier_tools.json").read_text(encoding="ascii")
)
_LIFECYCLE = ("VM.Audit", "VM.PowerMgmt", "VM.Snapshot")
VM_PRIVILEGES = {
    "read": ("VM.Audit",),
    "lifecycle": _LIFECYCLE,
    "destructive": (
        *_LIFECYCLE,
        "VM.Snapshot.Rollback",
        "VM.Allocate",
        "VM.Config.Options",
        "VM.Config.CPU",
        "VM.Config.Memory",
    ),
}


@pytest.mark.parametrize("tier", ["read", "lifecycle", "destructive"])
async def test_start_up_registers_exactly_the_tools_of_the_tier(
    fake_pve: FakePVE, secret_canary: SecretCanary, tier: str
) -> None:
    fake_pve.state.permissions = {
        "/vms": dict.fromkeys(VM_PRIVILEGES[tier], 1),
        "/storage": {"Datastore.Audit": 1},
        "/nodes/pve1": {"Sys.Audit": 1},
    }
    started = await startup(
        environ={
            "PROXMOX_MCP_BASE_URL": "https://pve.test:8006",
            "PROXMOX_MCP_TOKEN_ID": secret_canary.token_id,
            "PROXMOX_MCP_TOKEN_SECRET": secret_canary.secret,
            "PROXMOX_MCP_TIER": tier,
        },
        transport=fake_pve.transport,
        stderr=io.StringIO(),
    )
    try:
        async with Client(started.server) as client:
            names = [t.name for t in (await client.list_tools()).tools]
    finally:
        await started.aclose()
    assert sorted(names) == TIERS[tier]


@pytest.mark.parametrize("tier", ["read", "lifecycle", "destructive"])
async def test_the_backup_switch_adds_exactly_its_tools_to_each_tier(
    fake_pve: FakePVE, secret_canary: SecretCanary, tier: str, tmp_path: Path
) -> None:
    """T-170b, T-258: the switch key is separate; the three tier lists stay as they are.

    The switch adds the read tool at every tier and, from tier ``lifecycle`` up, the lifecycle
    tool ``pve_create_backup`` (the group ``backup_switch_lifecycle`` of the fixture).
    """
    config = tmp_path / "backup.toml"
    config.write_text('backup_tools = true\nallowed_storages = ["backups"]\n', encoding="utf-8")
    config.chmod(0o600)
    fake_pve.state.permissions = {
        "/vms": dict.fromkeys(VM_PRIVILEGES[tier], 1),
        "/storage": {"Datastore.Audit": 1},
        "/nodes/pve1": {"Sys.Audit": 1},
    }
    started = await startup(
        config_path=config,
        environ={
            "PROXMOX_MCP_BASE_URL": "https://pve.test:8006",
            "PROXMOX_MCP_TOKEN_ID": secret_canary.token_id,
            "PROXMOX_MCP_TOKEN_SECRET": secret_canary.secret,
            "PROXMOX_MCP_TIER": tier,
        },
        transport=fake_pve.transport,
        stderr=io.StringIO(),
    )
    try:
        async with Client(started.server) as client:
            names = [t.name for t in (await client.list_tools()).tools]
    finally:
        await started.aclose()
    switch_tools = [
        *TIERS["backup_switch"],
        *(TIERS["backup_switch_lifecycle"] if tier != "read" else []),
    ]
    assert sorted(names) == sorted([*TIERS[tier], *switch_tools])
    groups = {"backup_switch", "backup_switch_lifecycle"}
    assert not set(TIERS["backup_switch"] + TIERS["backup_switch_lifecycle"]) & {
        n for k in TIERS if k not in groups for n in TIERS[k]
    }


CLONE_TOOLS = ["pve_clone_container", "pve_clone_vm"]


@pytest.mark.parametrize("tier", ["read", "lifecycle", "destructive"])
async def test_the_clone_switch_adds_exactly_its_two_tools_at_the_destructive_tier_only(
    fake_pve: FakePVE, secret_canary: SecretCanary, tier: str, tmp_path: Path
) -> None:
    """T-257: the switch is separate, needs two lists, and the clone tools are destructive tier.

    The names are written here, not read from the fixture, so the test does not depend on the
    Security-owned file. Mutants: the tools registered below destructive; registered with the
    switch off.
    """
    config = tmp_path / "clone.toml"
    config.write_text(
        'clone_tools = true\nallowed_storages = ["vmdisks"]\nallowed_vmids = ["100-299"]\n',
        encoding="utf-8",
    )
    config.chmod(0o600)
    fake_pve.state.permissions = {
        "/vms": dict.fromkeys(VM_PRIVILEGES[tier], 1),
        "/vms/100": {"VM.Clone": 1},  # never on the root: the check refuses that
        "/storage": {"Datastore.Audit": 1},
        "/storage/vmdisks": {"Datastore.AllocateSpace": 1},
        "/nodes/pve1": {"Sys.Audit": 1},
    }
    started = await startup(
        config_path=config,
        environ={
            "PROXMOX_MCP_BASE_URL": "https://pve.test:8006",
            "PROXMOX_MCP_TOKEN_ID": secret_canary.token_id,
            "PROXMOX_MCP_TOKEN_SECRET": secret_canary.secret,
            "PROXMOX_MCP_TIER": tier,
        },
        transport=fake_pve.transport,
        stderr=io.StringIO(),
    )
    try:
        async with Client(started.server) as client:
            names = [t.name for t in (await client.list_tools()).tools]
    finally:
        await started.aclose()
    extra = CLONE_TOOLS if tier == "destructive" else []
    assert sorted(names) == sorted([*TIERS[tier], *extra])
    # Not in a tier list; the fixture may carry them in its own switch group.
    assert not set(CLONE_TOOLS) & {
        n for key, group in TIERS.items() if key != "clone_switch_destructive" for n in group
    }


@pytest.mark.parametrize("tier", ["read", "lifecycle"])
async def test_calling_a_tool_of_a_higher_tier_by_name_does_nothing(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, tier: str
) -> None:
    h = harness(tier=tier)
    h.policy.confirmer = ElicitationConfirmer()
    hidden = sorted(set(TIERS["destructive"]) - set(TIERS[tier]))
    assert hidden
    human = Human()
    async with Client(h.server, elicitation_callback=human) as client:
        for tool in hidden:
            try:
                result = await client.call_tool(tool, CALLS[tool].args)
            except MCPError as exc:
                message = str(exc)
            else:
                assert result.is_error, tool
                message = "".join(getattr(c, "text", "") for c in result.content)
            assert "Unknown tool" in message, (tool, message)
    fake_pve.assert_no_requests()
    assert human.asked == []
    assert h.policy.rate_limiter.used == 0
    # No mutation was attempted: the only records are one `unknown` denial per call, which
    # name neither the tool nor any argument.
    lines = (tmp_path / "audit.jsonl").read_text().splitlines()
    assert len(lines) == len(hidden)
    for line in lines:
        record = json.loads(line)
        assert (record["event"], record["outcome"], record["tool"]) == (
            "outcome",
            "denied",
            "unknown",
        )
        assert record["error_code"] == "unknown_tool"
        assert record["args"] == {}
        assert not any(tool in line for tool in hidden)


async def _published(harness: HarnessFactory) -> dict[str, dict[str, Any]]:
    async with Client(harness(tier="destructive").server) as client:
        return {t.name: t.input_schema for t in (await client.list_tools()).tools}


def _types(schema: dict[str, Any], defs: dict[str, Any]) -> set[str]:
    """Every JSON type a property schema admits, following ``$ref`` and the combinators."""
    if "$ref" in schema:
        return _types(defs[schema["$ref"].rsplit("/", 1)[1]], defs)
    found = {schema["type"]} if "type" in schema else set()
    for combinator in ("anyOf", "oneOf", "allOf"):
        for member in schema.get(combinator, []):
            found |= _types(member, defs)
    return found


async def test_every_mutating_parameter_is_one_scalar(harness: HarnessFactory) -> None:
    """SR-18: one required node and VMID per call, and no list or object anywhere."""
    published = await _published(harness)
    mutating = sorted(set(TIERS["destructive"]) - set(TIERS["read"]))
    # SR-42 (M6): the one mutating tool without a `vmid`. Its guest is the one named by
    # the UPID, which policy extracts and checks against every allowlist; it is still one
    # required node and one required scalar.
    by_upid = {"pve_stop_task": {"node": {"string"}, "upid": {"string"}}}
    for tool in mutating:
        wanted = by_upid.get(tool, {"node": {"string"}, "vmid": {"integer"}})
        schema = published[tool]
        defs = schema.get("$defs", {})
        types = {name: _types(p, defs) for name, p in schema["properties"].items()}
        assert {name: types[name] for name in wanted} == wanted, tool
        assert set(wanted) <= set(schema["required"]), tool
        for name, found in types.items():
            assert found, (tool, name)  # an untyped parameter would take a list
            assert found <= {"string", "integer", "boolean", "null"}, (tool, name, found)


async def test_no_tool_takes_a_server_setting(harness: HarnessFactory) -> None:
    """SR-14: tier, allowlists, limits and the rest are fixed at start-up."""
    published = await _published(harness)
    settable = {
        (tool, name)
        for tool, schema in published.items()
        for name in schema.get("properties", {})
        if name in Settings.model_fields
    }
    assert settable == set()


@pytest.mark.parametrize("tool", DESTRUCTIVE)
async def test_destructive_call_with_unchecked_argument_names_is_refused(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """SR-09 step 4: with the middleware gone even a valid, approved call sends nothing."""
    h = harness(
        tier="destructive",
        clone_tools=True,  # the clone tools exist only with the switch (T-257)
        allowed_storages=["local-lvm"],
        allowed_vmids=["100-299"],
    )
    h.policy.confirmer = ElicitationConfirmer()
    h.server.middleware.pop()
    human = Human()
    async with Client(h.server, elicitation_callback=human) as client:
        result = await client.call_tool(tool, CALLS[tool].args)
    assert h.error_code(result) == "policy_denied"
    fake_pve.assert_no_requests()
    assert human.asked == []
