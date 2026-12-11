"""Developer tests for the tool package layout and the documented pattern (T-050)."""

from __future__ import annotations

import importlib
from pathlib import Path
from typing import Annotated

import pytest
from pydantic import Field

import proxmox_mcp.tools as tools
from proxmox_mcp.config import Tier
from proxmox_mcp.output import (
    LIST_ITEMS_HARD_MAX,
    FreeTextStr,
    NameStr,
    PveBool,
    TagList,
    ToolOutput,
    UntrustedRecord,
    UntrustedText,
)
from proxmox_mcp.policy import KNOWN_TOOL_NAMES, REGISTRY

PACKAGE_DIR = Path(tools.__file__).parent


def test_module_list_matches_files() -> None:
    files = {p.stem for p in PACKAGE_DIR.glob("*.py") if not p.name.startswith("_")}
    assert files == set(tools.TOOL_MODULES)
    assert len(set(tools.TOOL_MODULES)) == len(tools.TOOL_MODULES)


def test_every_listed_module_is_imported() -> None:
    for name in tools.TOOL_MODULES:
        module = importlib.import_module(f"proxmox_mcp.tools.{name}")
        assert getattr(tools, name) is module


def test_production_registry_is_the_policy_registry() -> None:
    assert tools.REGISTRY is REGISTRY


def test_declared_tools_are_known_and_annotated_for_their_tier() -> None:
    specs = REGISTRY.specs
    assert specs
    assert {spec.name for spec in specs} <= KNOWN_TOOL_NAMES
    assert {Tier.READ, Tier.LIFECYCLE} <= {spec.tier for spec in specs}  # no arm is vacuous
    for spec in specs:
        ann = spec.annotations
        assert ann.open_world_hint is False, spec.name
        if spec.tier is Tier.READ:
            assert ann.read_only_hint is True, spec.name
            assert ann.destructive_hint is False, spec.name
        else:
            assert ann.read_only_hint is False, spec.name
        if spec.tier is Tier.DESTRUCTIVE:
            assert ann.destructive_hint is True, spec.name


def test_how_to_docstring_pattern_is_valid() -> None:
    """The output-model sketch in the package docstring must pass the output.py field checks."""

    class VmText(UntrustedText):
        description: FreeTextStr | None = None

    class VmSummary(UntrustedRecord):
        vmid: int
        name: NameStr | None = None
        tags: TagList = []  # noqa: RUF012 - pydantic copies defaults
        running: PveBool | None = None
        untrusted_text: VmText | None = None

    class VmList(ToolOutput):
        vms: Annotated[list[VmSummary], Field(max_length=LIST_ITEMS_HARD_MAX)]
        total: int
        truncated: bool

    raw = {"vmid": 100, "name": "web", "description": "hello", "cipassword": "x"}
    off = VmSummary.from_upstream({**raw, "untrusted_text": {"description": "hello"}})
    assert off.untrusted_text is None
    on = VmSummary.from_upstream(
        {**raw, "untrusted_text": {"description": "hello\x1b[1m"}}, include_untrusted_text=True
    )
    assert on.untrusted_text is not None
    assert on.untrusted_text.description == "hello"
    dumped = VmList(vms=[on], total=1, truncated=False).to_structured()
    assert "cipassword" not in str(dumped)
    assert dumped["vms"][0]["untrusted_text"] == {"description": "hello"}


def test_top_level_plain_string_field_is_refused() -> None:
    with pytest.raises(TypeError, match="ToolOutput fields may only be"):

        class Bad(ToolOutput):
            name: NameStr
