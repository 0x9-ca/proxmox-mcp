"""Every boolean tool argument is strict: only JSON true and false (QS-LIVE-2)."""

from __future__ import annotations

import typing
from typing import Any

import pytest
from mcp.client.client import Client
from pydantic import TypeAdapter, ValidationError
from tests.fakes.harness import HarnessFactory
from tests.fakes.pve import FakePVE

from proxmox_mcp.policy import ToolSpec
from proxmox_mcp.tools import REGISTRY

LENIENT = ["yes", "no", "true", "false", "on", "off", "1", "0", "t", "y", 1, 0, 1.0]


def _is_bool(ann: object) -> bool:
    while typing.get_origin(ann) is typing.Annotated:
        ann = typing.get_args(ann)[0]
    if typing.get_origin(ann) in (typing.Union, type(int | str)):
        members = [m for m in typing.get_args(ann) if m is not type(None)]
        return len(members) == 1 and _is_bool(members[0])
    return ann is bool


def _bool_params() -> list[tuple[str, str]]:
    return [
        (spec.name, name)
        for spec in REGISTRY.specs
        for name, p in spec.signature.parameters.items()
        if _is_bool(p.annotation)
    ]


def _spec(name: str) -> ToolSpec:
    return next(s for s in REGISTRY.specs if s.name == name)


def test_there_are_boolean_arguments_to_check() -> None:
    assert ("pve_list_tasks", "errors_only") in _bool_params()


@pytest.mark.parametrize(("tool", "param"), _bool_params())
def test_every_boolean_argument_refuses_lenient_values(tool: str, param: str) -> None:
    adapter: TypeAdapter[Any] = TypeAdapter(_spec(tool).signature.parameters[param].annotation)
    for value in LENIENT:
        with pytest.raises(ValidationError):
            adapter.validate_python(value)
    assert adapter.validate_python(True) is True
    assert adapter.validate_python(False) is False
    assert adapter.validate_json("true") is True
    assert adapter.validate_json("false") is False


@pytest.mark.parametrize("value", ["yes", "true", "1", 1, 0, "0"])
async def test_list_tasks_errors_only_refuses_lenient_values(
    harness: HarnessFactory, fake_pve: FakePVE, value: object
) -> None:
    h = harness()
    result = await h.call("pve_list_tasks", {"node": "pve1", "errors_only": value})
    assert result.is_error
    fake_pve.assert_no_requests()


async def test_boolean_schema_fields_all_belong_to_checked_arguments(
    harness: HarnessFactory,
) -> None:
    """Every ``boolean`` field of a published tool schema is one of the checked arguments."""
    checked = set(_bool_params())
    h = harness(tier="destructive", confirm_destructive="client")
    async with Client(h.server) as c:
        tools = (await c.list_tools()).tools
    seen = {
        (tool.name, name)
        for tool in tools
        for name, prop in tool.input_schema.get("properties", {}).items()
        if prop.get("type") == "boolean"
    }
    assert seen
    assert seen <= checked
