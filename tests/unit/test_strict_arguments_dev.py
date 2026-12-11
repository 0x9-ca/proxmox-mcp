"""Unknown tool arguments are refused (T-098; SR-09, SR-31).

The refusal rests on the MCP SDK's server middleware. These tests drive every
production tool through a real client session, so an SDK that stops calling the
middleware, or changes the ``tools/list`` wire shape, fails here.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from mcp.client.client import Client
from tests.fakes.harness import HarnessFactory, ToolHarness
from tests.fakes.pve import FakePVE, make_upid

from proxmox_mcp.policy import ToolSpec
from proxmox_mcp.tools import REGISTRY

VALUES: dict[str, Any] = {
    "node": "pve1",
    "vmid": 100,
    "guest_type": "qemu",
    "snapname": "snap1",
    "storage": "local",
    "start": 0,
    "limit": 10,
    "upid": make_upid("pve1", "qmstart", "100"),
}
SPECS = pytest.mark.parametrize("spec", REGISTRY.specs, ids=lambda s: s.name)


def _valid_args(spec: ToolSpec) -> dict[str, Any]:
    return {
        name: VALUES[name] for name, p in spec.signature.parameters.items() if p.default is p.empty
    }


def _harness(harness: HarnessFactory, **settings: Any) -> ToolHarness:
    return harness(tier="lifecycle", **settings)


def _records(tmp_path: Path) -> list[dict[str, Any]]:
    path = tmp_path / "audit.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


@SPECS
async def test_every_tool_refuses_an_unknown_argument(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, spec: ToolSpec
) -> None:
    h = _harness(harness)
    result = await h.call(spec.name, {**_valid_args(spec), "skiplock": "QQSMUGGLED"})
    assert h.error_code(result) == "invalid_input"
    assert "QQSMUGGLED" not in str(result.content)
    assert "skiplock" not in str(result.content)
    fake_pve.assert_no_requests()
    records = _records(tmp_path)
    if not spec.mutating:
        assert records == []
        return
    [record] = records  # one refusal, no attempt
    assert (record["event"], record["outcome"], record["error_code"]) == (
        "outcome",
        "denied",
        "invalid_input",
    )
    assert "skiplock" not in json.dumps(record)
    assert "QQSMUGGLED" not in json.dumps(record)


@SPECS
async def test_the_same_call_without_it_is_not_refused(
    harness: HarnessFactory, spec: ToolSpec
) -> None:
    """The control for the test above: its arguments are otherwise valid."""
    result = await _harness(harness).call(spec.name, _valid_args(spec))
    error = (result.structured_content or {}).get("error", {})
    assert result.structured_content is not None, result.content
    assert error.get("code") != "invalid_input"


async def test_published_input_schemas_are_closed(harness: HarnessFactory) -> None:
    async with Client(_harness(harness).server) as client:
        tools = (await client.list_tools()).tools
    assert {t.name for t in tools} == {s.name for s in REGISTRY.specs}
    assert [t.name for t in tools if t.input_schema.get("additionalProperties") is not False] == []


@pytest.mark.parametrize("name", ["ctx", "env", "Node", "node "])
async def test_internal_and_lookalike_names_are_unknown(
    harness: HarnessFactory, fake_pve: FakePVE, name: str
) -> None:
    h = _harness(harness)
    result = await h.call("pve_list_vms", {name: "pve1"})
    assert h.error_code(result) == "invalid_input"
    fake_pve.assert_no_requests()


async def test_a_refusal_uses_no_quota_and_does_not_stick(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = _harness(harness, mutations_per_minute=1)
    guest = fake_pve.guest(100)
    guest.status = "running"
    args = {"node": guest.node, "vmid": guest.vmid}
    async with Client(h.server) as client:
        refused = await client.call_tool("pve_stop_vm", {**args, "force": True})
        assert h.error_code(refused) == "invalid_input"
        h.ok(await client.call_tool("pve_stop_vm", args))
