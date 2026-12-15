"""An unknown tool name returns the same error envelope as other refusals (T-248; SR-10, SR-14).

The supplied name is never echoed, a name from a tier or switch that is not enabled looks
identical to a name that does not exist, and hostile names change nothing.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import pytest
from tests.fakes.harness import HarnessFactory, ToolHarness
from tests.fakes.pve import FakePVE

from proxmox_mcp.tools import REGISTRY

HIGHER_TIER = "pve_delete_vm"  # destructive; the harness below enables read only
SWITCHED_OFF = "pve_list_backups"  # registered only with backup_tools
HOSTILE = [
    "",
    " ",
    "QQNOSUCHTOOL",
    "QQ" + "x" * 5000,
    "QQ\x00\x01\x1b[31m\r\n\u202e\u2028",
    "QQ\u00e9\u4e2d\U0001f600",
    "pve_list_vms ",
    " pve_list_vms",
    "PVE_LIST_VMS",
    "pve_list_vm",
    "pve_list_vmss",
    "pve_list_vms\x00",
    "pve-list-vms",
    "../pve_list_vms",
    "QQ{0}%s${HOME}",
]


def _payload(h: ToolHarness, result: Any) -> dict[str, Any]:
    assert result.is_error
    assert result.structured_content is not None
    err = dict(result.structured_content["error"])
    err.pop("correlation_id")
    return err


async def _reference(h: ToolHarness) -> dict[str, Any]:
    return _payload(h, await h.call("QQNOSUCHTOOL", {}))


async def test_unknown_name_is_the_error_envelope(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = harness(tier="read")
    result = await h.call("QQNOSUCHTOOL", {})
    assert result.is_error
    assert h.error_code(result) == "unknown_tool"
    assert result.structured_content is not None
    err = result.structured_content["error"]
    assert err["category"] == "not_found"
    assert err["correlation_id"]
    assert "QQNOSUCHTOOL" not in str(result.content) + str(result.structured_content)
    fake_pve.assert_no_requests()


@pytest.mark.parametrize("name", HOSTILE, ids=lambda n: repr(n)[:24])
async def test_hostile_names_return_one_envelope_without_echo(
    harness: HarnessFactory, fake_pve: FakePVE, name: str
) -> None:
    h = harness(tier="read")
    result = await h.call(name, {"QQARG": "QQVALUE"})
    assert _payload(h, result) == await _reference(h)
    text = str(result.content) + str(result.structured_content)
    for fragment in ("QQ", "x" * 20, "pve_list_vm", "\x00", "\x1b"):
        assert fragment not in text
    assert len(text) < 1000
    fake_pve.assert_no_requests()


async def test_higher_tier_and_switched_off_names_look_nonexistent(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = harness(tier="read")
    assert HIGHER_TIER in {s.name for s in REGISTRY.specs}
    assert HIGHER_TIER not in await h.tool_names()
    assert SWITCHED_OFF not in await h.tool_names()
    reference = await _reference(h)
    for name in (HIGHER_TIER, SWITCHED_OFF):
        result = await h.call(name, {})
        assert _payload(h, result) == reference
        assert name not in str(result.content) + str(result.structured_content)
    fake_pve.assert_no_requests()


async def test_a_registered_tool_still_runs(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    h = harness(tier="read")
    result = await h.call("pve_server_status", {})
    assert not result.is_error


def _audit_lines(tmp_path: Path) -> list[str]:
    path = tmp_path / "audit.jsonl"
    return path.read_text().splitlines() if path.exists() else []


@pytest.mark.parametrize("name", ["QQNOSUCHTOOL", "QQ\x00\x1b[31m\u202e", "pve_delete_vm", ""])
async def test_unknown_name_writes_one_record_without_the_name(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, name: str
) -> None:
    h = harness(tier="read")
    result = await h.call(name, {"QQARG": "QQVALUE"})
    assert h.error_code(result) == "unknown_tool"
    lines = _audit_lines(tmp_path)
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["event"] == "outcome"
    assert record["outcome"] == "denied"
    assert record["error_code"] == "unknown_tool"
    assert record["tool"] == "unknown"
    assert record["args"] == {}
    assert result.structured_content is not None
    assert record["correlation_id"] == result.structured_content["error"]["correlation_id"]
    for fragment in (name, "QQ", "pve_delete_vm", "\x1b"):
        if fragment:
            assert fragment not in lines[0]
    fake_pve.assert_no_requests()


async def test_a_registered_read_call_still_writes_no_record(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path
) -> None:
    h = harness(tier="read")
    assert not (await h.call("pve_server_status", {})).is_error
    assert _audit_lines(tmp_path) == []


async def test_a_failed_audit_write_still_answers_with_the_envelope(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    h = harness(tier="read")

    def boom(**_: Any) -> None:
        raise RuntimeError("QQAUDITDOWN")

    monkeypatch.setattr(h.policy.audit, "refused", boom)
    result = await h.call("QQNOSUCHTOOL", {"QQARG": "QQVALUE"})
    assert h.error_code(result) == "unknown_tool"
    assert "QQ" not in str(result.content) + str(result.structured_content)
    logged = [r for r in caplog.records if r.name == "proxmox_mcp.policy"]
    assert len(logged) >= 2  # the refusal line and the audit failure line
    for record in logged:
        text = record.getMessage() + repr(vars(record))
        assert "QQ" not in text


async def test_a_removed_tool_answers_as_unknown(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = harness(tier="read")
    removed = "pve_list_vms"
    assert removed in await h.tool_names()
    h.server.remove_tool(removed)
    assert removed not in await h.tool_names()
    result = await h.call(removed, {})
    assert h.error_code(result) == "unknown_tool"
    assert removed not in str(result.content) + str(result.structured_content)
    fake_pve.assert_no_requests()
    assert not (await h.call("pve_server_status", {})).is_error
