"""Argument validation failures use the error envelope and echo no input (QS-LIVE-1)."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import pytest
from tests.fakes.harness import HarnessFactory, ToolHarness
from tests.fakes.pve import FakePVE, make_upid

SENTINEL = "ZZSENTINEL<b>9f3"
CASES: list[tuple[str, dict[str, Any], str]] = [
    ("pve_list_tasks", {"node": "pve1", "limit": SENTINEL}, "limit"),
    ("pve_list_tasks", {"node": "pve1", "errors_only": SENTINEL}, "errors_only"),
    ("pve_list_tasks", {"node": SENTINEL}, "node"),
    ("pve_list_tasks", {"node": 5}, "node"),
    ("pve_get_task_status", {"node": "pve1", "upid": SENTINEL}, "upid"),
    (
        "pve_get_task_status",
        {"node": "pve1", "upid": make_upid("pve2", "qmstart", "100")[:-3] + SENTINEL},
        "upid",
    ),
]


def _assert_envelope(h: ToolHarness, result: Any, field: str) -> dict[str, Any]:
    assert result.is_error
    payload = result.structured_content
    assert payload is not None
    err = payload["error"]
    assert err["category"] == "validation"
    assert err["code"] == "invalid_input"
    assert err["correlation_id"]
    if field:
        assert err["field"] == field
    text = result.content[0].text
    assert json.loads(text) == payload
    for blob in (text, json.dumps(payload)):
        assert SENTINEL not in blob
        assert "pydantic" not in blob.lower()
        assert "input_value" not in blob
        assert "http" not in blob.lower()
    assert isinstance(err, dict)
    return err


@pytest.mark.parametrize(("tool", "args", "field"), CASES)
async def test_invalid_arguments_return_the_envelope(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, args: dict[str, Any], field: str
) -> None:
    h = harness(tier="destructive", confirm_destructive="client")
    result = await h.call(tool, args)
    _assert_envelope(h, result, field)
    fake_pve.assert_no_requests()


@pytest.mark.parametrize("snapname", [SENTINEL, "a b", "-x", "1abc", ""])
async def test_bad_snapshot_name_returns_the_envelope(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, snapname: str
) -> None:
    h = harness(tier="destructive", confirm_destructive="client")
    result = await h.call(
        "pve_create_snapshot",
        {"node": "pve1", "guest_type": "qemu", "vmid": 100, "snapname": snapname},
    )
    err = _assert_envelope(h, result, "snapname")
    fake_pve.assert_no_requests()
    # Refused by the argument type: no audit record (SR-31, G-7).
    assert not (tmp_path / "audit.jsonl").exists() or not (tmp_path / "audit.jsonl").read_text()
    assert err["correlation_id"]


async def test_correlation_id_is_logged(
    harness: HarnessFactory, caplog: pytest.LogCaptureFixture
) -> None:
    h = harness()
    with caplog.at_level(logging.INFO):
        result = await h.call("pve_list_tasks", {"node": "pve1", "limit": SENTINEL})
    err = _assert_envelope(h, result, "limit")
    logged = [r for r in caplog.records if r.name == "proxmox_mcp.policy"]
    assert [getattr(r, "correlation_id", None) for r in logged] == [err["correlation_id"]]
    assert getattr(logged[0], "tool", None) == "pve_list_tasks"
    assert SENTINEL not in caplog.text


async def test_valid_call_is_unchanged(harness: HarnessFactory) -> None:
    h = harness()
    out = h.ok(await h.call("pve_list_tasks", {"node": "pve1"}))
    assert "tasks" in out
