"""Probes from the v1.0.0 adversarial audit (reviews/V100_ADVERSARIAL_AUDIT.md).

Mocks only. These tests pin what the audit verified as sound. The reproduction of a
finding is added here together with its fix.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from tests.fakes.pve import FakePVE, Status
from tests.tools.conftest import HarnessFactory

from proxmox_mcp import logsetup


async def test_scope_allowlists_hide_other_nodes_and_guests(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Verified sound: no unscoped read tool names an out-of-scope node or guest."""
    hn = harness(allowed_nodes=["pve1"], allowed_vmids=["100"], tier="destructive")
    calls: list[tuple[str, dict[str, Any]]] = [
        ("pve_list_nodes", {}),
        ("pve_get_cluster_status", {}),
        ("pve_list_vms", {}),
        ("pve_list_containers", {}),
        ("pve_list_storage_content", {"node": "pve1", "storage": "local"}),
        ("pve_get_node_status", {"node": "pve1"}),
        ("pve_server_status", {}),
    ]
    hidden = ("pve2", "pve3", "db01", "build01", "dns01", "cache01")
    for name, args in calls:
        res = await hn.call(name, args)
        text = json.dumps(res.structured_content)
        assert not [h for h in hidden if h in text], name
    refused: list[tuple[str, dict[str, Any]]] = [
        ("pve_get_node_status", {"node": "pve2"}),
        ("pve_get_vm_status", {"node": "pve1", "vmid": 101}),
        ("pve_get_vm_status", {"node": "pve2", "vmid": 100}),
    ]
    for name, args in refused:
        assert (await hn.call(name, args)).is_error, name


# ---------------------------------------------------------------- second pass

CANARY = "0f0e0d0c-1111-2222-3333-444455556666"


async def test_registered_secret_is_masked_in_error_text(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Verified sound: the error path masks a registered secret and a token header."""
    logsetup.register_redaction_literal(CANARY)
    fake_pve.inject(
        Status(500, f"boom {CANARY}", errors={"x": f"PVEAPIToken=a@pve!b={CANARY}"}),
        method="GET",
        path="/nodes/pve1/qemu/100/status/current",
    )
    res = await harness().call("pve_get_vm_status", {"node": "pve1", "vmid": 100})
    assert res.is_error
    assert CANARY not in json.dumps(res.structured_content)
    assert CANARY not in "".join(getattr(c, "text", "") for c in res.content)


async def test_task_scope_hides_node_level_and_other_guest_tasks(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Verified sound: with a VMID allowlist, tasks without that guest's ID are refused."""
    hn = harness(allowed_vmids=["100"], include_untrusted_text=True)
    for task_type, task_id in (("aptupdate", ""), ("vzdump", ""), ("qmstart", "101")):
        task = fake_pve.add_task("pve1", task_type, task_id, log=["x"])
        for name, args in (
            ("pve_get_task_status", {"node": "pve1", "upid": task.upid}),
            ("pve_get_task_log", {"node": "pve1", "upid": task.upid, "start": 0, "limit": 5}),
        ):
            res = await hn.call(name, args)
            assert hn.error_code(res) == "target_not_allowed", (task_type, name)
        listed = hn.ok(await hn.call("pve_list_tasks", {"node": "pve1"}))
        assert task.upid not in json.dumps(listed)


HOSTILE_LINES = [
    "\x1b[31mred\x1b[0m \u202eevil\u202c zero\u200bwidth \ufeffbom",
    "line\r\nsplit\x00nul\x7f \u2028ls\u2029ps\x85nel",
    "forged \u2026[truncated]",
    "x" * 5000,
]


async def test_task_log_text_is_off_by_default_and_sanitised_when_on(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Verified sound: no log text in default mode; with it on, no control or bidi characters."""
    task = fake_pve.add_task("pve1", "qmstart", "100", log=HOSTILE_LINES)
    args = {"node": "pve1", "upid": task.upid, "start": 0, "limit": 50}
    hn = harness()
    data = hn.ok(await hn.call("pve_get_task_log", args))
    assert data["lines"] == []
    assert data["text_included"] is False
    hn = harness(include_untrusted_text=True)
    data = hn.ok(await hn.call("pve_get_task_log", args))
    lines = data["lines"]
    assert isinstance(lines, list)
    texts = [line["untrusted_text"]["text"] for line in lines]
    assert len(texts) == len(HOSTILE_LINES)
    for ch in "\x1b\u202e\u202c\u200b\ufeff\x00\x7f\r\u2028\u2029\x85":
        assert all(ch not in text for text in texts), hex(ord(ch))
    # NFKC turns a forged marker into three dots; only the server writes the real one.
    assert not texts[2].endswith("\u2026[truncated]")
    assert texts[3].endswith("\u2026[truncated]")
    assert len(texts[3]) <= 2048


@pytest.mark.parametrize(
    "args",
    [
        {"node": "pve1", "vmid": "100"},
        {"node": "pve1", "vmid": 100.0},
        {"node": "pve1", "vmid": True},
        {"node": "pve1", "vmid": [100]},
        {"node": "pve1", "vmid": 99},
        {"node": "pve1/../pve2", "vmid": 100},
        {"node": "pve1%2f..", "vmid": 100},
        {"node": "pve1", "vmid": 100, "force": True},
        {"node": "pve1", "vmid": 100, "confirm": "delete vm 100 on pve1", "purge": 1},
    ],
)
async def test_type_confusion_and_unknown_arguments_send_no_request(
    harness: HarnessFactory, fake_pve: FakePVE, args: dict[str, Any]
) -> None:
    """Verified sound: no coercion of a VMID, no path characters in a node, no extra argument."""
    hn = harness(tier="destructive")
    fake_pve.reset_requests()
    for name in ("pve_get_vm_status", "pve_stop_vm", "pve_delete_vm"):
        res = await hn.call(name, args)
        assert res.is_error, name
    fake_pve.assert_no_requests()
