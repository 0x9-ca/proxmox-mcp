"""SR-41 item 3, verify (e): pool names stay out of the logs and the audit record (T164-1).

The server as `server.startup` wires it, at DEBUG: an admitted and a refused read, a
refused and an admitted mutation, and a list. Neither the configured pool nor the pool a
refused guest is in may appear in a log record, the audit file, stdout or stderr.
"""

from __future__ import annotations

import io
import json
import logging
from pathlib import Path

import pytest
from mcp.client.client import Client
from tests.fakes.canary import log_record_text
from tests.fakes.fastbuild import fast_build
from tests.fakes.pve import FakePVE

from proxmox_mcp import server as server_mod

ALLOWED = "zqpool-inside-7f3a"
OTHER = "zqpool-outside-9c1d"
_IN = {"node": "pve1", "vmid": 100}
_OUT = {"node": "pve1", "vmid": 101}


async def test_pool_names_reach_neither_the_logs_nor_the_audit_record(
    fake_pve: FakePVE,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    capfd: pytest.CaptureFixture[str],
) -> None:
    fake_pve.guest(100).pool = ALLOWED
    fake_pve.guest(100).status = "stopped"
    fake_pve.guest(101).pool = OTHER
    fake_pve.state.permissions = {
        "/vms": {"VM.Audit": 1, "VM.PowerMgmt": 1},
        f"/pool/{ALLOWED}": {"Pool.Audit": 1, "VM.Audit": 1},
    }
    audit = tmp_path / "audit.jsonl"
    environ = {
        "PROXMOX_MCP_BASE_URL": "https://pve.test:8006",
        "PROXMOX_MCP_TOKEN_ID": "mcp@pve!qa",
        "PROXMOX_MCP_TOKEN_SECRET": "11111111-2222-3333-4444-555555555555",
        "PROXMOX_MCP_TIER": "lifecycle",
        "PROXMOX_MCP_ALLOWED_POOLS": ALLOWED,
        "PROXMOX_MCP_AUDIT_LOG_PATH": str(audit),
    }
    stderr = io.StringIO()
    caplog.set_level(logging.DEBUG)
    with fast_build():
        started = await server_mod.startup(
            environ=environ, transport=fake_pve.transport, stderr=stderr
        )
    try:
        async with Client(started.server) as client:
            admitted_read = await client.call_tool("pve_get_vm_status", _IN)
            refused_read = await client.call_tool("pve_get_vm_status", _OUT)
            refused_start = await client.call_tool("pve_start_vm", _OUT)
            admitted_start = await client.call_tool("pve_start_vm", _IN)
            listed = await client.call_tool("pve_list_vms", {})
    finally:
        await started.aclose()

    # The pool list was in force: otherwise the absence below proves nothing.
    assert [r.is_error for r in (admitted_read, refused_read, refused_start, admitted_start)] == [
        False,
        True,
        True,
        False,
    ]
    assert listed.structured_content is not None
    assert [vm["vmid"] for vm in listed.structured_content["vms"]] == [100]
    records = [json.loads(line) for line in audit.read_text().splitlines()]
    assert {r["outcome"] for r in records} >= {"denied", "success"}

    out, err = capfd.readouterr()
    logged = [text for record in caplog.records for text in log_record_text(record)]
    sinks = {
        "log records": "\n".join(logged),
        "audit file": audit.read_text(),
        "stdout": out,
        "stderr": err + stderr.getvalue(),
    }
    assert "registered" in sinks["stderr"]  # the start-up lines were captured
    assert logged
    pools = (ALLOWED, OTHER)
    found = [(where, p) for where, text in sinks.items() for p in pools if p in text]
    assert found == []
