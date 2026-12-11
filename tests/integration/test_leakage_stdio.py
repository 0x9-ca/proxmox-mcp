"""The real ``main`` over stdio at DEBUG with canary data: nothing leaks (T-134; SR-20/21/34).

The in-process sweep (``tests/security/test_leakage_e2e.py``) shows what the tools return
and log. This one starts the server the way an MCP client does, as a child process on
real pipes, with ``--log-level DEBUG``, so the real stderr handler and formatter, the
stdio transport and ``main``'s own boundary are in the path. It reads every byte of
stdout and stderr and the audit file.
"""

from __future__ import annotations

import dataclasses
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from tests.fakes.canary import AUTH_MARKER, SecretCanary
from tests.fakes.leakage import Canaries
from tests.integration.test_stdio_smoke import (
    ROOT,
    TOKEN_ID,
    StdioSession,
    child_env,
    drain,
)

MODULE = "tests.integration.canary_upstream_main"


def _launch(
    secret: SecretCanary, canaries: Canaries, tmp_path: Path, *, fault: str | None
) -> tuple[Any, Path]:
    audit = tmp_path / "audit.jsonl"
    env = {
        "PROXMOX_MCP_BASE_URL": "https://pve.test:8006",
        "PROXMOX_MCP_TOKEN_ID": TOKEN_ID,
        "PROXMOX_MCP_TOKEN_SECRET": secret.secret,
        "PROXMOX_MCP_TIER": "destructive",
        "PROXMOX_MCP_INCLUDE_UNTRUSTED_TEXT": "true",
        "PROXMOX_MCP_AUDIT_LOG_PATH": str(audit),
        "PROXMOX_MCP_MUTATIONS_PER_MINUTE": "600",
    }
    scenario = {
        "canaries": dataclasses.asdict(canaries),
        "header": secret.header_value,
        "fault": fault,
    }
    env["QA_CANARIES"] = json.dumps(scenario)
    proc = subprocess.Popen(  # noqa: S603 - fixed interpreter and module, no shell
        [sys.executable, "-m", MODULE, "--log-level", "DEBUG"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=child_env(env),
        cwd=ROOT,
    )
    return proc, audit


def _calls(canaries: Canaries) -> list[tuple[str, dict[str, Any]]]:
    arg = canaries.argument
    return [
        ("pve_list_vms", {}),
        ("pve_get_vm_config", {"node": "pve1", "vmid": 100}),
        ("pve_list_snapshots", {"node": "pve1", "guest_type": "qemu", "vmid": 100}),
        ("pve_list_storage_content", {"node": "pve1", "storage": "local"}),
        ("pve_start_vm", {"node": "pve1", "vmid": 101}),
        (
            "pve_create_snapshot",
            {"node": "pve1", "guest_type": "qemu", "vmid": 100, "snapname": "s1"},
        ),
        ("pve_delete_vm", {"node": "pve1", "vmid": 101, "confirm": "delete vm 101 on pve1"}),
        ("pve_delete_vm", {"node": "pve1", "vmid": 101, "confirm": arg}),
        ("pve_update_vm_config", {"node": "pve1", "vmid": 101, "confirm": arg, "name": arg}),
        ("pve_get_vm_status", {"node": arg, "vmid": arg}),
        ("pve_get_vm_status", {"node": "pve1", "vmid": 100, arg: arg}),
        ("pve_get_node_status", {"node": ["x", {arg: arg}]}),
        (arg, {arg: arg}),
    ]


@pytest.mark.parametrize("fault", [None, "errors", "raise"])
def test_nothing_leaks_over_real_stdio_at_debug(
    tmp_path: Path, secret_canary: SecretCanary, fault: str | None
) -> None:
    canaries = Canaries()
    proc, audit = _launch(secret_canary, canaries, tmp_path, fault=fault)
    session = StdioSession(proc)
    seen: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
    try:
        session.handshake()
        for tool, args in _calls(canaries):
            seen.append(
                (tool, args, session.request("tools/call", {"name": tool, "arguments": args}))
            )
        # A line that is not JSON-RPC, and a request for an unknown method.
        assert proc.stdin is not None
        proc.stdin.write(f'{{"not json {canaries.argument}\n'.encode())
        proc.stdin.flush()
        session.request("ping")
    finally:
        out, err = drain(proc)
    stdout = (b"".join(json.dumps(f).encode() for f in session.frames) + out).decode()
    stderr = err.decode("utf-8", "replace")
    audit_text = audit.read_text(encoding="utf-8") if audit.exists() else ""
    assert proc.returncode == 0, stderr
    assert "Traceback" not in stderr

    # stderr and the audit file hold none of the five kinds of text and none of the secret.
    for where, text in (("stderr", stderr), ("audit file", audit_text)):
        assert not secret_canary.find(text), where
        assert AUTH_MARKER.lower() not in text.lower(), where
        for needle in canaries.all():
            assert needle not in text, (where, needle)
    # stdout: the secret never; the caller's own value only in the answer to that call.
    assert not secret_canary.find(stdout)
    assert AUTH_MARKER.lower() not in stdout.lower()
    for tool, args, reply in seen:
        echoes = canaries.argument in json.dumps(args)
        if not echoes:
            assert canaries.argument not in json.dumps(reply), (tool, reply)
    # The audit file does hold the calls, so the check above was against real content.
    assert audit_text.count('"event":"outcome"') >= 3
    assert "DEBUG" in stderr
