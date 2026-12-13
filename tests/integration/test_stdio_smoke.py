"""stdio smoke test (T-028; SR-10, SR-33, SR-34, F-04).

QA-owned. Two layers:

* **In process**: `server.startup` with the fake PVE transport, then a real
  MCP client session over memory streams (handshake, ``list_tools`` per tier).
* **Subprocess**: the real ``main`` entry point
  (``tests.integration.fake_upstream_main``, which only swaps in the fake's
  transport, and plain ``python -m proxmox_mcp`` for the cases that never
  reach the network). JSON-RPC frames go over the process's stdin/stdout. Every
  stdout line must be a JSON-RPC 2.0 frame. Start-up failures must exit with
  the documented `ExitCode`, without a traceback or the canary. While serving,
  the process must not hold any TCP/UDP socket (no listener: F-04).
"""

# Server-authored assertion messages in helpers.
# ruff: noqa: TRY003

from __future__ import annotations

import contextlib
import io
import json
import os
import select
import subprocess
import sys
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from mcp.client.client import Client

from proxmox_mcp.server import ExitCode, startup
from tests.fakes.canary import AUTH_MARKER, SecretCanary
from tests.fakes.pve import FakePVE

ROOT = Path(__file__).resolve().parents[2]
TOKEN_ID = "mcp@pve!smoke"  # noqa: S105 - token ID, not a secret
PROTOCOL_VERSION = "2025-06-18"
TIMEOUT = 30.0

PERMISSIONS: dict[str, dict[str, dict[str, int]]] = {
    "read": {
        "/vms": {"VM.Audit": 1},
        "/storage": {"Datastore.Audit": 1},
        "/nodes/pve1": {"Sys.Audit": 1},
    },
}
PERMISSIONS["lifecycle"] = {
    **PERMISSIONS["read"],
    "/vms": {"VM.Audit": 1, "VM.PowerMgmt": 1, "VM.Snapshot": 1},
}
PERMISSIONS["destructive"] = {
    **PERMISSIONS["read"],
    "/vms": {
        "VM.Audit": 1,
        "VM.PowerMgmt": 1,
        "VM.Snapshot": 1,
        "VM.Snapshot.Rollback": 1,
        "VM.Allocate": 1,
        "VM.Config.Options": 1,
        "VM.Config.CPU": 1,
        "VM.Config.Memory": 1,
    },
}
OVERPRIVILEGED = {"/": {"Sys.Modify": 1, "Permissions.Modify": 1, "VM.Audit": 1}}


# Literal tool names, written out here on purpose (not derived from the registry under test).
READ_TOOLS = frozenset(
    {
        "pve_server_status",
        "pve_list_nodes",
        "pve_get_node_status",
        "pve_get_cluster_status",
        "pve_list_vms",
        "pve_get_vm_status",
        "pve_get_vm_config",
        "pve_list_containers",
        "pve_get_container_status",
        "pve_get_container_config",
        "pve_list_storage",
        "pve_list_storage_content",
        "pve_list_snapshots",
        "pve_list_tasks",
        "pve_get_task_status",
        "pve_get_task_log",
        "pve_wait_for_task",
        # M6 (stubs until their stories land)
        "pve_get_vm_metrics",
        "pve_get_container_metrics",
        "pve_get_vm_pending",
        "pve_get_container_pending",
        "pve_list_cluster_resources",
    }
)
LIFECYCLE_TOOLS = frozenset(
    {
        "pve_start_vm",
        "pve_stop_vm",
        "pve_shutdown_vm",
        "pve_reboot_vm",
        "pve_start_container",
        "pve_stop_container",
        "pve_shutdown_container",
        "pve_reboot_container",
        "pve_create_snapshot",
        "pve_suspend_vm",
        "pve_resume_vm",
        "pve_stop_task",
    }
)
DESTRUCTIVE_TOOLS = frozenset(
    {
        "pve_rollback_snapshot",
        "pve_delete_snapshot",
        "pve_update_vm_config",
        "pve_update_container_config",
        "pve_delete_vm",
        "pve_delete_container",
    }
)
# What a tier may expose at most (SR-10), and what it must expose at least (the read tools
# implemented so far; a missing one is a regression, a not-yet-written one is not).
MAY_EXPOSE = {
    "read": READ_TOOLS,
    "lifecycle": READ_TOOLS | LIFECYCLE_TOOLS,
    "destructive": READ_TOOLS | LIFECYCLE_TOOLS | DESTRUCTIVE_TOOLS,
}
MUST_EXPOSE = frozenset(
    {
        "pve_server_status",
        "pve_list_nodes",
        "pve_get_node_status",
        "pve_get_cluster_status",
        "pve_list_vms",
        "pve_get_vm_status",
        "pve_get_vm_config",
        "pve_list_containers",
        "pve_get_container_status",
        "pve_get_container_config",
        "pve_list_storage",
        "pve_list_storage_content",
        "pve_list_snapshots",
        "pve_list_tasks",
        "pve_get_task_status",
        "pve_get_task_log",
    }
)
# The power tools (T-081, T-082): served at lifecycle and above.
POWER_TOOLS = frozenset(
    {
        "pve_start_vm",
        "pve_stop_vm",
        "pve_shutdown_vm",
        "pve_reboot_vm",
        "pve_start_container",
        "pve_stop_container",
        "pve_shutdown_container",
        "pve_reboot_container",
    }
)
# Tools that change state, whatever tier they belong to: never at tier read.
MUTATING_AT_READ_FORBIDDEN = frozenset(
    {
        "pve_start_vm",
        "pve_stop_vm",
        "pve_shutdown_vm",
        "pve_reboot_vm",
        "pve_start_container",
        "pve_stop_container",
        "pve_shutdown_container",
        "pve_reboot_container",
        "pve_create_snapshot",
        "pve_rollback_snapshot",
        "pve_delete_snapshot",
        "pve_update_vm_config",
        "pve_delete_vm",
        "pve_delete_container",
        "pve_suspend_vm",
        "pve_resume_vm",
        "pve_stop_task",
    }
)


def assert_tool_set(tier: str, names: set[str]) -> None:
    """The served names are within the tier's literal ceiling and keep the read tools."""
    assert names >= MUST_EXPOSE, f"missing read tools: {sorted(MUST_EXPOSE - names)}"
    assert names <= MAY_EXPOSE[tier], f"above tier {tier}: {sorted(names - MAY_EXPOSE[tier])}"
    if tier != "read":
        assert names >= POWER_TOOLS, f"missing power tools: {sorted(POWER_TOOLS - names)}"
    if tier == "read":
        assert not names & MUTATING_AT_READ_FORBIDDEN
    if tier != "destructive":
        assert not names & DESTRUCTIVE_TOOLS


class _Annotations:
    """The wire form of tool annotations (camelCase keys), read like the SDK's object."""

    def __init__(self, raw: dict[str, Any]) -> None:
        self.read_only_hint = raw.get("readOnlyHint")
        self.open_world_hint = raw.get("openWorldHint")


def assert_hints(tier: str, name: str, annotations: Any) -> None:
    """readOnlyHint is False exactly for tools above tier read; nothing is open-world."""
    assert annotations is not None
    mutating = name in LIFECYCLE_TOOLS | DESTRUCTIVE_TOOLS
    assert annotations.read_only_hint is (not mutating), name
    assert annotations.open_world_hint is False, name
    if tier == "read":
        assert annotations.read_only_hint is True, name


def base_env(canary: SecretCanary, tier: str = "read", **extra: str) -> dict[str, str]:
    return {
        "PROXMOX_MCP_BASE_URL": "https://pve.test:8006",
        "PROXMOX_MCP_TOKEN_ID": TOKEN_ID,
        "PROXMOX_MCP_TOKEN_SECRET": canary.secret,
        "PROXMOX_MCP_TIER": tier,
        **extra,
    }


# ---------------------------------------------------------------- in process


@pytest.mark.parametrize("tier", ["read", "lifecycle", "destructive"])
async def test_in_process_handshake_and_tools_per_tier(
    secret_canary: SecretCanary, tier: str
) -> None:
    fake = FakePVE()
    fake.state.permissions = PERMISSIONS[tier]
    env = base_env(secret_canary, tier)
    err = io.StringIO()
    started = await startup(environ=env, transport=fake.transport, stderr=err)
    try:
        assert_tool_set(tier, set(started.tools))
        async with Client(started.server) as client:
            caps = client.server_capabilities
            assert caps is not None
            assert caps.tools is not None
            assert not caps.tools.list_changed  # SR-33: fixed tool set
            listed = (await client.list_tools()).tools
            assert {t.name for t in listed} == set(started.tools)
            assert_tool_set(tier, {t.name for t in listed})
            for tool in listed:
                assert_hints(tier, tool.name, tool.annotations)
            assert (await client.list_prompts()).prompts == []
            assert (await client.list_resources()).resources == []
        text = err.getvalue()
        assert not secret_canary.find(text)
        assert AUTH_MARKER not in text
    finally:
        await started.aclose()
    assert "PROXMOX_MCP_TOKEN_SECRET" not in env


def test_tier_sets_are_nested_and_disjoint() -> None:
    """SR-10: the literal ceilings grow monotonically and the tiers do not overlap."""
    assert MAY_EXPOSE["read"] < MAY_EXPOSE["lifecycle"] < MAY_EXPOSE["destructive"]
    assert not READ_TOOLS & LIFECYCLE_TOOLS
    assert not LIFECYCLE_TOOLS & DESTRUCTIVE_TOOLS
    assert not READ_TOOLS & DESTRUCTIVE_TOOLS
    assert MUTATING_AT_READ_FORBIDDEN <= LIFECYCLE_TOOLS | DESTRUCTIVE_TOOLS


# ---------------------------------------------------------------- subprocess helpers


def child_env(extra: dict[str, str]) -> dict[str, str]:
    """A clean environment: nothing PROXMOX_MCP_*/proxy/SSL from the developer's shell."""
    keep = {"PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "SYSTEMROOT"}
    env = {k: v for k, v in os.environ.items() if k in keep}
    env["PYTHONPATH"] = os.pathsep.join([str(ROOT), str(ROOT / "src")])
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.update(extra)
    return env


def launch(
    extra_env: dict[str, str],
    args: list[str] | None = None,
    *,
    scenario: dict[str, Any] | None = None,
    fake: bool = True,
) -> subprocess.Popen[bytes]:
    env = child_env(extra_env)
    if scenario is not None:
        env["QA_FAKE_SCENARIO"] = json.dumps(scenario)
    module = "tests.integration.fake_upstream_main" if fake else "proxmox_mcp"
    return subprocess.Popen(  # noqa: S603 - fixed interpreter and module, no shell
        [sys.executable, "-m", module, *(args or [])],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=ROOT,
    )


@dataclass
class Run:
    code: int
    stdout: str
    stderr: str


def run_to_exit(
    extra_env: dict[str, str],
    args: list[str] | None = None,
    *,
    scenario: dict[str, Any] | None = None,
    fake: bool = True,
) -> Run:
    proc = launch(extra_env, args, scenario=scenario, fake=fake)
    out, err = proc.communicate(timeout=TIMEOUT)
    return Run(proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"))


class StdioSession:
    """Newline-delimited JSON-RPC over a child process's stdin/stdout."""

    def __init__(self, proc: subprocess.Popen[bytes]) -> None:
        self.proc = proc
        self.frames: list[dict[str, Any]] = []
        self._buf = b""
        self._next_id = 1

    def send(self, payload: dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(payload).encode() + b"\n")
        self.proc.stdin.flush()

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        rid = self._next_id
        self._next_id += 1
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            msg["params"] = params
        self.send(msg)
        while True:
            frame = self.read_frame()
            if frame.get("id") == rid:
                return frame

    def notify(self, method: str) -> None:
        self.send({"jsonrpc": "2.0", "method": method})

    def read_frame(self) -> dict[str, Any]:
        assert self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        deadline = time.monotonic() + TIMEOUT
        while b"\n" not in self._buf:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError("no frame from the server in time")
            ready, _, _ = select.select([fd], [], [], remaining)
            if ready:
                chunk = os.read(fd, 65536)
                if not chunk:
                    raise AssertionError("server closed stdout")
                self._buf += chunk
        line, _, self._buf = self._buf.partition(b"\n")
        frame = assert_jsonrpc_frame(line)
        self.frames.append(frame)
        return frame

    def handshake(self) -> dict[str, Any]:
        resp = self.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "qa-smoke", "version": "0"},
            },
        )
        self.notify("notifications/initialized")
        return resp


def drain(proc: subprocess.Popen[bytes]) -> tuple[bytes, bytes]:
    """Close stdin (EOF ends the stdio session), then collect the rest of stdout and stderr."""
    if proc.stdout is None or proc.stdout.closed:
        proc.wait(timeout=TIMEOUT)
        return b"", b""
    if proc.stdin is not None and not proc.stdin.closed:
        with contextlib.suppress(BrokenPipeError):
            proc.stdin.close()
    assert proc.stdout is not None
    assert proc.stderr is not None
    out = b""
    deadline = time.monotonic() + TIMEOUT
    fd = proc.stdout.fileno()
    while time.monotonic() < deadline:
        ready, _, _ = select.select([fd], [], [], max(0.0, deadline - time.monotonic()))
        if not ready:
            break
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        out += chunk
    err = proc.stderr.read()
    proc.stdout.close()
    proc.stderr.close()
    proc.wait(timeout=TIMEOUT)
    return out, err


def assert_jsonrpc_frame(line: bytes) -> dict[str, Any]:
    """One stdout line must be exactly one JSON-RPC 2.0 message (SR-34)."""
    text = line.decode("utf-8")
    frame = json.loads(text)
    assert isinstance(frame, dict), text
    assert frame.get("jsonrpc") == "2.0", text
    assert ("id" in frame and ("result" in frame or "error" in frame)) or "method" in frame, text
    return frame


def inet_socket_inodes(pid: int) -> set[str]:
    """Socket inodes the process holds that appear in /proc/<pid>/net/{tcp,tcp6,udp,udp6}."""
    mine: set[str] = set()
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            target = str(fd.readlink())
        except OSError:
            continue
        if target.startswith("socket:["):
            mine.add(target[len("socket:[") : -1])
    inet: set[str] = set()
    for table in ("tcp", "tcp6", "udp", "udp6", "raw", "raw6"):
        path = Path(f"/proc/{pid}/net/{table}")
        if not path.exists():
            continue
        for row in path.read_text().splitlines()[1:]:
            cols = row.split()
            if len(cols) > 9:
                inet.add(cols[9])
    return mine & inet


@pytest.fixture
def served(secret_canary: SecretCanary, request: pytest.FixtureRequest) -> Iterator[StdioSession]:
    tier: str = request.param
    proc = launch(base_env(secret_canary, tier), scenario={"permissions": PERMISSIONS[tier]})
    session = StdioSession(proc)
    try:
        yield session
    finally:
        if proc.poll() is None:
            proc.kill()
        drain(proc)


# ---------------------------------------------------------------- subprocess: serving


@pytest.mark.skipif(not Path("/proc/self/net/tcp").exists(), reason="needs Linux /proc")
@pytest.mark.parametrize("served", ["read", "lifecycle", "destructive"], indirect=True)
def test_stdio_handshake_tools_and_clean_exit(
    served: StdioSession, secret_canary: SecretCanary, request: pytest.FixtureRequest
) -> None:
    proc = served.proc
    init = served.handshake()
    result = init["result"]
    assert result["serverInfo"]["name"] == "proxmox-mcp"
    tools_caps = result["capabilities"].get("tools") or {}
    assert not tools_caps.get("listChanged", False)
    for cap in ("prompts", "resources"):  # advertised at most as empty and never changing
        assert not (result["capabilities"].get(cap) or {}).get("listChanged", False)

    listed = served.request("tools/list")
    names = {t["name"] for t in listed["result"]["tools"]}
    tier = request.node.callspec.params["served"]  # the tier actually served
    assert_tool_set(tier, names)
    for tool in listed["result"]["tools"]:
        assert_hints(tier, tool["name"], _Annotations(tool.get("annotations") or {}))

    # Unknown method and a garbage line: answered with errors, never stdout noise.
    bad = served.request("tools/call", {"name": "pve_not_a_tool", "arguments": {}})
    assert "error" in bad or bad["result"].get("isError") is True
    assert proc.stdin is not None
    proc.stdin.write(b'{"not json\n')
    proc.stdin.flush()
    served.request("ping")

    # F-04: no TCP/UDP socket at all while serving (the fake transport needs none).
    assert inet_socket_inodes(proc.pid) == set()

    out, err = drain(proc)
    for line in (served._buf + out).splitlines():
        if line.strip():
            assert_jsonrpc_frame(line)
    assert proc.returncode == ExitCode.OK
    stderr = err.decode("utf-8", "replace")
    assert "Traceback" not in stderr
    assert not secret_canary.find(stderr)
    assert AUTH_MARKER not in stderr


def test_env_secret_never_on_child_stdio(secret_canary: SecretCanary) -> None:
    """SR-03/SR-21: an env-supplied secret never appears on the child's stdout or stderr."""
    proc = launch(base_env(secret_canary), scenario={"permissions": PERMISSIONS["read"]})
    session = StdioSession(proc)
    try:
        session.handshake()
        listed = session.request("tools/list")
        assert "result" in listed
    finally:
        out, err = drain(proc)
    assert not secret_canary.find(out.decode() + err.decode())


# ---------------------------------------------------------------- subprocess: start-up failures


@dataclass(frozen=True)
class Failure:
    label: str
    code: ExitCode
    env: dict[str, str]
    scenario: dict[str, Any] | None = None
    args: tuple[str, ...] = ()
    fake: bool = True


def failure_cases() -> list[Failure]:
    # The secret placeholder "@SECRET@" is replaced with the canary per test.
    s = "@SECRET@"
    ok = {
        "PROXMOX_MCP_BASE_URL": "https://pve.test:8006",
        "PROXMOX_MCP_TOKEN_ID": TOKEN_ID,
        "PROXMOX_MCP_TOKEN_SECRET": s,
    }
    read = {"permissions": PERMISSIONS["read"]}
    return [
        Failure("unconfigured", ExitCode.USAGE, {}, fake=False),
        Failure("bad flag", ExitCode.USAGE, ok, args=("--bogus",), fake=False),
        Failure("bad tier", ExitCode.CONFIG, {**ok, "PROXMOX_MCP_TIER": "admin"}, fake=False),
        Failure(
            "http url",
            ExitCode.CONFIG,
            {**ok, "PROXMOX_MCP_BASE_URL": "http://pve.test"},
            fake=False,
        ),
        Failure("unknown env", ExitCode.CONFIG, {**ok, "PROXMOX_MCP_DEBUG": "1"}, fake=False),
        Failure(
            "insecure from env",
            ExitCode.CONFIG,
            {**ok, "PROXMOX_MCP_TLS_INSECURE_SKIP_VERIFY": "true"},
            fake=False,
        ),
        Failure(
            "missing secret",
            ExitCode.SECRET,
            {k: v for k, v in ok.items() if k != "PROXMOX_MCP_TOKEN_SECRET"},
            fake=False,
        ),
        Failure(
            "short secret", ExitCode.SECRET, {**ok, "PROXMOX_MCP_TOKEN_SECRET": "short"}, fake=False
        ),
        Failure(
            "root@pam",
            ExitCode.TOKEN_REFUSED,
            {**ok, "PROXMOX_MCP_TOKEN_ID": "root@pam!mcp"},
            fake=False,
        ),
        Failure("tls", ExitCode.TLS, ok, {**read, "fault": "tls"}),
        Failure("unreachable", ExitCode.UNREACHABLE, ok, {**read, "fault": "unreachable"}),
        Failure("timeout", ExitCode.UNREACHABLE, ok, {**read, "fault": "timeout"}),
        Failure("401", ExitCode.AUTH, ok, {**read, "fault": "auth"}),
        Failure("403", ExitCode.AUTH, ok, {**read, "fault": "forbidden"}),
        Failure("overprivileged", ExitCode.TOKEN_REFUSED, ok, {"permissions": OVERPRIVILEGED}),
        Failure(
            "permissions 500",
            ExitCode.TOKEN_REFUSED,
            ok,
            {**read, "fault": "garbage", "fault_path": "/access/permissions"},
        ),
    ]


@pytest.mark.parametrize("case", failure_cases(), ids=lambda c: c.label)
def test_startup_failure_exit_codes(case: Failure, secret_canary: SecretCanary) -> None:
    env = {k: v.replace("@SECRET@", secret_canary.secret) for k, v in case.env.items()}
    run = run_to_exit(env, list(case.args), scenario=case.scenario, fake=case.fake)
    assert run.code == case.code, run.stderr
    assert run.stdout == "", "stdout is reserved for MCP frames (SR-34)"
    assert "Traceback" not in run.stderr
    assert not secret_canary.find(run.stderr)
    assert AUTH_MARKER not in run.stderr


def test_version_and_help_never_touch_stdout() -> None:
    for flag in ("--version", "--help"):
        run = run_to_exit({}, [flag], fake=False)
        assert run.code == ExitCode.OK
        assert run.stdout == ""
        assert run.stderr


@pytest.mark.skipif(not Path("/proc/self/net/tcp").exists(), reason="needs Linux /proc")
def test_socket_detector_sees_a_listener() -> None:
    """Self-test for the F-04 check: a child that listens on loopback is detected."""
    code = (
        "import socket, sys, time\n"
        "s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen()\n"
        "print('ready', flush=True); time.sleep(30)\n"
    )
    proc = subprocess.Popen(  # noqa: S603 - fixed interpreter and script, no shell
        [sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    try:
        assert proc.stdout is not None
        assert proc.stdout.readline().strip() == b"ready"
        assert inet_socket_inodes(proc.pid) != set()
    finally:
        proc.kill()
        drain(proc)
