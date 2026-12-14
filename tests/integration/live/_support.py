"""Shared helpers of the live harness (T-063).

Everything here reads its configuration from environment variables (README.md) and
never opens a token secret file: only the file *path* goes into the server's config.
The server under test runs over stdio in a child process, the client is in this
process. Every call is checked against the lab VMID range before it is sent.
"""

# Server-authored assertion messages in helpers.
# ruff: noqa: TRY003

from __future__ import annotations

import contextlib
import json
import os
import re
import stat
import sys
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp.client.client import Client
from mcp.client.stdio import StdioServerParameters
from mcp_types import CallToolResult, ElicitRequestParams, ElicitResult

from proxmox_mcp.output import TRUNCATION_MARKER
from proxmox_mcp.server import startup
from proxmox_mcp.validation import DESCRIPTION_MAX

ROOT = Path(__file__).resolve().parents[3]
SRC = ROOT / "src"
LAB_SPAN = 100  # the lab owns VMID base .. base + 99

TIERS = ("read", "lifecycle", "destructive")

# Starting state of the lab (scripts/lab/README.md): offset -> (kind, name, running, protected).
VM = "qemu"
CT = "lxc"
BASELINE: dict[int, tuple[str, str, bool, bool]] = {
    0: (VM, "lab-vm-stopped", False, False),
    1: (VM, "lab-vm-running", True, False),
    2: (VM, "lab-vm-protected", False, True),
    3: (VM, "lab-vm-snap-ram", False, False),
    4: (VM, "lab-vm-snap-noram", False, False),
    5: (VM, "lab-vm-longsnap", False, False),
    10: (CT, "lab-ct-stopped", False, False),
    11: (CT, "lab-ct-running", True, False),
    12: (CT, "lab-ct-protected", False, True),
    13: (CT, "lab-ct-snap-stopped", False, False),
    14: (CT, "lab-ct-snap-running", True, False),
}
BASELINE_SNAPSHOTS: dict[int, tuple[str, ...]] = {
    3: ("ram",),
    4: ("plain",),
    5: ("longsnap-0123456789abcdefghijklmnopqrstu",),
    13: ("plain",),
    14: ("plain",),
}

_OBSERVATIONS: list[dict[str, Any]] = []
STATE: dict[str, bool] = {"preflight_failed": False}


class LiveConfigError(Exception):
    """A required environment variable is missing or unusable."""


def _need(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise LiveConfigError(f"environment variable {name} is not set (see README.md)")
    return value


@dataclass(frozen=True)
class LiveEnv:
    base_url: str
    node: str
    ca_bundle: Path
    token_ids: dict[str, str]
    secret_files: dict[str, Path]
    vmid_base: int
    mode: str
    allow_delete: bool
    storage: str | None
    overpriv_token_id: str | None
    overpriv_secret_file: Path | None

    @classmethod
    def from_environ(cls) -> LiveEnv:
        token_ids = {t: _need(f"PVE_LIVE_TOKEN_{t.upper()}_ID") for t in TIERS}
        secret_files = {t: Path(_need(f"PVE_LIVE_TOKEN_{t.upper()}_SECRET_FILE")) for t in TIERS}
        for path in secret_files.values():
            if not path.is_absolute() or not path.is_file():
                raise LiveConfigError("a secret file path is not an absolute path to a file")
            if stat.S_IMODE(path.stat().st_mode) & 0o077:
                raise LiveConfigError("a secret file is accessible to group or others (use 0600)")
        ca = Path(_need("PVE_LIVE_CA_BUNDLE"))
        if not ca.is_absolute() or not ca.is_file():
            raise LiveConfigError("PVE_LIVE_CA_BUNDLE is not an absolute path to a file")
        over_id = os.environ.get("PVE_LIVE_OVERPRIV_TOKEN_ID") or None
        over_file = os.environ.get("PVE_LIVE_OVERPRIV_SECRET_FILE") or None
        return cls(
            base_url=_need("PVE_LIVE_BASE_URL"),
            node=_need("PVE_LIVE_NODE"),
            ca_bundle=ca,
            token_ids=token_ids,
            secret_files=secret_files,
            vmid_base=int(os.environ.get("PVE_LIVE_VMID_BASE", "9100")),
            mode=os.environ.get("PVE_LIVE_MCP_MODE", "legacy"),
            allow_delete=os.environ.get("PVE_LIVE_ALLOW_DELETE") == "1",
            storage=os.environ.get("PVE_LIVE_STORAGE") or None,
            overpriv_token_id=over_id,
            overpriv_secret_file=Path(over_file) if over_file else None,
        )

    def vmid(self, offset: int) -> int:
        return self.vmid_base + offset

    @property
    def allowed_vmids(self) -> str:
        return f"{self.vmid_base}-{self.vmid_base + LAB_SPAN - 1}"

    def in_lab(self, vmid: int) -> bool:
        return self.vmid_base <= vmid < self.vmid_base + LAB_SPAN


def observe(name: str, **facts: Any) -> None:
    """Record what the real Proxmox did, for docs/TEST_REPORT.md. Never put secrets here."""
    _OBSERVATIONS.append({"observation": name, **facts})


def observations() -> list[dict[str, Any]]:
    return list(_OBSERVATIONS)


# ---------------------------------------------------------------- results


def ok(result: CallToolResult) -> dict[str, Any]:
    assert not result.is_error, result.structured_content
    assert result.structured_content is not None
    return dict(result.structured_content)


def err(result: CallToolResult) -> dict[str, Any]:
    assert result.is_error, result.structured_content
    assert result.structured_content is not None
    return dict(result.structured_content["error"])


def err_code(result: CallToolResult) -> str:
    return str(err(result)["code"])


# ---------------------------------------------------------------- sessions


@dataclass
class Session:
    live: LiveEnv
    client: Client
    audit_path: Path
    tier: str
    prompts: list[str] = field(default_factory=list)
    stderr_path: Path | None = None

    async def call(self, tool: str, **args: Any) -> CallToolResult:
        vmid = args.get("vmid")
        if vmid is not None and not self.live.in_lab(int(vmid)):
            raise AssertionError(f"harness guard: vmid {vmid} is outside the lab range")
        if "node" in args and args["node"] != self.live.node:
            raise AssertionError("harness guard: node is not the lab node")
        return await self.client.call_tool(tool, args)

    async def ok(self, tool: str, **args: Any) -> dict[str, Any]:
        return ok(await self.call(tool, **args))

    async def tool_names(self) -> set[str]:
        return {t.name for t in (await self.client.list_tools()).tools}

    def stderr_text(self) -> str:
        """What the server child wrote to stderr so far."""
        return self.stderr_path.read_text() if self.stderr_path else ""

    def audit(self) -> list[dict[str, Any]]:
        if not self.audit_path.exists():
            return []
        return [json.loads(line) for line in self.audit_path.read_text().splitlines() if line]


def _toml_str(value: str) -> str:
    return json.dumps(value)  # a JSON string is a valid TOML basic string


def write_config(
    live: LiveEnv, directory: Path, tier: str, token: str, **extra: Any
) -> tuple[Path, Path]:
    """Write a 0600 config file under *directory* (never in the repo); returns (config, audit)."""
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    audit = directory / f"audit-{tier}-{token}.jsonl"
    entries: dict[str, Any] = {
        "base_url": live.base_url,
        "token_id": live.token_ids[token],
        "token_secret_file": str(live.secret_files[token]),
        "ca_bundle": str(live.ca_bundle),
        "tier": tier,
        "allowed_nodes": [live.node],
        "allowed_vmids": [live.allowed_vmids],
        "audit_log_path": str(audit),
        "mutations_per_minute": 300,
        "mutations_per_session": 5000,
        "timeout_read": 60,
    }
    entries.update(extra)
    lines = []
    for key, value in entries.items():
        if isinstance(value, bool):
            lines.append(f"{key} = {'true' if value else 'false'}")
        elif isinstance(value, int | float):
            lines.append(f"{key} = {value}")
        elif isinstance(value, list):
            lines.append(f"{key} = [{', '.join(_toml_str(str(v)) for v in value)}]")
        else:
            lines.append(f"{key} = {_toml_str(str(value))}")
    path = directory / f"config-{tier}-{token}-{len(list(directory.iterdir()))}.toml"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    return path, audit


Answer = Callable[[str], ElicitResult]
APPROVE = ElicitResult(action="accept", content={"approve": True})
DECLINE = ElicitResult(action="decline")


def _callback(prompts: list[str], answer: ElicitResult) -> Any:
    async def callback(context: Any, params: ElicitRequestParams) -> ElicitResult:
        prompts.append(params.message)
        return answer

    return callback


@contextlib.asynccontextmanager
async def live_session(
    live: LiveEnv,
    directory: Path,
    tier: str,
    as_tier: str | None = None,
    *,
    answer: ElicitResult = APPROVE,
    child_env: dict[str, str] | None = None,
    elicit: bool = True,
    **config: Any,
) -> AsyncIterator[Session]:
    """The real server over stdio (a child process) with an in-process MCP client.

    *as_tier* names the tier whose token is used (default: the tier's own). *child_env* adds
    variables to the child's otherwise minimal environment (for the proxy test).
    """
    token = as_tier or tier
    cfg, audit = write_config(live, directory, tier, token, **config)
    env = {
        "PROXMOX_MCP_CONFIG": str(cfg),
        "PYTHONPATH": str(SRC),
        "PYTHONDONTWRITEBYTECODE": "1",
        **(child_env or {}),
    }
    stderr_path = cfg.with_suffix(".stderr")
    # The child's stderr goes to a file so tests can read the log lines (the client library
    # would send it to this process's stderr).
    params = StdioServerParameters(
        command="/bin/sh",
        args=["-c", 'exec "$0" -m proxmox_mcp 2>"$1"', sys.executable, str(stderr_path)],
        env=env,
        cwd=str(ROOT),
    )
    prompts: list[str] = []
    cb = _callback(prompts, answer) if elicit else None
    async with Client(params, mode=live.mode, elicitation_callback=cb) as client:
        yield Session(live, client, audit, tier, prompts, stderr_path)


# Pre-checks of the destructive tools that a bypass test switches off to let Proxmox itself decide.
_BYPASS_TARGETS = (
    ("proxmox_mcp.tools._destroy", "require_stopped"),
    ("proxmox_mcp.tools._destroy", "require_unprotected"),
    ("proxmox_mcp.tools.snapshots", "require_unprotected"),
)


@contextlib.asynccontextmanager
async def inprocess_session(
    live: LiveEnv,
    directory: Path,
    tier: str,
    as_tier: str | None = None,
    *,
    answer: ElicitResult = APPROVE,
    bypass_prechecks: bool = False,
) -> AsyncIterator[Session]:
    """The same server in this process, optionally with the stopped/unprotected pre-checks off.

    Used only to prove that Proxmox itself refuses what those pre-checks refuse (T-113 item 1).
    """
    import importlib
    import io

    token = as_tier or tier
    cfg, audit = write_config(live, directory, tier, token)
    saved: list[tuple[Any, str, Any]] = []
    if bypass_prechecks:

        async def _noop(*_a: Any, **_k: Any) -> None:
            return None

        for module_name, attr in _BYPASS_TARGETS:
            module = importlib.import_module(module_name)
            saved.append((module, attr, getattr(module, attr)))
            setattr(module, attr, _noop)
    started = await startup(config_path=cfg, environ={}, stderr=io.StringIO())
    prompts: list[str] = []
    try:
        async with Client(
            started.server, mode=live.mode, elicitation_callback=_callback(prompts, answer)
        ) as client:
            yield Session(live, client, audit, tier, prompts)
    finally:
        await started.aclose()
        for module, attr, original in saved:
            setattr(module, attr, original)


# ---------------------------------------------------------------- guest helpers


def kind_of(live: LiveEnv, vmid: int) -> str:
    return BASELINE[vmid - live.vmid_base][0]


def tool_for(kind: str, action: str) -> str:
    return f"pve_{action}_{'vm' if kind == VM else 'container'}"


async def status_of(s: Session, kind: str, vmid: int) -> dict[str, Any]:
    tool = "pve_get_vm_status" if kind == VM else "pve_get_container_status"
    return dict((await s.ok(tool, node=s.live.node, vmid=vmid))["status"])


async def config_of(s: Session, kind: str, vmid: int) -> dict[str, Any]:
    tool = "pve_get_vm_config" if kind == VM else "pve_get_container_config"
    return dict((await s.ok(tool, node=s.live.node, vmid=vmid))["config"])


async def _description_of(s: Session, kind: str, vmid: int) -> str:
    text = (await config_of(s, kind, vmid)).get("untrusted_text") or {}
    return str(text.get("description") or "")


@contextlib.asynccontextmanager
async def keep_description(
    live: LiveEnv, directory: Path, kind: str, vmid: int
) -> AsyncIterator[None]:
    """Put the guest's description back afterwards, even if the test fails (T162-6).

    It is read and written through the server, so a text the server could not write back
    unchanged stops the test before anything is changed.
    """
    async with live_session(live, directory, "destructive", include_untrusted_text=True) as s:
        before = await _description_of(s, kind, vmid)
    if len(before) > DESCRIPTION_MAX or before.endswith(TRUNCATION_MARKER):
        raise AssertionError(f"the description of {vmid} is too long to be put back: not changed")
    try:
        yield
    finally:
        async with live_session(live, directory, "destructive", include_untrusted_text=True) as s:
            word = "vm" if kind == VM else "container"
            await s.ok(
                tool_for(kind, "update") + "_config",
                node=live.node,
                vmid=vmid,
                description=before,
                confirm=f"update {word} {vmid} on {live.node}",
            )
            assert await _description_of(s, kind, vmid) == before, "description not restored"


async def snapshot_names(s: Session, kind: str, vmid: int) -> list[str]:
    out = await s.ok("pve_list_snapshots", node=s.live.node, guest_type=kind, vmid=vmid)
    return [x["name"] for x in out["snapshots"] if not x["is_current"]]


def task_ok(out: dict[str, Any]) -> bool:
    status = out.get("task_status") or {}
    return bool(status.get("status") == "stopped" and status.get("exitstatus") == "OK")


def snap_exists_pattern() -> re.Pattern[str]:
    return re.compile(r"^[A-Za-z][A-Za-z0-9_-]{1,39}$")


async def settle_power(live: LiveEnv, directory: Path) -> list[str]:
    """Put every lab guest back to its starting power state (lifecycle token). Returns notes."""
    notes: list[str] = []
    async with live_session(live, directory, "lifecycle") as s:
        for offset, (kind, _name, running, _prot) in BASELINE.items():
            vmid = live.vmid(offset)
            now = (await status_of(s, kind, vmid))["status"]
            want = "running" if running else "stopped"
            if now == want:
                continue
            action = "start" if running else "stop"
            out = await s.ok(
                tool_for(kind, action), node=live.node, vmid=vmid, wait=True, timeout_s=120
            )
            notes.append(f"{vmid}: {now} -> {want}, task ok={task_ok(out)}")
    return notes


async def clean_snapshot(
    live: LiveEnv, directory: Path, kind: str, vmid: int, names: list[str]
) -> None:
    """Delete leftover test snapshots (destructive token); only names we created, never baseline."""
    async with live_session(live, directory, "destructive") as s:
        have = await snapshot_names(s, kind, vmid)
        for name in names:
            baseline = BASELINE_SNAPSHOTS.get(vmid - live.vmid_base, ())
            if name in baseline or name not in have:
                continue
            await s.call(
                "pve_delete_snapshot",
                node=live.node,
                guest_type=kind,
                vmid=vmid,
                snapname=name,
                confirm=f"delete snapshot {name} of {kind} {vmid} on {live.node}",
                wait=True,
                timeout_s=120,
            )
