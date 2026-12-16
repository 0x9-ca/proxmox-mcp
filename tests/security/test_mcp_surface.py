"""MCP surface tests at all three tiers (T-068; SR-10, SR-15, SR-32, SR-33).

OWNER: Security Engineer (golden file) / QA Engineer (tests). Updating
``mcp_surface.golden.json`` needs Security sign-off.

What an MCP client can see of this server is fixed and reviewed:

* **Golden ``tools/list``** (SR-32): names, descriptions, input schemas, output
  schemas and annotations of every tool, plus the server capabilities, are
  compared with ``mcp_surface.golden.json`` (tier ``read``),
  ``mcp_surface_lifecycle.golden.json`` (tier ``lifecycle``) and
  ``mcp_surface_destructive.golden.json`` (tier ``destructive``). Any change fails until the
  golden is regenerated, which is a *security change*:

  1. ``PROXMOX_MCP_UPDATE_GOLDEN=1 uv run pytest tests/security/test_mcp_surface.py``
     writes the file and then fails on purpose, so regeneration can never pass silently.
  2. Put the diff in the PR and get Security Engineer sign-off. Do not regenerate
     just to make CI green.

* **Golden invariants** (independent of ``src/``): the golden file itself is
  checked against rules written down here (ASCII-only text, annotations vs the
  per-tool expectation table), so a bad surface cannot be approved by
  regenerating the file.
* **Annotations** (SR-15): every tool is checked against ``TOOL_TIER``, whose
  expectation is derived from the tool's *tier* (``HINTS_BY_TIER``), never from
  the annotation under test. A tool with no row fails the guard.
* **Config independence** (SR-32): ``tools/list`` is byte-identical across two
  different configs at the same tier, and no config value appears in it.
* **Fixed surface** (SR-33): capabilities advertise no ``listChanged``, no
  subscriptions and no sampling; resources, templates and prompts are empty.
  Server-to-client traffic is NOT observed (see the test's docstring).
"""

from __future__ import annotations

import contextlib
import difflib
import hashlib
import io
import json
import os
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from mcp.client.client import Client
from tests.fakes.canary import SecretCanary
from tests.fakes.pve import FakePVE

from proxmox_mcp.server import Started, startup

GOLDEN_PATH = Path(__file__).with_name("mcp_surface.golden.json")
LIFECYCLE_GOLDEN_PATH = Path(__file__).with_name("mcp_surface_lifecycle.golden.json")
DESTRUCTIVE_GOLDEN_PATH = Path(__file__).with_name("mcp_surface_destructive.golden.json")
BACKUP_GOLDEN_PATH = Path(__file__).with_name("mcp_surface_backup.golden.json")
BACKUP_LIFECYCLE_GOLDEN_PATH = Path(__file__).with_name("mcp_surface_backup_lifecycle.golden.json")
CLONE_GOLDEN_PATH = Path(__file__).with_name("mcp_surface_clone_destructive.golden.json")
GOLDENS = {
    "read": GOLDEN_PATH,
    "lifecycle": LIFECYCLE_GOLDEN_PATH,
    "destructive": DESTRUCTIVE_GOLDEN_PATH,
}
UPDATE_ENV = "PROXMOX_MCP_UPDATE_GOLDEN"
FORMAT_VERSION = 1
TOKEN_ID = "mcp@pve!surface"  # noqa: S105 - token ID, not a secret

# Permissions the fake PVE grants, so start-up's privilege check passes.
PERMISSIONS = {
    "/vms": {"VM.Audit": 1},
    "/storage": {"Datastore.Audit": 1},
    "/nodes/pve1": {"Sys.Audit": 1},
}
_LIFECYCLE_PRIVILEGES = ("VM.PowerMgmt", "VM.Snapshot")
VM_PRIVILEGES = {  # on /vms, besides VM.Audit
    "read": (),
    "lifecycle": _LIFECYCLE_PRIVILEGES,
    "destructive": (
        *_LIFECYCLE_PRIVILEGES,
        "VM.Snapshot.Rollback",
        "VM.Allocate",
        "VM.Config.Options",
        "VM.Config.CPU",
        "VM.Config.Memory",
    ),
}

# ------------------------------------------------------------ annotation expectation table
# Written out here on purpose: the tier of each tool, and what annotations a tool
# of that tier must carry (SR-15). The expectation comes from the tier, not from
# the annotation being checked. A tool absent from TOOL_TIER fails the guard
# (test_every_listed_tool_has_an_expectation_row), so adding a tool means adding
# a row here, reviewed together with the golden.
HINTS_BY_TIER: dict[str, dict[str, bool]] = {
    "read": {
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
    "lifecycle": {
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
    "destructive": {
        "readOnlyHint": False,
        "destructiveHint": True,
        "idempotentHint": False,
        "openWorldHint": False,
    },
}
# Where a tool differs from its tier's default (C-3).
HINT_EXCEPTIONS: dict[str, dict[str, bool]] = {
    "pve_stop_vm": {"destructiveHint": True},
    "pve_stop_container": {"destructiveHint": True},
    "pve_reboot_vm": {"idempotentHint": False},
    "pve_reboot_container": {"idempotentHint": False},
    "pve_create_snapshot": {"idempotentHint": False},
    "pve_create_backup": {"idempotentHint": False},  # T-258: a second call starts a second backup
    # M6, SR-42 / K-1: an abort is a lifecycle tool that clients still confirm.
    "pve_stop_task": {"destructiveHint": True},
}


def _hints(name: str) -> dict[str, bool]:
    return {**HINTS_BY_TIER[TOOL_TIER.get(name, "read")], **HINT_EXCEPTIONS.get(name, {})}


TOOL_TIER: dict[str, str] = {
    "pve_server_status": "read",
    "pve_list_nodes": "read",
    "pve_get_node_status": "read",
    "pve_get_cluster_status": "read",
    "pve_list_vms": "read",
    "pve_get_vm_status": "read",
    "pve_get_vm_config": "read",
    "pve_list_containers": "read",
    "pve_get_container_status": "read",
    "pve_get_container_config": "read",
    "pve_list_storage": "read",
    "pve_list_storage_content": "read",
    "pve_list_backups": "read",  # T-170b: registered only with backup_tools
    "pve_create_backup": "lifecycle",  # T-258: registered only with backup_tools
    "pve_list_snapshots": "read",
    "pve_list_tasks": "read",
    "pve_get_task_status": "read",
    "pve_get_task_log": "read",
    "pve_wait_for_task": "read",
    # M6 (T-152 section 5.4)
    "pve_get_vm_metrics": "read",
    "pve_get_container_metrics": "read",
    "pve_get_vm_pending": "read",
    "pve_get_container_pending": "read",
    "pve_list_cluster_resources": "read",
    "pve_suspend_vm": "lifecycle",
    "pve_resume_vm": "lifecycle",
    "pve_stop_task": "lifecycle",
    "pve_start_vm": "lifecycle",
    "pve_shutdown_vm": "lifecycle",
    "pve_stop_vm": "lifecycle",
    "pve_reboot_vm": "lifecycle",
    "pve_start_container": "lifecycle",
    "pve_shutdown_container": "lifecycle",
    "pve_stop_container": "lifecycle",
    "pve_reboot_container": "lifecycle",
    "pve_create_snapshot": "lifecycle",
    "pve_rollback_snapshot": "destructive",
    "pve_delete_snapshot": "destructive",
    "pve_delete_vm": "destructive",
    "pve_delete_container": "destructive",
    "pve_update_vm_config": "destructive",
    "pve_update_container_config": "destructive",
    "pve_clone_vm": "destructive",  # T-257: registered only with clone_tools
    "pve_clone_container": "destructive",  # T-257: registered only with clone_tools
}
# Tools above tier read, by literal name: must never be listed at tier read (SR-10).
ABOVE_READ_TOOLS = frozenset(
    {
        "pve_start_vm", "pve_stop_vm", "pve_shutdown_vm", "pve_reboot_vm",
        "pve_start_container", "pve_stop_container", "pve_shutdown_container",
        "pve_reboot_container", "pve_create_snapshot", "pve_rollback_snapshot",
        "pve_delete_snapshot", "pve_update_vm_config", "pve_update_container_config",
        "pve_delete_vm", "pve_delete_container",
        "pve_suspend_vm", "pve_resume_vm", "pve_stop_task",
    }
)  # fmt: skip


# ------------------------------------------------------------ harness
def _env(canary: SecretCanary, tier: str, **extra: str) -> dict[str, str]:
    return {
        "PROXMOX_MCP_BASE_URL": "https://pve.test:8006",
        "PROXMOX_MCP_TOKEN_ID": TOKEN_ID,
        "PROXMOX_MCP_TOKEN_SECRET": canary.secret,
        "PROXMOX_MCP_TIER": tier,
        **extra,
    }


@contextlib.asynccontextmanager
async def _running(
    canary: SecretCanary,
    tier: str = "read",
    *,
    config_path: Path | None = None,
    base_url: str = "https://pve.test:8006",
    **extra: str,
) -> AsyncIterator[Started]:
    """The real start-up path (`server.startup`) on the fake PVE's transport."""
    fake = FakePVE(base_url=f"{base_url}/api2/json")
    fake.state.permissions = {
        **PERMISSIONS,
        "/vms": {"VM.Audit": 1, **dict.fromkeys(VM_PRIVILEGES[tier], 1)},
    }
    started = await startup(
        config_path=config_path,
        environ={**_env(canary, tier, **extra), "PROXMOX_MCP_BASE_URL": base_url},
        transport=fake.transport,
        stderr=io.StringIO(),
    )
    try:
        yield started
    finally:
        await started.aclose()


async def _capture(started: Started) -> dict[str, Any]:
    """The client-visible surface as plain JSON: capabilities and the sorted tool list."""
    async with Client(started.server) as client:
        caps = client.server_capabilities
        assert caps is not None
        listed = await client.list_tools()
    return {
        "format": FORMAT_VERSION,
        "capabilities": caps.model_dump(by_alias=True, exclude_none=True, mode="json"),
        "tools": sorted(
            (t.model_dump(by_alias=True, exclude_none=True, mode="json") for t in listed.tools),
            key=lambda t: str(t["name"]),
        ),
    }


def _dump(data: Any) -> str:
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


@pytest.fixture
async def surface(secret_canary: SecretCanary) -> dict[str, Any]:
    async with _running(secret_canary) as started:
        return await _capture(started)


def _golden(tier: str = "read") -> dict[str, Any]:
    path = GOLDENS[tier]
    assert path.is_file(), f"{path.name} missing; generate it with {UPDATE_ENV}=1 (sign-off)"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data.get("format") == FORMAT_VERSION
    return data  # type: ignore[no-any-return]


def _strings(value: Any, path: str = "") -> list[tuple[str, str]]:
    """Every string in a JSON value, with its path (keys included)."""
    if isinstance(value, str):
        return [(path, value)]
    out: list[tuple[str, str]] = []
    if isinstance(value, dict):
        for k, v in value.items():
            out.extend(_strings(k, f"{path}.<key {k!r}>"))
            out.extend(_strings(v, f"{path}.{k}"))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            out.extend(_strings(v, f"{path}[{i}]"))
    return out


def _is_plain_ascii(text: str) -> bool:
    return all(c == "\n" or 0x20 <= ord(c) <= 0x7E for c in text)


# ------------------------------------------------------------ golden snapshot (SR-32)
@pytest.mark.parametrize("tier", sorted(GOLDENS))
async def test_tools_list_matches_golden(secret_canary: SecretCanary, tier: str) -> None:
    async with _running(secret_canary, tier) as started:
        current = _dump(await _capture(started))
    path = GOLDENS[tier]
    if os.environ.get(UPDATE_ENV) == "1":
        path.write_text(current, encoding="utf-8")
        pytest.fail(
            f"{path.name} regenerated. Review the diff and get Security sign-off; "
            f"then rerun without {UPDATE_ENV}."
        )
    golden = path.read_text(encoding="utf-8") if path.is_file() else ""
    assert golden, f"{path.name} missing; generate it with {UPDATE_ENV}=1 (Security sign-off)"
    diff = "".join(
        difflib.unified_diff(
            golden.splitlines(keepends=True),
            current.splitlines(keepends=True),
            f"tests/security/{path.name} (approved)",
            f"tools/list at tier {tier} (current)",
            n=2,
        )
    )
    assert not diff, (
        "The MCP tools/list surface differs from the Security-approved golden file "
        f"(tests/security/{path.name}). Changes to tool names, descriptions, "
        "schemas, annotations or capabilities need Security sign-off; see this module's "
        "docstring.\n" + diff
    )


# ------------------------------------------------------------ backup_tools surface (T-170b)
# v1.1.0 goldens (sha256 of the sorted-key JSON): the default surface may differ from them
# only in the description of pve_list_storage_content, which is replaced by its v1.1.0 text
# before hashing.
_V110_DESCRIPTION = (
    "List the volumes in one storage on a node, optionally filtered by content type or "
    "guest ID. The list is capped. Backup notes are returned only when free-text output "
    "is enabled."
)
_V110_UPID_CAP = 512
_UPID_ARGUMENT_CAP = 256
_V110_HASHES = {
    "read": "feb48bdcc8facc91d3d04d71aff4556dc933f81133f0600ccae2c15a5c929197",
    "lifecycle": "e20dfa15fcbad0ba9eaaecb5111d80e1d4e3d72abcff25008b5ee136f7b15707",
    "destructive": "735f6fbbda70685c363cfa0f60a8e44a974cc5d98066a3fe0fe9d20e45f72cd8",
}


@pytest.mark.parametrize("tier", sorted(GOLDENS))
def test_default_surface_differs_from_v110_only_in_one_description(tier: str) -> None:
    data = _golden(tier)
    touched = 0
    for tool in data["tools"]:
        if tool["name"] == "pve_list_storage_content":
            assert tool["description"] != _V110_DESCRIPTION
            tool["description"] = _V110_DESCRIPTION
            touched += 1
        # T-256.3: the task ID argument is now capped at 256 (it was 512 in v1.1.0); only
        # that one value may differ, and only on a property named upid.
        upid = tool["inputSchema"].get("properties", {}).get("upid")
        if upid is not None:
            assert upid["maxLength"] == _UPID_ARGUMENT_CAP
            upid["maxLength"] = _V110_UPID_CAP
    assert touched == 1
    digest = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
    assert digest == _V110_HASHES[tier]


def _backup_config(tmp_path: Path) -> Path:
    config = tmp_path / "backup.toml"
    config.write_text('backup_tools = true\nallowed_storages = ["backups"]\n', encoding="utf-8")
    config.chmod(0o600)
    return config


async def test_backup_surface_matches_golden(secret_canary: SecretCanary, tmp_path: Path) -> None:
    async with _running(secret_canary, config_path=_backup_config(tmp_path)) as started:
        current = _dump(await _capture(started))
    path = BACKUP_GOLDEN_PATH
    if os.environ.get(UPDATE_ENV) == "1":
        path.write_text(current, encoding="utf-8")
        pytest.fail(f"{path.name} regenerated; review and get Security sign-off.")
    golden = path.read_text(encoding="utf-8") if path.is_file() else ""
    assert golden, f"{path.name} missing; generate it with {UPDATE_ENV}=1 (sign-off)"
    diff = "".join(
        difflib.unified_diff(
            golden.splitlines(keepends=True),
            current.splitlines(keepends=True),
            f"tests/security/{path.name} (approved)",
            "tools/list with backup_tools (current)",
            n=2,
        )
    )
    assert not diff, "The backup_tools surface differs from its golden.\n" + diff


def test_backup_golden_is_the_default_read_golden_plus_the_one_tool() -> None:
    default = {t["name"]: t for t in _golden()["tools"]}
    data = json.loads(BACKUP_GOLDEN_PATH.read_text(encoding="utf-8"))
    both = {t["name"]: t for t in data["tools"]}
    assert {n: both.get(n) for n in default} == default
    assert set(both) - set(default) == {"pve_list_backups"}
    assert data["capabilities"] == _golden()["capabilities"]
    assert _surface_problems(data["tools"]) == []
    assert all(_is_plain_ascii(t) for _, t in _strings(both["pve_list_backups"]))
    assert set(both["pve_list_backups"]["inputSchema"]["properties"]) == {
        "node", "storage", "vmid",
    }  # fmt: skip


async def test_backup_lifecycle_surface_matches_golden(
    secret_canary: SecretCanary, tmp_path: Path
) -> None:
    """T-258: at tier lifecycle the switch also registers ``pve_create_backup``."""
    async with _running(
        secret_canary, "lifecycle", config_path=_backup_config(tmp_path)
    ) as started:
        current = _dump(await _capture(started))
    path = BACKUP_LIFECYCLE_GOLDEN_PATH
    if os.environ.get(UPDATE_ENV) == "1":
        path.write_text(current, encoding="utf-8")
        pytest.fail(f"{path.name} regenerated; review and get Security sign-off.")
    golden = path.read_text(encoding="utf-8") if path.is_file() else ""
    assert golden, f"{path.name} missing; generate it with {UPDATE_ENV}=1 (sign-off)"
    diff = "".join(
        difflib.unified_diff(
            golden.splitlines(keepends=True),
            current.splitlines(keepends=True),
            f"tests/security/{path.name} (approved)",
            "tools/list with backup_tools at tier lifecycle (current)",
            n=2,
        )
    )
    assert not diff, "The backup_tools lifecycle surface differs from its golden.\n" + diff


def test_backup_lifecycle_golden_is_the_lifecycle_golden_plus_the_two_tools() -> None:
    default = {t["name"]: t for t in _golden("lifecycle")["tools"]}
    data = json.loads(BACKUP_LIFECYCLE_GOLDEN_PATH.read_text(encoding="utf-8"))
    both = {t["name"]: t for t in data["tools"]}
    assert {n: both.get(n) for n in default} == default
    assert set(both) - set(default) == {"pve_list_backups", "pve_create_backup"}
    assert data["capabilities"] == _golden("lifecycle")["capabilities"]
    assert _surface_problems(data["tools"]) == []
    assert all(_is_plain_ascii(t) for _, t in _strings(both["pve_create_backup"]))
    # The closed argument list: no guest list, no `all`, no pool, no vzdump option.
    assert set(both["pve_create_backup"]["inputSchema"]["properties"]) == {
        "node", "vmid", "storage", "wait", "timeout_s",
    }  # fmt: skip
    assert both["pve_create_backup"]["inputSchema"].get("additionalProperties") is False
    assert both["pve_create_backup"]["annotations"] == {
        **_hints("pve_create_backup"),
        **{k: v for k, v in both["pve_create_backup"]["annotations"].items() if k == "title"},
    }


# ------------------------------------------------------------ clone_tools surface (T-257)


def _clone_config(tmp_path: Path) -> Path:
    config = tmp_path / "clone.toml"
    config.write_text(
        'clone_tools = true\nallowed_storages = ["vmdisks"]\nallowed_vmids = ["100-299"]\n',
        encoding="utf-8",
    )
    config.chmod(0o600)
    return config


async def test_clone_destructive_surface_matches_golden(
    secret_canary: SecretCanary, tmp_path: Path
) -> None:
    """T-257: at tier destructive the switch registers the two clone tools and nothing else."""
    async with _running(
        secret_canary, "destructive", config_path=_clone_config(tmp_path)
    ) as started:
        current = _dump(await _capture(started))
    path = CLONE_GOLDEN_PATH
    if os.environ.get(UPDATE_ENV) == "1":
        path.write_text(current, encoding="utf-8")
        pytest.fail(f"{path.name} regenerated; review and get Security sign-off.")
    golden = path.read_text(encoding="utf-8") if path.is_file() else ""
    assert golden, f"{path.name} missing; generate it with {UPDATE_ENV}=1 (sign-off)"
    diff = "".join(
        difflib.unified_diff(
            golden.splitlines(keepends=True),
            current.splitlines(keepends=True),
            f"tests/security/{path.name} (approved)",
            "tools/list with clone_tools at tier destructive (current)",
            n=2,
        )
    )
    assert not diff, "The clone_tools destructive surface differs from its golden.\n" + diff


def test_clone_golden_is_the_destructive_golden_plus_the_two_tools() -> None:
    default = {t["name"]: t for t in _golden("destructive")["tools"]}
    data = json.loads(CLONE_GOLDEN_PATH.read_text(encoding="utf-8"))
    both = {t["name"]: t for t in data["tools"]}
    assert {n: both.get(n) for n in default} == default
    assert set(both) - set(default) == {"pve_clone_vm", "pve_clone_container"}
    assert data["capabilities"] == _golden("destructive")["capabilities"]
    assert _surface_problems(data["tools"]) == []
    for name, extra in (("pve_clone_vm", {"name"}), ("pve_clone_container", set())):
        assert all(_is_plain_ascii(t) for _, t in _strings(both[name]))
        # The closed argument list: no snapshot, target, bandwidth, format, full or host name.
        assert set(both[name]["inputSchema"]["properties"]) == {
            "node", "vmid", "new_vmid", "storage", "confirm", "pool", "wait", "timeout_s", *extra,
        }  # fmt: skip
        assert both[name]["inputSchema"].get("additionalProperties") is False
        assert both[name]["annotations"] == {
            **_hints(name),
            **{k: v for k, v in both[name]["annotations"].items() if k == "title"},
        }


# ------------------------------------------------------------ golden-file invariants
# Checked on the golden file, independently of src/: regenerating cannot approve these.
@pytest.mark.parametrize("tier", sorted(GOLDENS))
def test_golden_text_is_plain_ascii(tier: str) -> None:
    """SR-32: names, descriptions and every schema string are printable ASCII (plus newline)."""
    bad = [
        f"{tool['name']}{path}: {text!r}"
        for tool in _golden(tier)["tools"]
        for path, text in _strings(tool)
        if not _is_plain_ascii(text)
    ]
    assert not bad, "\n".join(bad)


@pytest.mark.parametrize("tier", sorted(GOLDENS))
def test_golden_tools_are_well_formed(tier: str) -> None:
    problems: list[str] = []
    tools = _golden(tier)["tools"]
    assert tools
    names = [t["name"] for t in tools]
    assert len(names) == len(set(names)), "duplicate tool names"
    for tool in tools:
        name = tool["name"]
        if not (name.startswith("pve_") and name.islower() and name.replace("_", "").isalnum()):
            problems.append(f"{name}: not a pve_ snake_case name")
        if not 1 <= len(tool.get("description", "")) <= 1024:
            problems.append(f"{name}: description missing or over 1024 characters")
        if tool.get("inputSchema", {}).get("type") != "object":
            problems.append(f"{name}: inputSchema is not an object schema")
    assert not problems, "\n".join(problems)


def test_golden_lists_no_tool_above_tier_read() -> None:
    """SR-10: the golden (tier read) lists no tool from a higher tier."""
    names = {t["name"] for t in _golden()["tools"]}
    assert not names & ABOVE_READ_TOOLS, sorted(names & ABOVE_READ_TOOLS)
    assert {TOOL_TIER[n] for n in names if n in TOOL_TIER} <= {"read"}


def test_lifecycle_golden_is_the_read_tools_plus_the_lifecycle_tools() -> None:
    """SR-10: nothing above the tier, and the read tools are unchanged by it."""
    read = {t["name"]: t for t in _golden()["tools"]}
    both = {t["name"]: t for t in _golden("lifecycle")["tools"]}
    assert {n: both.get(n) for n in read} == read
    extra = set(both) - set(read)
    assert extra
    assert {TOOL_TIER.get(n) for n in extra} == {"lifecycle"}, sorted(extra)


def test_destructive_golden_is_the_lifecycle_tools_plus_the_six_destructive_tools() -> None:
    """SR-10: the lower tiers are unchanged and exactly the planned tools are added."""
    lower = {t["name"]: t for t in _golden("lifecycle")["tools"]}
    full = {t["name"]: t for t in _golden("destructive")["tools"]}
    assert {n: full.get(n) for n in lower} == lower
    assert set(full) - set(lower) == {
        "pve_rollback_snapshot",
        "pve_delete_snapshot",
        "pve_delete_vm",
        "pve_delete_container",
        "pve_update_vm_config",
        "pve_update_container_config",
    }


def test_destructive_golden_inputs_need_confirm_and_offer_no_dangerous_flag() -> None:
    """SR-09 and T-113 A-4, on the golden: regenerating cannot add one of these."""
    never = {
        "force", "purge", "destroy-unreferenced-disks", "start", "skiplock",
        "vmstate", "delete", "revert", "protection",
    }  # fmt: skip
    for tool in _golden("destructive")["tools"]:
        if TOOL_TIER[tool["name"]] != "destructive":
            continue
        schema = tool["inputSchema"]
        assert {"node", "vmid", "confirm"} <= set(schema["required"]), tool["name"]
        assert not never & set(schema["properties"]), tool["name"]
        assert schema["additionalProperties"] is False, tool["name"]


@pytest.mark.parametrize("tier", sorted(GOLDENS))
def test_golden_annotations_match_expectation_table(tier: str) -> None:
    """SR-15 on the golden file: each tool's hints equal the hints its tier demands."""
    problems: list[str] = []
    for tool in _golden(tier)["tools"]:
        name = tool["name"]
        tool_tier = TOOL_TIER.get(name)
        if tool_tier is None:
            problems.append(f"{name}: no expectation row in TOOL_TIER")
            continue
        got = tool.get("annotations") or {}
        want = _hints(name)
        problems.extend(
            f"{name}: {hint}={got.get(hint)!r}, expected {value!r} (tier {tool_tier})"
            for hint, value in want.items()
            if got.get(hint) is not value
        )
    assert not problems, "\n".join(problems)


# M6 (T-152 C-8, R-6, P-3): what a tool may never take as an argument. Pools are operator
# configuration (SR-41), free text is switched in configuration (SR-24), no tool takes a
# list (SR-18) and no tool has a catch-all or override flag.
_NEVER_PROPERTIES = frozenset({"include_untrusted_text", "pool", "pools", "all", "force"})
# T-257, security ruling section 4 (CL-03): the clone tools name the pool the new guest joins,
# one pool ID, required when `allowed_pools` is set. These two names and this one property are
# the whole exemption; a clone tool taking any other never-property still fails.
_POOL_ARGUMENT_TOOLS = frozenset({"pve_clone_vm", "pve_clone_container"})


def _surface_problems(tools: list[dict[str, Any]]) -> list[str]:
    problems: list[str] = []
    for tool in tools:
        schema = tool["inputSchema"]
        defs = schema.get("$defs", {})
        for name, prop in schema.get("properties", {}).items():
            if name in _NEVER_PROPERTIES and not (
                name == "pool" and tool["name"] in _POOL_ARGUMENT_TOOLS
            ):
                problems.append(f"{tool['name']}: takes the argument {name!r}")
            if _array_like(prop, defs):
                problems.append(f"{tool['name']}: argument {name!r} admits a list or object")
    return problems


def _array_like(prop: dict[str, Any], defs: dict[str, Any]) -> bool:
    """True if the property schema admits an array or an object (following refs and combinators)."""
    if "$ref" in prop:
        return _array_like(defs[prop["$ref"].rsplit("/", 1)[1]], defs)
    if prop.get("type") in ("array", "object") or "items" in prop or "properties" in prop:
        return True
    return any(
        _array_like(member, defs)
        for combinator in ("anyOf", "oneOf", "allOf")
        for member in prop.get(combinator, [])
    )


@pytest.mark.parametrize(
    ("tool", "prop", "flagged"),
    [
        ("pve_clone_vm", "pool", False),
        ("pve_clone_container", "pool", False),
        ("pve_clone_vm", "all", True),
        ("pve_clone_container", "force", True),
        ("pve_clone_vm", "pools", True),
        ("pve_start_vm", "pool", True),
        ("pve_create_backup", "pool", True),
    ],
)
def test_the_pool_exemption_is_the_clone_tools_and_the_pool_argument_only(
    tool: str, prop: str, flagged: bool
) -> None:
    """Mutants: the exemption covers every tool, or every never-property of a clone tool."""
    schema = {"properties": {prop: {"type": "string"}}}
    assert bool(_surface_problems([{"name": tool, "inputSchema": schema}])) is flagged


@pytest.mark.parametrize("tier", sorted(GOLDENS))
def test_golden_no_tool_takes_a_pool_a_list_or_a_free_text_switch(tier: str) -> None:
    """On the golden: regenerating it cannot approve such an argument (T-152 C-8)."""
    problems = _surface_problems(_golden(tier)["tools"])
    assert not problems, "\n".join(problems)


async def test_live_no_tool_takes_a_pool_a_list_or_a_free_text_switch(
    secret_canary: SecretCanary,
) -> None:
    async with _running(secret_canary, "destructive") as started:
        tools = (await _capture(started))["tools"]
    assert len(tools) >= 40
    problems = _surface_problems(tools)
    assert not problems, "\n".join(problems)


def test_the_surface_check_can_fail() -> None:
    """The sweep above is not vacuous: each kind of bad argument is found."""
    base: dict[str, Any] = {"type": "object", "properties": {"node": {"type": "string"}}}
    assert _surface_problems([{"name": "t", "inputSchema": base}]) == []
    for bad in (
        {"include_untrusted_text": {"type": "boolean"}},
        {"pool": {"type": "string"}},
        {"pools": {"type": "string"}},
        {"all": {"type": "boolean"}},
        {"force": {"type": "boolean"}},
        {"ids": {"type": "array", "items": {"type": "integer"}}},
        {"x": {"anyOf": [{"type": "string"}, {"$ref": "#/$defs/L"}]}},
    ):
        schema = {**base, "properties": {**base["properties"], **bad}}
        schema["$defs"] = {"L": {"type": "array", "items": {"type": "string"}}}
        assert _surface_problems([{"name": "t", "inputSchema": schema}]), bad


def test_golden_capabilities_are_fixed_and_without_sampling() -> None:
    caps = _golden()["capabilities"]
    assert not caps.get("tools", {}).get("listChanged", False)
    assert not caps.get("resources", {}).get("listChanged", False)
    assert not caps.get("resources", {}).get("subscribe", False)
    assert not caps.get("prompts", {}).get("listChanged", False)
    assert "sampling" not in caps
    assert "completions" not in caps
    assert "tasks" not in caps


# ------------------------------------------------------------ live checks (SR-15, SR-32)
async def test_every_listed_tool_has_an_expectation_row(surface: dict[str, Any]) -> None:
    """Guard: a tool registered without a row in TOOL_TIER fails here."""
    unknown = sorted(t["name"] for t in surface["tools"] if t["name"] not in TOOL_TIER)
    assert not unknown, f"tools without an annotation expectation row: {unknown}"


async def test_live_annotations_match_expectation_table(surface: dict[str, Any]) -> None:
    """SR-15: all four hints are present, explicit and equal to the tier's expectation."""
    problems: list[str] = []
    for tool in surface["tools"]:
        name = tool["name"]
        want = _hints(name)
        got = tool.get("annotations") or {}
        if set(got) != set(want):
            problems.append(f"{name}: hint keys {sorted(got)} != {sorted(want)}")
        problems.extend(
            f"{name}: {hint}={got.get(hint)!r}, expected {value!r}"
            for hint, value in want.items()
            if got.get(hint) is not value
        )
    assert not problems, "\n".join(problems)


async def test_live_text_is_plain_ascii(surface: dict[str, Any]) -> None:
    """SR-32 on the live server (the golden test only covers the committed file)."""
    bad = [
        f"{tool['name']}{path}: {text!r}"
        for tool in surface["tools"]
        for path, text in _strings(tool)
        if not _is_plain_ascii(text)
    ]
    assert not bad, "\n".join(bad)


async def test_no_above_read_tool_is_listed_at_tier_read(surface: dict[str, Any]) -> None:
    names = {t["name"] for t in surface["tools"]}
    assert not names & ABOVE_READ_TOOLS, sorted(names & ABOVE_READ_TOOLS)


async def test_tools_list_is_identical_across_configs_at_same_tier(
    secret_canary: SecretCanary, tmp_path: Path
) -> None:
    """SR-32: nothing in tools/list depends on config; only the tier decides membership."""
    async with _running(secret_canary) as a:
        first = await _capture(a)
    other = SecretCanary.new()
    config = tmp_path / "other.toml"
    config.write_text(
        'allowed_nodes = ["pve1"]\n'
        'allowed_vmids = [100, "200-299"]\n'
        "include_untrusted_text = true\n"
        "max_list_items = 7\n",
        encoding="utf-8",
    )
    config.chmod(0o600)
    async with _running(
        other,
        "read",
        config_path=config,
        base_url="https://other-host.invalid:8443",
    ) as b:
        assert b.settings.allowed_nodes is not None  # the variation really took effect
        assert b.settings.include_untrusted_text is True
        second = await _capture(b)
    assert first == second, "tools/list changed with config:\n" + "".join(
        difflib.unified_diff(
            _dump(first).splitlines(keepends=True),
            _dump(second).splitlines(keepends=True),
            "default config",
            "other config",
            n=1,
        )
    )
    blob = _dump(second)
    for leak in ("other-host", "8443", "pve1", "200-299", other.secret, other.token_id):
        assert leak not in blob, f"config value {leak!r} appears in tools/list"


# ------------------------------------------------------------ fixed surface (SR-33)
async def test_capabilities_have_no_list_changed_or_sampling_and_surface_is_empty(
    secret_canary: SecretCanary,
) -> None:
    """SR-33, capability level only.

    This checks what the server advertises and that prompts, resources and
    resource templates are empty. It does not observe server-to-client traffic:
    on this in-memory transport a notification recorder never saw a mutated
    ``tools/list_changed`` and a sampling request cannot be issued (no back
    channel), so such recorders would pass vacuously. The list-changed and
    subscription code paths are guarded by `policy._check_fixed_surface` and the
    capability assertions here (mutation: ``subscriptions=True`` fails this test).
    """
    async with _running(secret_canary) as started, Client(started.server) as client:
        caps = client.server_capabilities
        assert caps is not None
        assert caps.tools is not None
        assert not caps.tools.list_changed
        assert caps.resources is None or not (
            caps.resources.list_changed or caps.resources.subscribe
        )
        assert caps.prompts is None or not caps.prompts.list_changed
        assert not getattr(caps, "sampling", None)
        assert (await client.list_prompts()).prompts == []
        assert (await client.list_resources()).resources == []
        assert (await client.list_resource_templates()).resource_templates == []
