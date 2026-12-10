"""MCP surface tests at tier ``read`` (T-068; SR-10, SR-15, SR-32, SR-33).

OWNER: Security Engineer (golden file) / QA Engineer (tests). Updating
``mcp_surface.golden.json`` needs Security sign-off.

What an MCP client can see of this server is fixed and reviewed:

* **Golden ``tools/list``** (SR-32): names, descriptions, input schemas, output
  schemas and annotations of every tool, plus the server capabilities, are
  compared with ``mcp_surface.golden.json``. Any change fails until the golden
  is regenerated, which is a *security change*:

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
* **Fixed surface** (SR-33): no ``listChanged``, no subscriptions, no sampling
  request and no list-changed notification over a session, resources and
  prompts empty.

T-111 extends this for the higher tiers: add rows to ``TOOL_TIER`` and a tier
parametrization; the harness below already takes a tier.
"""

from __future__ import annotations

import contextlib
import difflib
import io
import json
import os
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from mcp.client.client import Client
from mcp_types import (
    CreateMessageRequestParams,
    ErrorData,
    PromptListChangedNotification,
    ResourceListChangedNotification,
    ToolListChangedNotification,
)
from tests.fakes.canary import SecretCanary
from tests.fakes.pve import FakePVE

from proxmox_mcp.server import Started, startup

GOLDEN_PATH = Path(__file__).with_name("mcp_surface.golden.json")
UPDATE_ENV = "PROXMOX_MCP_UPDATE_GOLDEN"
FORMAT_VERSION = 1
TOKEN_ID = "mcp@pve!surface"  # noqa: S105 - token ID, not a secret

# Permissions the fake PVE grants, so start-up's privilege check passes.
PERMISSIONS = {
    "/vms": {"VM.Audit": 1},
    "/storage": {"Datastore.Audit": 1},
    "/nodes/pve1": {"Sys.Audit": 1},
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
}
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
    "pve_list_snapshots": "read",
    "pve_list_tasks": "read",
    "pve_get_task_status": "read",
    "pve_get_task_log": "read",
}
# Tools above tier read, by literal name: must never be listed at tier read (SR-10).
ABOVE_READ_TOOLS = frozenset(
    {
        "pve_start_vm", "pve_stop_vm", "pve_shutdown_vm", "pve_reboot_vm",
        "pve_start_container", "pve_stop_container", "pve_shutdown_container",
        "pve_reboot_container", "pve_create_snapshot", "pve_rollback_snapshot",
        "pve_delete_snapshot", "pve_update_vm_config", "pve_update_container_config",
        "pve_delete_vm", "pve_delete_container",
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
    fake.state.permissions = PERMISSIONS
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


def _golden() -> dict[str, Any]:
    assert GOLDEN_PATH.is_file(), (
        f"{GOLDEN_PATH.name} missing; generate it with {UPDATE_ENV}=1 (Security sign-off)"
    )
    data = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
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
async def test_tools_list_matches_golden(surface: dict[str, Any]) -> None:
    current = _dump(surface)
    if os.environ.get(UPDATE_ENV) == "1":
        GOLDEN_PATH.write_text(current, encoding="utf-8")
        pytest.fail(
            f"{GOLDEN_PATH.name} regenerated. Review the diff and get Security sign-off; "
            f"then rerun without {UPDATE_ENV}."
        )
    golden = GOLDEN_PATH.read_text(encoding="utf-8") if GOLDEN_PATH.is_file() else ""
    assert golden, (
        f"{GOLDEN_PATH.name} missing; generate it with {UPDATE_ENV}=1 (Security sign-off)"
    )
    diff = "".join(
        difflib.unified_diff(
            golden.splitlines(keepends=True),
            current.splitlines(keepends=True),
            "tests/security/mcp_surface.golden.json (approved)",
            "tools/list at tier read (current)",
            n=2,
        )
    )
    assert not diff, (
        "The MCP tools/list surface differs from the Security-approved golden file "
        "(tests/security/mcp_surface.golden.json). Changes to tool names, descriptions, "
        "schemas, annotations or capabilities need Security sign-off; see this module's "
        "docstring.\n" + diff
    )


# ------------------------------------------------------------ golden-file invariants
# Checked on the golden file, independently of src/: regenerating cannot approve these.
def test_golden_text_is_plain_ascii() -> None:
    """SR-32: names, descriptions and every schema string are printable ASCII (plus newline)."""
    bad = [
        f"{tool['name']}{path}: {text!r}"
        for tool in _golden()["tools"]
        for path, text in _strings(tool)
        if not _is_plain_ascii(text)
    ]
    assert not bad, "\n".join(bad)


def test_golden_tools_are_well_formed() -> None:
    problems: list[str] = []
    tools = _golden()["tools"]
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


def test_golden_annotations_match_expectation_table() -> None:
    """SR-15 on the golden file: each tool's hints equal the hints its tier demands."""
    problems: list[str] = []
    for tool in _golden()["tools"]:
        name = tool["name"]
        tier = TOOL_TIER.get(name)
        if tier is None:
            problems.append(f"{name}: no expectation row in TOOL_TIER")
            continue
        got = tool.get("annotations") or {}
        want = HINTS_BY_TIER[tier]
        problems.extend(
            f"{name}: {hint}={got.get(hint)!r}, expected {value!r} (tier {tier})"
            for hint, value in want.items()
            if got.get(hint) is not value
        )
    assert not problems, "\n".join(problems)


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
        want = HINTS_BY_TIER[TOOL_TIER.get(name, "read")]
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
async def test_session_has_no_list_changed_sampling_resources_or_prompts(
    secret_canary: SecretCanary,
) -> None:
    sampling_requests: list[object] = []
    server_messages: list[object] = []

    async def sampling_cb(_ctx: object, params: CreateMessageRequestParams) -> ErrorData:
        sampling_requests.append(params)
        return ErrorData(code=-1, message="sampling is not supported")

    async def on_message(message: object) -> None:
        server_messages.append(message)

    async with (
        _running(secret_canary) as started,
        Client(
            started.server,
            sampling_callback=sampling_cb,  # type: ignore[arg-type]
            message_handler=on_message,
        ) as client,
    ):
        caps = client.server_capabilities
        assert caps is not None
        assert caps.tools is not None
        assert not caps.tools.list_changed
        assert caps.resources is None or not (
            caps.resources.list_changed or caps.resources.subscribe
        )
        assert caps.prompts is None or not caps.prompts.list_changed
        assert not getattr(caps, "sampling", None)

        listed = await client.list_tools()
        assert listed.tools
        assert (await client.list_prompts()).prompts == []
        assert (await client.list_resources()).resources == []
        assert (await client.list_resource_templates()).resource_templates == []
        # Exercise a couple of tools so a late list-changed or sampling request would show up.
        for name in ("pve_server_status", "pve_list_nodes"):
            assert not (await client.call_tool(name, {})).is_error, name
        assert [t.name for t in (await client.list_tools()).tools] == [t.name for t in listed.tools]

    assert sampling_requests == []
    forbidden = (
        ToolListChangedNotification,
        ResourceListChangedNotification,
        PromptListChangedNotification,
        CreateMessageRequestParams,
    )
    seen = [type(m).__name__ for m in server_messages]
    for message in server_messages:
        root = getattr(message, "root", message)
        assert not isinstance(root, forbidden), f"unexpected server message: {seen}"
        assert "ListChanged" not in type(root).__name__, f"unexpected server message: {seen}"
