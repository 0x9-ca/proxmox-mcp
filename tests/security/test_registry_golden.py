"""Golden-file test of the full Proxmox endpoint registry (SR-05, SR-09, SR-19; team decision D-11).

OWNER: Security Engineer. Updating ``registry.golden.json`` needs Security sign-off.

`proxmox_mcp.REGISTRY` is the complete list of Proxmox calls the
server can make. This test serializes every entry and compares it with
``registry.golden.json`` next to this file. For each endpoint it records:

* method
* template
* tier
* privilege
* params
* pinned values
* every other `Endpoint` dataclass field, picked up automatically

Any change fails this test until the golden file is updated. That includes
adding, removing or renaming an endpoint, adding a parameter key, changing a
pinned value, or adding a new field to `Endpoint`.

Updating the golden file is a **security change**:

1. Regenerate it:
   ``PROXMOX_MCP_UPDATE_GOLDEN=1 uv run pytest tests/security/test_registry_golden.py``.
   The run writes the file and then fails on purpose, so that a regeneration
   can never pass silently.
2. Put the JSON diff in the PR and get sign-off from the Security Engineer
   before merging. Do not regenerate just to make CI green.

The second test checks the golden file itself against invariants written
down here, independently of ``src/``. So a bad registry change can't be
approved simply by regenerating the file.
"""

from __future__ import annotations

import dataclasses
import json
import os
from collections.abc import Mapping
from enum import Enum
from pathlib import Path
from typing import Any

import pytest

from proxmox_mcp.endpoints import REGISTRY

GOLDEN_PATH = Path(__file__).with_name("registry.golden.json")
UPDATE_ENV = "PROXMOX_MCP_UPDATE_GOLDEN"
FORMAT_VERSION = 1

# Fields derived from others (`mutating` comes from `method`) are still recorded,
# so that a change in how they are derived also shows up in the diff.


def _to_json(value: object, where: str) -> Any:
    """Convert a registry field value to plain, deterministically ordered JSON."""
    if value is None or isinstance(value, bool | int | str):
        return value
    if isinstance(value, Enum):
        return _to_json(value.value, where)
    if isinstance(value, frozenset | set):
        items = [_to_json(v, where) for v in value]
        return sorted(items, key=lambda v: json.dumps(v, sort_keys=True))
    if isinstance(value, Mapping):
        return {str(k): _to_json(v, f"{where}.{k}") for k, v in sorted(value.items(), key=str)}
    if isinstance(value, tuple | list):
        return [_to_json(v, where) for v in value]
    # A new field type must be added here on purpose, after review.
    pytest.fail(f"{where}: unsupported type {type(value).__name__} in registry; extend _to_json")


def _serialize_registry() -> dict[str, Any]:
    entries: dict[str, Any] = {}
    for endpoint_id, spec in REGISTRY.items():
        assert dataclasses.is_dataclass(spec), "registry entries must be Endpoint dataclasses"
        entries[str(endpoint_id.value)] = {
            f.name: _to_json(getattr(spec, f.name), f"{endpoint_id.value}.{f.name}")
            for f in dataclasses.fields(spec)
        }
    return {"format": FORMAT_VERSION, "endpoints": dict(sorted(entries.items()))}


def _dump(data: Mapping[str, Any]) -> str:
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def _diff(golden: Mapping[str, Any], current: Mapping[str, Any]) -> list[str]:
    lines: list[str] = []
    g, c = golden.get("endpoints", {}), current["endpoints"]
    for name in sorted(set(c) - set(g)):
        lines.append(f"+ added endpoint {name}: {json.dumps(c[name], sort_keys=True)}")
    for name in sorted(set(g) - set(c)):
        lines.append(f"- removed endpoint {name}")
    for name in sorted(set(g) & set(c)):
        for key in sorted(set(g[name]) | set(c[name])):
            if g[name].get(key, "<absent>") != c[name].get(key, "<absent>"):
                lines.append(
                    f"~ {name}.{key}: {json.dumps(g[name].get(key, '<absent>'))} -> "
                    f"{json.dumps(c[name].get(key, '<absent>'))}"
                )
    if golden.get("format") != current["format"]:
        lines.append(f"~ format: {golden.get('format')} -> {current['format']}")
    return lines


def test_registry_matches_golden_file() -> None:
    current = _serialize_registry()
    if os.environ.get(UPDATE_ENV) == "1":
        GOLDEN_PATH.write_text(_dump(current), encoding="utf-8")
        pytest.fail(
            f"{GOLDEN_PATH.name} regenerated. Review the diff and get Security sign-off; "
            f"then rerun without {UPDATE_ENV}."
        )
    assert GOLDEN_PATH.is_file(), (
        f"{GOLDEN_PATH.name} missing; generate it with {UPDATE_ENV}=1 (Security sign-off)"
    )
    golden = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
    diff = _diff(golden, current)
    assert not diff, (
        "Endpoint registry differs from the Security-approved golden file "
        "(tests/security/registry.golden.json). Registry changes need Security "
        "sign-off; see this module's docstring.\n" + "\n".join(diff)
    )


# ---------------------------------------------------------------- golden-file invariants
# These are written out here on purpose, independently of endpoints.py, so that a
# regenerated golden file still can't approve an unsafe registry.

_NEVER_PARAM_KEYS = frozenset(
    {
        "skiplock", "force", "revert", "hookscript", "args", "protection", "lock",
        "unprivileged", "vmstate", "keepActive", "migratedfrom", "stateuri",
        "hostname", "nameserver", "searchdomain", "download",
        "statestorage", "nocheck",
    }
)  # fmt: skip
_FORBIDDEN_SEGMENTS = (
    "/execute", "/termproxy", "/vncproxy", "/spiceproxy", "/vncwebsocket", "/mtunnel",
    "/agent", "/monitor", "/sendkey", "/apt", "/acme", "/firewall", "/vzdump", "/backup",
    "/certificates", "/startall", "/stopall", "/migrateall", "/suspendall", "/bulk-action",
    "/download-url", "/query-url-metadata", "/upload", "/file-restore", "/scan", "/aplinfo",
    "/report", "/journal", "/syslog", "/unlink", "/notifications", "/mapping", "/metrics",
    "/wakeonlan",
)  # fmt: skip
# Keys whose value the registry must pin wherever they are allowed (E-2).
_MUST_PIN = {"purge": 0, "destroy-unreferenced-disks": 0, "forceStop": 0, "todisk": 0}
# Keys pinned only on specific endpoints: `start` means "start the guest after
# rollback" on snapshot_rollback, but it is a pagination offset on task_list/task_log.
_MUST_PIN_ON = {"snapshot_rollback": {"start": 0}}
_TIERS = ("read", "lifecycle", "destructive")

# M6 (T-152 section 5): the one DELETE below the destructive tier. The exemption names the
# entry, the exact template and the tier, so it cannot be widened by accident (K-1, C-4).
_DELETE_BELOW_DESTRUCTIVE = ("task_stop", "/nodes/{node}/tasks/{upid}", "lifecycle")
# The only templates that may contain /status/suspend or /status/resume, and only as POST (S-2).
_QEMU_PAUSE_TEMPLATES = frozenset(
    {
        "/nodes/{node}/qemu/{vmid}/status/suspend",
        "/nodes/{node}/qemu/{vmid}/status/resume",
    }
)
# T-257: the two entries on a clone path. The exemption names the entry, the exact template,
# the method and the tier; its parameters and pin are fixed here, so a regenerated golden
# cannot widen it (ruling 4.4: full clones only, no target, snapshot, bandwidth or format; ruling
# 4.3: no host name for a container).
_CLONES = {
    "qemu_clone": ("/nodes/{node}/qemu/{vmid}/clone", {"newid", "pool", "storage", "name", "full"}),
    "lxc_clone": ("/nodes/{node}/lxc/{vmid}/clone", {"newid", "pool", "storage", "full"}),
}
_CLONE_PINS = {"full": 1}
# T-258: the one entry on the vzdump path. The exemption names the entry, the exact template,
# the method and the tier; its parameters and pins are fixed here, so a regenerated golden
# cannot widen it (ruling 3.1: one guest per call, no pruning, mode and compression pinned).
_BACKUP_CREATE = ("backup_create", "/nodes/{node}/vzdump", "POST", "lifecycle")
_BACKUP_CREATE_PARAMS = {"vmid", "storage", "mode", "remove", "compress"}
_BACKUP_CREATE_PINS = {"mode": "snapshot", "remove": 0, "compress": "zstd"}
# T-274: the free-number read. The exemption names the entry, the exact template, the method and
# the tier; its one parameter is the number and it is required, so the bare read (Proxmox then
# picks a number itself, perhaps one outside the allowlist) cannot be registered, and a regenerated
# golden cannot drop the rule. Any other template holding "nextid" (a near name) is refused.
_FREE_NUMBER = ("cluster_nextid", "/cluster/nextid", "GET", "read")
_FREE_NUMBER_KEYS = {"vmid"}
# The exact parameters of the seven M6 entries (T-152 section 5.1); a new key needs a review.
_M6_PARAMS = {
    "qemu_suspend": {"todisk"},
    "qemu_resume": set(),
    "task_stop": set(),
    "qemu_rrddata": {"timeframe", "cf"},
    "lxc_rrddata": {"timeframe", "cf"},
    "qemu_pending": set(),
    "lxc_pending": set(),
}


def _golden_entries() -> dict[str, Any]:
    if not GOLDEN_PATH.is_file():
        pytest.skip("golden file not generated yet")
    data = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
    assert data.get("format") == FORMAT_VERSION
    entries = data["endpoints"]
    assert isinstance(entries, dict)
    assert entries
    return entries


def test_golden_file_invariants() -> None:
    problems: list[str] = []
    for name, e in _golden_entries().items():
        method, template, tier = e["method"], e["template"], e["tier"]
        params = set(e.get("params", []))
        pinned = e.get("pinned", {}) or {}
        if tier not in _TIERS:
            problems.append(f"{name}: unknown tier {tier!r}")
        if (method == "GET") != (tier == "read"):
            problems.append(f"{name}: read tier must be exactly the GET endpoints")
        if (
            method == "DELETE"
            and tier != "destructive"
            and (name, template, tier) != _DELETE_BELOW_DESTRUCTIVE
        ):
            problems.append(f"{name}: DELETE must be destructive tier")
        if (name, template) == _DELETE_BELOW_DESTRUCTIVE[:2] and (method, tier) != (
            "DELETE",
            _DELETE_BELOW_DESTRUCTIVE[2],
        ):
            problems.append(f"{name}: the task_stop exemption is for DELETE at lifecycle only")
        if "/tasks/" in template and method != "GET" and name != _DELETE_BELOW_DESTRUCTIVE[0]:
            problems.append(f"{name}: no write under /tasks/ except task_stop")
        if ("/status/suspend" in template or "/status/resume" in template) and (
            template not in _QEMU_PAUSE_TEMPLATES or method != "POST"
        ):
            problems.append(f"{name}: suspend and resume are the two QEMU templates, POST only")
        if template.endswith("/rrd"):
            problems.append(f"{name}: the /rrd graph endpoint (free-form ds) is not allowed")
        if template.startswith(("/pools", "/pool")):
            problems.append(f"{name}: the server never uses /pools (SR-41)")
        if name in _M6_PARAMS and params != _M6_PARAMS[name]:
            problems.append(f"{name}: params {sorted(params)} != {sorted(_M6_PARAMS[name])}")
        if template.startswith("/access") and (
            template != "/access/permissions" or method != "GET"
        ):
            problems.append(f"{name}: /access is limited to GET /access/permissions")
        is_clone = name in _CLONES and (template, method, tier) == (
            _CLONES[name][0],
            "POST",
            "destructive",
        )
        if ("/clone" in template or name in _CLONES) and not is_clone:
            problems.append(f"{name}: the clone paths are the two clone entries, POST only")
        is_backup_create = (name, template, method, tier) == _BACKUP_CREATE
        if (name == _BACKUP_CREATE[0] or "vzdump" in template) and not is_backup_create:
            problems.append(f"{name}: the vzdump path is the one backup_create entry, POST only")
        if (is_clone and (params != _CLONES[name][1] or dict(pinned) != _CLONE_PINS)) or (
            is_backup_create
            and (params != _BACKUP_CREATE_PARAMS or dict(pinned) != _BACKUP_CREATE_PINS)
        ):
            problems.append(f"{name}: params and pins must be exactly the reviewed ones")
        problems.extend(
            f"{name}: forbidden path segment {seg!r}"
            for seg in _FORBIDDEN_SEGMENTS
            if seg in template and not (is_backup_create and seg == "/vzdump")
        )
        if method != "GET" and template in {
            "/nodes/{node}/status", "/nodes/{node}/qemu", "/nodes/{node}/lxc",
            "/storage", "/pools", "/nodes",
        }:  # fmt: skip
            problems.append(f"{name}: write on a node/storage/pool collection")
        if template.startswith(("/storage", "/pools", "/cluster/")) and method != "GET":
            problems.append(f"{name}: writes under /storage, /pools or /cluster are not in v1")
        bad = params & _NEVER_PARAM_KEYS
        if bad:
            problems.append(f"{name}: never-allowed params {sorted(bad)}")
        if "pinned" not in e:
            problems.append(f"{name}: no 'pinned' field (E-2)")
        required = {k: v for k, v in _MUST_PIN.items() if k in params}
        required.update(_MUST_PIN_ON.get(name, {}))
        for key, value in required.items():
            if key not in params or pinned.get(key) != value:
                problems.append(f"{name}: param {key!r} must be allowed and pinned to {value!r}")
        problems.extend(
            f"{name}: pinned key {key!r} is not an allowed param"
            for key in pinned
            if key not in params
        )
        if "delete" in params and tier != "destructive":
            problems.append(f"{name}: 'delete' param only on destructive config endpoints")
        # T-274: keys a caller must always give. Written out here, independently of endpoints.py.
        if "required" not in e:
            problems.append(f"{name}: no 'required' field (T-274)")
        must_give = set(e.get("required", []))
        if not must_give <= params or must_give & set(pinned) or "delete" in must_give:
            problems.append(f"{name}: required keys must be allowed, not pinned, not delete")
        is_free_number = (name, template, method, tier) == _FREE_NUMBER
        if (name == _FREE_NUMBER[0] or "nextid" in template) and not (
            is_free_number and params == must_give == _FREE_NUMBER_KEYS
        ):
            problems.append(f"{name}: the free-number read is one GET entry with vmid required")
    assert not problems, "\n".join(problems)


def test_task_start_offset_is_not_pinned() -> None:
    """E-2 exception: `start` is a pagination offset on task_list and task_log, so the
    registry must not pin it (pinning it to 0 would make the offset unusable).
    `snapshot_rollback` is the only endpoint where `start` is pinned (see _MUST_PIN_ON).
    The general pinning rules are checked by test_golden_file_invariants."""
    entries = _golden_entries()
    for name in ("task_list", "task_log"):
        assert "start" in set(entries[name]["params"]), f"{name}: expected a start offset"
        assert "start" not in entries[name]["pinned"], f"{name}: start must not be pinned"
