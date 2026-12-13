"""Pins controls the traceability audit found unpinned (T-142: T130-3, T130-7, T130-8)."""

from __future__ import annotations

import importlib.util
import re
import tomllib
from pathlib import Path
from typing import Any

import pytest

from proxmox_mcp.privcheck import TIER_PRIVILEGES

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---- T130-3, SR-39: the 90 % floor


def test_coverage_floor_is_at_least_ninety_percent() -> None:
    gate = _load("coverage_gate")
    assert gate.MIN_LINE >= 90.0
    assert gate.MIN_BRANCH >= 90.0


def test_main_fails_when_a_module_is_below_the_floor(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``main`` hands the module floors to ``check``; a module at 89 % line fails the build."""
    gate = _load("coverage_gate")
    monkeypatch.setattr(gate, "gated_modules", lambda: ["a.py", "b.py"])
    monkeypatch.setattr(
        gate.coverage, "Coverage", lambda **_k: type("C", (), {"load": lambda s: None})()
    )
    for line, branch, want in [(89.9, 100.0, 1), (100.0, 89.9, 1), (90.0, 90.0, 0)]:
        monkeypatch.setattr(gate, "module_percents", lambda _c, _p, v=(line, branch): v)
        assert gate.main(["gate", str(tmp_path / ".coverage")]) == want


# ---- T130-7, SR-35: the setup guide and the lab script match privcheck


def _csv(text: str) -> frozenset[str]:
    return frozenset(p.strip() for p in text.split(",") if p.strip())


def _cumulative() -> dict[str, frozenset[str]]:
    out: dict[str, frozenset[str]] = {}
    acc: frozenset[str] = frozenset()
    for tier in ("read", "lifecycle", "destructive"):
        acc |= TIER_PRIVILEGES[tier]
        out[tier] = acc
    return out


def test_setup_guide_roles_match_tier_privileges() -> None:
    guide = (ROOT / "docs" / "PROXMOX_SETUP.md").read_text(encoding="utf-8")
    roles = {
        m["role"]: _csv(m["privs"])
        for m in re.finditer(
            r'pveum role add (?P<role>MCP\w+)\s+\\?\s*--privs "(?P<privs>[^"]+)"', guide
        )
    }
    node, storage = roles["MCPNodeAudit"], roles["MCPStorageAudit"]
    guest = {
        "read": roles["MCPGuestRead"],
        "lifecycle": roles["MCPGuestLifecycle"],
        "destructive": roles["MCPGuestDestructive"],
    }
    for tier, want in _cumulative().items():
        assert guest[tier] | node | storage == want, tier
    # Sys.Audit stays off the guest roles (guide, section 5).
    assert all("Sys.Audit" not in privs for privs in guest.values())


def test_lab_script_roles_match_tier_privileges() -> None:
    script = (ROOT / "scripts" / "lab" / "pve-lab.sh").read_text(encoding="utf-8")
    body = script[script.index("role_privs() {") :]
    body = body[: body.index("\n}\n")]
    privs = {
        m["role"]: _csv(m["privs"])
        for m in re.finditer(r"\"\$ROLE_(?P<role>\w+)\"\)\s*\n?\s*printf '(?P<privs>[^']+)'", body)
    }
    assert set(privs) == {"NODE", "STORAGE", "READ", "LIFECYCLE", "DESTRUCTIVE", "POOL"}
    assert privs["POOL"] == {"Pool.Audit"}  # beside the tier roles, never inside one (T-162)
    base = privs["NODE"] | privs["STORAGE"]
    for tier, role in (
        ("read", "READ"),
        ("lifecycle", "LIFECYCLE"),
        ("destructive", "DESTRUCTIVE"),
    ):
        assert privs[role] | base == _cumulative()[tier], tier


# ---- T130-8, SR-38: runtime dependency ranges have an upper bound


def test_runtime_dependencies_have_an_upper_bound() -> None:
    deps = _load("check_deps_documented")
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert deps.unbounded_runtime(pyproject) == []
    bad = {"project": {"dependencies": ["good>=1,<2", "bad>=1", "pinned==1.0"]}}
    assert deps.unbounded_runtime(bad) == ["bad"]
