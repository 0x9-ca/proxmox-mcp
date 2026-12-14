"""Release and supply-chain tooling (T-136, T-133): workflow lint, tag check, canary, repro."""

# ruff: noqa: S603
from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPTS = REPO / "scripts"
GOOD_SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"

CLEAN = f"""\
name: T
on:
  push:
permissions:
  contents: read
jobs:
  a:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@{GOOD_SHA} # v7
        with:
          persist-credentials: false
      - run: make check
"""


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


lint_workflows = _load("lint_workflows")
check_release_version = _load("check_release_version")


def _lint(tmp_path: Path, text: str, name: str = "w.yml") -> list[str]:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    result: list[str] = lint_workflows.lint(path)
    return result


def test_clean_workflow_passes(tmp_path: Path) -> None:
    assert _lint(tmp_path, CLEAN) == []


@pytest.mark.parametrize(
    ("old", "new", "expect"),
    [
        (GOOD_SHA, "v4", "not pinned"),
        (GOOD_SHA, "UNRESOLVED-SHA-x", "not pinned"),
        (GOOD_SHA, GOOD_SHA[:39], "not pinned"),
        ("          persist-credentials: false\n", "", "persist-credentials"),
        ("permissions:\n  contents: read\n", "", "top-level 'permissions:'"),
        ("permissions:\n  contents: read\n", "permissions: write-all\n", "write-all"),
        ("  push:\n", "  pull_request_target:\n", "forbidden trigger"),
        (
            "      - run: make check\n",
            "      - run: echo ${{ github.event.pull_request.title }}\n",
            "untrusted expression",
        ),
        (
            "      - run: make check\n",
            "      - run: |\n          echo ${{ github.head_ref }}\n",
            "untrusted expression",
        ),
        (
            "    runs-on: ubuntu-24.04\n",
            "    runs-on: ubuntu-24.04\n    permissions:\n      id-token: write\n",
            "without a protected 'environment:'",
        ),
    ],
)
def test_lint_rejects(tmp_path: Path, old: str, new: str, expect: str) -> None:
    assert old in CLEAN
    problems = _lint(tmp_path, CLEAN.replace(old, new))
    assert any(expect in p for p in problems), problems


def test_write_permission_allowed_with_environment(tmp_path: Path) -> None:
    text = CLEAN.replace(
        "    runs-on: ubuntu-24.04\n",
        "    runs-on: ubuntu-24.04\n    environment: pypi\n"
        "    permissions:\n      id-token: write\n",
    )
    assert _lint(tmp_path, text) == []


def test_release_must_be_tag_only(tmp_path: Path) -> None:
    assert any("tag pushes" in p for p in _lint(tmp_path, CLEAN, "release.yml"))
    tagged = CLEAN.replace("  push:\n", '  push:\n    tags: ["v*"]\n')
    assert _lint(tmp_path, tagged, "release.yml") == []
    branchy = tagged.replace("  push:\n", "  push:\n    branches: [main]\n", 1)
    assert any("only trigger on a tag" in p for p in _lint(tmp_path, branchy, "release.yml"))


def test_repo_workflows_only_have_unresolved_sha_problems() -> None:
    """Placeholders may fail the lint, but nothing else may (list them for resolution)."""
    for path in sorted((REPO / ".github" / "workflows").glob("*.yml")):
        for problem in lint_workflows.lint(path):
            assert "UNRESOLVED-SHA" in problem, problem


def test_release_workflow_publishes_only_via_environment() -> None:
    text = (REPO / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "permissions: {}" in text
    assert text.count("id-token: write") == 1
    publish = text.split("  publish:", 1)[1]
    assert "environment:" in publish.split("steps:", 1)[0]
    assert "id-token: write" in publish
    assert "pull_request" not in text
    assert "workflow_dispatch" not in text


@pytest.mark.parametrize(
    ("tag", "ok"),
    [("v1.0.0", True), ("v1.0.1", False), ("1.0.0", False), ("v1.0.0rc1", False), ("v1.0", False)],
)
def test_check_release_version(tmp_path: Path, tag: str, ok: bool) -> None:
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        '[project]\nname = "proxmox-mcp-0x9"\nversion = "1.0.0"\n', encoding="utf-8"
    )
    assert (check_release_version.check(tag, pyproject) is None) is ok


def test_check_release_version_rejects_other_dist_name(tmp_path: Path) -> None:
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text('[project]\nname = "proxmox-mcp"\nversion = "1.0.0"\n', encoding="utf-8")
    error = check_release_version.check("v1.0.0", pyproject)
    assert error is not None
    assert "proxmox-mcp-0x9" in error


def test_package_contact_is_not_personal() -> None:
    text = (REPO / "pyproject.toml").read_text(encoding="utf-8")
    assert "proxmox-mcp@0x9.ca" in text


def test_audit_uses_strict_hash_checked_mode() -> None:
    makefile = (REPO / "Makefile").read_text(encoding="utf-8")
    assert "pip-audit --strict --disable-pip --require-hashes" in makefile


def test_check_runs_every_gate() -> None:
    """The slow gates run side by side (T-229): none may drop out on the way."""
    makefile = (REPO / "Makefile").read_text(encoding="utf-8")
    first = re.search(r"^check:(.*)$", makefile, re.M)
    beside = re.search(r"^PARALLEL_GATES :=(.*)$", makefile, re.M)
    assert first
    assert beside
    assert first[1].split() + beside[1].split() == [
        *("lockcheck", "depsdoc", "traceability", "wflint", "grep-gates", "lint"),
        *("format-check", "typecheck", "test", "bandit", "audit"),
    ]
    assert re.search(r"^check:.*\n\t\+\$\(MAKE\) .*\$\(PARALLEL_GATES\)$", makefile, re.M)
    assert not re.search(r"--keep-going|--ignore-errors|^\t-", makefile, re.M)


def test_canary_pin_is_exact() -> None:
    lines = [
        ln
        for ln in (SCRIPTS / "audit_canary_requirements.txt").read_text().splitlines()
        if ln and not ln.startswith("#")
    ]
    assert lines
    assert all("==" in ln for ln in lines)


@pytest.mark.skipif(shutil.which("uv") is None, reason="uv not installed")
def test_audit_canary_fails_the_audit() -> None:
    """pip-audit must reject the known-vulnerable pin. Exit 2 means no network: skip."""
    run = subprocess.run(
        [str(SCRIPTS / "audit_canary.sh")], capture_output=True, text=True, check=False, timeout=300
    )
    if run.returncode == 2:
        pytest.skip("vulnerability service unreachable")
    assert run.returncode == 0, run.stderr


@pytest.mark.skipif(shutil.which("uv") is None, reason="uv not installed")
def test_build_is_reproducible() -> None:
    run = subprocess.run(
        [str(SCRIPTS / "check_reproducible.sh")],
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    assert run.returncode == 0, run.stderr
    assert run.stdout.count("reproducible:") == 2
