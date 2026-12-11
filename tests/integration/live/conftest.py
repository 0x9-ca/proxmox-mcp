"""Live harness fixtures: everything here is skipped unless PROXMOX_MCP_LIVE=1 (T-063)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from tests.integration.live import _support

HERE = Path(__file__).parent


def _live() -> bool:
    return os.environ.get("PROXMOX_MCP_LIVE") == "1"


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    for item in items:
        if HERE in item.path.parents:
            item.add_marker(pytest.mark.allow_network)  # lifts tests/conftest.py's socket guard
    if _live():
        return
    skip = pytest.mark.skip(reason="live Proxmox tests: set PROXMOX_MCP_LIVE=1 (see README.md)")
    for item in items:
        if HERE in item.path.parents:
            item.add_marker(skip)


@pytest.fixture
def live() -> _support.LiveEnv:
    if os.environ.get("PYTEST_XDIST_WORKER"):
        pytest.fail("the live suite changes one lab and must not run in parallel: use -n0")
    if _support.STATE["preflight_failed"]:
        pytest.fail("the preflight check of the lab failed; fix the lab first")
    try:
        return _support.LiveEnv.from_environ()
    except _support.LiveConfigError as exc:
        pytest.fail(str(exc))


@pytest.fixture
def cfgdir(tmp_path: Path) -> Path:
    """A private directory for config files and audit logs (never in the repo)."""
    return tmp_path / "live"


def pytest_terminal_summary(terminalreporter: pytest.TerminalReporter) -> None:
    found = _support.observations()
    if not found:
        return
    import json

    terminalreporter.section("live observations (for docs/TEST_REPORT.md)")
    for row in found:
        terminalreporter.write_line(json.dumps(row, sort_keys=True))
    target = os.environ.get("PVE_LIVE_REPORT")
    if target:
        with Path(target).open("w") as fh:
            fh.write("\n".join(json.dumps(r, sort_keys=True) for r in found) + "\n")
