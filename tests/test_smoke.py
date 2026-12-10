"""Smoke tests: the package imports and the placeholder entry point is inert."""

import subprocess
import sys

import pytest

import proxmox_mcp
from proxmox_mcp.__main__ import EXIT_USAGE, main


def test_package_has_version() -> None:
    assert isinstance(proxmox_mcp.__version__, str)
    assert proxmox_mcp.__version__


def test_main_prints_usage_to_stderr_and_exits_2(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == EXIT_USAGE
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "usage: proxmox-mcp" in captured.err


def test_module_entry_point_exits_2() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "proxmox_mcp"],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == EXIT_USAGE
    assert result.stdout == ""
    assert "usage: proxmox-mcp" in result.stderr
