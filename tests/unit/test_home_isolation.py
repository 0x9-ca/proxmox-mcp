"""The suite never resolves the real default configuration location."""

from pathlib import Path

from tests.conftest import REAL_HOME

from proxmox_mcp.cli.files import default_secret_dir


def test_the_default_secret_directory_is_not_under_the_real_home() -> None:
    resolved = default_secret_dir()
    assert not resolved.is_relative_to(Path(REAL_HOME).resolve())
    assert not resolved.exists()  # nothing is created by looking
