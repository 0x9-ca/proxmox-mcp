"""``backup_max_per_guest`` (T-258, BK-01; SR-17, SR-35, security rulings section 3.3).

The per-guest cap on backups is a file-only setting with a default of 5 and a range of 1
to 50. Each test names the mutation it kills.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from proxmox_mcp.config import Settings, load_settings
from proxmox_mcp.errors import ConfigError

TOML = (
    'base_url = "https://pve.example.com:8006"\n'
    'token_id = "mcp@pve!backup"\n'
    'backup_tools = true\nallowed_storages = ["backups"]\n'
)
ENV = {
    "PROXMOX_MCP_BASE_URL": "https://pve.example.com:8006",
    "PROXMOX_MCP_TOKEN_ID": "mcp@pve!backup",
}


def _file(tmp_path: Path, extra: str) -> Path:
    path = tmp_path / "config.toml"
    path.write_text(TOML + extra, encoding="utf-8")
    path.chmod(0o600)
    return path


def test_the_default_is_five(tmp_path: Path) -> None:
    """Mutant: default changed."""
    assert load_settings(_file(tmp_path, ""), environ={}).backup_max_per_guest == 5
    assert load_settings(environ=ENV).backup_max_per_guest == 5


@pytest.mark.parametrize("value", [1, 5, 50])
def test_the_range_ends_are_accepted(tmp_path: Path, value: int) -> None:
    """Mutant: range narrowed (ge=2 or le=49)."""
    path = _file(tmp_path, f"backup_max_per_guest = {value}\n")
    assert load_settings(path, environ={}).backup_max_per_guest == value


@pytest.mark.parametrize("text", ["0", "51", "-1", "1000000", '"5"', "true", "false", "5.0", "[5]"])
def test_other_values_stop_start_up(tmp_path: Path, text: str) -> None:
    """Mutants: range widened (ge=0 or le=51), bool or string accepted (non-strict)."""
    with pytest.raises(ConfigError, match="backup_max_per_guest"):
        load_settings(_file(tmp_path, f"backup_max_per_guest = {text}\n"), environ={})


@pytest.mark.parametrize("value", ["5", "1", "50", "0", "99", "x"])
def test_an_environment_value_is_refused(tmp_path: Path, value: str) -> None:
    """Mutant: the key left out of the file-only set, so the environment can raise the cap."""
    path = _file(tmp_path, "backup_max_per_guest = 3\n")
    with pytest.raises(ConfigError, match=r"BACKUP_MAX_PER_GUEST.*config file"):
        load_settings(path, environ={"PROXMOX_MCP_BACKUP_MAX_PER_GUEST": value})
    with pytest.raises(ConfigError, match=r"BACKUP_MAX_PER_GUEST.*config file"):
        load_settings(environ={**ENV, "PROXMOX_MCP_BACKUP_MAX_PER_GUEST": value})


def test_the_value_is_reported_in_the_start_up_summary(tmp_path: Path) -> None:
    path = _file(tmp_path, "backup_max_per_guest = 7\n")
    assert "backup_max_per_guest = 7" in " ".join(load_settings(path, environ={}).startup_summary())


def test_the_summary_is_unchanged_with_the_switch_off() -> None:
    s = load_settings(environ=ENV)
    plain = Settings.model_validate(
        {"base_url": "https://pve.example.com:8006", "token_id": "mcp@pve!backup"}
    )
    assert not any("backup_max" in line for line in plain.startup_summary())
    assert s.backup_max_per_guest == 5
