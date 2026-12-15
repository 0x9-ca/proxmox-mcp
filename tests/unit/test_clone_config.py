"""``clone_tools`` (T-257, CL-01; SR-35, SR-37, security rulings sections 1 and 8.2).

The clone switch is file-only, default off, and needs a storage list and a guest allowlist at
start-up. Each test names the mutation it kills.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from proxmox_mcp.config import Settings, load_settings
from proxmox_mcp.errors import ConfigError

TOML = (
    'base_url = "https://pve.example.com:8006"\n'
    'token_id = "mcp@pve!clone"\n'
    'tier = "destructive"\n'
)
ENV = {
    "PROXMOX_MCP_BASE_URL": "https://pve.example.com:8006",
    "PROXMOX_MCP_TOKEN_ID": "mcp@pve!clone",
}
ON = 'clone_tools = true\nallowed_storages = ["vmdisks"]\nallowed_vmids = ["100-199"]\n'


def _file(tmp_path: Path, extra: str) -> Path:
    path = tmp_path / "config.toml"
    path.write_text(TOML + extra, encoding="utf-8")
    path.chmod(0o600)
    return path


def test_the_default_is_off_and_changes_nothing() -> None:
    """Mutant: default flipped to true."""
    s = load_settings(environ=ENV)
    assert s.clone_tools is False
    assert not any("clone" in line for line in s.startup_summary())
    assert not any("clone" in w for w in s.security_warnings())


def test_the_switch_on_with_storages_and_vmids_starts(tmp_path: Path) -> None:
    s = load_settings(_file(tmp_path, ON), environ={})
    assert s.clone_tools is True


def test_the_switch_on_with_storages_and_pools_starts(tmp_path: Path) -> None:
    extra = 'clone_tools = true\nallowed_storages = ["vmdisks"]\nallowed_pools = ["lab"]\n'
    assert load_settings(_file(tmp_path, extra), environ={}).clone_tools is True


@pytest.mark.parametrize("extra", ["", "allowed_storages = []\n"])
def test_the_switch_needs_a_non_empty_storage_list(tmp_path: Path, extra: str) -> None:
    """Mutant: the cross check on ``allowed_storages`` dropped for clone_tools."""
    text = f"clone_tools = true\nallowed_vmids = [100]\n{extra}"
    with pytest.raises(ConfigError, match=r"clone_tools.*allowed_storages|allowed_storages"):
        load_settings(_file(tmp_path, text), environ={})


def test_the_switch_needs_a_guest_allowlist(tmp_path: Path) -> None:
    """Mutant: the guest-allowlist cross check dropped (T-251 Q3: refuse at start-up)."""
    text = 'clone_tools = true\nallowed_storages = ["vmdisks"]\n'
    with pytest.raises(ConfigError, match=r"clone_tools.*(allowed_vmids|allowed_pools)"):
        load_settings(_file(tmp_path, text), environ={})
    # a node list is not a guest allowlist
    with pytest.raises(ConfigError, match="clone_tools"):
        load_settings(_file(tmp_path, text + 'allowed_nodes = ["pve1"]\n'), environ={})


@pytest.mark.parametrize("value", ["true", "1", "false", "0", "yes"])
def test_the_switch_is_file_only(tmp_path: Path, value: str) -> None:
    """Mutant: the key left out of the file-only set."""
    path = _file(tmp_path, 'allowed_storages = ["vmdisks"]\nallowed_vmids = [100]\n')
    with pytest.raises(ConfigError, match=r"CLONE_TOOLS.*config file"):
        load_settings(path, environ={"PROXMOX_MCP_CLONE_TOOLS": value})
    with pytest.raises(ConfigError, match=r"CLONE_TOOLS.*config file"):
        load_settings(environ={**ENV, "PROXMOX_MCP_CLONE_TOOLS": value})


@pytest.mark.parametrize("text", ['"true"', "1", '"yes"', "0", '"false"'])
def test_the_switch_must_be_a_real_boolean(tmp_path: Path, text: str) -> None:
    """Mutant: the field not strict."""
    with pytest.raises(ConfigError, match="clone_tools"):
        load_settings(_file(tmp_path, f"clone_tools = {text}\n" + ON.split("\n", 1)[1]))


def test_the_storage_list_is_not_taken_from_the_environment_while_the_switch_is_on(
    tmp_path: Path,
) -> None:
    """Mutant: the environment check of ``allowed_storages`` covers only backup_tools."""
    with pytest.raises(ConfigError, match=r"ALLOWED_STORAGES.*clone_tools"):
        load_settings(_file(tmp_path, ON), environ={"PROXMOX_MCP_ALLOWED_STORAGES": "other"})


def test_the_switch_on_is_reported_and_warned(tmp_path: Path) -> None:
    s = load_settings(_file(tmp_path, ON), environ={})
    assert "clone_tools = true" in " ".join(s.startup_summary())
    (warning,) = [w for w in s.security_warnings() if "clone_tools" in w]
    for word in ("VM.Clone", "Datastore.AllocateSpace", "SDN.Use"):
        assert word in warning


def test_the_summary_names_no_storage(tmp_path: Path) -> None:
    s = load_settings(_file(tmp_path, ON), environ={})
    assert "vmdisks" not in " ".join(s.startup_summary())


def test_the_settings_stay_frozen() -> None:
    s = load_settings(environ=ENV)
    with pytest.raises(Exception, match=r"frozen|immutable"):
        s.clone_tools = True  # type: ignore[misc]
    assert isinstance(s, Settings)
