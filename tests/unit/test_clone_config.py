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
    'base_url = "https://pve.example.com:8006"\ntoken_id = "mcp@pve!clone"\ntier = "destructive"\n'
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


# ------------------------------------------------ T-282.1: limits taken from the environment

# Values chosen so that none can occur in the sentence by chance (RA-35): the numbers and
# the pool name are fixed, odd strings; "require" is a word the warning text never uses.
ENV_VALUES = {
    "allowed_vmids": "4242",
    "allowed_pools": "zzpool",
    "confirm_destructive": "require",
}


def _env_line(key: str) -> str:
    return (
        f"{key} comes from the environment variable PROXMOX_MCP_{key.upper()}, which takes "
        f"precedence over any {key} in the config file, so the file may not show the limit in "
        f"force. Unset the variable and set {key} in the config file."
    )


def _from_env_lines(settings: Settings) -> list[str]:
    return [w for w in settings.security_warnings() if "environment variable" in w]


@pytest.mark.parametrize("key", sorted(ENV_VALUES))
def test_a_limit_from_the_environment_warns_with_the_switch_on(tmp_path: Path, key: str) -> None:
    """Mutants: the key missing from the checked set (one per parametrized key);
    the line names a different key; the line carries the value."""
    env = {f"PROXMOX_MCP_{key.upper()}": ENV_VALUES[key]}
    s = load_settings(_file(tmp_path, ON), environ=env)
    assert _from_env_lines(s) == [_env_line(key)]
    assert ENV_VALUES[key] not in _env_line(key)  # the expected text itself holds no value


def test_all_three_from_the_environment_warn_once_each(tmp_path: Path) -> None:
    env = {f"PROXMOX_MCP_{k.upper()}": v for k, v in ENV_VALUES.items()}
    s = load_settings(_file(tmp_path, ON), environ=env)
    assert _from_env_lines(s) == [_env_line(k) for k in sorted(ENV_VALUES)]


def test_a_value_equal_to_the_files_still_warns(tmp_path: Path) -> None:
    """The environment replaces the file even when the two agree."""
    s = load_settings(_file(tmp_path, ON), environ={"PROXMOX_MCP_ALLOWED_VMIDS": "100-199"})
    assert _from_env_lines(s) == [_env_line("allowed_vmids")]


def test_no_value_is_printed_by_any_warning(tmp_path: Path) -> None:
    """Mutant: the value is added to the line (the whole warning set is searched)."""
    env = {f"PROXMOX_MCP_{k.upper()}": v for k, v in ENV_VALUES.items()}
    s = load_settings(_file(tmp_path, ON), environ=env)
    for value in ("4242", "zzpool"):
        assert not any(value in w for w in s.security_warnings())
    assert not any("require" in line for line in _from_env_lines(s))


@pytest.mark.parametrize("key", sorted(ENV_VALUES))
def test_a_limit_from_the_file_does_not_warn(tmp_path: Path, key: str) -> None:
    """Mutant: the warning keyed on the value being set, not on where it came from."""
    # ON already sets allowed_vmids in the file; the other two are added to it
    extra = {"allowed_pools": 'allowed_pools = ["zzpool"]\n'}.get(
        key, 'confirm_destructive = "require"\n' if key == "confirm_destructive" else ""
    )
    s = load_settings(_file(tmp_path, ON + extra), environ={})
    assert _from_env_lines(s) == []


@pytest.mark.parametrize("key", sorted(ENV_VALUES))
def test_a_limit_from_the_environment_does_not_warn_with_the_switch_off(
    tmp_path: Path, key: str
) -> None:
    """Mutant: the switch not consulted."""
    file_off = _file(tmp_path, 'allowed_storages = ["vmdisks"]\n')
    s = load_settings(file_off, environ={f"PROXMOX_MCP_{key.upper()}": ENV_VALUES[key]})
    assert _from_env_lines(s) == []


def test_where_a_value_came_from_is_not_part_of_the_settings(tmp_path: Path) -> None:
    """The origin never reaches a dump, a JSON dump, a repr or the schema.

    Mutant: the origin kept as a field (it would show in the dumps and the schema). The two
    set-ups warn differently, so they are not equal; equality is pydantic's own, not ours.
    """
    via_env = load_settings(_file(tmp_path, ON), environ={"PROXMOX_MCP_ALLOWED_VMIDS": "100-199"})
    via_file = load_settings(_file(tmp_path, ON), environ={})
    assert via_env.model_dump() == via_file.model_dump()
    assert repr(via_env) == repr(via_file)
    assert via_env.model_dump_json() == via_file.model_dump_json()
    assert set(Settings.model_json_schema()["properties"]) == set(Settings.model_fields)
    assert "environ" not in repr(via_env).lower()
    # they warn differently, so the two set-ups are not the same configuration
    assert via_env.security_warnings() != via_file.security_warnings()
    assert via_env != via_file


def test_a_limit_the_file_does_not_set_still_warns(tmp_path: Path) -> None:
    """The line must be true when the file has no such key (S7C-2). Mutant: warn only when the
    file also sets it."""
    s = load_settings(_file(tmp_path, ON), environ={"PROXMOX_MCP_ALLOWED_POOLS": "zzpool"})
    assert _from_env_lines(s) == [_env_line("allowed_pools")]
    assert "allowed_pools" not in ON


def test_a_stricter_value_from_the_environment_warns_too(tmp_path: Path) -> None:
    """The warning does not depend on the value. Mutant: no line when the value is narrower."""
    text = ON.replace('["100-199"]', '["100-199", "300-399"]')
    s = load_settings(_file(tmp_path, text), environ={"PROXMOX_MCP_ALLOWED_VMIDS": "150"})
    assert _from_env_lines(s) == [_env_line("allowed_vmids")]
    c = load_settings(
        _file(tmp_path, ON + 'confirm_destructive = "client"\n'),
        environ={"PROXMOX_MCP_CONFIRM_DESTRUCTIVE": "require"},
    )
    assert _from_env_lines(c) == [_env_line("confirm_destructive")]
