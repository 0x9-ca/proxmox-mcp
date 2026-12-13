"""``allowed_pools`` in the settings (T-154, SR-41 P-2, SR-14, SR-01)."""

from __future__ import annotations

from pathlib import Path

import pytest

from proxmox_mcp.config import Settings, load_settings
from proxmox_mcp.errors import ConfigError

ENV = {
    "PROXMOX_MCP_BASE_URL": "https://pve.example.com:8006",
    "PROXMOX_MCP_TOKEN_ID": "mcp@pve!read",
}
TOML = 'base_url = "https://pve.example.com:8006"\ntoken_id = "mcp@pve!read"\n'


def _file(tmp_path: Path, extra: str) -> Path:
    path = tmp_path / "config.toml"
    path.write_text(TOML + extra, encoding="utf-8")
    path.chmod(0o600)
    return path


def test_unset_means_no_pool_restriction() -> None:
    s = load_settings(environ=ENV)
    assert s.allowed_pools is None
    assert s.pool_allowed("anything")
    assert s.pool_allowed(None)
    assert "pools = all" in " ".join(s.startup_summary())


def test_file_and_env_both_set_the_list_and_env_wins(tmp_path: Path) -> None:
    path = _file(tmp_path, 'allowed_pools = ["a", "b"]\n')
    assert load_settings(path, environ={}).allowed_pools == frozenset({"a", "b"})
    s = load_settings(path, environ={"PROXMOX_MCP_ALLOWED_POOLS": " web , db.1,web "})
    assert s.allowed_pools == frozenset({"web", "db.1"})  # trimmed, duplicates collapse
    assert "pools = 2" in " ".join(s.startup_summary())
    assert "web" not in " ".join(s.startup_summary())  # the count, not the names


def test_the_value_is_frozen() -> None:
    s = load_settings(environ={**ENV, "PROXMOX_MCP_ALLOWED_POOLS": "prod"})
    with pytest.raises(Exception, match=r"frozen|immutable"):
        s.allowed_pools = frozenset()  # type: ignore[misc]
    assert isinstance(s.allowed_pools, frozenset)


@pytest.mark.parametrize(
    "value",
    [
        "[]",  # empty is an error, not "allow all"
        '"prod"',  # a string, not a list
        '["a/b"]',  # nested pools are out of scope: not a PoolId
        '[""]',
        '["a b"]',
        '["-a"]',
        '["a..b"]',
        '["\\uff50rod"]',  # fullwidth p (TOML escape)
        "[1]",
        '[["a"]]',
        '["' + "p" * 65 + '"]',
        "[" + ",".join(f'"p{i}"' for i in range(1025)) + "]",
    ],
)
def test_bad_values_stop_start_up_and_never_echo_the_value(tmp_path: Path, value: str) -> None:
    with pytest.raises(ConfigError) as info:
        load_settings(_file(tmp_path, f"allowed_pools = {value}\n"), environ={})
    text = str(info.value)
    assert "allowed_pools" in text
    assert "a b" not in text
    assert "p" * 65 not in text


@pytest.mark.parametrize("env", ["", " ", "a,,b", ",", "a,", "a/b", "a b"])
def test_bad_env_values_stop_start_up(env: str) -> None:
    with pytest.raises(ConfigError):
        load_settings(environ={**ENV, "PROXMOX_MCP_ALLOWED_POOLS": env})


def test_1024_entries_are_accepted_and_1025_are_not() -> None:
    ok = ",".join(f"p{i}" for i in range(1024))
    assert (
        len(load_settings(environ={**ENV, "PROXMOX_MCP_ALLOWED_POOLS": ok}).allowed_pools or ())
        == 1024
    )
    with pytest.raises(ConfigError):
        load_settings(environ={**ENV, "PROXMOX_MCP_ALLOWED_POOLS": ok + ",px"})


def test_settings_model_refuses_the_key_when_misspelled() -> None:
    with pytest.raises(ConfigError):
        load_settings(environ={**ENV, "PROXMOX_MCP_ALLOWED_POOL": "x"})


def test_pool_allowed_is_exact_and_needs_a_valid_string() -> None:
    s = Settings.model_validate(
        {
            "base_url": "https://pve.example.com:8006",
            "token_id": "mcp@pve!read",
            "allowed_pools": ["Prod"],
        }
    )
    assert s.pool_allowed("Prod")
    for other in ("prod", "Prod ", "Prod/web", "", None, 0, ["Prod"]):
        assert not s.pool_allowed(other), other
