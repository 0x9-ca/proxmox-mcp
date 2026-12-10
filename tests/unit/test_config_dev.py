"""Developer tests for config.py (T-011): SR-01, SR-02, SR-04, SR-12, SR-14, SR-27, SR-30."""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path

import pytest
from tests.fakes.canary import LeakChecker, SecretCanary, assert_no_leak

from proxmox_mcp.auth import SECRET_ENV_VAR
from proxmox_mcp.config import (
    Settings,
    Tier,
    VmidRange,
    load_settings,
)
from proxmox_mcp.errors import ConfigError

MIN_ENV = {
    "PROXMOX_MCP_BASE_URL": "https://pve.example.com:8006",
    "PROXMOX_MCP_TOKEN_ID": "mcp@pve!read",
}
MIN_TOML = 'base_url = "https://pve.example.com:8006"\ntoken_id = "mcp@pve!read"\n'


def _toml(tmp_path: Path, body: str, mode: int = 0o600, name: str = "config.toml") -> Path:
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    path.chmod(mode)
    return path


def _load(tmp_path: Path, extra: str = "", env: dict[str, str] | None = None) -> Settings:
    return load_settings(_toml(tmp_path, MIN_TOML + extra), environ=env or {})


# ---------------------------------------------------------------- SR-01 defaults


@pytest.mark.parametrize("missing", ["PROXMOX_MCP_BASE_URL", "PROXMOX_MCP_TOKEN_ID"])
def test_required_keys(missing: str) -> None:
    env = {k: v for k, v in MIN_ENV.items() if k != missing}
    with pytest.raises(ConfigError) as info:
        load_settings(environ=env)
    key = missing.removeprefix("PROXMOX_MCP_").lower()
    assert key in str(info.value)  # the missing key is named
    assert load_settings(environ={**env, missing: MIN_ENV[missing]})  # and supplying it fixes it


@pytest.mark.parametrize("tier", list(Tier))
def test_valid_tiers(tmp_path: Path, tier: Tier) -> None:
    assert _load(tmp_path, f'tier = "{tier.value}"\n').tier is tier


# ---------------------------------------------------------------- Tier ordering


def test_tier_order_is_privilege_not_alphabetical() -> None:
    assert Tier.READ < Tier.LIFECYCLE < Tier.DESTRUCTIVE
    assert sorted(Tier, reverse=True)[0] is Tier.DESTRUCTIVE
    assert Tier.DESTRUCTIVE.allows(Tier.READ)
    assert not Tier.READ.allows(Tier.LIFECYCLE)
    assert Tier.LIFECYCLE >= Tier.LIFECYCLE
    assert Tier.LIFECYCLE <= Tier.DESTRUCTIVE
    assert Tier.LIFECYCLE > Tier.READ


def test_tier_refuses_str_ordering() -> None:
    with pytest.raises(TypeError):
        _ = Tier.READ < "zzz"
    with pytest.raises(TypeError):
        _ = "zzz" > Tier.READ  # noqa: SIM300 - reflected comparison is the point


# ---------------------------------------------------------------- SR-04 base URL


@pytest.mark.parametrize(
    ("url", "normalized"),
    [
        ("https://pve.example.com:8006", "https://pve.example.com:8006"),
        ("https://PVE.Example.com:8006/", "https://pve.example.com:8006"),
        ("https://pve:8006/api2/json", "https://pve:8006"),
        ("https://pve:8006/api2/json/", "https://pve:8006"),
        ("https://pve.example.com", "https://pve.example.com:443"),
        ("https://0xdead.example.com", "https://0xdead.example.com:443"),
        ("https://192.0.2.10:8006", "https://192.0.2.10:8006"),
        ("https://[2001:db8::1]:8006", "https://[2001:db8::1]:8006"),
        ("https://[2001:DB8:0::1]", "https://[2001:db8::1]:443"),
    ],
)
def test_base_url_accepted(url: str, normalized: str) -> None:
    s = load_settings(environ={**MIN_ENV, "PROXMOX_MCP_BASE_URL": url})
    assert s.base_url == normalized


@pytest.mark.parametrize(
    "url",
    [
        "http://pve:8006",
        "HTTPS://pve:8006",
        "ftp://pve",
        "pve:8006",
        "//pve:8006",
        "https://u:p@pve:8006",
        "https://u@pve:8006",
        "https://pve:8006/?x=1",
        "https://pve:8006?x=1",
        "https://pve:8006/#frag",
        "https://pve:8006/other",
        "https://pve:8006/api2/json/nodes",
        "https://pve:8006/api2/extjs",
        "https://pve:0",
        "https://pve:65536",
        "https://pve:08006",
        "https://pve:",
        "https://pve:abc",
        "https://",
        "https://pve%2e:8006",
        "https://pve .example:8006",
        "https://pve\\@evil:8006",
        "https://pve\n:8006",
        "https://pve_x:8006",
        "https://-pve:8006",
        "https://pve..example:8006",
        "https://127.1:8006",
        "https://0x7f.0.0.1:8006",
        "https://010.0.0.1:8006",
        "https://0x7f000001:8006",  # inet_aton forms (QA T-020 finding)
        "https://127.0x1:8006",
        "https://0x7f.0x0.0x0.0x1",
        "https://0x0",
        "https://256.0.0.1:8006",
        "https://[::1%25eth0]:8006",
        "https://[zz::1]:8006",
        "https://pvé:8006",
        "https://" + "a" * 64 + ".example:8006",
        "https://" + "a." * 1100 + "com",
    ],
)
def test_base_url_rejected(url: str) -> None:
    with pytest.raises(ConfigError, match="'base_url'"):
        load_settings(environ={**MIN_ENV, "PROXMOX_MCP_BASE_URL": url})


def test_base_url_wrong_type(tmp_path: Path) -> None:
    path = _toml(tmp_path, 'token_id = "mcp@pve!read"\nbase_url = 8006\n')
    with pytest.raises(ConfigError, match="'base_url'"):
        load_settings(path, environ={})


# ---------------------------------------------------------------- proxy


# ---------------------------------------------------------------- SR-12 allowlists


def test_allowlists_from_file(tmp_path: Path) -> None:
    s = _load(tmp_path, 'allowed_nodes = ["pve1", "pve2"]\nallowed_vmids = [100, "200-209", 150]\n')
    assert s.allowed_nodes == frozenset({"pve1", "pve2"})
    assert s.allowed_vmids is not None
    assert [str(r) for r in s.allowed_vmids] == ["100", "150", "200-209"]
    assert s.node_allowed("pve1")
    assert not s.node_allowed("pve3")
    for vmid, ok in [
        (100, True),
        (150, True),
        (200, True),
        (209, True),
        (210, False),
        (101, False),
    ]:
        assert s.vmid_allowed(vmid) is ok


def test_no_allowlist_allows_everything() -> None:
    s = load_settings(environ=MIN_ENV)
    assert s.node_allowed("any")
    assert s.vmid_allowed(999_999_999)


def test_vmid_allowlist_rejects_bool_membership(tmp_path: Path) -> None:
    s = _load(tmp_path, "allowed_vmids = [100]\n")
    assert s.allowed_vmids is not None
    assert True not in s.allowed_vmids[0]


def test_vmid_range_parse() -> None:
    assert VmidRange.parse(100) == VmidRange.parse("100-100")
    assert 105 in VmidRange.parse("100-109")
    assert "105" not in VmidRange.parse("100-109")


# ---------------------------------------------------------------- SR-14 frozen


# ---------------------------------------------------------------- SR-27 TLS


def test_insecure_read_tier_allowed_and_warned(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger="proxmox_mcp.config"):
        s = _load(tmp_path, "tls_insecure_skip_verify = true\n")
    assert s.tls_verify is False
    assert s.security_warnings()
    # Warnings are written once, directly, by server.startup (T-069): not logged here.
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


def test_ca_bundle_from_file_reported_in_summary(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """C-1: the CA path in effect is exposed and logged at INFO."""
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    with caplog.at_level(logging.INFO, logger="proxmox_mcp.config"):
        s = _load(tmp_path, f'ca_bundle = "{ca}"\n')
    assert s.trust_anchor == f"ca_bundle:{ca}"
    summary = s.startup_summary()
    assert any(str(ca) in line for line in summary)
    info = [r.getMessage() for r in caplog.records if r.levelno == logging.INFO]
    for line in summary:  # every summary line is logged
        assert any(line in message for message in info)
    assert s.security_warnings() == ()


def test_trust_anchor_values(tmp_path: Path) -> None:
    assert load_settings(environ=MIN_ENV).trust_anchor == "system"
    assert _load(tmp_path, "tls_insecure_skip_verify = true\n").trust_anchor == "DISABLED"


def test_proxy_warned(tmp_path: Path) -> None:
    """C-2: a proxy is warned; more strongly when TLS verification is off."""
    proxy = 'proxy = "http://proxy.lan:3128"\n'
    assert _load(tmp_path).security_warnings() == ()
    plain = _load(tmp_path, proxy)
    assert any("proxy" in w.lower() for w in plain.security_warnings())
    assert any("http://proxy.lan:3128" in line for line in plain.startup_summary())
    insecure = _load(tmp_path, proxy + "tls_insecure_skip_verify = true\n")
    only_insecure = _load(tmp_path, "tls_insecure_skip_verify = true\n")
    # Combining the two adds a proxy warning that mentions the token, absent from the plain one.
    extra = [w for w in insecure.security_warnings() if w not in only_insecure.security_warnings()]
    assert any("proxy" in w.lower() and "token" in w.lower() for w in extra)
    assert not set(extra) & set(plain.security_warnings())


def test_every_weakening_setting_has_a_warning(tmp_path: Path) -> None:
    """C-3: each weakening setting is warned about, naming its key (server.py prints them, D-08)."""
    weakening = {
        "tls_insecure_skip_verify = true\n": "tls_insecure_skip_verify",
        'proxy = "http://p:3128"\n': "proxy",
        'confirm_destructive = "client"\n': "confirm_destructive",
        "include_untrusted_text = true\n": "include_untrusted_text",
        "allow_overprivileged_token = true\n": "allow_overprivileged_token",
    }
    assert _load(tmp_path).security_warnings() == ()
    for i, (line, key) in enumerate(weakening.items()):
        d = tmp_path / str(i)
        d.mkdir()
        warnings = _load(d, line).security_warnings()
        assert any(key in w or key.upper() in w for w in warnings), key
    every = _load(tmp_path, "".join(weakening)).security_warnings()
    for key in weakening.values():
        assert any(key in w or key.upper() in w for w in every), key


@pytest.mark.parametrize("tier", list(Tier))
def test_effective_tier_in_summary(tmp_path: Path, tier: Tier) -> None:
    s = _load(tmp_path, f'tier = "{tier.value}"\n')
    assert s.effective_tier is tier
    assert s.startup_summary()[0] == f"tier = {tier.value}"


def test_ca_bundle(tmp_path: Path) -> None:
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    assert _load(tmp_path, f'ca_bundle = "{ca}"\n').ca_bundle == ca
    with pytest.raises(ConfigError, match="existing regular file"):
        _load(tmp_path, f'ca_bundle = "{tmp_path / "nope.pem"}"\n')


@pytest.mark.parametrize("key", ["ca_bundle", "token_secret_file", "audit_log_path"])
@pytest.mark.parametrize("value", ['"relative/path"', '""', "5"])
def test_paths_must_be_absolute(tmp_path: Path, key: str, value: str) -> None:
    with pytest.raises(ConfigError, match=f"'{key}'"):
        _load(tmp_path, f"{key} = {value}\n")


def test_audit_log_path(tmp_path: Path) -> None:
    target = tmp_path / "audit.jsonl"
    assert _load(tmp_path, f'audit_log_path = "{target}"\n').audit_log_path == target
    with pytest.raises(ConfigError, match="directory must exist"):
        _load(tmp_path, f'audit_log_path = "{tmp_path}/no/a.jsonl"\n')


# ---------------------------------------------------------------- warnings / D-01.5


@pytest.mark.parametrize("value", ["none", "REQUIRE", "off", ""])
def test_confirm_destructive_rejected(tmp_path: Path, value: str) -> None:
    with pytest.raises(ConfigError, match="'confirm_destructive'"):
        _load(tmp_path, f'confirm_destructive = "{value}"\n')


# ---------------------------------------------------------------- SR-17 / SR-29 / SR-30 bounds


# ---------------------------------------------------------------- env parsing / precedence


def test_env_overrides_file(tmp_path: Path) -> None:
    s = _load(
        tmp_path,
        'tier = "lifecycle"\n',
        env={
            "PROXMOX_MCP_TIER": "destructive",
            "PROXMOX_MCP_TIMEOUT_READ": "12.5",
            "PROXMOX_MCP_MAX_LIST_ITEMS": "50",
            "PROXMOX_MCP_INCLUDE_UNTRUSTED_TEXT": "1",
        },
    )
    assert s.tier is Tier.DESTRUCTIVE
    assert s.timeout_read == 12.5
    assert s.max_list_items == 50
    assert s.include_untrusted_text is True


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("INCLUDE_UNTRUSTED_TEXT", "yes"),
        ("MAX_LIST_ITEMS", "5e2"),
        ("MAX_LIST_ITEMS", "-5"),
        ("TIMEOUT_READ", "1e3"),
        ("TIER", "  "),
    ],
)
def test_env_value_syntax(key: str, value: str) -> None:
    with pytest.raises(ConfigError) as info:
        load_settings(environ={**MIN_ENV, f"PROXMOX_MCP_{key}": value})
    # Strip the random correlation id, which could contain the value by chance.
    message = re.sub(r"\s*\[correlation_id=[^\]]*\]", "", str(info.value))
    assert f"PROXMOX_MCP_{key}" in message  # the offending variable is named
    assert not value.strip() or value.strip() not in message  # raw value not echoed


def test_env_reserved_vars_ignored_and_secret_untouched(secret_canary: SecretCanary) -> None:
    env = {**MIN_ENV, SECRET_ENV_VAR: secret_canary.secret}
    s = load_settings(environ=env)
    assert env[SECRET_ENV_VAR] == secret_canary.secret  # only auth.py reads/scrubs it
    assert_no_leak(secret_canary, s, s.model_dump(), s.model_dump_json(), repr(s))


def test_non_prefixed_env_ignored() -> None:
    s = load_settings(environ={**MIN_ENV, "PROXMOX_TIER": "destructive", "TIER": "x"})
    assert s.tier is Tier.READ


def test_uses_os_environ_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    for k in [k for k in os.environ if k.startswith("PROXMOX_MCP_")]:
        monkeypatch.delenv(k)
    for k, v in MIN_ENV.items():
        monkeypatch.setenv(k, v)
    assert load_settings().base_url == "https://pve.example.com:8006"


# ---------------------------------------------------------------- SR-02 config file


# ---------------------------------------------------------------- error hygiene


def test_errors_never_contain_values(
    tmp_path: Path, secret_canary: SecretCanary, leak_check: LeakChecker
) -> None:
    """Values carrying the canary, in every kind of bad setting, never reach errors or logs."""
    c = secret_canary.secret
    errors: list[ConfigError] = []
    cases = [
        f'base_url = "https://{c}_:8006"\n',
        f'tier = "{c}"\n',
        f'allowed_nodes = ["{c}_"]\n',
        f'allowed_vmids = ["{c}"]\n',
        f'proxy = "http://{c}_:1"\n',
        f'ca_bundle = "/{c}"\n',
        f'audit_log_path = "/{c}/a"\n',
        f'confirm_destructive = "{c}"\n',
        f'timeout_read = "{c}"\n',
        f'"{c}" = 1\n',
        f'token_secret = "{c}"\n',
    ]
    for i, case in enumerate(cases):
        with pytest.raises(ConfigError) as ei:
            load_settings(_toml(tmp_path, MIN_TOML + case, name=f"c{i}.toml"), environ={})
        logging.getLogger("test").error("config failed", exc_info=ei.value)
        errors.append(ei.value)
    with pytest.raises(ConfigError) as ei:
        load_settings(environ={**MIN_ENV, f"PROXMOX_MCP_{c}": "1"})
    errors.append(ei.value)
    with pytest.raises(ConfigError) as ei:
        load_settings(environ={**MIN_ENV, "PROXMOX_MCP_TOKEN_ID": c})
    errors.append(ei.value)
    leak_check.check(*errors, [e.to_client() for e in errors], [e.log_fields() for e in errors])
