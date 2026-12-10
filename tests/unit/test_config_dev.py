"""Developer tests for config.py (T-011): SR-01, SR-02, SR-04, SR-12, SR-14, SR-27, SR-30."""

from __future__ import annotations

import logging
import os
from pathlib import Path

import pytest
from pydantic import ValidationError
from tests.fakes.canary import LeakChecker, SecretCanary, assert_no_leak

from proxmox_mcp.auth import SECRET_ENV_VAR
from proxmox_mcp.config import (
    CONFIG_ENV_VAR,
    ConfirmMode,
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


def test_defaults_from_minimal_env() -> None:
    s = load_settings(environ=MIN_ENV)
    assert s.tier is Tier.READ
    assert s.tls_insecure_skip_verify is False
    assert s.tls_verify is True
    assert s.i_understand_tls_risk is False
    assert s.include_untrusted_text is False
    assert s.confirm_destructive is ConfirmMode.REQUIRE
    assert s.allow_overprivileged_token is False
    assert s.allowed_nodes is None
    assert s.allowed_vmids is None
    assert s.ca_bundle is None
    assert s.proxy is None
    assert s.token_secret_file is None
    assert s.audit_log_path is None
    assert (s.timeout_connect, s.timeout_read, s.timeout_write, s.timeout_pool) == (5, 30, 10, 5)
    assert s.max_concurrent_requests == 4
    assert s.max_response_bytes == 4 * 1024 * 1024
    assert s.max_list_items == 500
    assert (s.mutations_per_minute, s.mutations_per_session) == (10, 100)
    assert s.mutations_enabled
    assert s.security_warnings() == ()


def test_defaults_from_minimal_file(tmp_path: Path) -> None:
    s = _load(tmp_path)
    assert s.tier is Tier.READ
    assert s.base_url == "https://pve.example.com:8006"
    assert s.api_url == "https://pve.example.com:8006/api2/json"
    assert (s.host, s.port) == ("pve.example.com", 8006)


@pytest.mark.parametrize("missing", ["PROXMOX_MCP_BASE_URL", "PROXMOX_MCP_TOKEN_ID"])
def test_required_keys(missing: str) -> None:
    env = {k: v for k, v in MIN_ENV.items() if k != missing}
    with pytest.raises(ConfigError, match="is required"):
        load_settings(environ=env)


def test_unknown_key_in_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="'teir': unknown setting"):
        _load(tmp_path, 'teir = "lifecycle"\n')


def test_unknown_table_in_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="unknown setting"):
        _load(tmp_path, '[proxmox]\nhost = "x"\n')


def test_token_secret_key_rejected_and_not_echoed(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="'token_secret': unknown setting") as ei:
        _load(tmp_path, 'token_secret = "canary-in-config-0001"\n')
    assert "canary-in-config-0001" not in str(ei.value)


def test_unknown_env_var() -> None:
    with pytest.raises(ConfigError, match="PROXMOX_MCP_TEIR"):
        load_settings(environ={**MIN_ENV, "PROXMOX_MCP_TEIR": "lifecycle"})


@pytest.mark.parametrize("tier", ["admin", "READ", "Lifecycle", "", "root", " read"])
def test_unknown_tier(tmp_path: Path, tier: str) -> None:
    with pytest.raises(ConfigError, match="'tier'"):
        _load(tmp_path, f'tier = "{tier}"\n')


@pytest.mark.parametrize("tier", list(Tier))
def test_valid_tiers(tmp_path: Path, tier: Tier) -> None:
    assert _load(tmp_path, f'tier = "{tier.value}"\n').tier is tier


def test_tier_wrong_type(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="'tier'"):
        _load(tmp_path, "tier = 2\n")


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


def test_base_url_error_does_not_echo_value() -> None:
    url = "https://canary-host-77c1.example:8006/secret-path-91ab"
    with pytest.raises(ConfigError) as ei:
        load_settings(environ={**MIN_ENV, "PROXMOX_MCP_BASE_URL": url})
    for text in (str(ei.value), repr(ei.value), str(ei.value.to_client())):
        assert "canary-host-77c1" not in text
        assert "secret-path-91ab" not in text


def test_base_url_wrong_type(tmp_path: Path) -> None:
    path = _toml(tmp_path, 'token_id = "mcp@pve!read"\nbase_url = 8006\n')
    with pytest.raises(ConfigError, match="'base_url'"):
        load_settings(path, environ={})


# ---------------------------------------------------------------- proxy


@pytest.mark.parametrize(
    ("proxy", "normalized"),
    [
        ("http://proxy.lan:3128", "http://proxy.lan:3128"),
        ("http://proxy.lan/", "http://proxy.lan:80"),
    ],
)
def test_proxy_accepted(tmp_path: Path, proxy: str, normalized: str) -> None:
    assert _load(tmp_path, f'proxy = "{proxy}"\n').proxy == normalized


@pytest.mark.parametrize(
    "proxy",
    [
        "socks5://p:1080",
        "https://proxy.lan:3128",  # T-031 T-3: http:// only
        "http://user:pw@p:3128",
        "http://p:3128/path",
        "http://p:3128?x",
    ],
)
def test_proxy_rejected(tmp_path: Path, proxy: str) -> None:
    with pytest.raises(ConfigError, match="'proxy'") as ei:
        _load(tmp_path, f'proxy = "{proxy}"\n')
    assert "pw" not in str(ei.value)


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


def test_allowlists_from_env() -> None:
    s = load_settings(
        environ={
            **MIN_ENV,
            "PROXMOX_MCP_ALLOWED_NODES": "pve1, pve2",
            "PROXMOX_MCP_ALLOWED_VMIDS": "100-109,200",
        }
    )
    assert s.allowed_nodes == frozenset({"pve1", "pve2"})
    assert s.vmid_allowed(105)
    assert s.vmid_allowed(200)
    assert not s.vmid_allowed(110)


def test_no_allowlist_allows_everything() -> None:
    s = load_settings(environ=MIN_ENV)
    assert s.node_allowed("any")
    assert s.vmid_allowed(999_999_999)


def test_vmid_allowlist_rejects_bool_membership(tmp_path: Path) -> None:
    s = _load(tmp_path, "allowed_vmids = [100]\n")
    assert s.allowed_vmids is not None
    assert True not in s.allowed_vmids[0]


@pytest.mark.parametrize(
    "value",
    [
        "[]",
        "[99]",
        "[1000000000]",
        '["209-200"]',
        '["100-"]',
        '["-100"]',
        '["abc"]',
        '["100..109"]',
        "[true]",
        "[1.5]",
        '"100"',
        "[[100, 109]]",
    ],
)
def test_vmid_allowlist_rejected(tmp_path: Path, value: str) -> None:
    with pytest.raises(ConfigError, match="'allowed_vmids'"):
        _load(tmp_path, f"allowed_vmids = {value}\n")


@pytest.mark.parametrize(
    "value", ["[]", '["bad_node"]', '["-pve"]', '["a/b"]', "[1]", '"pve1"', '["' + "a" * 64 + '"]']
)
def test_node_allowlist_rejected(tmp_path: Path, value: str) -> None:
    with pytest.raises(ConfigError, match="'allowed_nodes'"):
        _load(tmp_path, f"allowed_nodes = {value}\n")


def test_allowlist_size_capped(tmp_path: Path) -> None:
    items = ", ".join(str(100 + i) for i in range(1025))
    with pytest.raises(ConfigError, match="at most 1024"):
        _load(tmp_path, f"allowed_vmids = [{items}]\n")


def test_env_allowlist_empty_entry() -> None:
    with pytest.raises(ConfigError, match="empty list entry"):
        load_settings(environ={**MIN_ENV, "PROXMOX_MCP_ALLOWED_VMIDS": "100,,200"})


def test_vmid_range_parse() -> None:
    assert VmidRange.parse(100) == VmidRange.parse("100-100")
    assert 105 in VmidRange.parse("100-109")
    assert "105" not in VmidRange.parse("100-109")


# ---------------------------------------------------------------- SR-14 frozen


def test_settings_frozen(tmp_path: Path) -> None:
    s = _load(tmp_path, 'allowed_nodes = ["pve1"]\nallowed_vmids = [100]\n')
    for field, value in [
        ("tier", Tier.DESTRUCTIVE),
        ("allowed_nodes", None),
        ("allowed_vmids", None),
        ("tls_insecure_skip_verify", True),
        ("base_url", "https://evil:8006"),
    ]:
        with pytest.raises(ValidationError, match="frozen"):
            setattr(s, field, value)
    assert s.model_config.get("frozen") is True
    assert isinstance(s.allowed_nodes, frozenset)
    assert isinstance(s.allowed_vmids, tuple)
    with pytest.raises(AttributeError):
        s.allowed_nodes.add("pve2")  # type: ignore[attr-defined]


# ---------------------------------------------------------------- SR-27 TLS


def test_insecure_read_tier_allowed_and_warned(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger="proxmox_mcp.config"):
        s = _load(tmp_path, "tls_insecure_skip_verify = true\n")
    assert s.tls_verify is False
    assert any("TLS CERTIFICATE VERIFICATION IS DISABLED" in r.getMessage() for r in caplog.records)
    assert all(r.levelno == logging.WARNING for r in caplog.records)


@pytest.mark.parametrize("tier", ["lifecycle", "destructive"])
def test_insecure_above_read_needs_ack(tmp_path: Path, tier: str) -> None:
    with pytest.raises(ConfigError, match="i_understand_tls_risk"):
        _load(tmp_path, f'tier = "{tier}"\ntls_insecure_skip_verify = true\n')
    s = _load(
        tmp_path,
        f'tier = "{tier}"\ntls_insecure_skip_verify = true\ni_understand_tls_risk = true\n',
    )
    assert s.tls_verify is False


def test_insecure_and_ca_bundle_exclusive(tmp_path: Path) -> None:
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    with pytest.raises(ConfigError, match="mutually exclusive"):
        _load(tmp_path, f'ca_bundle = "{ca}"\ntls_insecure_skip_verify = true\n')


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("TLS_INSECURE_SKIP_VERIFY", "true"),
        ("I_UNDERSTAND_TLS_RISK", "true"),
        ("CA_BUNDLE", "/etc/pve/pve-root-ca.pem"),  # review T-030 C-1
        ("PROXY", "http://proxy.lan:3128"),  # review T-030 C-2
    ],
)
def test_file_only_keys_not_from_env(key: str, value: str) -> None:
    with pytest.raises(ConfigError, match="config file"):
        load_settings(environ={**MIN_ENV, f"PROXMOX_MCP_{key}": value})


def test_ca_bundle_from_file_reported_in_summary(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """C-1: the CA path in effect is exposed and logged at INFO."""
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    with caplog.at_level(logging.INFO, logger="proxmox_mcp.config"):
        s = _load(tmp_path, f'ca_bundle = "{ca}"\n')
    assert s.trust_anchor == f"ca_bundle:{ca}"
    assert f"tls trust = ca_bundle:{ca}" in s.startup_summary()
    info = [r.getMessage() for r in caplog.records if r.levelno == logging.INFO]
    assert f"config: tls trust = ca_bundle:{ca}" in info
    assert s.security_warnings() == ()


def test_trust_anchor_values(tmp_path: Path) -> None:
    assert load_settings(environ=MIN_ENV).trust_anchor == "system"
    assert _load(tmp_path, "tls_insecure_skip_verify = true\n").trust_anchor == "DISABLED"


def test_proxy_warned(tmp_path: Path) -> None:
    """C-2: a proxy is warned; more strongly when TLS verification is off."""
    s = _load(tmp_path, 'proxy = "http://proxy.lan:3128"\n')
    (warning,) = s.security_warnings()
    assert "proxy is set" in warning
    assert "proxy = http://proxy.lan:3128" in s.startup_summary()
    s = _load(tmp_path, 'proxy = "http://proxy.lan:3128"\ntls_insecure_skip_verify = true\n')
    warnings = s.security_warnings()
    assert len(warnings) == 2
    assert any("PROXY WITH TLS VERIFICATION DISABLED" in w for w in warnings)
    assert not any("proxy is set" in w for w in warnings)


def test_every_weakening_setting_has_a_warning(tmp_path: Path) -> None:
    """C-3: each weakening setting adds its own entry (server.py prints them all, D-08)."""
    weakening = {
        "tls_insecure_skip_verify = true\n": "tls_insecure_skip_verify",
        'proxy = "http://p:3128"\n': "proxy",
        'confirm_destructive = "client"\n': "confirm_destructive",
        "include_untrusted_text = true\n": "include_untrusted_text",
        "allow_overprivileged_token = true\n": "allow_overprivileged_token",
    }
    for i, (line, key) in enumerate(weakening.items()):
        d = tmp_path / str(i)
        d.mkdir()
        warnings = _load(d, line).security_warnings()
        assert len(warnings) == 1, key
        assert key in warnings[0] or key.upper() in warnings[0]
    every = _load(tmp_path, "".join(weakening))
    assert len(every.security_warnings()) == 5  # proxy+insecure merge into the strong one


@pytest.mark.parametrize("tier", list(Tier))
def test_effective_tier_in_summary(tmp_path: Path, tier: Tier) -> None:
    s = _load(tmp_path, f'tier = "{tier.value}"\n')
    assert s.effective_tier is tier
    assert s.startup_summary()[0] == f"tier = {tier.value}"


def test_no_model_copy_needed_in_src() -> None:
    """C-4: nothing in src/ copies settings (model_copy bypasses validation)."""
    src = Path(__file__).resolve().parents[2] / "src" / "proxmox_mcp"
    for path in src.rglob("*.py"):
        assert "model_copy" not in path.read_text(encoding="utf-8"), path


@pytest.mark.parametrize("value", ['"true"', "1", '"yes"'])
def test_bool_keys_are_strict(tmp_path: Path, value: str) -> None:
    with pytest.raises(ConfigError, match="'tls_insecure_skip_verify'"):
        _load(tmp_path, f"tls_insecure_skip_verify = {value}\n")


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


def test_audit_log_path_not_a_directory(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not a directory"):
        _load(tmp_path, f'audit_log_path = "{tmp_path}"\n')


# ---------------------------------------------------------------- warnings / D-01.5


def test_all_weakening_settings_warned(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="proxmox_mcp.config"):
        s = _load(
            tmp_path,
            'confirm_destructive = "client"\ninclude_untrusted_text = true\n'
            "allow_overprivileged_token = true\n",
        )
    assert s.confirm_destructive is ConfirmMode.CLIENT
    assert len(s.security_warnings()) == 3
    messages = " ".join(r.getMessage() for r in caplog.records)
    for key in ("confirm_destructive", "include_untrusted_text", "allow_overprivileged_token"):
        assert key in messages


@pytest.mark.parametrize("value", ["none", "REQUIRE", "off", ""])
def test_confirm_destructive_rejected(tmp_path: Path, value: str) -> None:
    with pytest.raises(ConfigError, match="'confirm_destructive'"):
        _load(tmp_path, f'confirm_destructive = "{value}"\n')


# ---------------------------------------------------------------- SR-17 / SR-29 / SR-30 bounds


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("timeout_connect", "0"),
        ("timeout_connect", "31"),
        ("timeout_read", "301"),
        ("timeout_write", "61"),
        ("timeout_pool", "-1"),
        ("timeout_read", "true"),
        ("timeout_read", '"5"'),
        ("timeout_read", "inf"),
        ("timeout_read", "nan"),
        ("max_concurrent_requests", "0"),
        ("max_concurrent_requests", "17"),
        ("max_concurrent_requests", "4.0"),
        ("max_response_bytes", "1023"),
        ("max_response_bytes", "67108865"),
        ("max_list_items", "0"),
        ("max_list_items", "10001"),
        ("mutations_per_minute", "-1"),
        ("mutations_per_minute", "601"),
        ("mutations_per_session", "100001"),
        ("mutations_per_session", "true"),
    ],
)
def test_numeric_bounds(tmp_path: Path, key: str, value: str) -> None:
    with pytest.raises(ConfigError, match=f"'{key}'"):
        _load(tmp_path, f"{key} = {value}\n")


def test_numeric_values_accepted(tmp_path: Path) -> None:
    s = _load(
        tmp_path,
        "timeout_connect = 2.5\ntimeout_read = 300\nmax_list_items = 10000\n"
        "mutations_per_minute = 0\n",
    )
    assert s.timeout_connect == 2.5
    assert s.timeout_read == 300
    assert s.max_list_items == 10000
    assert not s.mutations_enabled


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
    ("key", "value", "match"),
    [
        ("INCLUDE_UNTRUSTED_TEXT", "yes", "true or false"),
        ("MAX_LIST_ITEMS", "5e2", "non-negative integer"),
        ("MAX_LIST_ITEMS", "-5", "non-negative integer"),
        ("TIMEOUT_READ", "1e3", "number of seconds"),
        ("TIER", "  ", "must not be empty"),
    ],
)
def test_env_value_syntax(key: str, value: str, match: str) -> None:
    with pytest.raises(ConfigError, match=match):
        load_settings(environ={**MIN_ENV, f"PROXMOX_MCP_{key}": value})


def test_env_reserved_vars_ignored_and_secret_untouched(secret_canary: SecretCanary) -> None:
    env = {**MIN_ENV, SECRET_ENV_VAR: secret_canary.secret}
    s = load_settings(environ=env)
    assert env[SECRET_ENV_VAR] == secret_canary.secret  # only auth.py reads/scrubs it
    assert_no_leak(secret_canary, s, s.model_dump(), s.model_dump_json(), repr(s))


def test_non_prefixed_env_ignored() -> None:
    s = load_settings(environ={**MIN_ENV, "PROXMOX_TIER": "destructive", "TIER": "x"})
    assert s.tier is Tier.READ


def test_config_path_from_env(tmp_path: Path) -> None:
    path = _toml(tmp_path, MIN_TOML + 'tier = "lifecycle"\n')
    assert load_settings(environ={CONFIG_ENV_VAR: str(path)}).tier is Tier.LIFECYCLE


def test_config_path_must_be_absolute() -> None:
    with pytest.raises(ConfigError, match="absolute"):
        load_settings(environ={CONFIG_ENV_VAR: "config.toml"})


def test_uses_os_environ_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    for k in [k for k in os.environ if k.startswith("PROXMOX_MCP_")]:
        monkeypatch.delenv(k)
    for k, v in MIN_ENV.items():
        monkeypatch.setenv(k, v)
    assert load_settings().base_url == "https://pve.example.com:8006"


# ---------------------------------------------------------------- SR-02 config file


@pytest.mark.parametrize(
    ("mode", "ok"),
    [
        (0o600, True),
        (0o644, True),
        (0o640, True),
        (0o444, True),
        (0o400, True),
        (0o620, False),
        (0o602, False),
        (0o664, False),
        (0o666, False),
        (0o646, False),
    ],
)
def test_config_file_modes(tmp_path: Path, mode: int, ok: bool) -> None:
    path = _toml(tmp_path, MIN_TOML, mode=mode)
    if ok:
        load_settings(path, environ={})
        return
    with pytest.raises(ConfigError, match="group- or world-writable") as ei:
        load_settings(path, environ={})
    assert str(path) in str(ei.value)


def test_config_file_symlink_refused(tmp_path: Path) -> None:
    real = _toml(tmp_path, MIN_TOML)
    link = tmp_path / "link.toml"
    link.symlink_to(real)
    with pytest.raises(ConfigError, match="symlink"):
        load_settings(link, environ={})


def test_config_file_fifo_refused(tmp_path: Path) -> None:
    fifo = tmp_path / "fifo.toml"
    os.mkfifo(fifo, 0o600)
    with pytest.raises(ConfigError, match="regular file"):
        load_settings(fifo, environ={})


def test_config_file_missing(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cannot be accessed"):
        load_settings(tmp_path / "missing.toml", environ={})


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root to create a file owned by another uid")
def test_config_file_other_owner_refused(tmp_path: Path) -> None:
    path = _toml(tmp_path, MIN_TOML)
    os.chown(path, 65534, 65534)
    with pytest.raises(ConfigError, match="owned"):
        load_settings(path, environ={})


def test_config_file_too_large(tmp_path: Path) -> None:
    path = _toml(tmp_path, MIN_TOML + "# " + "x" * (1024 * 1024) + "\n")
    with pytest.raises(ConfigError, match="larger than 1 MiB"):
        load_settings(path, environ={})


def test_config_file_invalid_toml(tmp_path: Path) -> None:
    path = _toml(tmp_path, 'base_url = "https://canary-toml-5d2e:8006\n')
    with pytest.raises(ConfigError, match="not valid TOML") as ei:
        load_settings(path, environ={})
    assert "canary-toml-5d2e" not in str(ei.value)


def test_config_file_invalid_utf8(tmp_path: Path) -> None:
    path = tmp_path / "bad.toml"
    path.write_bytes(b'tier = "\xff"\n')
    path.chmod(0o600)
    with pytest.raises(ConfigError, match="UTF-8"):
        load_settings(path, environ={})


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
