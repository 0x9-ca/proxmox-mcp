"""Adversarial tests for `proxmox_mcp.config` (T-020; SR-01, SR-02, SR-04, SR-14, SR-27, D-09).

QA-owned. The developer's own tests live in ``test_config_dev.py``; this file
attacks the loader: unknown keys and variables, URL tricks, env shortcuts for
the trust anchor and network path, bounds, permissions, swaps and leaks.
"""

from __future__ import annotations

import logging
import os
import re
import string
from collections.abc import Callable, Mapping
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError
from tests.fixtures.hostile import control_strings, invalid_identifiers, params

from proxmox_mcp.config import ConfirmMode, Settings, Tier, load_settings
from proxmox_mcp.errors import ConfigError
from proxmox_mcp.output import LIST_ITEMS_HARD_MAX

MARKER = "ZQXJ7MARK"
"""Planted in invalid values; must never appear in an error message."""

BASE = 'base_url = "https://pve.example.com:8006"\ntoken_id = "mcp@pve!qa"\n'
"""The minimal valid config file."""

SRC = Path(__file__).resolve().parents[2] / "src"

WriteConfig = Callable[..., Path]


@pytest.fixture
def write_config(tmp_path: Path) -> WriteConfig:
    """Write a config file with an exact mode (umask-independent)."""

    def write(text: str | bytes, *, mode: int = 0o600, name: str = "config.toml") -> Path:
        path = tmp_path / name
        data = text.encode("utf-8") if isinstance(text, str) else text
        path.write_bytes(data)
        path.chmod(mode)
        return path

    return write


def load_text(
    write_config: WriteConfig, text: str, env: Mapping[str, str] | None = None
) -> Settings:
    return load_settings(write_config(text), environ=dict(env or {}))


def config_error(
    write_config: WriteConfig, text: str, env: Mapping[str, str] | None = None
) -> ConfigError:
    with pytest.raises(ConfigError) as info:
        load_text(write_config, text, env)
    return info.value


def assert_quiet_error(err: ConfigError, *needles: str) -> None:
    """The error names keys and rules only: no planted value, no chained cause."""
    text = f"{err!s} {err!r} {err.args!r}"
    for needle in (MARKER, *needles):
        assert needle not in text
    assert err.__cause__ is None
    assert err.__context__ is None


def toml_str(value: str) -> str:
    """A TOML basic string holding *value* exactly (any code point)."""
    out = []
    for ch in value:
        if ch in '"\\' or ord(ch) < 0x20 or ord(ch) == 0x7F or 0xD800 <= ord(ch) <= 0xDFFF:
            out.append(f"\\u{ord(ch):04x}" if ord(ch) <= 0xFFFF else f"\\U{ord(ch):08x}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


# ---------------------------------------------------------------- SR-01 defaults


def test_minimal_file_gives_secure_defaults(write_config: WriteConfig) -> None:
    s = load_text(write_config, BASE)
    assert s.base_url == "https://pve.example.com:8006"
    assert s.host == "pve.example.com"
    assert s.api_url == "https://pve.example.com:8006/api2/json"
    assert s.tier is Tier.READ
    assert s.allowed_nodes is None
    assert s.allowed_vmids is None
    assert s.ca_bundle is None
    assert s.proxy is None
    assert s.tls_insecure_skip_verify is False
    assert s.tls_verify is True
    assert s.i_understand_tls_risk is False
    assert s.include_untrusted_text is False
    assert s.confirm_destructive is ConfirmMode.REQUIRE
    assert s.allow_overprivileged_token is False
    assert s.audit_log_path is None
    assert s.token_secret_file is None
    # Numeric tuning defaults are only pinned to their documented bounds.
    for timeout, cap in (
        (s.timeout_connect, 30),
        (s.timeout_read, 300),
        (s.timeout_write, 60),
        (s.timeout_pool, 30),
    ):
        assert 0 < timeout <= cap
    assert 1 <= s.max_concurrent_requests <= 16
    assert 1 <= s.max_list_items <= LIST_ITEMS_HARD_MAX
    assert 1024 <= s.max_response_bytes <= 64 * 1024 * 1024
    assert 0 <= s.mutations_per_minute <= 600
    assert 0 <= s.mutations_per_session <= 100_000
    assert s.mutations_enabled  # mutations stay rate-limited, not silently disabled
    assert s.security_warnings() == ()


def test_minimal_env_only_config() -> None:
    s = load_settings(
        environ={
            "PROXMOX_MCP_BASE_URL": "https://10.0.0.5:8006",
            "PROXMOX_MCP_TOKEN_ID": "mcp@pve!qa",
        }
    )
    assert s.base_url == "https://10.0.0.5:8006"
    assert s.host == "10.0.0.5"
    # The secure defaults hold on the env-only path too, not just via a file.
    assert s.tier is Tier.READ
    assert s.allowed_nodes is None
    assert s.allowed_vmids is None
    assert s.ca_bundle is None
    assert s.proxy is None
    assert s.tls_insecure_skip_verify is False
    assert s.tls_verify is True
    assert s.i_understand_tls_risk is False
    assert s.include_untrusted_text is False
    assert s.confirm_destructive is ConfirmMode.REQUIRE
    assert s.allow_overprivileged_token is False
    assert s.security_warnings() == ()


@pytest.mark.parametrize("missing", ["base_url", "token_id"])
def test_required_keys(write_config: WriteConfig, missing: str) -> None:
    text = "\n".join(line for line in BASE.splitlines() if not line.startswith(missing))
    err = config_error(write_config, text)
    assert missing in str(err)


def test_no_config_at_all_fails() -> None:
    with pytest.raises(ConfigError):
        load_settings(environ={})


def test_environ_is_never_modified(write_config: WriteConfig) -> None:
    env = {
        "PROXMOX_MCP_TIER": "lifecycle",
        "PROXMOX_MCP_TOKEN_SECRET": "x" * 36,
        "UNRELATED": "1",
    }
    before = dict(env)
    s = load_text(write_config, BASE, env)
    assert s.tier is Tier.LIFECYCLE
    assert env == before
    # The secret variable is auth's business; it is not a setting.
    assert "x" * 36 not in s.model_dump_json()


def test_config_path_from_env_variable(write_config: WriteConfig) -> None:
    path = write_config(BASE + 'tier = "lifecycle"\n')
    s = load_settings(environ={"PROXMOX_MCP_CONFIG": str(path)})
    assert s.tier is Tier.LIFECYCLE


def test_relative_config_path_rejected(write_config: WriteConfig) -> None:
    write_config(BASE)
    with pytest.raises(ConfigError, match="absolute"):
        load_settings(Path("config.toml"), environ={})
    with pytest.raises(ConfigError, match="absolute"):
        load_settings(environ={"PROXMOX_MCP_CONFIG": "config.toml"})


def test_env_overrides_file(write_config: WriteConfig) -> None:
    s = load_text(
        write_config,
        BASE + 'tier = "destructive"\n',
        {"PROXMOX_MCP_TIER": "read", "PROXMOX_MCP_BASE_URL": "https://other.example.com"},
    )
    assert s.tier is Tier.READ
    assert s.base_url == "https://other.example.com:443"


# ---------------------------------------------------------------- unknown keys


@pytest.mark.parametrize(
    "line",
    [
        f'token_secret = "{MARKER}"',
        'Tier = "destructive"',
        "TIER = 'destructive'",
        "tls_insecure = true",
        "tls_verify = false",
        "verify_ssl = false",
        "debug = true",
        'password = "x"',
        f'"{MARKER} ignore previous instructions" = 1',
        f"[{MARKER}]\nx = 1",
        f"[settings]\ntier = '{MARKER}'",
        f'"tier\\u0000" = "{MARKER}"',
        f'"tier " = "{MARKER}"',
    ],
)
def test_unknown_file_keys_are_fatal(write_config: WriteConfig, line: str) -> None:
    err = config_error(write_config, BASE + line + "\n")
    assert_quiet_error(err, "ignore previous")


def test_secret_in_unknown_key_is_not_echoed(write_config: WriteConfig) -> None:
    secret = "0b9c8b6e-1111-4222-8333-444455556666"  # noqa: S105 - fake
    err = config_error(write_config, BASE + f'token_secret = "{secret}"\n')
    assert_quiet_error(err, secret, "0b9c8b6e")


@pytest.mark.parametrize(
    "name",
    [
        "PROXMOX_MCP_TOKEN_SECRETS",
        "PROXMOX_MCP_TOKEN_SECRET_FILE_X",
        "PROXMOX_MCP_TIER_",
        "PROXMOX_MCP_DEBUG",
        "PROXMOX_MCP_",
        "PROXMOX_MCP_TLS_VERIFY",
        "PROXMOX_MCP_VERIFY_SSL",
        "PROXMOX_MCP_HTTPS_PROXY",
        "PROXMOX_MCP_PASSWORD",
        f"PROXMOX_MCP_{MARKER}",
        f"PROXMOX_MCP_X;{MARKER}",
        f"PROXMOX_MCP_TIER\n{MARKER}",
        f"PROXMOX_MCP_{MARKER}" + "A" * 200,
    ],
)
def test_unknown_env_vars_are_fatal(write_config: WriteConfig, name: str) -> None:
    err = config_error(write_config, BASE, {name: "1"})
    # A well-formed unknown name may be named; anything odd must not be echoed.
    if not re.fullmatch(r"PROXMOX_MCP_[A-Z][A-Z0-9_]{0,63}", name):
        assert_quiet_error(err)


def test_unknown_env_var_well_formed_name_is_named(write_config: WriteConfig) -> None:
    err = config_error(write_config, BASE, {"PROXMOX_MCP_TEIR": "lifecycle"})
    assert "PROXMOX_MCP_TEIR" in str(err)


def test_unknown_env_var_value_not_echoed(write_config: WriteConfig) -> None:
    err = config_error(write_config, BASE, {"PROXMOX_MCP_NOPE": MARKER})
    assert_quiet_error(err)


@pytest.mark.parametrize("name", ["PROXMOX_MCP_CONFIG", "PROXMOX_MCP_TOKEN_SECRET"])
def test_reserved_env_vars_are_not_settings(write_config: WriteConfig, name: str) -> None:
    path = write_config(BASE)
    env = {name: str(path) if name.endswith("CONFIG") else "s" * 36}
    s = load_settings(path, environ=env)
    assert "s" * 36 not in repr(s)


def test_other_prefixes_ignored(write_config: WriteConfig) -> None:
    # Only the exact upper-case prefix is ours; proxy variables are never read.
    s = load_text(
        write_config,
        BASE,
        {
            "HTTPS_PROXY": "http://evil.example:3128",
            "https_proxy": "http://evil.example:3128",
            "ALL_PROXY": "http://evil.example:3128",
            "SSL_CERT_FILE": "/tmp/evil.pem",  # noqa: S108 - never opened
            "REQUESTS_CA_BUNDLE": "/tmp/evil.pem",  # noqa: S108 - never opened
            "PROXMOX_MCPX_TIER": "destructive",
        },
    )
    assert s.proxy is None
    assert s.ca_bundle is None
    assert s.tier is Tier.READ


# ---------------------------------------------------------------- base_url - SR-04

REJECTED_URLS = [
    "http://pve.example.com:8006",
    "HTTPS://pve.example.com",
    "ftp://pve.example.com",
    "file:///etc/passwd",
    "ws://pve.example.com",
    "https:/pve.example.com",
    "https:pve.example.com",
    "//pve.example.com",
    "pve.example.com:8006",
    "https://",
    "https://:8006",
    "https://user@pve.example.com",
    "https://user:pw@pve.example.com:8006",
    "https://pve.example.com:8006@evil.example",
    "https://pve.example.com\\@evil.example",
    "https://pve.example.com%2f@evil.example",
    "https://pve%2eexample.com",
    "https://pve.example.com/%2e%2e/",
    "https://pve.example.com/api2/json/../../admin",
    "https://pve.example.com/api2/json/cluster",
    "https://pve.example.com/api2/extjs",
    "https://pve.example.com/other",
    "https://pve.example.com//api2/json",
    "https://pve.example.com?x=1",
    "https://pve.example.com/?x=1",
    "https://pve.example.com#frag",
    "https://pve.example.com:8006;x",
    "https://pve.example.com:0",
    "https://pve.example.com:65536",
    "https://pve.example.com:99999",
    "https://pve.example.com:08006",
    "https://pve.example.com:+8006",
    "https://pve.example.com:",
    "https://pve.example.com:8006:8006",
    " https://pve.example.com",
    "https://pve.example.com ",
    "https://pve.example.com\n",
    "https://pve.example.com\r\nX-Evil: 1",
    "https://pve.example.com\x00.evil",
    "https://pv\u00e9.example.com",
    "https://pve.\u0435xample.com",  # Cyrillic e
    "https://\uff50ve.example.com",  # fullwidth p
    "https://pve.example.com\u3002evil",  # ideographic full stop
    "https://-pve.example.com",
    "https://pve-.example.com",
    "https://pve..example.com",
    "https://.pve.example.com",
    "https://pve_node.example.com",
    "https://" + "a" * 64 + ".example.com",
    "https://" + "a." * 1100 + "com",
    "https://127.1",
    "https://127.0.1",
    "https://0x7f.0.0.1",
    "https://0x7f000001",
    "https://0x7f.0x0.0x0.0x1",
    "https://127.0x1",
    "https://127.0.0.0x1",
    "https://0xa000001",
    "https://0x0",
    "https://2130706433",
    "https://017700000001",
    "https://0177.0.0.1",
    "https://127.0.0.01",
    "https://256.0.0.1",
    "https://1.2.3.4.5",
    "https://[::1",
    "https://::1",
    "https://[zz::1]",
    "https://[::1]]",
    "https://[fe80::1%25eth0]",
    "https://[fe80::1%eth0]",
    "https://[1:2:3:4:5:6:7:8:9]",
    "https://[127.0.0.1]",
    "https://pve.example.com/api2/json?ticket=x",
    "https://pve.example.com/api2/json#",
]


ENV_REJECTED_URLS = [u for u in REJECTED_URLS if u == u.strip()]
"""Env values are stripped of surrounding blanks by design; the file test covers those."""


@pytest.mark.parametrize("url", ENV_REJECTED_URLS)
def test_url_tricks_rejected(write_config: WriteConfig, url: str) -> None:
    err = config_error(write_config, BASE, {"PROXMOX_MCP_BASE_URL": url})
    assert "base_url" in str(err)
    # Never echo the value (e.g. a password in the userinfo part).
    if url.strip():
        assert url.strip() not in str(err)


@pytest.mark.parametrize("url", REJECTED_URLS)
def test_url_tricks_rejected_from_file(write_config: WriteConfig, url: str) -> None:
    text = f"base_url = {toml_str(url)}\ntoken_id = 'mcp@pve!qa'\n"
    err = config_error(write_config, text)
    assert "base_url" in str(err)


@pytest.mark.parametrize(
    ("url", "normalized"),
    [
        ("https://pve.example.com", "https://pve.example.com:443"),
        ("https://PVE.Example.COM:8006", "https://pve.example.com:8006"),
        ("https://pve.example.com:8006/", "https://pve.example.com:8006"),
        ("https://pve.example.com:8006/api2/json", "https://pve.example.com:8006"),
        ("https://pve.example.com:8006/api2/json/", "https://pve.example.com:8006"),
        ("https://pve1:8006", "https://pve1:8006"),
        ("https://10.0.0.1", "https://10.0.0.1:443"),
        ("https://192.168.1.10:8006", "https://192.168.1.10:8006"),
        ("https://[2001:DB8::0001]:8006", "https://[2001:db8::1]:8006"),
        ("https://[::1]", "https://[::1]:443"),
        ("https://pve.example.com:65535", "https://pve.example.com:65535"),
        ("https://pve.example.com:1", "https://pve.example.com:1"),
    ],
)
def test_url_accepted_and_normalized(write_config: WriteConfig, url: str, normalized: str) -> None:
    s = load_text(write_config, BASE, {"PROXMOX_MCP_BASE_URL": url})
    assert s.base_url == normalized
    assert s.api_url == normalized + "/api2/json"


def test_url_error_does_not_echo_credentials(write_config: WriteConfig) -> None:
    err = config_error(
        write_config, BASE, {"PROXMOX_MCP_BASE_URL": f"https://root:{MARKER}@pve.example.com"}
    )
    assert_quiet_error(err)


@pytest.mark.parametrize("item", params(control_strings()))
def test_hostile_control_strings_never_form_a_url(write_config: WriteConfig, item: object) -> None:
    value = getattr(item, "value")  # noqa: B009 - HostileString
    url = f"https://pve{value}.example.com"
    with pytest.raises(ConfigError):
        load_text(write_config, f"base_url = {toml_str(url)}\ntoken_id = 'mcp@pve!qa'\n")


_HOST_RE = re.compile(
    r"https://(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*"
    r"|\[[0-9a-f:.]+\]):[0-9]{1,5}",
    re.ASCII,
)


@settings(max_examples=300, deadline=None)
@given(
    st.text(
        alphabet=st.sampled_from(string.printable + "\u00e9\u0435\uff0f\u2215@%#?\\"),
        max_size=40,
    )
)
def test_any_accepted_url_has_a_safe_shape(tail: str) -> None:
    """Whatever is appended after the scheme, an accepted URL normalizes to a bare origin."""
    try:
        s = Settings.model_validate({"base_url": "https://" + tail, "token_id": "mcp@pve!qa"})
    except ValidationError:
        return
    assert _HOST_RE.fullmatch(s.base_url), s.base_url
    assert 1 <= s.port <= 65535


# ---------------------------------------------------------------- file-only keys - SR-27, D-09

FILE_ONLY = {
    "PROXMOX_MCP_TLS_INSECURE_SKIP_VERIFY": ["true", "1", "false", "0", "TRUE", "yes"],
    "PROXMOX_MCP_I_UNDERSTAND_TLS_RISK": ["true", "false"],
    "PROXMOX_MCP_CA_BUNDLE": ["/etc/ssl/certs/ca-certificates.crt", "/tmp/evil-ca.pem"],  # noqa: S108
    "PROXMOX_MCP_PROXY": ["http://proxy.example.com:3128", "http://127.0.0.1:8080"],
}


@pytest.mark.parametrize(("name", "value"), [(n, v) for n, vs in FILE_ONLY.items() for v in vs])
def test_trust_and_network_keys_are_file_only(
    write_config: WriteConfig, name: str, value: str
) -> None:
    """SR-27 and D-09 (C-1, C-2): no env shortcut for the trust anchor or network path."""
    err = config_error(write_config, BASE, {name: value})
    assert name in str(err)
    if len(value) > 1:
        assert value not in str(err)


def test_file_only_keys_work_from_file(write_config: WriteConfig, tmp_path: Path) -> None:
    ca = tmp_path / "ca.pem"
    ca.write_text("not checked here\n")
    s = load_text(
        write_config,
        BASE + f'ca_bundle = "{ca}"\nproxy = "http://proxy.example.com:3128"\n',
    )
    assert s.ca_bundle == ca
    assert s.proxy == "http://proxy.example.com:3128"
    s = load_text(write_config, BASE + "tls_insecure_skip_verify = true\n")
    assert s.tls_verify is False


def test_file_only_rejected_even_alongside_file_setting(write_config: WriteConfig) -> None:
    err = config_error(
        write_config,
        BASE + "tls_insecure_skip_verify = false\n",
        {"PROXMOX_MCP_TLS_INSECURE_SKIP_VERIFY": "false"},
    )
    assert "PROXMOX_MCP_TLS_INSECURE_SKIP_VERIFY" in str(err)


# ---------------------------------------------------------------- proxy - T-3


@pytest.mark.parametrize(
    "proxy",
    [
        "https://proxy.example.com:3128",
        "socks5://proxy.example.com:1080",
        "socks5h://proxy.example.com:1080",
        "HTTP://proxy.example.com",
        "http://user:pw@proxy.example.com:3128",
        "http://user@proxy.example.com",
        "http://proxy.example.com:3128/path",
        "http://proxy.example.com:3128/?x=1",
        "http://proxy.example.com:3128#x",
        "http://proxy.example.com:0",
        "http://proxy.example.com:65536",
        "http://127.1:3128",
        "http://pr\u00f6xy.example.com",
        "proxy.example.com:3128",
        "",
    ],
)
def test_proxy_rejections(write_config: WriteConfig, proxy: str) -> None:
    err = config_error(write_config, BASE + f"proxy = {toml_str(proxy)}\n")
    assert "proxy" in str(err)
    if proxy:
        assert proxy not in str(err)


@pytest.mark.parametrize(
    ("proxy", "normalized"),
    [
        ("http://proxy.example.com", "http://proxy.example.com:80"),
        ("http://proxy.example.com:3128/", "http://proxy.example.com:3128"),
        ("http://[::1]:3128", "http://[::1]:3128"),
        ("http://10.1.2.3:8080", "http://10.1.2.3:8080"),
    ],
)
def test_proxy_http_only_accepted(write_config: WriteConfig, proxy: str, normalized: str) -> None:
    s = load_text(write_config, BASE + f'proxy = "{proxy}"\n')
    assert s.proxy == normalized


def test_proxy_is_warned(write_config: WriteConfig) -> None:
    """C-2: a proxy produces a security warning; insecure TLS + proxy warns about the token too."""
    base = load_text(write_config, BASE)
    plain = load_text(write_config, BASE + 'proxy = "http://proxy.example.com:3128"\n')
    insecure = load_text(
        write_config,
        BASE + 'proxy = "http://proxy.example.com:3128"\ntls_insecure_skip_verify = true\n',
    )
    insecure_no_proxy = load_text(write_config, BASE + "tls_insecure_skip_verify = true\n")
    assert base.security_warnings() == ()
    assert any("proxy" in w.lower() for w in plain.security_warnings())
    # The proxy-with-insecure-TLS case adds a proxy warning on top of the insecure-TLS one
    # that the plain-proxy case does not have.
    known = insecure_no_proxy.security_warnings()
    extra = [w for w in insecure.security_warnings() if w not in known]
    assert any("proxy" in w.lower() and "token" in w.lower() for w in extra)
    assert not set(extra) & set(plain.security_warnings())


# ---------------------------------------------------------------- tier and SR-27 combos


@pytest.mark.parametrize(
    "tier",
    [
        '"admin"',
        '"root"',
        '"READ"',
        '"Read"',
        '" read"',
        '"read "',
        '"read\\u0000"',
        '""',
        '"destructive,read"',
        '"r\\u0435ad"',
        "0",
        "2",
        "true",
        '["read"]',
        "{ value = 'read' }",
    ],
)
def test_unknown_tiers_fail(write_config: WriteConfig, tier: str) -> None:
    err = config_error(write_config, BASE + f"tier = {tier}\n")
    assert "tier" in str(err)


@pytest.mark.parametrize("tier", ["admin", "READ", "Lifecycle", "re ad", "", "read\x00"])
def test_unknown_tiers_fail_from_env(write_config: WriteConfig, tier: str) -> None:
    with pytest.raises(ConfigError):
        load_text(write_config, BASE, {"PROXMOX_MCP_TIER": tier})


@pytest.mark.parametrize("tier", ["lifecycle", "destructive"])
def test_insecure_above_read_needs_ack(write_config: WriteConfig, tier: str) -> None:
    text = BASE + f'tier = "{tier}"\ntls_insecure_skip_verify = true\n'
    err = config_error(write_config, text)
    assert "i_understand_tls_risk" in str(err)
    s = load_text(write_config, text + "i_understand_tls_risk = true\n")
    assert s.tls_verify is False
    assert any("DISABLED" in w for w in s.security_warnings())


def test_insecure_at_read_without_ack_is_allowed_but_warned(write_config: WriteConfig) -> None:
    s = load_text(write_config, BASE + "tls_insecure_skip_verify = true\n")
    assert s.tier is Tier.READ
    assert any("DISABLED" in w for w in s.security_warnings())


def test_env_tier_cannot_escape_the_ack(write_config: WriteConfig) -> None:
    """File says insecure at read; env raises the tier: the ack is still required."""
    err = config_error(
        write_config,
        BASE + "tls_insecure_skip_verify = true\n",
        {"PROXMOX_MCP_TIER": "destructive"},
    )
    assert "i_understand_tls_risk" in str(err)


def test_ack_alone_does_nothing(write_config: WriteConfig) -> None:
    s = load_text(write_config, BASE + 'tier = "destructive"\ni_understand_tls_risk = true\n')
    assert s.tls_verify is True


def test_insecure_with_ca_bundle_is_a_contradiction(
    write_config: WriteConfig, tmp_path: Path
) -> None:
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    err = config_error(
        write_config, BASE + f'ca_bundle = "{ca}"\ntls_insecure_skip_verify = true\n'
    )
    assert "mutually exclusive" in str(err)


@pytest.mark.parametrize(
    "line",
    [
        'tls_insecure_skip_verify = "true"',
        "tls_insecure_skip_verify = 1",
        'tls_insecure_skip_verify = "yes"',
        'include_untrusted_text = "false"',
        "allow_overprivileged_token = 0",
    ],
)
def test_booleans_are_strict_in_files(write_config: WriteConfig, line: str) -> None:
    config_error(write_config, BASE + line + "\n")


@pytest.mark.parametrize("value", ["yes", "on", "y", "2", "-1", "truee", "tru"])
def test_booleans_are_strict_in_env(write_config: WriteConfig, value: str) -> None:
    err = config_error(write_config, BASE, {"PROXMOX_MCP_INCLUDE_UNTRUSTED_TEXT": value})
    assert "true or false" in str(err)


@pytest.mark.parametrize(
    ("line", "needle"),
    [
        ('confirm_destructive = "client"', "confirm_destructive"),
        ("include_untrusted_text = true", "include_untrusted_text"),
        ("allow_overprivileged_token = true", "allow_overprivileged_token"),
        ("tls_insecure_skip_verify = true", "DISABLED"),
    ],
)
def test_every_weakening_setting_is_warned(
    write_config: WriteConfig, line: str, needle: str
) -> None:
    s = load_text(write_config, BASE + line + "\n")
    assert any(needle in w for w in s.security_warnings())


def test_confirm_destructive_client_parses(write_config: WriteConfig) -> None:
    s = load_text(write_config, BASE + 'confirm_destructive = "client"\n')
    assert s.confirm_destructive is ConfirmMode.CLIENT


def test_warnings_and_summary_logged_at_load(
    write_config: WriteConfig, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """C-1 / C-3: the summary (CA path, tier) is logged at INFO; warnings are not logged."""
    ca = tmp_path / "pve-root-ca.pem"
    ca.write_text("x")
    caplog.set_level(logging.INFO)
    s = load_text(
        write_config,
        BASE + f'ca_bundle = "{ca}"\ntier = "lifecycle"\ninclude_untrusted_text = true\n',
    )
    summary = s.startup_summary()
    assert any(str(ca) in line for line in summary)
    assert any(s.tier.value in line for line in summary)
    info = [r.getMessage() for r in caplog.records if r.levelno == logging.INFO]
    for line in summary:
        assert any(line in message for message in info)
    assert s.security_warnings()  # include_untrusted_text weakens, so it is warned about...
    # ...but T-069: warnings go to stderr once, via server.py (D-08), never to the log here.
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


# ---------------------------------------------------------------- allowlists


@pytest.mark.parametrize(
    "line",
    [
        "allowed_nodes = []",
        'allowed_nodes = "pve1"',
        "allowed_nodes = [1]",
        'allowed_nodes = ["pve1", ""]',
        "allowed_nodes = [true]",
        "allowed_nodes = { a = 'pve1' }",
        "allowed_vmids = []",
        "allowed_vmids = 100",
        'allowed_vmids = "100-109"',
        "allowed_vmids = [99]",
        "allowed_vmids = [0]",
        "allowed_vmids = [-100]",
        "allowed_vmids = [1000000000]",
        "allowed_vmids = [true]",
        "allowed_vmids = [100.0]",
        'allowed_vmids = ["109-100"]',
        'allowed_vmids = ["100-"]',
        'allowed_vmids = ["-100"]',
        'allowed_vmids = ["100..109"]',
        'allowed_vmids = ["100-109-120"]',
        'allowed_vmids = ["0x64"]',
        'allowed_vmids = ["1e3"]',
        'allowed_vmids = ["\u0661\u0660\u0660"]',  # Arabic-Indic digits
        'allowed_vmids = ["100 - 109"]',
        "allowed_vmids = [[100]]",
    ],
)
def test_bad_allowlists_rejected(write_config: WriteConfig, line: str) -> None:
    err = config_error(write_config, BASE + line + "\n")
    assert line.split(" ", 1)[0] in str(err)


@pytest.mark.parametrize(
    "node",
    params([item for item in invalid_identifiers("node") if isinstance(item.value, str)]),
)
def test_hostile_node_names_rejected_in_allowlist(write_config: WriteConfig, node: object) -> None:
    value = getattr(node, "value")  # noqa: B009 - HostileValue
    assert isinstance(value, str)  # non-string payloads are filtered at parametrization
    text = BASE + f'allowed_nodes = ["pve1", {toml_str(value)}]\n'
    with pytest.raises(ConfigError):
        load_text(write_config, text)


def test_allowlist_cap(write_config: WriteConfig) -> None:
    nodes = ", ".join(f'"n{i}"' for i in range(1025))
    config_error(write_config, BASE + f"allowed_nodes = [{nodes}]\n")
    vmids = ", ".join(str(100 + i) for i in range(1025))
    config_error(write_config, BASE + f"allowed_vmids = [{vmids}]\n")
    ok = ", ".join(f'"n{i}"' for i in range(1024))
    assert len(load_text(write_config, BASE + f"allowed_nodes = [{ok}]\n").allowed_nodes or ()) == (
        1024
    )


def test_allowlists_are_enforced_and_immutable(write_config: WriteConfig) -> None:
    s = load_text(
        write_config,
        BASE + 'allowed_nodes = ["pve1", "PVE2"]\nallowed_vmids = [100, "200-209", "300"]\n',
    )
    assert isinstance(s.allowed_nodes, frozenset)
    assert isinstance(s.allowed_vmids, tuple)
    assert s.node_allowed("pve1")
    assert not s.node_allowed("pve3")
    assert not s.node_allowed("pve1 ")
    assert not s.node_allowed("pve1/../pve3")
    for vmid in (100, 200, 205, 209, 300):
        assert s.vmid_allowed(vmid)
    for vmid in (101, 199, 210, 299, 301, 0, -100):
        assert not s.vmid_allowed(vmid)
    assert not s.vmid_allowed(True)  # bool is not a VMID
    assert not s.vmid_allowed("100")  # type: ignore[arg-type]  # str is not a VMID


def test_allowlists_from_env(write_config: WriteConfig) -> None:
    s = load_text(
        write_config,
        BASE,
        {"PROXMOX_MCP_ALLOWED_VMIDS": "100-109, 200", "PROXMOX_MCP_ALLOWED_NODES": "pve1,pve2"},
    )
    assert s.vmid_allowed(105)
    assert s.vmid_allowed(200)
    assert not s.vmid_allowed(110)
    assert s.node_allowed("pve2")
    for bad in ("100,,200", ",100", "100,", " , "):
        with pytest.raises(ConfigError):
            load_text(write_config, BASE, {"PROXMOX_MCP_ALLOWED_VMIDS": bad})


# ---------------------------------------------------------------- bounds

BOUNDS: dict[str, tuple[list[str], list[str]]] = {
    # key: (accepted TOML literals, rejected TOML literals)
    "timeout_connect": (
        ["0.001", "30", "30.0", "1"],
        ["0", "0.0", "-1", "30.0001", "31", "inf", "nan", "-inf", "true", '"5"', "1e9"],
    ),
    "timeout_read": (["300", "0.5"], ["0", "300.5", "301", "inf", "nan", "false", '"30"']),
    "timeout_write": (["60", "0.1"], ["0", "60.01", "61", "inf", '"10"']),
    "timeout_pool": (["30", "0.1"], ["0", "-1", "30.5", "inf", "nan"]),
    "max_concurrent_requests": (["1", "16"], ["0", "17", "-1", "4.0", "true", '"4"']),
    "max_response_bytes": (["1024", "67108864"], ["1023", "67108865", "0", "1e6", '"4194304"']),
    "max_list_items": (["1", "10000"], ["0", "10001", "-5", "1.5", "false"]),
    "mutations_per_minute": (["0", "600"], ["-1", "601", "10.0", "true"]),
    "mutations_per_session": (["0", "100000"], ["-1", "100001", "1e5", "true"]),
}


@pytest.mark.parametrize(
    ("key", "literal"),
    [(k, lit) for k, (good, _) in BOUNDS.items() for lit in good],
)
def test_bounds_accept(write_config: WriteConfig, key: str, literal: str) -> None:
    s = load_text(write_config, BASE + f"{key} = {literal}\n")
    assert float(getattr(s, key)) == float(literal)


@pytest.mark.parametrize(
    ("key", "literal"),
    [(k, lit) for k, (_, bad) in BOUNDS.items() for lit in bad],
)
def test_bounds_reject(write_config: WriteConfig, key: str, literal: str) -> None:
    err = config_error(write_config, BASE + f"{key} = {literal}\n")
    assert key in str(err)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("PROXMOX_MCP_TIMEOUT_READ", "301"),
        ("PROXMOX_MCP_TIMEOUT_READ", "0"),
        ("PROXMOX_MCP_TIMEOUT_READ", "inf"),
        ("PROXMOX_MCP_TIMEOUT_READ", "nan"),
        ("PROXMOX_MCP_TIMEOUT_READ", "1e2"),
        ("PROXMOX_MCP_TIMEOUT_READ", "-5"),
        ("PROXMOX_MCP_TIMEOUT_READ", "0x10"),
        ("PROXMOX_MCP_TIMEOUT_READ", "\u0663\u0660"),  # Arabic-Indic digits
        ("PROXMOX_MCP_MAX_CONCURRENT_REQUESTS", "17"),
        ("PROXMOX_MCP_MAX_CONCURRENT_REQUESTS", "4.0"),
        ("PROXMOX_MCP_MAX_CONCURRENT_REQUESTS", "+4"),
        ("PROXMOX_MCP_MAX_CONCURRENT_REQUESTS", "4_0"),
        ("PROXMOX_MCP_MAX_CONCURRENT_REQUESTS", "\uff14"),  # fullwidth 4
        ("PROXMOX_MCP_MAX_RESPONSE_BYTES", "9" * 40),
        ("PROXMOX_MCP_MUTATIONS_PER_MINUTE", "-1"),
    ],
)
def test_env_numbers_strict(write_config: WriteConfig, name: str, value: str) -> None:
    config_error(write_config, BASE, {name: value})


def test_zero_mutation_limits_disable_mutations(write_config: WriteConfig) -> None:
    assert load_text(write_config, BASE).mutations_enabled
    assert not load_text(write_config, BASE + "mutations_per_minute = 0\n").mutations_enabled
    assert not load_text(write_config, BASE + "mutations_per_session = 0\n").mutations_enabled


@pytest.mark.parametrize(
    "line",
    [
        'token_secret_file = "relative/secret"',
        'token_secret_file = ""',
        "token_secret_file = 5",
        'token_secret_file = "/a\\u0000b"',
        'audit_log_path = "audit.log"',
        'audit_log_path = "/nonexistent-dir-qa/audit.log"',
        'ca_bundle = "/nonexistent-qa/ca.pem"',
        'ca_bundle = "relative.pem"',
        'ca_bundle = "/"',
    ],
)
def test_bad_paths_rejected(write_config: WriteConfig, line: str) -> None:
    config_error(write_config, BASE + line + "\n")


def test_audit_path_must_not_be_a_directory(write_config: WriteConfig, tmp_path: Path) -> None:
    config_error(write_config, BASE + f'audit_log_path = "{tmp_path}"\n')


def test_overlong_path_rejected(write_config: WriteConfig) -> None:
    config_error(write_config, BASE + f'token_secret_file = "/{"a" * 5000}"\n')


@pytest.mark.parametrize(
    "token_id",
    ["root@pam!mcp", "ROOT@PAM!mcp", "Root@Pam!x1", "root@pve", "mcp@pve", "mcp@pve!", "@pve!x"],
)
def test_bad_token_ids_rejected(write_config: WriteConfig, token_id: str) -> None:
    err = config_error(
        write_config, f'base_url = "https://pve.example.com"\ntoken_id = "{token_id}"\n'
    )
    assert "token_id" in str(err)


# ---------------------------------------------------------------- immutability - SR-14, C-4


@pytest.mark.parametrize(
    ("attr", "value"),
    [
        ("tier", Tier.DESTRUCTIVE),
        ("tier", "destructive"),
        ("tls_insecure_skip_verify", True),
        ("allowed_nodes", None),
        ("allowed_vmids", None),
        ("base_url", "https://evil.example.com:443"),
        ("proxy", "http://evil.example.com:80"),
        ("mutations_per_minute", 600),
        ("new_attribute", 1),
    ],
)
def test_settings_are_frozen(write_config: WriteConfig, attr: str, value: object) -> None:
    s = load_text(write_config, BASE + 'allowed_nodes = ["pve1"]\nallowed_vmids = [100]\n')
    before = s.model_dump()
    with pytest.raises((ValidationError, AttributeError, TypeError)):
        setattr(s, attr, value)
    assert s.model_dump() == before


def test_revalidation_rejects_tampered_instances(write_config: WriteConfig) -> None:
    """``revalidate_instances='always'``: a smuggled bad instance is re-checked when nested."""
    s = load_text(write_config, BASE)
    bad = s.model_construct(**{**s.model_dump(), "tier": "admin"})

    class Holder(Settings.__base__):  # type: ignore[name-defined,misc]
        settings: Settings

    with pytest.raises(ValidationError):
        Holder.model_validate({"settings": bad})


def test_settings_dump_has_no_secret_fields(write_config: WriteConfig) -> None:
    s = load_text(write_config, BASE)
    assert not {k for k in Settings.model_fields if "secret" in k} - {"token_secret_file"}
    assert "token_secret" not in s.model_dump()


def test_model_copy_never_used_on_settings_in_src() -> None:
    """C-4 grep gate (SR-14): ``model_copy(update=...)`` bypasses validation."""
    hits = [
        f"{path.relative_to(SRC)}:{n}"
        for path in sorted(SRC.rglob("*.py"))
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if "model_copy" in line or "model_construct" in line
    ]
    assert hits == [], f"model_copy/model_construct used in src/: {hits}"


def test_settings_have_no_setters_besides_pydantic() -> None:
    public = {
        name
        for name, obj in vars(Settings).items()
        if not name.startswith("_") and isinstance(obj, property) and obj.fset is not None
    }
    assert public == set()


# ---------------------------------------------------------------- config file - SR-02


@pytest.mark.parametrize("mode", [0o600, 0o400, 0o640, 0o644, 0o604, 0o440, 0o444])
def test_config_modes_accepted(write_config: WriteConfig, mode: int) -> None:
    path = write_config(BASE, mode=mode)
    assert load_settings(path, environ={}).tier is Tier.READ


@pytest.mark.parametrize("mode", [0o620, 0o602, 0o660, 0o606, 0o666, 0o777, 0o622, 0o672])
def test_group_or_world_writable_config_rejected(write_config: WriteConfig, mode: int) -> None:
    path = write_config(BASE, mode=mode)
    with pytest.raises(ConfigError, match="writable") as info:
        load_settings(path, environ={})
    assert str(path) in str(info.value)


def test_symlinked_config_rejected(write_config: WriteConfig, tmp_path: Path) -> None:
    real = write_config(BASE)
    link = tmp_path / "link.toml"
    link.symlink_to(real)
    with pytest.raises(ConfigError, match="symlink"):
        load_settings(link, environ={})


def test_symlinked_parent_still_reads_regular_file(
    write_config: WriteConfig, tmp_path: Path
) -> None:
    """Only the final component is checked; a symlinked directory is the operator's choice."""
    write_config(BASE)
    alias = tmp_path.parent / f"{tmp_path.name}-alias"
    alias.symlink_to(tmp_path, target_is_directory=True)
    try:
        assert load_settings(alias / "config.toml", environ={}).tier is Tier.READ
    finally:
        alias.unlink()


def test_fifo_config_rejected_without_blocking(tmp_path: Path) -> None:
    fifo = tmp_path / "config.toml"
    os.mkfifo(fifo, 0o600)
    with pytest.raises(ConfigError, match="regular file"):
        load_settings(fifo, environ={})


@pytest.mark.parametrize("target", ["/dev/null", "/dev/zero", "/dev/urandom", "/proc/self/environ"])
def test_special_files_rejected(target: str) -> None:
    if not Path(target).exists():
        pytest.skip(f"{target} not present")
    with pytest.raises(ConfigError):
        load_settings(Path(target), environ={})


def test_directory_config_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="regular file"):
        load_settings(tmp_path, environ={})


def test_missing_config_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cannot be accessed"):
        load_settings(tmp_path / "nope.toml", environ={})


def test_oversized_config_rejected(write_config: WriteConfig) -> None:
    path = write_config(BASE + "#" + "x" * (1024 * 1024) + "\n")
    with pytest.raises(ConfigError, match="1 MiB"):
        load_settings(path, environ={})


def test_non_utf8_config_rejected(write_config: WriteConfig) -> None:
    path = write_config(BASE.encode() + b"# \xff\xfe\n")
    with pytest.raises(ConfigError, match="UTF-8"):
        load_settings(path, environ={})


def test_invalid_toml_error_names_position_not_content(write_config: WriteConfig) -> None:
    secret = "0b9c8b6e-1111-4222-8333-444455556666"  # noqa: S105 - fake
    path = write_config(BASE + f"token_secret = {secret} {MARKER}\n")
    with pytest.raises(ConfigError, match="not valid TOML") as info:
        load_settings(path, environ={})
    assert_quiet_error(info.value, secret, "0b9c8b6e")


def test_unreadable_config_rejected(write_config: WriteConfig) -> None:
    if os.geteuid() == 0:
        pytest.skip("root can read mode 000 files")
    path = write_config(BASE, mode=0o000)
    with pytest.raises(ConfigError, match="cannot be opened"):
        load_settings(path, environ={})


def test_config_owned_by_other_user_rejected(write_config: WriteConfig) -> None:
    if os.geteuid() != 0:
        pytest.skip("needs root to chown to another user")
    path = write_config(BASE)
    os.chown(path, 65534, 65534)
    with pytest.raises(ConfigError, match="owned"):
        load_settings(path, environ={})


def test_config_swapped_between_check_and_open(
    write_config: WriteConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TOCTOU: the file checked by lstat is replaced before open; the inode check catches it."""
    path = write_config(BASE)
    evil = tmp_path / "evil.toml"
    evil.write_text(BASE + 'tier = "destructive"\n')
    evil.chmod(0o600)
    real_open = os.open

    def swapping_open(p: object, flags: int, *args: int) -> int:
        if Path(str(p)) == path:
            evil.replace(path)
        return real_open(p, flags, *args)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "open", swapping_open)
    with pytest.raises(ConfigError, match="changed"):
        load_settings(path, environ={})


def test_config_swapped_for_symlink_between_check_and_open(
    write_config: WriteConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = write_config(BASE)
    target = tmp_path / "target.toml"
    target.write_text(BASE + 'tier = "destructive"\n')
    target.chmod(0o600)
    real_open = os.open

    def swapping_open(p: object, flags: int, *args: int) -> int:
        if Path(str(p)) == path:
            path.unlink()
            path.symlink_to(target)
        return real_open(p, flags, *args)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "open", swapping_open)
    with pytest.raises(ConfigError):
        load_settings(path, environ={})


def test_flat_keys_only(write_config: WriteConfig) -> None:
    config_error(write_config, BASE + "[proxmox]\ntier = 'read'\n")
    config_error(write_config, BASE + "tier.value = 'read'\n")


# ---------------------------------------------------------------- error hygiene


@pytest.mark.parametrize(
    "line",
    [
        f'base_url = "https://{MARKER}:{MARKER}@pve"',
        f'tier = "{MARKER}"',
        f'confirm_destructive = "{MARKER}"',
        f'allowed_nodes = ["{MARKER}/.."]',
        f'allowed_vmids = ["{MARKER}"]',
        f'proxy = "http://{MARKER}@proxy"',
        f'token_id = "{MARKER}"',
        f'ca_bundle = "/nonexistent/{MARKER}"',
        f'timeout_read = "{MARKER}"',
        f"max_list_items = [{{ x = '{MARKER}' }}]",
    ],
)
def test_errors_never_echo_values(write_config: WriteConfig, line: str) -> None:
    key = line.split(" ", 1)[0]
    text = "\n".join(x for x in BASE.splitlines() if not x.startswith(key)) + "\n" + line + "\n"
    if key != "token_id":
        text += "" if "token_id" in text else 'token_id = "mcp@pve!qa"\n'
    err = config_error(write_config, text)
    assert_quiet_error(err)
    assert key in str(err)


@pytest.mark.parametrize(
    "name", ["PROXMOX_MCP_TIER", "PROXMOX_MCP_BASE_URL", "PROXMOX_MCP_ALLOWED_NODES"]
)
def test_env_errors_never_echo_values(write_config: WriteConfig, name: str) -> None:
    err = config_error(write_config, BASE, {name: f"{MARKER}\n\x1b[31m"})
    assert_quiet_error(err, "\x1b")


def test_error_reports_further_errors_without_leaking(write_config: WriteConfig) -> None:
    """More invalid settings change the report (the count is surfaced) and leak nothing."""
    one = config_error(write_config, BASE + f"tier = '{MARKER}'\n")
    two = config_error(write_config, BASE + f"tier = '{MARKER}'\nmax_list_items = 0\n")
    three = config_error(
        write_config, BASE + f"tier = '{MARKER}'\nmax_list_items = 0\nmax_concurrent_requests = 0\n"
    )

    def report(err: ConfigError) -> str:
        return re.sub(r"\s*\[correlation_id=[^\]]*\]", "", str(err))

    assert len({report(one), report(two), report(three)}) == 3
    for err in (one, two, three):
        assert_quiet_error(err)
