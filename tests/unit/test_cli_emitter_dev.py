"""Developer tests for the TOML emitter and the intent file writer (T-196; SR-46, SR-48)."""

from __future__ import annotations

import dataclasses
import stat
import tomllib
from datetime import date, datetime
from pathlib import Path
from typing import Any

import pytest
from tests.fakes.canary import SecretCanary, assert_no_leak

from proxmox_mcp.cli import tomlemit
from proxmox_mcp.cli.files import open_secret_dir
from proxmox_mcp.cli.intent_writer import Intent, intent_file_name, render_intent, write_intent
from proxmox_mcp.cli.refusal import RefusedError
from proxmox_mcp.cli.tomlemit import CONFIG_KEYS, render_config, render_toml
from proxmox_mcp.config import Tier, load_settings
from proxmox_mcp.validation import VMID

# Strings that try to become a second key, a table or another value. All printable.
PRINTABLE = [
    'x"',
    'x", "y',
    'x" # ',
    'x" tier = "destructive',
    '"""',
    "'''",
    "\\",
    'trailing\\"',
    "\\u0041",
    "\\n",
    "[table]",
    "[[array]]",
    "a = 1",
    "#comment",
    "${HOME}",
    "{inline = true}",
    "é ü 漢",
    "",
    " spaced ",
]
# Anything that could end a line or hide text is refused outright.
CONTROLS = [
    'x"\ntier = "destructive',
    "a\nb",
    "a\rb",
    "a\r\nb",
    "a\tb",
    "a\x00b",
    "a\x1bb",
    "a\x1fb",
    "a\x7fb",
    "a\x85b",
    "a\u2028b",
    "a\u2029b",
    "a\u202eb",
    "a\u200bb",
    "a\ufeffb",
    "a\ud800b",
    "a\n[table]\nb = 1",
]


@pytest.mark.parametrize("text", PRINTABLE, ids=ascii)
def test_a_string_reads_back_as_itself_and_nothing_else(text: str) -> None:
    values: dict[str, Any] = {"first": text, "tier": "read", "many": [text, "z"]}
    assert tomllib.loads(render_toml(values)) == values


@pytest.mark.parametrize("text", CONTROLS, ids=ascii)
def test_control_characters_are_refused(text: str) -> None:
    for values in ({"base_url": text}, {"allowed_nodes": ["ok", text]}):
        with pytest.raises(RefusedError, match="non-printable"):
            render_toml(values)


@pytest.mark.parametrize("key", ["a b", "a.b", "[t]", "A", "a\n", "1a", "", 'a"', "a = 1\nb"])
def test_keys_are_plain_names(key: str) -> None:
    with pytest.raises(RefusedError, match="key"):
        render_toml({key: 1})


@pytest.mark.parametrize(
    "value",
    [None, 1.5, {"a": 1}, b"x", date(2027, 1, 1), [["nested"]], [None], {"a"}, frozenset()],
    ids=repr,
)
def test_other_types_are_refused(value: object) -> None:
    with pytest.raises(RefusedError, match="type that is not written"):
        render_toml({"key": value})


def test_exact_text() -> None:
    values = {
        "on": True,
        "off": False,
        "count": 3,
        "names": ("a", "b"),
        "none": [],
        "vmids": [VMID(100), "200-299"],
        "tier": Tier.LIFECYCLE,
    }
    assert render_toml(values) == (
        "on = true\noff = false\ncount = 3\n"
        'names = ["a", "b"]\nnone = []\n'
        'vmids = [100, "200-299"]\ntier = "lifecycle"\n'
    )


def _unescaped(text: str) -> str:
    return f'"{text}"'


@pytest.mark.parametrize(
    "text", ['x"', 'x", "y', 'x" # ', '", "injected', "trailing\\", "\\u0041", "\\n"], ids=ascii
)
def test_the_round_trip_check_stops_a_broken_escape(
    monkeypatch: pytest.MonkeyPatch, text: str
) -> None:
    """With the escaping broken, `tomllib` disagreeing is what stops the write."""
    monkeypatch.setattr(tomlemit, "_quote", _unescaped)
    for values in ({"key": text}, {"key": [text]}):
        with pytest.raises(RefusedError, match="read back"):
            render_toml(values)


@pytest.mark.parametrize(
    ("value", "item_text"),
    [(True, "1"), (1, "true"), ([1], "1, 2"), ([True], "1"), ("a", '"a"\nextra = 1')],
)
def test_the_round_trip_check_compares_types_length_and_keys(
    monkeypatch: pytest.MonkeyPatch, value: object, item_text: str
) -> None:
    monkeypatch.setattr(tomlemit, "_format", lambda _value: item_text)
    with pytest.raises(RefusedError, match="read back"):
        render_toml({"key": value})


# ---------------------------------------------------------------- server configuration


@pytest.fixture
def config(tmp_path: Path) -> dict[str, Any]:
    return {
        "base_url": "https://pve.example:8006",
        "token_id": "mcp@pve!lifecycle",
        "token_secret_file": str(tmp_path / "secrets" / "token-lab.secret"),
        "tier": "lifecycle",
        "allowed_nodes": ["pve1"],
        "allowed_vmids": [105, "9100-9199"],
        "allowed_pools": ["mcp-lab"],
    }


def test_a_written_configuration_loads_as_intended(config: dict[str, Any], tmp_path: Path) -> None:
    with open_secret_dir(tmp_path / "secrets") as directory:
        path = directory.write("lab.toml", render_config(config).encode())
    settings = load_settings(path, environ={})
    assert settings.token_id == config["token_id"]
    assert settings.tier is Tier.LIFECYCLE
    assert [str(r) for r in settings.allowed_vmids or ()] == ["105", "9100-9199"]
    assert [str(p) for p in settings.allowed_pools or ()] == ["mcp-lab"]
    assert str(settings.token_secret_file) == config["token_secret_file"]


@pytest.mark.parametrize(
    "key",
    [
        "tls_insecure_skip_verify",
        "i_understand_tls_risk",
        "allow_overprivileged_token",
        "include_untrusted_text",
        "confirm_destructive",
        "proxy",
        "token_secret",
        "audit_log_path",
    ],
)
def test_settings_a_command_never_writes(config: dict[str, Any], key: str) -> None:
    assert key not in CONFIG_KEYS
    with pytest.raises(RefusedError, match="only these settings"):
        render_config({**config, key: True})


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("base_url", "http://pve.example:8006"),
        ("base_url", "https://user:pw@pve.example"),
        ("token_id", "root@pam!x"),
        ("token_id", "not-a-token-id"),
        ("tier", "admin"),
        ("allowed_vmids", []),
        ("allowed_vmids", ["1-5"]),
        ("allowed_nodes", ["bad node"]),
        ("allowed_pools", ["a/b"]),
        ("token_secret_file", "relative.secret"),
        ("ca_bundle", "/nonexistent/ca.pem"),
    ],
    ids=str,
)
def test_what_the_server_would_refuse_is_not_rendered(
    config: dict[str, Any], key: str, value: object
) -> None:
    with pytest.raises(RefusedError, match=f"server would refuse.*{key}") as refused:
        render_config({**config, key: value})
    assert refused.value.__context__ is None


def test_a_missing_required_setting_is_named(config: dict[str, Any]) -> None:
    del config["base_url"]
    with pytest.raises(RefusedError, match="base_url"):
        render_config(config)


@pytest.mark.parametrize("key", ["base_url", "token_id", "tier", "allowed_nodes", "ca_bundle"])
def test_a_secret_pasted_into_an_answer_is_not_shown(
    config: dict[str, Any], secret_canary: SecretCanary, key: str
) -> None:
    for value in (secret_canary.secret + " ", secret_canary.secret + "\n"):
        answer: object = [value] if key == "allowed_nodes" else value
        with pytest.raises(RefusedError) as refused:
            render_config({**config, key: answer})
        assert_no_leak(secret_canary, refused.value)


# ---------------------------------------------------------------- intent file

FULL = Intent(
    token_id="mcp-lab@pve!lifecycle",  # noqa: S106 - an ID, not a secret
    tier="lifecycle",
    allowed_nodes=["pve1"],
    allowed_vmids=[105, "9100-9199"],
    allowed_pools=["mcp-lab"],
    expires=date(2027, 1, 11),
    secret_fp="0a1b2c3d",  # noqa: S106 - a fingerprint
    issued_by="token import",
)


def test_intent_holds_exactly_the_keys_of_the_design() -> None:
    assert [f.name for f in dataclasses.fields(Intent)] == [
        "token_id",
        "tier",
        "allowed_nodes",
        "allowed_vmids",
        "allowed_pools",
        "expires",
        "secret_fp",
        "issued_by",
    ]
    assert tomllib.loads(render_intent(FULL)) == {
        "token_id": "mcp-lab@pve!lifecycle",
        "tier": "lifecycle",
        "allowed_nodes": ["pve1"],
        "allowed_vmids": [105, "9100-9199"],
        "allowed_pools": ["mcp-lab"],
        "expires": "2027-01-11",  # a string
        "secret_fp": "0a1b2c3d",
        "issued_by": "token import",
    }


def test_intent_fields_are_optional() -> None:
    assert render_intent(Intent()) == ""
    assert render_intent(Intent(tier="read")) == 'tier = "read"\n'


@pytest.mark.parametrize(
    "change",
    [
        {"token_id": "root@pam!x"},
        {"token_id": "nonsense"},
        {"tier": "admin"},
        {"allowed_nodes": []},
        {"allowed_nodes": "pve1"},
        {"allowed_nodes": ["bad node"]},
        {"allowed_vmids": [99]},
        {"allowed_vmids": [True]},
        {"allowed_vmids": ["200-100"]},
        {"allowed_pools": ["a/b"]},
        {"expires": datetime(2027, 1, 11, 12)},  # the wrong type on purpose
        {"expires": "2027-01-11"},
        {"secret_fp": "0a1b2c3d4"},
        {"secret_fp": "0A1B2C3D"},
        {"secret_fp": "0a1b2c3d" * 8},
        {"issued_by": ""},
        {"issued_by": "x" * 129},
    ],
    ids=str,
)
def test_an_invalid_intent_is_refused_by_key(change: dict[str, Any]) -> None:
    (key,) = change
    with pytest.raises(RefusedError, match=f"intent file: '{key}'"):
        render_intent(dataclasses.replace(FULL, **change))


def test_intent_allowlists_are_bounded() -> None:
    assert render_intent(Intent(allowed_vmids=[100] * 1024))
    with pytest.raises(RefusedError, match="'allowed_vmids'"):
        render_intent(Intent(allowed_vmids=[100] * 1025))
    pools = ["p" * 64] * 1024  # each list is allowed, the file as a whole is not
    with pytest.raises(RefusedError, match="too long to record"):
        render_intent(Intent(allowed_pools=pools))


def test_intent_issuer_cannot_add_a_line() -> None:
    with pytest.raises(RefusedError, match="non-printable"):
        render_intent(Intent(issued_by='x"\ntier = "destructive'))


@pytest.mark.parametrize("key", ["token_id", "tier", "secret_fp", "allowed_pools"])
def test_a_secret_in_an_intent_field_is_not_shown(secret_canary: SecretCanary, key: str) -> None:
    value = secret_canary.secret + " "
    change: dict[str, Any] = {key: [value] if key == "allowed_pools" else value}
    with pytest.raises(RefusedError) as refused:
        render_intent(dataclasses.replace(FULL, **change))
    assert_no_leak(secret_canary, refused.value)


def test_write_intent(tmp_path: Path) -> None:
    assert intent_file_name("lab") == "lab.intent"
    with open_secret_dir(tmp_path / "secrets") as directory:
        path = write_intent(directory, "lab", FULL)
        with pytest.raises(RefusedError, match="--replace"):
            write_intent(directory, "lab", Intent(tier="read"))
        assert path.read_text() == render_intent(FULL)
        write_intent(directory, "lab", Intent(tier="read"), replace=True)
        with pytest.raises(RefusedError, match="a name is"):
            write_intent(directory, "../lab", FULL)
    assert path == tmp_path / "secrets" / "lab.intent"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.read_text() == 'tier = "read"\n'
