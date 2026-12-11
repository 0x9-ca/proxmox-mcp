"""Tests for traceability gaps T130-4, T130-5, T130-6 (T-142)."""

from __future__ import annotations

import re
import sys
import unicodedata
from pathlib import Path

import pytest

from proxmox_mcp.config import ENV_PREFIX, Settings, load_settings
from proxmox_mcp.errors import ConfigError
from proxmox_mcp.output import strip_controls

BASE_ENV = {
    ENV_PREFIX + "BASE_URL": "https://pve.example.com:8006",
    ENV_PREFIX + "TOKEN_ID": "mcp@pve!qa",
}


def _all_of(*categories: str) -> list[str]:
    return [
        chr(cp) for cp in range(sys.maxunicode + 1) if unicodedata.category(chr(cp)) in categories
    ]


# ---- T130-4, SR-23: every Cf code point, not only the tabulated ones


@pytest.mark.parametrize("category", ["Cf", "Cs", "Co", "Cn"])
def test_every_code_point_of_a_removed_category_is_stripped(category: str) -> None:
    """One call over the whole category, so a code point outside the table cannot slip through."""
    chars = _all_of(category)
    assert chars  # the category is not empty on this Python
    # One pass over the whole category (the removal is per character); a single character
    # call per code point took ten seconds for Cn alone. Surrounding "a"/"b" keep the ends
    # of the string from being a special case.
    kept = strip_controls("a" + "".join(chars) + "b", normalize=False)
    survivors = sorted({f"U+{ord(c):04X}" for c in kept if c not in "ab"})
    assert survivors == []
    assert kept == "ab"


def test_every_cc_code_point_is_stripped_or_becomes_whitespace() -> None:
    for c in _all_of("Cc"):
        if (
            c in "\x1b\x90\x98\x9b\x9d\x9e\x9f"
        ):  # ANSI introducers: see test_ansi_sequences_fully_removed
            continue
        out = strip_controls(f"a{c}b", multiline=True, normalize=False)
        assert out in {"ab", "a b", "a\nb", "a\tb"}, f"U+{ord(c):04X}"
        assert strip_controls(f"a{c}b", normalize=False) in {"ab", "a b"}, f"U+{ord(c):04X}"


# ---- T130-5, SR-28: v1 offers no certificate pin


PIN_WORDS = re.compile(r"pin|fingerprint|thumbprint", re.IGNORECASE)


def test_settings_has_no_pinning_field() -> None:
    assert [n for n in Settings.model_fields if PIN_WORDS.search(n)] == []


@pytest.mark.parametrize(
    "key", ["tls_fingerprint_sha256", "pin_sha256", "cert_thumbprint", "tls_pin"]
)
def test_a_pin_setting_is_an_unknown_key_from_file_and_env(key: str, tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text(f'{key} = "AB:CD"\n')
    path.chmod(0o600)
    with pytest.raises(ConfigError, match="unknown setting"):
        load_settings(path, environ=dict(BASE_ENV))
    with pytest.raises(ConfigError, match="Unknown setting"):
        load_settings(None, environ={**BASE_ENV, ENV_PREFIX + key.upper(): "AB:CD"})


# ---- T130-6, SR-29, SR-30: documentation check of the shipped defaults


def test_documented_defaults_for_caps_and_timeouts() -> None:
    """Documentation check: these are the numbers in docs/CONFIGURATION.md. Change both together."""
    s = load_settings(None, environ=dict(BASE_ENV))
    assert s.max_list_items == 500  # SR-29
    assert s.max_response_bytes == 4 * 1024 * 1024  # SR-29
    assert (s.timeout_connect, s.timeout_read, s.timeout_write, s.timeout_pool) == (
        5.0,
        30.0,
        10.0,
        5.0,
    )  # SR-30


def test_documented_defaults_match_the_configuration_guide() -> None:
    doc = (Path(__file__).resolve().parents[2] / "docs" / "CONFIGURATION.md").read_text()
    for row in (
        "| `timeout_connect` | seconds | 5 |",
        "| `timeout_read` | seconds | 30 |",
        "| `timeout_write` | seconds | 10 |",
        "| `timeout_pool` | seconds | 5 |",
        "| `max_response_bytes` | int | 4194304 (4 MiB) |",
        "| `max_list_items` | int | 500 |",
    ):
        assert row in doc
