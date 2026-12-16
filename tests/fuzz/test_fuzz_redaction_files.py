"""Property tests for log redaction (SR-20, SR-21) and the TOML the CLI writes (SR-48).

Added by the v1.0.0 test audit (QS-TEST-4). `tests/fuzz/test_fuzz.py` fuzzes the validators,
the path builder, the sanitizers and the loaders; nothing fuzzed `logsetup.redact_text` or
`cli.tomlemit.render_toml`, although a missed secret or a mis-quoted value is a leak or a
silently different configuration. Same rules as there: the default profile runs about 100
examples a test in `make check`; `make fuzz` runs tens of thousands.
"""

from __future__ import annotations

import tomllib
from collections.abc import Iterator

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from proxmox_mcp import logsetup
from proxmox_mcp.cli.refusal import RefusedError
from proxmox_mcp.cli.tomlemit import render_toml

fuzz = settings(deadline=None)

# A secret as an operator might hold one: printable, at least the minimum length, with dashes.
# No star: the mask is made of stars, so the mask next to drawn context can spell a drawn secret
# by chance and the "secret not in output" search would fail with no leak (T-277 b, the T-266
# pattern). A secret with stars is covered by the fixed test below, compared whole.
SECRET_CHARS = st.characters(
    categories=["L", "N", "P", "S"], exclude_characters="\"'\\*", max_codepoint=0x2FF
)
SECRET = st.lists(st.text(SECRET_CHARS, min_size=1, max_size=24), min_size=1, max_size=4).map(
    "-".join
)
CONTEXT = st.text(max_size=40)


@pytest.fixture(autouse=True)
def _forget_secrets() -> Iterator[None]:
    yield
    logsetup._clear_registered_secrets()


@fuzz
@given(
    secret=SECRET,
    before=CONTEXT,
    after=CONTEXT,
    glue=st.sampled_from(["", " ", "=", ": ", "'"]),
)
@example(secret="abcdefgh-abcdefgh", before="abcdefgh", after="", glue="")  # noqa: S106
@example(secret="ABCDEFGH-ijklmnop", before="", after="abcdefgh", glue=" ")  # noqa: S106
def test_a_registered_secret_never_survives_redaction(
    secret: str, before: str, after: str, glue: str
) -> None:
    """The secret, its dash-less form and each long dash-separated part are gone, in any case."""
    if len(secret) < logsetup.MIN_SECRET_LEN:
        with pytest.raises(ValueError, match="too short"):
            logsetup.register_redaction_literal(secret)
        return
    logsetup.register_redaction_literal(secret)
    out = logsetup.redact_text(f"{before}{glue}{secret}{glue}{after}").lower()
    assert secret.lower() not in out
    assert secret.replace("-", "").lower() not in out
    for part in secret.split("-"):
        if len(part) >= logsetup._FRAGMENT_MIN:
            assert part.lower() not in out
    # the other casing of the same secret is caught as well
    shouted = logsetup.redact_text(f"{before}{secret.upper()}{after}").lower()
    assert secret.lower() not in shouted


def test_a_registered_secret_that_holds_stars_is_masked_and_the_text_compared_whole() -> None:
    """Fixed values only, nothing drawn and nothing searched: the output must equal the text
    written here, so a leak changes it wherever it sits and the mask cannot pass for a leak."""
    secret = "********"  # noqa: S105  (eight stars, the shape of the mask itself)
    logsetup.register_redaction_literal(secret)
    assert logsetup.redact_text(f"*****{secret}") == "*****" + logsetup.REDACTED
    assert logsetup.redact_text(f"a {secret} b") == f"a {logsetup.REDACTED} b"


@fuzz
@given(text=st.text(max_size=200))
def test_redaction_is_idempotent_and_never_raises(text: str) -> None:
    once = logsetup.redact_text(text)
    assert logsetup.redact_text(once) == once


HEADER_VALUE = st.text(
    st.characters(
        categories=["L", "N", "P", "S"], exclude_characters="\"'\r\n\\[]*", max_codepoint=0x7E
    ),
    min_size=8,
    max_size=60,
)


@fuzz
@given(
    name=st.sampled_from(
        ["Authorization", "authorization", "AUTHORIZATION", "Proxy-Authorization"]
    ),
    sep=st.sampled_from([": ", ":", "=", " = ", ", ", '": "', "':'"]),
    value=HEADER_VALUE,
)
@example(name="Authorization", sep=": ", value="Authoriz")  # a piece of the header name itself
@example(name="Authorization", sep="=", value="Auth")
@example(name="Proxy-Authorization", sep=": ", value="o")
@example(name="Authorization", sep=": ", value="Bearer abcdefgh")  # an ordinary value
def test_an_authorization_value_is_masked_without_a_registered_secret(
    name: str, sep: str, value: str
) -> None:
    out = logsetup.redact_text(f"{name}{sep}{value}")
    # Look only where the value stood: the header name and separator are legitimate text, and a
    # generated value can be a piece of them ("Authoriz"), which says nothing about masking.
    assert out.startswith(f"{name}{sep}"), out
    assert value not in out.removeprefix(f"{name}{sep}")


TOKEN_USER = st.from_regex(r"[a-z][a-z0-9]{0,8}@[a-z]{2,6}![a-z][a-z0-9]{0,8}", fullmatch=True)
TOKEN_SECRET = st.text(
    st.characters(categories=["L", "N"], max_codepoint=0x7E), min_size=8, max_size=40
)


@fuzz
@given(
    marker=st.sampled_from(["PVEAPIToken", "pveapitoken", "PVEAuthCookie"]),
    sep=st.sampled_from(["=", ": ", " = "]),
    user=TOKEN_USER,
    secret=TOKEN_SECRET,
)
@example(marker="PVEAPIToken", sep="=", user="ab@cd!tok", secret="PVEAPITo")  # noqa: S106
@example(marker="PVEAPIToken", sep="=", user="ab@cd!tok", secret="tothenod")  # noqa: S106
def test_a_pve_token_header_is_masked_without_a_registered_secret(
    marker: str, sep: str, user: str, secret: str
) -> None:
    out = logsetup.redact_text(f"sent {marker}{sep}{user}={secret} to the node")
    # Check only the masked position; "sent " and " to the node" are fixed text a value can match.
    masked = out.removeprefix("sent ").removesuffix(" to the node")
    assert secret not in masked
    assert user not in masked


# ---------------------------------------------------------------- the TOML the CLI writes

KEYS = st.from_regex(r"[a-z][a-z0-9_]{0,20}", fullmatch=True)
SCALARS = st.one_of(
    st.booleans(),
    st.integers(-(2**63), 2**63 - 1),
    st.text(max_size=60),
)
VALUES = st.one_of(SCALARS, st.lists(SCALARS, max_size=4))


@fuzz
@given(values=st.dictionaries(KEYS, VALUES, max_size=6))
@example(values={"k": 'a"b\\c'})
@example(values={"k": "a\nb"})  # a control character: refused
@example(values={"k": ["x", True, 1]})
@example(values={"k": "\u2028"})
@example(values={"k": "\x7f"})
def test_render_toml_writes_what_was_asked_or_refuses(values: dict[str, object]) -> None:
    """Every accepted value reads back as itself, with the same type; no key can be added."""
    try:
        text = render_toml(values)
    except RefusedError:
        return
    back = tomllib.loads(text)
    assert list(back) == list(values)
    for key, meant in values.items():
        assert back[key] == meant
        assert type(back[key]) is type(meant)
    assert text.count("\n") == len(values)  # one line a key: no value can start a line


@fuzz
@given(key=st.text(max_size=30), value=st.text(max_size=30))
def test_render_toml_refuses_every_key_that_is_not_a_plain_name(key: str, value: str) -> None:
    import re

    if re.fullmatch(r"[a-z][a-z0-9_]{0,63}", key, re.ASCII):
        return
    with pytest.raises(RefusedError):
        render_toml({key: value})
