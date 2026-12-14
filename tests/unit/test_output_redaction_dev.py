"""Registered secrets are masked in every free-text tool output field (QS-SEC-11)."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from proxmox_mcp import logsetup
from proxmox_mcp.output import (
    FieldKind,
    FreeTextStr,
    NameStr,
    ShortStr,
    TagList,
    UntrustedRecord,
    UntrustedText,
    project,
    sanitize_text,
)

SECRET = "0123abcd-4567-89ef-fedc-ba9876543210"  # noqa: S105
ZW = "​"


@pytest.fixture(autouse=True)
def _registered() -> None:
    logsetup.register_redaction_literal(SECRET)


class _Text(UntrustedText):
    description: FreeTextStr | None = None


class _Rec(UntrustedRecord):
    name: NameStr
    note: ShortStr | None = None
    tags: TagList | None = None
    untrusted_text: _Text | None = None


def test_sanitize_text_masks_registered_literal() -> None:
    assert SECRET not in sanitize_text(f"a {SECRET} b", max_len=200)


def test_zero_width_split_does_not_bypass() -> None:
    split = SECRET[:10] + ZW + SECRET[10:]
    assert SECRET not in sanitize_text(split, max_len=200)
    assert "ba9876543210" not in sanitize_text(split, max_len=200)


def test_masked_in_name_and_short_and_description() -> None:
    rec = _Rec.from_upstream(
        {"name": f"vm-{SECRET}", "note": SECRET, "untrusted_text": {"description": f"x\n{SECRET}"}},
        include_untrusted_text=True,
    )
    assert SECRET not in rec.model_dump_json()
    assert rec.untrusted_text is not None


def test_masked_in_tag_default_mode() -> None:
    rec = _Rec.from_upstream({"name": "a", "tags": f"ok;{SECRET};more"})
    assert rec.tags is not None
    assert SECRET not in rec.model_dump_json()
    assert "ok" in rec.tags
    assert "more" in rec.tags


def test_masked_in_task_log_style_lines() -> None:
    out = project(
        {"t": f"line {SECRET}"},
        {"t": FieldKind.FREE_TEXT},
        include_untrusted_text=True,
    )
    assert SECRET not in repr(out)


def test_token_header_pattern_masked() -> None:
    text = sanitize_text("hdr PVEAPIToken=user@pam!id=deadbeef-1234 end", max_len=200)
    assert "deadbeef-1234" not in text


@settings(max_examples=60, deadline=None)
@given(
    prefix=st.text(max_size=40),
    suffix=st.text(max_size=40),
    zw=st.lists(st.sampled_from([ZW, "⁠", "﻿", "­"]), max_size=3),
    cut=st.integers(min_value=1, max_value=len(SECRET) - 1),
)
def test_property_output_never_contains_literal(
    prefix: str, suffix: str, zw: list[str], cut: int
) -> None:
    inner = SECRET[:cut] + "".join(zw) + SECRET[cut:]
    for multiline in (False, True):
        out = sanitize_text(prefix + inner + suffix, max_len=400, multiline=multiline)
        assert SECRET.lower() not in out.lower()
