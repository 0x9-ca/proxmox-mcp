"""Registered secrets are masked in every free-text tool output field (QS-SEC-11)."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from proxmox_mcp import logsetup
from proxmox_mcp.output import (
    FieldKind,
    FreeTextStr,
    Label32Str,
    Label64Str,
    Label128Str,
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
TAG_WORK_BOUND = (32 + 2) * 16
"""Raw characters of a tag string looked at: (tag cap + 2) * tag count, literals (T-256.2b)."""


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
        # RA-35: SECRET is a fixed 36-character value with dashes; prefix and suffix are drawn
        # text of at most 40 characters and the output holds no random id, so no draw can spell
        # the secret by chance. The zero-width pieces are the only way it can be put together.
        assert SECRET.lower() not in out.lower()


# ---------------------------------------------------------------- cut input and windows


def _windows(text: str, size: int = 6) -> list[str]:
    return [text[i : i + size].lower() for i in range(len(text) - size + 1)]


def _assert_no_window(out: str) -> None:
    low = out.lower()
    assert not [w for w in _windows(SECRET) if w in low], out


def _assert_no_window_of_forms(out: str) -> None:
    low = out.lower()
    for form in (SECRET, SECRET.replace("-", "")):
        assert not [w for w in _windows(form) if w in low], out


@pytest.mark.parametrize("max_len", [64, 256, 4096])
@pytest.mark.parametrize("filler", [ZW, "\u2060\u200b", "\x1b[0m"])
def test_secret_crossing_the_pre_cut_leaves_no_window(max_len: int, filler: str) -> None:
    pre_cap = max_len * 4 + 64
    for kept in range(1, len(SECRET) + 1):
        padding = filler * ((pre_cap - kept) // len(filler)) + ZW * ((pre_cap - kept) % len(filler))
        for multiline in (False, True):
            out = sanitize_text(padding + SECRET, max_len=max_len, multiline=multiline)
            _assert_no_window_of_forms(out)


@pytest.mark.parametrize("kept", range(1, len(SECRET)))
def test_visible_filler_cut_leaves_no_window(kept: int) -> None:
    pre_cap = 64 * 4 + 64
    out = sanitize_text("a" * (pre_cap - kept) + SECRET, max_len=64)
    _assert_no_window_of_forms(out)


@pytest.mark.parametrize("kept", range(1, len(SECRET)))
def test_secret_cut_by_the_tag_string_limit_leaves_no_window(kept: int) -> None:
    limit = TAG_WORK_BOUND
    value = "x" * (limit - kept - 1) + ";" + SECRET
    out = project({"tags": value}, {"tags": FieldKind.TAGS})
    tags = out.get("tags", [])
    assert isinstance(tags, list)
    _assert_no_window_of_forms(" ".join(str(t) for t in tags))


def test_text_that_only_looks_like_a_secret_start_is_kept_when_not_cut() -> None:
    assert sanitize_text("ends with 0123", max_len=200) == "ends with 0123"


def test_split_literal_leaves_no_window_after_the_zero_width_split() -> None:
    for cut in range(1, len(SECRET)):
        out = sanitize_text(SECRET[:cut] + ZW + SECRET[cut:], max_len=200)
        _assert_no_window(out)


# Forms the cut text may take: the registered secret is lower case and dashed.
FORMS = {
    "dashed": lambda v: v,
    "upper": lambda v: v.upper(),
    "undashed": lambda v: v.replace("-", ""),
    "upper-undashed": lambda v: v.replace("-", "").upper(),
}


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("kept", range(1, 33))
def test_cut_secret_in_any_case_or_form_leaves_no_window(form: str, kept: int) -> None:
    secret = FORMS[form](SECRET)
    kept = min(kept, len(secret) - 1)
    pre_cap = 64 * 4 + 64
    out = sanitize_text(ZW * (pre_cap - kept) + secret, max_len=64)
    _assert_no_window_of_forms(out)


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("kept", range(1, 33))
def test_cut_tag_in_any_case_or_form_leaves_no_window(form: str, kept: int) -> None:
    secret = FORMS[form](SECRET)
    kept = min(kept, len(secret) - 1)
    value = "x" * (TAG_WORK_BOUND - kept - 1) + ";" + secret
    tags = project({"tags": value}, {"tags": FieldKind.TAGS}).get("tags", [])
    assert isinstance(tags, list)
    _assert_no_window_of_forms(" ".join(str(t) for t in tags))


class _Labels(UntrustedRecord):
    short: Label32Str | None = None
    medium: Label64Str | None = None
    long: Label128Str | None = None


@pytest.mark.parametrize(("field", "cap"), [("short", 32), ("medium", 64), ("long", 128)])
@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("kept", range(1, 30))
def test_a_secret_straddling_the_label_cut_leaves_no_window(
    field: str, cap: int, form: str, kept: int
) -> None:
    """T-256.2b: masking runs before the clip, so a cut cannot leave half a registered secret."""
    secret = FORMS[form](SECRET)
    kept = min(kept, len(secret) - 1)
    # The clip keeps cap - 12 characters (the marker takes 12): put `kept` secret characters
    # inside the kept part and the rest beyond it.
    # A zero-width character inside the secret hides it from the first (whole literal) pass;
    # only the pass after stripping sees it, and that pass must come before the clip.
    split = len(secret) // 2
    value = "a" * (cap - 12 - kept) + secret[:split] + ZW + secret[split:] + "tail"
    shown = _Labels.model_validate({field: value})
    _assert_no_window_of_forms(str(getattr(shown, field)))
