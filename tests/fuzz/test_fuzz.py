"""Long-run property fuzzing of the parsing and sanitizing surface (T-132).

SR-05 (one URL builder), SR-07 (identifier validators), SR-23 (output
sanitization), plus the config loader, JSON body parser, UPID parser and the
confirmation-prompt builder.

How it runs:

* ``make check`` runs these with the default Hypothesis profile (about 100
  examples a test; seconds in total).
* ``make fuzz`` runs only this directory with the ``fuzz`` profile registered in
  ``tests/conftest.py`` (tens of thousands of examples a test, no deadline).

Every property states what must hold for *every* input: no exception other than
the documented one, output within its caps, no control or invisible characters,
a URL path with no unencoded separator, a parse that round-trips. Each bug the
fuzzer found is pinned as an ``@example`` (the committed seeds) so a plain
``make check`` replays it.
"""

from __future__ import annotations

import contextlib
import json
import math
import re
import unicodedata
from pathlib import Path
from typing import Any, cast
from urllib.parse import unquote

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from proxmox_mcp.client import (
    JSON_MAX_DEPTH,
    JSON_MAX_INT_DIGITS,
    JSONLimitError,
    parse_json_bounded,
)
from proxmox_mcp.config import ENV_PREFIX, Settings, load_settings
from proxmox_mcp.confirm import PROMPT_MAX, confirmation_prompt
from proxmox_mcp.errors import ConfigError, Declined, InputValidationError
from proxmox_mcp.output import TRUNCATION_MARKER, sanitize_text, strip_controls
from proxmox_mcp.policy import MutationRequest
from proxmox_mcp.validation import (
    DESCRIPTION_MAX,
    VMID,
    NodeName,
    PoolId,
    SafePath,
    SnapshotName,
    StorageId,
    build_path,
    parse_upid,
    sanitize_description,
    task_guest_vmid,
    template_placeholders,
    upid_guest_vmid,
)
from tests.fixtures.hostile import forbidden_chars

fuzz = settings(deadline=None)
"""No per-example deadline: a slow example is not a failure, a wrong answer is."""

# Every code point, lone surrogates included (a decoded-with-surrogateescape string can hold them).
ANY_TEXT = st.text(alphabet=st.characters(exclude_categories=[]), max_size=300)
# Text that is mostly dangerous: separators, escapes, bidi, tags, zero width, controls.
NASTY_CHARS = st.sampled_from(
    [
        *list("/\\%.:?#;@ \t\n\r\x00\x1b\x7f[]()"),
        *["\u200b", "\u202e", "\u2066", "\ufeff", "\U000e0041", "\x9b", "\u2028"],
        *["\ufdfa", "\u00ad", "\u2800", "\ud800", "\xe9", "\uff41"],
    ]
)
MIXED_TEXT = st.one_of(
    ANY_TEXT,
    st.text(alphabet=NASTY_CHARS, max_size=80),
    st.text(alphabet=st.one_of(NASTY_CHARS, st.characters(codec="ascii")), max_size=120),
)
NOT_STR = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(),
    st.floats(),
    st.binary(max_size=20),
    st.lists(st.integers(), max_size=3),
    st.dictionaries(st.text(max_size=3), st.integers(), max_size=2),
)

SEPARATORS = "/\\%"
IDENTIFIERS: list[tuple[type[str], re.Pattern[str], int]] = [
    (NodeName, NodeName._pattern, 63),
    (StorageId, StorageId._pattern, 100),
    (SnapshotName, SnapshotName._pattern, 100),
    (PoolId, PoolId._pattern, 64),
]


def _upid(
    node: str = "pve1",
    pid: int = 0x1234,
    pstart: int = 0x5678,
    start: int = 0x6000_0000,
    ttype: str = "qmstart",
    tid: str = "100",
    user: str = "root@pam",
) -> str:
    return f"UPID:{node}:{pid:08X}:{pstart:08X}:{start:08X}:{ttype}:{tid}:{user}:"


_FREE = st.characters(
    min_codepoint=0x21, max_codepoint=0x7E, exclude_characters=":/%\\"
)  # the UPID free-text class
VALID_NODE = st.from_regex(NodeName._pattern, fullmatch=True)
VALID_UPID = st.builds(
    _upid,
    node=VALID_NODE,
    pid=st.integers(0, 0xFFFF_FFFF),
    pstart=st.integers(0, 0xF_FFFF_FFFF),
    start=st.integers(0, 0xFFFF_FFFF),
    ttype=st.from_regex(r"[a-z0-9_.-]{1,64}", fullmatch=True),
    tid=st.text(_FREE, max_size=128),
    user=st.text(_FREE, min_size=1, max_size=128),
).filter(lambda u: ".." not in u)


# ---------------------------------------------------------------- identifier validators (SR-07)


@pytest.mark.parametrize(
    ("cls", "pattern", "max_len"), IDENTIFIERS, ids=lambda v: getattr(v, "__name__", None)
)
@fuzz
@given(data=st.data())
def test_identifier_accepts_only_safe_ascii(
    cls: type[str], pattern: re.Pattern[str], max_len: int, data: st.DataObject
) -> None:
    """Whatever is accepted is the same ASCII text, within its cap, without a separator."""
    text = data.draw(MIXED_TEXT)
    try:
        value = cls(text)
    except InputValidationError:
        return
    assert str(value) == text  # no normalization: the accepted value is what was sent
    assert text.isascii()
    assert 1 <= len(text) <= max_len
    assert pattern.fullmatch(text)
    assert not any(c in text for c in SEPARATORS)
    assert ".." not in text
    assert all(0x21 <= ord(c) <= 0x7E for c in text)  # no space, control or DEL


@pytest.mark.parametrize(
    ("cls", "pattern", "max_len"), IDENTIFIERS, ids=lambda v: getattr(v, "__name__", None)
)
@fuzz
@given(data=st.data())
def test_identifier_accepts_every_grammar_member(
    cls: type[str], pattern: re.Pattern[str], max_len: int, data: st.DataObject
) -> None:
    """Round trip: a string in the documented grammar is accepted unchanged."""
    # '..' is the one documented extra rule (path traversal) on top of the character grammar.
    text = data.draw(st.from_regex(pattern, fullmatch=True).filter(lambda t: ".." not in t))
    assert str(cls(text)) == text
    assert len(text) <= max_len


@pytest.mark.parametrize("cls", [c for c, _, _ in IDENTIFIERS])
@pytest.mark.parametrize("text", ["a..b", "ab..", "a1..b2", "a...b", "ab.cd..e"])
def test_identifier_with_dot_dot_is_refused_even_when_the_grammar_allows_dots(
    cls: type[str], text: str
) -> None:
    """Pinned: random text almost never makes a grammar-valid string with '..' in it, so a
    removed '..' rule (StorageId, PoolId) survived the properties above (mutation proof)."""
    with pytest.raises(InputValidationError):
        cls(text)


@pytest.mark.parametrize("cls", [c for c, _, _ in IDENTIFIERS])
@fuzz
@given(value=NOT_STR)
def test_identifier_never_coerces_non_strings(cls: type[str], value: object) -> None:
    with pytest.raises(InputValidationError):
        cls(value)


@fuzz
@given(value=st.one_of(st.integers(-(10**12), 10**12), NOT_STR))
@example(True)
@example(100.0)
def test_vmid_exactly_the_documented_integers(value: object) -> None:
    """A VMID is an int (not bool, not float) in range; nothing else gets in."""
    is_int = isinstance(value, int) and not isinstance(value, bool)
    if is_int and VMID.MIN <= cast("int", value) <= VMID.MAX:
        assert int(VMID(value)) == value
    else:
        with pytest.raises(InputValidationError):
            VMID(value)


@fuzz
@given(text=MIXED_TEXT)
def test_description_sanitizer_output_is_clean_and_bounded(text: str) -> None:
    """Accepted text has no SR-23 character and fits the cap, else a validation error."""
    try:
        out = sanitize_description(text)
    except InputValidationError:
        assert (
            len(text) > DESCRIPTION_MAX
            or len(strip_controls(text, multiline=True, normalize=False)) > DESCRIPTION_MAX
        )
        return
    assert len(out) <= DESCRIPTION_MAX
    assert forbidden_chars(out, multiline=True) == []
    assert "\r" not in out
    assert sanitize_description(out) == out  # a sent value is a fixed point


@fuzz
@given(
    text=st.text(st.characters(min_codepoint=0x20, max_codepoint=0x7E), max_size=DESCRIPTION_MAX)
)
def test_description_printable_ascii_is_sent_verbatim(text: str) -> None:
    """The sanitizer must not alter plain text that has nothing to strip."""
    assert sanitize_description(text) == text


# ---------------------------------------------------------------- build_path (SR-05)

TEMPLATES: list[tuple[str, tuple[str, ...]]] = [
    ("/nodes/{node}/qemu/{vmid}/status/current", ("node", "vmid")),
    (
        "/nodes/{node}/{type}/{vmid}/snapshot/{snapname}/config",
        ("node", "type", "vmid", "snapname"),
    ),
    ("/nodes/{node}/storage/{storage}/content", ("node", "storage")),
    ("/pools/{poolid}", ("poolid",)),
    ("/nodes/{node}/tasks/{upid}/status", ("node", "upid")),
    ("/version", ()),
]
SEGMENT_VALUES: dict[str, st.SearchStrategy[Any]] = {
    "node": MIXED_TEXT,
    "storage": MIXED_TEXT,
    "snapname": MIXED_TEXT,
    "poolid": MIXED_TEXT,
    "vmid": st.one_of(st.integers(-5, 2_000_000_000), NOT_STR, MIXED_TEXT),
    "type": st.one_of(st.sampled_from(["qemu", "lxc", "QEMU", "qemu/", "lxc "]), MIXED_TEXT),
    "upid": st.one_of(VALID_UPID, MIXED_TEXT),
}
GOOD_VALUES: dict[str, st.SearchStrategy[Any]] = {
    "node": VALID_NODE,
    "storage": st.from_regex(StorageId._pattern, fullmatch=True),
    "snapname": st.from_regex(SnapshotName._pattern, fullmatch=True),
    "poolid": st.from_regex(PoolId._pattern, fullmatch=True),
    "vmid": st.integers(VMID.MIN, VMID.MAX),
    "type": st.sampled_from(["qemu", "lxc"]),
    "upid": VALID_UPID,
}
PATH_CHARS = re.compile(r"(?:/[A-Za-z0-9_.~%-]+)+")


def _check_path(template: str, names: tuple[str, ...], values: dict[str, Any], path: str) -> None:
    assert isinstance(path, SafePath)
    # Only unreserved characters and percent escapes: no separator, query or fragment.
    assert PATH_CHARS.fullmatch(path), path
    parts = path.split("/")
    tparts = template.split("/")
    assert len(parts) == len(tparts)  # a segment value can never add or remove a path level
    for tpart, part in zip(tparts, parts, strict=True):
        if tpart.startswith("{"):
            name = tpart[1:-1]
            raw = values[name]
            expected = raw.raw if hasattr(raw, "raw") else getattr(raw, "value", raw)
            assert unquote(part) == str(expected)  # the segment decodes back to exactly the input
            assert "%2F" not in part.upper() or "/" in str(expected)
        else:
            assert part == tpart
    assert ".." not in unquote(path).split("/")
    assert "%25" not in path  # no value contained a literal '%', so no double-encoding either


@pytest.mark.parametrize(("template", "names"), TEMPLATES)
@fuzz
@given(data=st.data())
def test_build_path_valid_segments_round_trip_without_unencoded_separator(
    template: str, names: tuple[str, ...], data: st.DataObject
) -> None:
    values = {n: data.draw(GOOD_VALUES[n]) for n in names}
    if "node" in values and "upid" in values:
        values["upid"] = _upid(node=values["node"])  # the UPID must come from that node
    try:
        path = build_path(cast("Any", template), **values)
    except InputValidationError:
        # Valid grammar can still be refused: '..' inside a snapshot name or storage ID.
        assert any(".." in str(v) for v in values.values())
        return
    _check_path(template, names, values, path)


@pytest.mark.parametrize(("template", "names"), TEMPLATES)
@fuzz
@given(data=st.data())
def test_build_path_hostile_segments_fail_closed(
    template: str, names: tuple[str, ...], data: st.DataObject
) -> None:
    """Any segment values: a safe path, or InputValidationError. No other exception."""
    values = {n: data.draw(SEGMENT_VALUES[n]) for n in names}
    try:
        path = build_path(cast("Any", template), **values)
    except InputValidationError:
        return
    _check_path(template, names, values, path)


@fuzz
@given(template=st.one_of(MIXED_TEXT, st.text(alphabet="/{}abz09_-", max_size=60)))
def test_build_path_template_errors_are_value_errors(template: str) -> None:
    """A bad template is a programming error (ValueError); it never builds a path."""
    try:
        names = template_placeholders(template)
    except ValueError:
        return
    # An accepted template is rooted, has no empty or odd segment, and uses each name once.
    assert template.startswith("/")
    assert "//" not in template
    assert template.isascii()
    assert not any(c in template for c in " \\%?#.:")
    assert len(set(names)) == len(names)


@fuzz
@given(keys=st.sets(st.sampled_from(["node", "vmid", "extra", "type"]), max_size=4))
def test_build_path_keyword_mismatch_is_value_error(keys: set[str]) -> None:
    template = "/nodes/{node}/qemu/{vmid}/config"
    kwargs: dict[str, Any] = {k: ("pve1" if k == "node" else 100) for k in keys}
    if keys == {"node", "vmid"}:
        assert build_path(cast("Any", template), **kwargs) == "/nodes/pve1/qemu/100/config"
    else:
        with pytest.raises(ValueError, match="do not match"):
            build_path(cast("Any", template), **kwargs)


# ---------------------------------------------------------------- output sanitizer (SR-23)


@fuzz
@given(text=MIXED_TEXT, multiline=st.booleans())
@example("\U000e0100\u3164\ufdfa\x1b]0;title\x07visible", False)
@example("a\r\nb\u2028c\x9b31mz", True)
@example("\ud800x\udfffy", False)
def test_strip_controls_is_clean_and_a_fixed_point(text: str, multiline: bool) -> None:
    out = strip_controls(text, multiline=multiline)
    assert forbidden_chars(out, multiline=multiline) == []
    assert "\x1b" not in out
    assert "\r" not in out
    assert unicodedata.normalize("NFKC", out) == out  # nothing NFKC would still change
    assert strip_controls(out, multiline=multiline) == out  # idempotent
    if not multiline:
        assert "\n" not in out
        assert "\t" not in out


@fuzz
@given(
    text=st.one_of(MIXED_TEXT, st.text(max_size=3000)),
    max_len=st.integers(len(TRUNCATION_MARKER) + 1, 400),
    multiline=st.booleans(),
)
@example(text="0000000000000\r", max_len=13, multiline=False)  # only the trim: no marker
@example(text="00000000000000\r", max_len=13, multiline=False)  # one over: marker
def test_sanitize_text_is_bounded_clean_and_marks_truncation(
    text: str, max_len: int, multiline: bool
) -> None:
    out = sanitize_text(text, max_len=max_len, multiline=multiline)
    assert len(out) <= max_len
    body = out.removesuffix(TRUNCATION_MARKER)
    assert forbidden_chars(body, multiline=multiline) == []
    # A single-line field is also trimmed, which is not truncation.
    kept = strip_controls(text, multiline=multiline)
    if not multiline:
        kept = kept.strip()
    if out.endswith(TRUNCATION_MARKER):  # a marker never appears from nowhere
        assert (
            len(kept) > max_len or len(text) > max_len * 4 + 64 or kept.endswith(TRUNCATION_MARKER)
        )
    if len(kept) > max_len:
        assert out.endswith(TRUNCATION_MARKER)  # clipping is always visible


@fuzz
@given(text=st.text(alphabet=st.characters(codec="ascii", exclude_categories=["Cc"]), max_size=200))
def test_sanitize_text_leaves_plain_ascii_alone(text: str) -> None:
    assert sanitize_text(text, max_len=400) == text.strip()


# ---------------------------------------------------------------- JSON body parser


def _depth(v: object) -> int:
    if isinstance(v, dict):
        return 1 + max((_depth(c) for c in v.values()), default=0)
    if isinstance(v, list):
        return 1 + max((_depth(c) for c in v), default=0)
    return 0


JSON_LEAF = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(-(10**JSON_MAX_INT_DIGITS) + 1, 10**JSON_MAX_INT_DIGITS - 1),
    st.floats(allow_nan=False, allow_infinity=False),
    st.text(alphabet=st.characters(exclude_categories=["Cs"]), max_size=30),
)
JSON_VALUE = st.recursive(
    JSON_LEAF,
    lambda inner: st.one_of(
        st.lists(inner, max_size=4), st.dictionaries(st.text(max_size=6), inner, max_size=4)
    ),
    max_leaves=40,
)


@fuzz
@given(value=JSON_VALUE)
def test_json_round_trip(value: object) -> None:
    raw = json.dumps(value, ensure_ascii=False).encode()
    if _depth(value) > JSON_MAX_DEPTH:
        with pytest.raises(JSONLimitError):
            parse_json_bounded(raw)
    else:
        assert parse_json_bounded(raw) == value


JSON_FRAGMENTS = st.sampled_from(
    [
        "{",
        "}",
        "[",
        "]",
        ",",
        ":",
        '"a"',
        '"a"',
        '"\\u0061"',
        '"\\ud800"',
        "1",
        "-0",
        "1.5e999",
        "1e-999",
        "NaN",
        "Infinity",
        "-Infinity",
        "null",
        "true",
        " ",
        "\n",
        '"',
        "\\",
        "0123",
        "1" * 40,
        "-" + "9" * 33,
    ]
)


@fuzz
@given(
    raw=st.one_of(
        st.binary(max_size=200),
        st.lists(JSON_FRAGMENTS, max_size=25).map(lambda xs: "".join(xs).encode()),
        st.lists(JSON_FRAGMENTS, max_size=25).map(
            lambda xs: "".join(xs).encode("utf-8", "surrogatepass")
        ),
    )
)
def test_json_arbitrary_bytes_only_raise_value_errors(raw: bytes) -> None:
    """Documented outcomes only: a value, or ValueError (JSONLimitError is one)."""
    with contextlib.suppress(ValueError):
        parse_json_bounded(raw)


@fuzz
@given(
    key=st.text(max_size=8),
    others=st.dictionaries(st.text(max_size=4), st.integers(), max_size=3),
    position=st.integers(0, 3),
    escape=st.booleans(),
)
def test_json_duplicate_key_is_always_refused(
    key: str, others: dict[str, int], position: int, escape: bool
) -> None:
    """No 'last one wins', also when the second spelling uses \\u escapes."""
    pairs = [(k, v) for k, v in others.items() if k != key]
    first = json.dumps(key)
    second = json.dumps(key, ensure_ascii=True) if escape else first
    pairs.insert(min(position, len(pairs)), (key, 1))
    body = ",".join(f"{json.dumps(k)}:{v}" for k, v in pairs) + f",{second}:2"
    with pytest.raises(JSONLimitError):
        parse_json_bounded(f"{{{body}}}".encode())


@fuzz
@given(depth=st.integers(1, 3000), kind=st.sampled_from(["list", "dict"]))
@example(depth=JSON_MAX_DEPTH, kind="list")
@example(depth=JSON_MAX_DEPTH + 1, kind="list")
@example(depth=JSON_MAX_DEPTH + 1, kind="dict")
@example(depth=100_000, kind="list")
def test_json_depth_limit_is_exact(depth: int, kind: str) -> None:
    if kind == "list":
        raw = ("[" * depth + "]" * depth).encode()
    else:
        raw = ('{"a":' * depth + "1" + "}" * depth).encode()
    if depth <= JSON_MAX_DEPTH:
        parse_json_bounded(raw)
    else:
        with pytest.raises(JSONLimitError):
            parse_json_bounded(raw)


@fuzz
@given(digits=st.integers(1, 5000), negative=st.booleans())
@example(digits=JSON_MAX_INT_DIGITS, negative=False)
@example(digits=JSON_MAX_INT_DIGITS, negative=True)
@example(digits=JSON_MAX_INT_DIGITS + 1, negative=False)
@example(digits=JSON_MAX_INT_DIGITS + 1, negative=True)
def test_json_integer_size_limit_is_exact(digits: int, negative: bool) -> None:
    text = ("-" if negative else "") + "1" * digits
    if digits <= JSON_MAX_INT_DIGITS:
        assert parse_json_bounded(text.encode()) == int(text)
    else:
        with pytest.raises(JSONLimitError):
            parse_json_bounded(text.encode())


@fuzz
@given(
    literal=st.sampled_from(
        ["NaN", "Infinity", "-Infinity", "1e999", "-1e999", "1E400", "1" + "0" * 400 + ".0"]
    ),
    wrap=st.sampled_from(["{}", "[{}]", '{{"k":{}}}', "[[{}, 1]]"]),
)
def test_json_non_finite_numbers_are_refused_anywhere(literal: str, wrap: str) -> None:
    with pytest.raises(JSONLimitError):
        parse_json_bounded(wrap.format(literal).encode())


@fuzz
@given(value=st.floats(allow_nan=False, allow_infinity=False))
def test_json_every_accepted_float_is_finite(value: float) -> None:
    out = parse_json_bounded(repr(value).encode())
    assert math.isfinite(cast("float", out))
    assert out == value


# ---------------------------------------------------------------- UPID


@fuzz
@given(
    node=VALID_NODE,
    pid=st.integers(0, 0xFFFF_FFFF),
    pstart=st.integers(0, 0xF_FFFF_FFFF),
    start=st.integers(0, 0xFFFF_FFFF),
    ttype=st.from_regex(r"[a-z0-9_.-]{1,64}", fullmatch=True),
    tid=st.text(_FREE, max_size=128),
    user=st.text(_FREE, min_size=1, max_size=128),
)
@example(
    node="pve1", pid=0, pstart=0, start=0, ttype="t", tid="..", user="u"
)  # '..' in free text is refused
@example(node="a", pid=1, pstart=0xF_FFFF_FFFF, start=1, ttype="x", tid="", user="@")
def test_upid_round_trip(
    node: str, pid: int, pstart: int, start: int, ttype: str, tid: str, user: str
) -> None:
    raw = _upid(node, pid, pstart, start, ttype, tid, user)
    if ".." in raw:
        with pytest.raises(InputValidationError):
            parse_upid(raw)
        return
    parsed = parse_upid(raw)
    assert (parsed.node, parsed.pid, parsed.pstart, parsed.starttime) == (node, pid, pstart, start)
    assert (parsed.task_type, parsed.task_id, parsed.user) == (ttype, tid, user)
    assert str(parsed) == raw
    assert parse_upid(parsed) == parsed  # re-parse of the parsed value is stable
    assert parse_upid(raw, expected_node=node) == parsed
    with pytest.raises(InputValidationError):
        parse_upid(raw, expected_node=node + "x")


@fuzz
@given(
    text=st.one_of(
        MIXED_TEXT,
        VALID_UPID.flatmap(
            lambda u: st.sampled_from(
                [
                    u[:-1],
                    u + "x",
                    u + ":",
                    u.lower(),
                    u.replace(":", "::", 1),
                    u.replace("UPID", "upid"),
                ]
            )
        ),
    )
)
@example("UPID:pve1:00000001:00000001:00000001:t:100:a..b:")
@example("UPID:pve1:00000001:00000001:00000001:t:100:r%2Fx:")
@example("UPID:pve1:00000001:00000001:00000001:t:1\u0660:u:")
@example("UPID:pve1:00000001:00000001:00000001:t:100:u:\n")
def test_upid_arbitrary_text_only_raises_validation_error(text: str) -> None:
    try:
        parsed = parse_upid(text)
    except InputValidationError:
        return
    assert parsed.raw == text
    assert text.isascii()
    assert ".." not in text
    assert len(text) <= 512
    assert text.endswith(":")
    assert text.startswith("UPID:")
    assert not any(
        c in parsed.task_id + parsed.user for c in "/\\% :"
    )  # separators can't hide in free text
    # The guest mapping may refuse (ValueError) but never fail any other way.
    try:
        vmid = upid_guest_vmid(text)
    except ValueError:
        return
    assert vmid is None or VMID.MIN <= vmid <= VMID.MAX


@fuzz
@given(task_id=st.one_of(MIXED_TEXT, NOT_STR, st.integers(0, 10**12).map(str)))
def test_task_guest_vmid_is_ascii_digits_in_range_or_none(task_id: object) -> None:
    try:
        vmid = task_guest_vmid(task_id)
    except InputValidationError:
        # Only a purely ASCII-digit string outside the VMID range may be refused.
        assert isinstance(task_id, str)
        assert task_id.isascii()
        assert task_id.isdigit()
        assert not VMID.MIN <= int(task_id) <= VMID.MAX
        return
    if vmid is not None:
        assert isinstance(task_id, str)
        assert task_id.isascii()
        assert task_id.isdigit()
        assert int(task_id) == vmid


# ---------------------------------------------------------------- confirmation prompt

CONFIRM_TOOLS = [
    "pve_delete_vm",
    "pve_delete_container",
    "pve_rollback_snapshot",
    "pve_delete_snapshot",
    "pve_update_vm_config",
    "pve_update_container_config",
]
CONFIG_KEYS = ["cores", "memory", "name", "description", "onboot", "tags", "hostname", "net0"]
SECRET = "S3cretFreeText"  # noqa: S105 - a marker, not a credential


def _prompt(tool: str, arguments: dict[str, object]) -> str:
    request = MutationRequest(
        spec=cast("Any", type("Spec", (), {"name": tool})),
        args={},
        target="",
        correlation_id="fuzz",
        settings=cast("Any", None),
        client_supports_elicitation=True,
        arguments=arguments,
    )
    return confirmation_prompt(request)


ARG_VALUE = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(-(10**15), 10**15),
    MIXED_TEXT,
    st.just(SECRET),
    st.from_regex(r"[A-Za-z0-9_.-]{1,64}", fullmatch=True),
)


@fuzz
@given(
    tool=st.one_of(st.sampled_from(CONFIRM_TOOLS), st.text(max_size=20)),
    ident=st.dictionaries(st.sampled_from(["node", "vmid", "guest_type", "snapname"]), ARG_VALUE),
    config=st.dictionaries(st.sampled_from(CONFIG_KEYS), ARG_VALUE),
)
def test_confirmation_prompt_is_ascii_bounded_and_structured(
    tool: str, ident: dict[str, object], config: dict[str, object]
) -> None:
    """A prompt is built from a fixed template and shown identifiers, or refused (Declined)."""
    try:
        message = _prompt(tool, {**config, **ident})
    except Declined:
        return
    assert tool in CONFIRM_TOOLS
    assert message.isascii()
    assert len(message) <= PROMPT_MAX
    assert all(c == "\n" or 0x20 <= ord(c) <= 0x7E for c in message)  # no control character
    lines = message.split("\n")
    assert lines[0] == "Confirm a destructive Proxmox operation."
    assert lines[1] == f"tool: {tool}"
    for name in ("node", "vmid", "guest_type", "snapname"):
        shown = [ln for ln in lines if ln.startswith(f"{name}: ")]
        if ident.get(name) is None:
            assert not shown
        else:
            assert shown == [f"{name}: {ident[name]}"]  # one line per identifier, exactly the value
    assert sum(ln.startswith("tool: ") for ln in lines) == 1  # no value can forge a second header


@fuzz
@given(config=st.dictionaries(st.sampled_from(CONFIG_KEYS), ARG_VALUE, min_size=1))
def test_config_confirmation_never_echoes_free_text(config: dict[str, object]) -> None:
    arguments: dict[str, object] = {"node": "pve1", "vmid": 100, **config}
    try:
        message = _prompt("pve_update_vm_config", arguments)
    except Declined:
        return
    (changes,) = [ln for ln in message.split("\n") if ln.startswith("changes: ")]
    for key, value in config.items():
        if value is None:
            assert key not in changes.split(", ")
            assert not any(
                c.startswith(f"{key}=") for c in changes.removeprefix("changes: ").split(", ")
            )
        elif isinstance(value, bool):
            assert f"{key}={'true' if value else 'false'}" in changes
        elif isinstance(value, int):
            assert f"{key}={value}" in changes
        elif isinstance(value, str):
            assert f"{key} (cleared)" in changes if value == "" else key in changes
            # RA-35: SECRET is a fixed 14-character marker and the message holds no random id,
            # so no drawn value can spell it by chance; only the strategy's own `just` can,
            # and that one must not be shown.
            assert SECRET not in message  # the text itself is never put in the question


# ---------------------------------------------------------------- config parsing

_ENV_KEYS = sorted(k for k in Settings.model_fields)
BASE_ENV = {
    ENV_PREFIX + "BASE_URL": "https://pve.example.com:8006",
    ENV_PREFIX + "TOKEN_ID": "mcp@pve!qa",
}
PLANTED = "ZQXJ7FUZZ"


def _assert_config_error_is_safe(err: ConfigError, planted: tuple[str, ...]) -> None:
    text = str(err)
    assert forbidden_chars(text, multiline=False) == []
    assert len(text) < 600
    for secret in planted:
        # RA-35: `planted` holds the fixed nine-character marker PLANTED. A drawn key name is 20
        # characters of a 38-letter alphabet at most and a drawn value shows only as itself, so
        # no draw can spell the marker by chance (about 38**-9 a position); the error text is
        # made of fixed words and these key names.
        assert secret not in text  # an error names the key and rule, never the value


@fuzz
@given(
    extra=st.dictionaries(
        st.one_of(
            st.sampled_from(_ENV_KEYS).map(lambda k: ENV_PREFIX + k.upper()),
            st.text(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789\x00\xe9", max_size=20).map(
                lambda s: ENV_PREFIX + s
            ),
        ),
        st.one_of(MIXED_TEXT, st.builds(lambda s: f"{PLANTED}{s}", MIXED_TEXT)),
        max_size=6,
    )
)
def test_config_env_only_loads_or_raises_config_error(extra: dict[str, str]) -> None:
    env = {**BASE_ENV, **extra}
    try:
        settings_ = load_settings(None, environ=env)
    except ConfigError as err:
        _assert_config_error_is_safe(err, (PLANTED,))
        return
    # An accepted configuration holds the invariants the rest of the server relies on.
    assert settings_.base_url.startswith("https://") or settings_.tls_verify is False
    assert settings_.max_list_items >= 1
    assert settings_.timeout_connect > 0
    assert settings_.max_response_bytes > 0


@pytest.fixture(scope="module")
def cfg_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("fuzz-config")


@fuzz
@given(
    body=st.one_of(
        st.binary(max_size=300),
        MIXED_TEXT.map(lambda s: s.encode("utf-8", "surrogatepass")),
        st.dictionaries(
            st.sampled_from([*_ENV_KEYS, "bogus", "a b", "x\ny"]),
            st.one_of(
                st.integers(-5, 10**13),
                st.booleans(),
                st.floats(),
                MIXED_TEXT.map(lambda t: PLANTED + t),
                st.lists(st.one_of(st.integers(), MIXED_TEXT), max_size=4),
            ),
            max_size=6,
        ).map(
            lambda d: "\n".join(f"{json.dumps(k)} = {json.dumps(v)}" for k, v in d.items()).encode(
                "utf-8", "surrogatepass"
            )
        ),
    )
)
def test_config_file_loads_or_raises_config_error(cfg_dir: Path, body: bytes) -> None:
    path = cfg_dir / "config.toml"
    path.write_bytes(body)
    path.chmod(0o600)
    try:
        load_settings(path, environ=dict(BASE_ENV))
    except ConfigError as err:
        # A TOML/validation message must not echo a value from the file (it may hold a secret).
        _assert_config_error_is_safe(err, (PLANTED,))
