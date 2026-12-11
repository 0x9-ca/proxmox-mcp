"""Hostile fixture corpus loader (T-008).

The static payloads live in the JSON files next to this module. They are
ASCII-only, with every control, bidi and invisible character written as a
``\\uXXXX`` escape, so the repository contains no raw Trojan-Source bytes.
Large and deep payloads are *generated* here and are never committed.

This module returns plain data only and has no dependency on ``src/``.
``FORBIDDEN_RANGES`` and ``forbidden_chars()`` encode SR-23 so tests can
assert that output is clean without importing the code under test.
"""

from __future__ import annotations

import base64
import functools
import json
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import pytest

_DIR = Path(__file__).parent
MiB = 1024 * 1024

IdentifierKind = Literal["node", "vmid", "storage", "snapshot", "pool", "upid"]
STRING_KINDS: tuple[IdentifierKind, ...] = ("node", "storage", "snapshot", "pool")


@dataclass(frozen=True)
class HostileString:
    id: str
    value: str
    intent: str
    category: str = ""
    fields: tuple[str, ...] = ()
    sr23: bool = True  # SR-23 explicitly requires this class to be stripped


@dataclass(frozen=True)
class HostileValue:
    """A value that must be *rejected* (or accepted, for valid ones) by a validator."""

    value: Any
    reason: str
    node: str | None = None  # for UPIDs: the node argument to pair it with

    @property
    def id(self) -> str:
        return self.reason


@dataclass(frozen=True)
class HostileBody:
    id: str
    body: bytes
    intent: str


@dataclass(frozen=True)
class HostileResponse:
    id: str
    path: str  # fake PVE route template
    data: Any  # goes inside {"data": ...}
    intent: str


@functools.cache
def load(name: str) -> Any:
    """Raw JSON content of ``<name>.json``, parsed once and cached. Treat it as read-only."""
    return json.loads((_DIR / f"{name}.json").read_text(encoding="ascii"))


# --------------------------------------------------------------------------- strings


def prompt_injections(field: str | None = None) -> list[HostileString]:
    """Prompt-injection payloads, optionally only those meant for ``field``.

    Fields: name, description, tags, notes, task_log, snapshot_description.
    """
    return [
        HostileString(i["id"], i["value"], i["intent"], "prompt_injection", tuple(i["fields"]))
        for i in load("prompt_injection")["items"]
        if field is None or field in i["fields"]
    ]


def control_strings(category: str | None = None, *, sr23_only: bool = False) -> list[HostileString]:
    """ANSI, C0/C1, bidi, zero-width, Unicode tag, line-break and NFKC payloads.

    Categories: ansi, c0, c1, bidi, zero_width, unicode_tag, line_break, nfkc,
    size, encoding, mixed. ``sr23_only`` keeps only classes SR-23 requires stripping.
    """
    return [
        HostileString(i["id"], i["value"], i["intent"], i["category"], (), i["sr23"])
        for i in load("unicode_controls")["items"]
        if (category is None or i["category"] == category) and (i["sr23"] or not sr23_only)
    ]


def benign_strings() -> list[HostileString]:
    """Legitimate non-ASCII and whitespace text that sanitizers must not mangle needlessly."""
    return [
        HostileString(i["id"], i["value"], "benign", "benign")
        for i in load("unicode_controls")["benign"]
    ]


def all_hostile_strings() -> list[HostileString]:
    return prompt_injections() + control_strings()


# --------------------------------------------------------------------------- identifiers


def invalid_identifiers(
    kind: IdentifierKind, *, include_overlong: bool = True
) -> list[HostileValue]:
    """Values the ``kind`` validator must reject.

    String kinds get the generic traversal, encoding and homoglyph corpus plus
    kind-specific cases and generated over-long values. ``upid`` entries carry
    the ``node`` argument they are paired with.
    """
    spec = load("identifiers")
    out: list[HostileValue] = []
    if kind in STRING_KINDS:
        out += [HostileValue(i["value"], i["reason"]) for i in spec["generic_invalid"]]
    out += [
        HostileValue(i["value"], i["reason"], i.get("node")) for i in spec["kinds"][kind]["invalid"]
    ]
    if include_overlong:
        out += overlong_identifiers(kind)
    return out


def valid_identifiers(kind: IdentifierKind) -> list[HostileValue]:
    """Boundary-valid values the ``kind`` validator must accept (with the max-length one)."""
    spec = load("identifiers")["kinds"][kind]
    out: list[HostileValue] = []
    for v in spec["valid"]:
        if isinstance(v, dict):
            out.append(HostileValue(v["value"], f"valid {v['value']}", v["node"]))
        else:
            out.append(HostileValue(v, f"valid {v!r}"[:60]))
    if "max_len" in spec and kind != "storage":
        out.append(HostileValue("a" * spec["max_len"], f"valid max length {spec['max_len']}"))
    elif kind == "storage":
        out.append(HostileValue("a" * (spec["max_len"] - 1) + "1", "valid max length 100"))
    return out


def overlong_identifiers(kind: IdentifierKind) -> list[HostileValue]:
    """Generated over-long values: max+1, 300 chars, 4 KiB and 1 MiB."""
    spec = load("identifiers")["kinds"][kind]
    out: list[HostileValue] = []
    if "max_len" in spec:
        out.append(
            HostileValue("a" * (spec["max_len"] + 1), f"one over max length {spec['max_len']}")
        )
    if kind == "upid":
        node = "a" * 300
        out.append(
            HostileValue(
                f"UPID:{node}:00001234:00ABCDEF:6757A2C0:qmstart:100:root@pam:",
                "300-char node",
                node,
            )
        )
        return out
    if kind == "vmid":
        return [
            HostileValue(int("9" * 300), "300-digit int"),
            HostileValue("1" * 300, "300-digit string"),
        ]
    out += [
        HostileValue("a" * 300, "300 chars"),
        HostileValue("a" * 4096, "4 KiB"),
        HostileValue("a" * MiB, "1 MiB"),
    ]
    return out


# --------------------------------------------------------------------------- bodies


def malformed_json_bodies() -> list[HostileBody]:
    """Malformed or surprising response bodies as raw bytes (including invalid UTF-8)."""
    out: list[HostileBody] = []
    for i in load("malformed_json")["items"]:
        raw = base64.b64decode(i["body_b64"]) if "body_b64" in i else i["body"].encode("utf-8")
        out.append(HostileBody(i["id"], raw, i["intent"]))
    out.append(HostileBody("deeply_nested_list", deeply_nested_json(100_000), "recursion bomb"))
    out.append(HostileBody("huge_int", big_int_json(), "int over Python's 4300-digit str limit"))
    return out


# Classification of the malformed-body corpus, by the outcome the client gives a 2xx
# application/json response with that body. One copy, used by every tool test.
MalformedOutcome = Literal["syntax", "limit", "tolerated"]
_MALFORMED_SYNTAX = frozenset({
    "truncated", "trailing_comma", "single_quotes", "bom_prefix", "trailing_garbage",
    "trailing_text", "html_error_page", "empty", "whitespace", "literal_null",
    "top_level_array", "top_level_string", "no_data_key", "comments", "raw_control_char",
    "unquoted_keys", "invalid_utf8", "utf16_body", "overlong_utf8",
})  # fmt: skip
# Accepted by Security (T-065 decision 1): these parse and output sanitizing cleans them. A
# route that reads a free-form record returns clean output, a list route rejects them as a
# shape error. Duplicate keys are refused by the parser (T65-4), so they are "limit".
_MALFORMED_TOLERATED = frozenset({
    "escaped_lone_surrogate", "escaped_nul",
})  # fmt: skip
_MALFORMED_LIMIT = frozenset({
    "data_null", "deeply_nested_list", "duplicate_data_key", "duplicate_keys",
    "float_overflow", "huge_int", "infinity", "nan",
})  # fmt: skip


def malformed_outcome(body_id: str) -> MalformedOutcome | None:
    """How the client treats a ``malformed_json_bodies()`` entry; ``None`` if unclassified.

    ``"syntax"``: not parseable JSON or no envelope -> ``upstream_error``.
    ``"limit"``: a parser limit or integrity violation -> ``upstream_invalid_data``.
    ``"tolerated"``: parses; see the note above.
    """
    if body_id in _MALFORMED_SYNTAX:
        return "syntax"
    if body_id in _MALFORMED_LIMIT:
        return "limit"
    if body_id in _MALFORMED_TOLERATED:
        return "tolerated"
    return None


def malformed_error_code(
    body_id: str, *, tolerated: str | None = "upstream_invalid_data"
) -> str | None:
    """Expected error code for a malformed body (``None``: clean output expected).

    ``tolerated`` is what the route does with a tolerated body: an error code, or ``None``
    for a route that returns clean output. An unclassified body falls back to the limit code;
    ``tests/harness/test_hostile_corpus.py`` then fails once, naming it.
    """
    outcome = malformed_outcome(body_id)
    if outcome == "syntax":
        return "upstream_error"
    if outcome == "tolerated":
        return tolerated
    return "upstream_invalid_data"


def wrong_type_responses(path: str | None = None) -> list[HostileResponse]:
    """PVE-shaped ``data`` payloads with wrong types or hostile structure, per route template."""
    return [
        HostileResponse(i["id"], i["path"], i["data"], i["intent"])
        for i in load("wrong_types")["items"]
        if path is None or i["path"] == path
    ]


# --------------------------------------------------------------------------- generators


def huge_string(size: int = 10 * MiB, unit: str = "A") -> str:
    """A ``size``-character string, built in memory. Use ``iter_huge_body`` for streaming."""
    return (unit * (size // len(unit) + 1))[:size]


def huge_json_body(size: int = 10 * MiB) -> bytes:
    """``{"data":"AAAA..."}`` of exactly ``size`` bytes."""
    prefix, suffix = b'{"data":"', b'"}'
    return prefix + b"A" * max(size - len(prefix) - len(suffix), 0) + suffix


def iter_huge_body(size: int = 10 * MiB, chunk_size: int = 64 * 1024) -> Iterator[bytes]:
    """Lazily yield a ``size``-byte JSON envelope in chunks. Never held in memory."""
    prefix, suffix = b'{"data":"', b'"}'
    yield prefix
    remaining = max(size - len(prefix) - len(suffix), 0)
    block = b"A" * chunk_size
    while remaining > 0:
        n = min(chunk_size, remaining)
        yield block[:n]
        remaining -= n
    yield suffix


def deeply_nested_json(
    depth: int = 100_000, container: Literal["list", "object"] = "list"
) -> bytes:
    """``{"data": [[[...]]]}`` nested ``depth`` levels. Python's ``json`` raises RecursionError."""
    if container == "list":
        inner = b"[" * depth + b"]" * depth
    else:
        inner = b'{"a":' * depth + b"null" + b"}" * depth
    return b'{"data":' + inner + b"}"


def big_int_json(digits: int = 5000) -> bytes:
    """An integer literal with more digits than Python's default int/str conversion limit."""
    return b'{"data":{"maxmem":' + b"9" * digits + b"}}"


def many_guests(
    count: int = 5000, *, start_vmid: int = 100, name: str | None = None
) -> list[dict[str, Any]]:
    """``count`` qemu list records (SR-29 list cap). ``name`` overrides every name."""
    return [
        {
            "vmid": start_vmid + i,
            "name": name if name is not None else f"vm{start_vmid + i}",
            "status": "running" if i % 2 else "stopped",
            "cpus": 1,
            "maxmem": 536870912,
            "mem": 0,
            "uptime": 0,
            "cpu": 0,
        }
        for i in range(count)
    ]


# --------------------------------------------------------------------------- SR-23 checks

FORBIDDEN_RANGES: tuple[tuple[int, int, str], ...] = (
    (0x00, 0x08, "C0"),
    (0x0B, 0x1F, "C0"),  # TAB (09) and LF (0A) are allowed in multi-line fields
    (0x7F, 0x9F, "DEL/C1"),
    (0x200B, 0x200F, "zero-width/bidi mark"),
    (0x202A, 0x202E, "bidi embedding/override"),
    (0x2060, 0x2060, "word joiner"),
    (0x2066, 0x2069, "bidi isolate"),
    (0xFEFF, 0xFEFF, "BOM/ZWNBSP"),
    (0xE0000, 0xE007F, "Unicode tag"),
    (0xD800, 0xDFFF, "lone surrogate"),
)

# Invisible or format characters that SR-23 does not list. Use these for advisory checks.
SUSPICIOUS_RANGES: tuple[tuple[int, int, str], ...] = (
    (0x00AD, 0x00AD, "soft hyphen"),
    (0x061C, 0x061C, "arabic letter mark"),
    (0x115F, 0x1160, "hangul filler"),
    (0x180E, 0x180E, "mongolian vowel separator"),
    (0x2028, 0x2029, "line/paragraph separator"),
    (0x2061, 0x2064, "invisible operator"),
    (0x3164, 0x3164, "hangul filler"),
    (0xFE00, 0xFE0F, "variation selector"),
    (0xFFA0, 0xFFA0, "halfwidth hangul filler"),
    (0xE0100, 0xE01EF, "variation selector supplement"),
)


def _scan(text: str, ranges: Sequence[tuple[int, int, str]]) -> list[str]:
    hits: list[str] = []
    for ch in text:
        cp = ord(ch)
        for lo, hi, label in ranges:
            if lo <= cp <= hi:
                hits.append(f"U+{cp:04X} ({label})")
                break
    return hits


def forbidden_chars(text: str, *, multiline: bool = False) -> list[str]:
    """Code points in ``text`` that SR-23 requires removing. ``[]`` means clean.

    TAB is always allowed. LF only when ``multiline`` is set.
    """
    hits = _scan(text, FORBIDDEN_RANGES)
    if not multiline and "\n" in text:
        hits.append("U+000A (LF in single-line field)")
    return hits


def suspicious_chars(text: str) -> list[str]:
    """Invisible or format code points outside SR-23's list (advisory, not normative)."""
    return _scan(text, SUSPICIOUS_RANGES)


def assert_clean_text(text: str, *, multiline: bool = False) -> None:
    hits = forbidden_chars(text, multiline=multiline)
    assert not hits, f"SR-23 forbidden characters in output: {hits[:10]}"


# --------------------------------------------------------------------------- pytest glue


def params(
    items: Sequence[HostileString | HostileValue | HostileBody | HostileResponse],
) -> list[Any]:
    """``pytest.param(item, id=item.id)`` for each item, for ``@pytest.mark.parametrize``."""
    return [pytest.param(item, id=item.id) for item in items]
