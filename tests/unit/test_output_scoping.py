"""Identifier-valued output fields: a value over the cap is never cut short (T-256).

The caps below are literals on purpose: they are written out here, not imported from
``src/``, so widening one in the source fails these tests.
"""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from proxmox_mcp.errors import UpstreamDataError
from proxmox_mcp.output import (
    TRUNCATION_MARKER,
    BackupVolidStr,
    NodeIdStr,
    PoolIdStr,
    SnapshotIdStr,
    TaskIdStr,
    UntrustedRecord,
    UpidStr,
    VolidStr,
)

# (type, cap) for every identifier type. Literals, not read from src/.
IDENTIFIER_TYPES: list[tuple[Any, int]] = [
    (NodeIdStr, 63),
    (SnapshotIdStr, 40),
    (PoolIdStr, 64),
    (TaskIdStr, 128),
    (UpidStr, 256),
    (VolidStr, 256),
    (BackupVolidStr, 200),
]


def _record_for(tp: Any) -> type[UntrustedRecord]:
    class Rec(UntrustedRecord):
        ident: tp  # type: ignore[valid-type]
        other: int = 0

    return Rec


@pytest.mark.parametrize(("tp", "cap"), IDENTIFIER_TYPES, ids=lambda v: getattr(v, "__name__", v))
def test_identifier_at_the_cap_is_kept_whole(tp: Any, cap: int) -> None:
    rec = _record_for(tp).from_upstream({"ident": "a" * cap})
    assert rec.ident == "a" * cap  # type: ignore[attr-defined]


@pytest.mark.parametrize(("tp", "cap"), IDENTIFIER_TYPES, ids=lambda v: getattr(v, "__name__", v))
@pytest.mark.parametrize("extra", [1, 2, 500])
def test_identifier_over_the_cap_is_refused_not_clipped(tp: Any, cap: int, extra: int) -> None:
    model = _record_for(tp)
    with pytest.raises(UpstreamDataError):
        model.from_upstream({"ident": "a" * (cap + extra)})
    # The refusal is the only outcome: no variant of the value is ever returned.
    assert model.from_upstream_or_drop({"ident": "a" * (cap + extra)}) is None


@pytest.mark.parametrize(("tp", "cap"), IDENTIFIER_TYPES, ids=lambda v: getattr(v, "__name__", v))
def test_identifier_hidden_characters_are_removed_before_the_length_check(
    tp: Any, cap: int
) -> None:
    # Zero-width characters beyond the cap vanish; what is left fits, and is not marked.
    raw = "a" * cap + "​" * 50
    rec = _record_for(tp).from_upstream({"ident": raw})
    assert rec.ident == "a" * cap  # type: ignore[attr-defined]
    assert TRUNCATION_MARKER not in rec.ident  # type: ignore[attr-defined]


@pytest.mark.parametrize(("tp", "cap"), IDENTIFIER_TYPES, ids=lambda v: getattr(v, "__name__", v))
def test_identifier_schema_shows_the_cap(tp: Any, cap: int) -> None:
    schema = _record_for(tp).model_json_schema()
    assert schema["properties"]["ident"]["maxLength"] == cap


def test_drop_helper_returns_the_record_when_all_is_well() -> None:
    model = _record_for(NodeIdStr)
    rec = model.from_upstream_or_drop({"ident": "pve1", "other": 3})
    assert rec is not None
    assert (rec.ident, rec.other) == ("pve1", 3)  # type: ignore[attr-defined]


def test_drop_helper_still_raises_for_any_other_defect() -> None:
    model = _record_for(NodeIdStr)
    with pytest.raises(UpstreamDataError):
        model.from_upstream_or_drop({"ident": "pve1", "other": "not a number"})
    # An over-long value next to another defect is not a clean drop either.
    with pytest.raises(UpstreamDataError):
        model.from_upstream_or_drop({"ident": "a" * 500, "other": "not a number"})
    with pytest.raises(UpstreamDataError):
        model.from_upstream_or_drop({"other": 1})  # missing identifier
    with pytest.raises(UpstreamDataError):
        model.from_upstream_or_drop({"ident": ["pve1"]})  # wrong type
    with pytest.raises(UpstreamDataError):
        model.from_upstream_or_drop("not a mapping")


def test_drop_helper_does_not_chain_the_raw_value() -> None:
    model = _record_for(NodeIdStr)
    secret_like = "tok" + "x" * 80
    try:
        model.from_upstream_or_drop({"ident": secret_like, "other": "bad"})
    except UpstreamDataError as exc:
        assert exc.__cause__ is None
        assert exc.__suppress_context__
        assert secret_like not in repr(exc)
    else:  # pragma: no cover
        pytest.fail("expected UpstreamDataError")


def test_a_validation_error_from_the_model_itself_is_not_an_identifier_drop() -> None:
    model = _record_for(NodeIdStr)
    with pytest.raises(ValidationError):
        model.model_validate({"ident": "a" * 64})
