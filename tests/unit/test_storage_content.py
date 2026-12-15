"""The storage content helper (T-258, BK-17; security rulings sections 3.6, 4.5).

``storage_offers`` is the one place that decides whether a storage row offers a content kind.
Both consumers (the create-backup tool and the start-up and doctor classification) call it;
a test per consumer proves that, so a consumer that skips it fails.
"""

from __future__ import annotations

from typing import Any

import pytest

from proxmox_mcp.storage_content import (
    classify_storages,
    content_kinds,
    storage_active,
    storage_offers,
    storage_space,
    within_reserve,
)

GIB = 1024**3


def row(content: Any = "backup", **extra: Any) -> dict[str, Any]:
    return {
        "storage": "bk",
        "content": content,
        "active": 1,
        "total": 100 * GIB,
        "avail": 50 * GIB,
        **extra,
    }


@pytest.mark.parametrize("kind", ["backup", "images", "rootdir"])
def test_each_kind_is_offered_by_its_exact_token(kind: str) -> None:
    """Mutant: substring or prefix match instead of an exact token."""
    assert storage_offers(row(kind), kind)
    assert storage_offers(row(f"iso,{kind},vztmpl"), kind)
    assert storage_offers(row(f"{kind},iso"), kind)
    for near in (f"{kind}s", f"x{kind}", f"{kind}x", kind.upper(), f"{kind[:-1]}", f" {kind}"):
        assert not storage_offers(row(near), kind), near


def test_a_kind_that_is_absent_is_not_offered() -> None:
    assert not storage_offers(row("images,rootdir"), "backup")
    assert not storage_offers(row("backup"), "images")
    assert not storage_offers(row("backup,iso"), "rootdir")


@pytest.mark.parametrize(
    "content",
    [None, "", ",", "backup,", ",backup", "backup,,iso", "backup iso", "backup;iso", 5, True,
     ["backup"], {"backup": 1}, b"backup", "backup\n", "a" * 200, "backup,iso\x00",
     ",".join(["iso"] * 40)],
)  # fmt: skip
def test_missing_empty_or_unparsable_content_offers_nothing(content: Any) -> None:
    """Mutant: an empty or unparsable list is treated as 'offers it' or as 'offers all'."""
    assert content_kinds(row(content)) is None
    for kind in ("backup", "images", "rootdir"):
        assert not storage_offers(row(content), kind)


def test_a_row_without_content_offers_nothing() -> None:
    r = row()
    del r["content"]
    assert content_kinds(r) is None
    assert not storage_offers(r, "backup")


def test_unknown_but_well_formed_tokens_are_kept_and_ignored() -> None:
    assert content_kinds(row("backup,futurekind")) == frozenset({"backup", "futurekind"})


@pytest.mark.parametrize("value", [1, True])
def test_active_is_one_or_true(value: Any) -> None:
    assert storage_active(row(active=value))


@pytest.mark.parametrize("value", [0, False, None, "1", "true", 2, -1, 1.0, [1]])
def test_anything_else_is_not_active(value: Any) -> None:
    """Mutant: truthiness instead of the exact test."""
    assert not storage_active(row(active=value))
    r = row()
    del r["active"]
    assert not storage_active(r)


def test_space_is_total_and_avail() -> None:
    assert storage_space(row()) == (100 * GIB, 50 * GIB)
    assert storage_space(row(avail=0)) == (100 * GIB, 0)


@pytest.mark.parametrize(
    "extra",
    [
        {"total": None}, {"avail": None}, {"total": "100"}, {"avail": "5"}, {"total": True},
        {"avail": True}, {"total": 0}, {"total": -5}, {"avail": -1}, {"total": 1.5},
        {"avail": 1.5}, {"avail": 101 * GIB}, {"total": [1]},
    ],
)  # fmt: skip
def test_unreadable_or_inconsistent_space_is_none(extra: dict[str, Any]) -> None:
    """Mutants: bool accepted as int; a string accepted; avail above total accepted."""
    assert storage_space(row(**extra)) is None


def test_missing_size_fields_are_none() -> None:
    for key in ("total", "avail"):
        r = row()
        del r[key]
        assert storage_space(r) is None


def test_the_reserve_is_strictly_below_five_percent() -> None:
    """Mutants: <= instead of <; 5 replaced by another number."""
    assert within_reserve(100, 4)
    assert not within_reserve(100, 5)  # at the boundary: allowed
    assert not within_reserve(100, 6)
    assert within_reserve(1000, 49)
    assert not within_reserve(1000, 50)
    assert within_reserve(100, 0)


def named(name: str, content: Any) -> dict[str, Any]:
    return {"storage": name, "content": content}


def test_classification_counts_mixed_and_unclassified_only() -> None:
    rows = [
        named("a1", "backup,images"),
        named("b2", "backup,rootdir"),
        named("c3", "backup"),
        named("d4", "images,rootdir"),
        named("e5", None),
        named("f6", "backup,,iso"),
        named("other", "backup,images"),  # not listed: ignored
    ]
    listed = {"a1", "b2", "c3", "d4", "e5", "f6", "g7"}  # g7: no row at all
    got = classify_storages(listed, rows)
    assert (got.mixed, got.unclassified) == (2, 3)


def test_a_mixed_row_on_any_node_counts_once() -> None:
    rows = [named("a1", "backup"), named("a1", "backup,images"), named("a1", "backup")]
    got = classify_storages({"a1"}, rows)
    assert (got.mixed, got.unclassified) == (1, 0)


def test_one_unreadable_row_leaves_the_storage_unclassified() -> None:
    rows = [named("a1", "backup"), named("a1", None)]
    got = classify_storages({"a1"}, rows)
    assert (got.mixed, got.unclassified) == (0, 1)


def test_classification_uses_the_shared_offers_helper(monkeypatch: pytest.MonkeyPatch) -> None:
    """BK-17, consumer 2. Mutant: the classifier parses ``content`` itself."""
    import proxmox_mcp.storage_content as module

    asked: list[str] = []

    def spy(row: Any, kind: str) -> bool:
        asked.append(kind)
        return False

    monkeypatch.setattr(module, "storage_offers", spy)
    got = classify_storages({"a1"}, [named("a1", "backup,images")])
    assert "backup" in asked
    assert got.mixed == 0  # the spy said no: nothing else decided it
