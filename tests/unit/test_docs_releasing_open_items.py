"""The open-items list of RELEASING.md marks what is closed and keeps what is not (S6L-I3).

Items closed by the Sprint 6 close, the final Security pass and the release decisions of
2026-12-16 are ticked. One stays open on purpose: the final gate, which cannot be true inside
the commit it describes and is checked on the merge commit before the tag.
"""

from __future__ import annotations

from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]


def _items() -> list[str]:
    text = (_ROOT / "docs/RELEASING.md").read_text(encoding="utf-8")
    start = text.index("### Open items for the next release")
    block = text[start : text.index("## Cutting a release")]
    items: list[str] = []
    for line in block.splitlines():
        if line.startswith("- ["):
            items.append(line)
        elif items and line.startswith("      "):
            items[-1] += " " + line.strip()
    return items


def test_every_item_has_an_owner_and_a_source() -> None:
    items = _items()
    assert len(items) == 11
    for item in items:
        assert "Owner" in item, item[:60]
        assert "Source" in item, item[:60]


def test_only_the_final_gate_item_is_open() -> None:
    open_items = [i for i in _items() if i.startswith("- [ ]")]
    assert len(open_items) == 1
    assert "`make repro`" in open_items[0]
    assert "merge commit" in open_items[0]
    assert "before the tag" in open_items[0]


def test_version_and_environment_items_are_ticked() -> None:
    ticked = [i for i in _items() if i.startswith("- [x]")]
    assert any("The version and date" in i and "1.3.0" in i for i in ticked)
    assert any("through the environment" in i and "start-up warning" in i for i in ticked)


def test_the_closed_test_holes_are_ticked() -> None:
    ticked = [i for i in _items() if i.startswith("- [x]")]
    assert any("QT-S6-01" in i for i in ticked)
