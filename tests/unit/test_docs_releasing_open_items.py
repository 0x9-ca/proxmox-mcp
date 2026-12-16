"""The open-items list of RELEASING.md marks what is closed and keeps what is not (S6L-I3).

Items closed by the Sprint 6 close and the final Security pass are ticked. Five stay open on
purpose: the version number and date, the three documentation corrections, the backlog
corrections, the confirmation of the environment-settings item, and the final gate on the
commit to tag.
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


def test_only_the_five_expected_items_are_open() -> None:
    open_items = [i for i in _items() if i.startswith("- [ ]")]
    assert len(open_items) == 5
    joined = " ".join(open_items)
    assert "The version and date" in joined
    assert "documentation corrections" in joined
    assert "Backlog corrections" in joined
    assert "environment" in joined
    assert "`make repro`" in joined


def test_the_closed_test_holes_are_ticked() -> None:
    ticked = [i for i in _items() if i.startswith("- [x]")]
    assert any("QT-S6-01" in i for i in ticked)
