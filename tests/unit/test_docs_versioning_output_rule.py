"""VERSIONING.md names the rule for output caps and shown values (HD-13).

Lowering an output cap, filtering the values shown, and adding an output field are minor-release
matters with an entry under "Security-relevant" in the change notes. The change notes keep the
"Unreleased" heading until the release is cut.
"""

from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]


def test_versioning_names_the_output_cap_rule() -> None:
    text = " ".join((_ROOT / "docs/VERSIONING.md").read_text(encoding="utf-8").split()).lower()
    assert "lowering an output cap" in text
    assert "filtering the values shown" in text
    assert "adding an output field" in text
    rule = text[text.index("lowering an output cap") :][:600]
    assert "minor" in rule
    assert "security-relevant" in rule


def test_changelog_head_is_unreleased_with_no_number_or_date() -> None:
    lines = (_ROOT / "CHANGELOG.md").read_text(encoding="utf-8").splitlines()
    first = next(line for line in lines if line.startswith("## "))
    assert first == "## Unreleased"
    assert not re.search(r"\d", first)
