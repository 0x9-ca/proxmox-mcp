"""VERSIONING.md names the rule for output caps and shown values (HD-13).

Lowering an output cap, filtering the values shown, and adding an output field are minor-release
matters with an entry under "Security-relevant" in the change notes. The newest numbered
change-notes heading (an "Unreleased" section may sit above it) names the project version.
"""

from __future__ import annotations

import re
import tomllib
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


def test_newest_numbered_changelog_heading_is_the_project_version() -> None:
    lines = (_ROOT / "CHANGELOG.md").read_text(encoding="utf-8").splitlines()
    pattern = re.compile(r"## (\d+\.\d+\.\d+) \(\d{4}-\d{2}-\d{2}\)")
    match = next((m for m in map(pattern.fullmatch, lines) if m), None)
    assert match, "no heading of the form '## X.Y.Z (YYYY-MM-DD)'"
    project = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert match.group(1) == project["project"]["version"]
