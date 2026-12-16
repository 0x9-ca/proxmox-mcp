"""Every reference in the traceability document must name something that exists (T-130, HD-01).

The gate in ``scripts/check_traceability.py`` reads the bullets that start ``- Code:`` and
``- Tests:``. A bullet that carries a story tag (``- Tests (T-256.2b):``) is not read, so a
renamed test named there went unnoticed. These tests resolve the references of every ``Code`` and
``Tests`` bullet, tagged or not, with the gate's own resolver.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "check_traceability.py"

# Any bullet label that starts with Code or Tests, with an optional tag before the colon.
_ANY_BULLET_RE = re.compile(r"^- (?:Code|Tests)\b[^:\n]*:(.*(?:\n  .*)*)", re.MULTILINE)


def _load_gate() -> Any:
    spec = importlib.util.spec_from_file_location("check_traceability_under_test", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def unresolved(text: str) -> list[str]:
    """References in tagged and untagged Code and Tests bullets that do not resolve."""
    gate = _load_gate()
    cache: dict[Path, set[str]] = {}
    problems: list[str] = []
    for bullet in _ANY_BULLET_RE.finditer(text):
        for rel, symbol in gate._REF_RE.findall(bullet.group(1)):
            error = gate._check_ref(rel, symbol, cache)
            if error is not None:
                problems.append(error)
    return problems


def test_every_reference_of_every_code_and_tests_bullet_resolves() -> None:
    """Kills the mutant that puts back a reference to a test that no longer exists.

    The document at ``docs/security/TRACEABILITY.md`` is read whole, tagged bullets included.
    """
    text = (ROOT / "docs" / "security" / "TRACEABILITY.md").read_text(encoding="utf-8")
    assert unresolved(text) == []


def test_the_resolver_reports_a_missing_test_in_a_tagged_bullet() -> None:
    """The check above is not vacuous: a tagged bullet with a missing name is reported."""
    doc = (
        "- Tests (T-256): `tests/security/test_label_clip.py::no_such_test_exists`, "
        "`tests/security/test_label_clip.py::test_a_label_one_over_its_cap_is_cut_to_the_cap_and_marked`\n"
        "- Code (T-256.2b): `src/proxmox_mcp/output.py::NoSuchName`\n"
    )
    assert unresolved(doc) == [
        "tests/security/test_label_clip.py::no_such_test_exists: not defined",
        "src/proxmox_mcp/output.py::NoSuchName: not defined",
    ]
