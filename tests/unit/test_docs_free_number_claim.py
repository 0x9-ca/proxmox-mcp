"""The documents do not say the final free-number rule was checked live (T-267, HD-05).

Only an earlier form of the check was run through the product on a live node. The final rule was
run in the test suite against answers rebuilt from the recorded values. The tools reference and
the change notes say the same, and the change notes list it under Known limits.
"""

from __future__ import annotations

from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]


def _flat(name: str) -> str:
    return " ".join((_ROOT / name).read_text(encoding="utf-8").split())


def test_tools_reference_does_not_claim_a_live_check_of_the_final_rule() -> None:
    text = _flat("docs/TOOLS.md")
    assert "Checked live on PVE 8.4 and 9.3" not in text
    assert "final rule was run only in the test suite" in text


def test_changelog_known_limits_say_the_final_rule_was_not_run_live() -> None:
    text = _flat("CHANGELOG.md")
    start = text.index("### Known limits")
    assert "not been run on a live node in its final form" in text[start:]
    assert "No further lab window was run" in text[start:]
