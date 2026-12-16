"""The security documents say what the clone tools reveal about hidden guests (T-267, HD-12).

A holder of the clone switch can learn whether a number is in use, one bit per number, also when
the guest that holds it is outside the scope. The caller-chosen pool set-up is closed by an
argument check; the rest is a documented limit, accepted by the repository owner on 2026-12-16.
The threat model, the requirement text and the attack-surface map say the same, and none of them
still calls the decision pending.
"""

from __future__ import annotations

from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]


def _flat(name: str) -> str:
    return " ".join((_ROOT / name).read_text(encoding="utf-8").split())


def test_threat_model_states_the_occupancy_residual() -> None:
    text = _flat("docs/security/THREAT_MODEL.md")
    start = text.index("T-CLONE-1")
    entry = text[start : start + 2500]
    for phrase in (
        "one bit per number",
        "outside the token's scope",
        "learns nothing else",
        "`pool` argument is refused when `allowed_pools` is not set",
        "accepted by the repository owner on 2026-12-16",
        "no number range",
        "environment",
    ):
        assert phrase in entry, phrase


def test_no_security_document_calls_the_decision_pending() -> None:
    req = _flat("docs/security/SECURITY_REQUIREMENTS.md")
    assert "until it is made it is an open item" not in req
    assert "accepted by the repository owner on 2026-12-16" in req
    surface = _flat("docs/security/ATTACK_SURFACE.md")
    assert "Needs a ruling before the tag" not in surface
    assert "No dated Security ruling for the Sprint 6 form of AS-6" not in surface
