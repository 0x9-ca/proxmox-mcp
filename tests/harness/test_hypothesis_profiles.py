"""The Hypothesis profiles of ``tests/conftest.py`` (QS-TEST-7).

Which examples a property test draws is decided by a profile that Hypothesis picks from
the environment. These tests pin what each one means, in a fresh interpreter, because the
profile of this process is whichever one this run happens to use.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

_PROBE = """
import json, sys
import tests.conftest  # registers the profiles
from hypothesis import settings
if len(sys.argv) > 1:
    settings.load_profile(sys.argv[1])
s = settings()
print(json.dumps({
    "profile": settings._current_profile,
    "derandomize": s.derandomize,
    "deadline": None if s.deadline is None else s.deadline.total_seconds(),
    "database": s.database is not None,
    "print_blob": s.print_blob,
    "max_examples": s.max_examples,
}))
"""


def _profile(env: dict[str, str], *argv: str) -> dict[str, object]:
    clean = {
        k: v
        for k, v in os.environ.items()
        if k not in {"CI", "GITHUB_ACTIONS", "FUZZ_EXAMPLES", "HYPOTHESIS_PROFILE"}
        and not k.startswith(("PROXMOX_MCP_", "PYTEST_", "TF_BUILD", "BUILDKITE", "CIRCLECI"))
    }
    done = subprocess.run(  # noqa: S603 - this interpreter, a fixed script
        [sys.executable, "-c", _PROBE, *argv],
        cwd=ROOT,
        env={**clean, **env},
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    found: dict[str, object] = json.loads(done.stdout)
    return found


@pytest.mark.parametrize("variable", ["CI", "GITHUB_ACTIONS"])
def test_a_ci_run_draws_the_same_examples_every_time(variable: str) -> None:
    assert _profile({variable: "true"}) == {
        "profile": "ci",
        "derandomize": True,
        "deadline": None,
        "database": False,
        "print_blob": True,
        "max_examples": 100,
    }


def test_a_local_run_explores_and_has_no_deadline() -> None:
    assert _profile({}) == {
        "profile": "default",
        "derandomize": False,
        "deadline": None,
        "database": True,
        "print_blob": True,
        "max_examples": 100,
    }


def test_the_fuzz_profile_takes_its_size_from_the_environment() -> None:
    found = _profile({"FUZZ_EXAMPLES": "1234"}, "fuzz")
    assert found["max_examples"] == 1234
    assert found["derandomize"] is False
    assert found["deadline"] is None
    assert found["print_blob"] is True
