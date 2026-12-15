"""A stuck test ends with a traceback, not a hang (T-233, RA-16, QS-TEST-18)."""

from __future__ import annotations

import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

HANG = """
    import time

    def test_ok():
        pass

    def test_stuck_here():
        time.sleep(60)
"""


def test_the_suite_sets_a_traceback_timeout_that_ends_the_process(
    pytestconfig: pytest.Config,
) -> None:
    timeout = float(pytestconfig.getini("faulthandler_timeout"))
    assert 0 < timeout <= 600
    assert pytestconfig.getini("faulthandler_exit_on_timeout") is True


@pytest.mark.parametrize("workers", [0, 2], ids=["serial", "xdist"])
def test_a_stuck_test_dumps_its_traceback_and_the_run_fails(tmp_path: Path, workers: int) -> None:
    (tmp_path / "test_hang.py").write_text(textwrap.dedent(HANG))
    argv = [
        sys.executable, "-m", "pytest", "-p", "no:cov", "-p", "no:cacheprovider",
        "-o", "faulthandler_timeout=2", "-o", "faulthandler_exit_on_timeout=true",
        "-n", str(workers),
    ]  # fmt: skip
    run = subprocess.run(  # noqa: S603 - this interpreter, our own file
        argv, cwd=tmp_path, capture_output=True, text=True, check=False, timeout=60
    )
    shown = run.stdout + run.stderr
    assert run.returncode != 0
    assert "Timeout (0:00:02)" in shown
    assert "test_stuck_here" in shown
    assert "time.sleep" in shown or "in test_stuck_here" in shown
