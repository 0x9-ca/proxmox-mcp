"""The per-module coverage gate must enforce line and branch coverage separately (T-131)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

import coverage
import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "coverage_gate.py"

SUBJECT = """\
def f(x):
    if x:
        y = 1
    else:
        y = 2
    return y
"""


def _load_gate() -> Any:
    spec = importlib.util.spec_from_file_location("coverage_gate_under_test", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _measure(tmp_path: Path, calls: list[bool]) -> tuple[coverage.Coverage, Path]:
    subject = tmp_path / "subject_mod.py"
    subject.write_text(SUBJECT)
    cov = coverage.Coverage(data_file=str(tmp_path / ".cov"), branch=True, config_file=False)
    cov.start()
    try:
        spec = importlib.util.spec_from_file_location("subject_mod", subject)
        assert spec is not None
        assert spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for arg in calls:
            mod.f(arg)
    finally:
        cov.stop()
    cov.save()
    return cov, subject


def test_one_sided_branch_is_reported_separately_from_lines(tmp_path: Path) -> None:
    """Only the true arm runs: some lines miss, and the untaken branch drags branch % down."""
    gate = _load_gate()
    cov, subject = _measure(tmp_path, [True])
    line, branch = gate.module_percents(cov, subject)
    assert branch == pytest.approx(50.0)
    assert line == pytest.approx(80.0)  # 4 of 5 statements: 'y = 2' never ran


def test_both_arms_taken_is_full_coverage(tmp_path: Path) -> None:
    gate = _load_gate()
    cov, subject = _measure(tmp_path, [True, False])
    assert gate.module_percents(cov, subject) == (100.0, 100.0)


def test_check_fails_when_branch_below_minimum_even_if_lines_pass(tmp_path: Path) -> None:
    gate = _load_gate()
    cov, subject = _measure(tmp_path, [True])
    name = subject.name
    gate.PKG = subject.parent  # point the gate at the throwaway module
    # lines 80% >= 80 but branch 50% < 80; only a separate branch threshold rejects it.
    assert gate.check(cov, [name], min_line=80.0, min_branch=80.0) is False
    assert gate.check(cov, [name], min_line=80.0, min_branch=50.0) is True


def test_unmeasured_module_counts_as_zero(tmp_path: Path) -> None:
    gate = _load_gate()
    cov, _ = _measure(tmp_path, [True, False])
    other = tmp_path / "never_imported.py"
    other.write_text(SUBJECT)
    assert gate.module_percents(cov, other) == (0.0, 0.0)


def test_every_source_module_is_gated() -> None:
    gate = _load_gate()
    names = gate.gated_modules()
    assert "tools/_config.py" in names
    assert "__main__.py" in names
    assert not any("__pycache__" in n for n in names)
