"""Per-module coverage gate for security-critical modules (D-03 F-05; owned by QA).

Reads the ``.coverage`` data written by ``pytest --cov`` (line + branch, as
configured in pyproject.toml) and fails if any module under src/proxmox_mcp is
below the line or the branch threshold. A module with no data (not imported by
any test) counts as 0 %.

Usage: ``python scripts/coverage_gate.py [.coverage]``. Exit status 0 when
every gate passes, 1 otherwise.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

import coverage
from coverage.exceptions import NoDataError, NoSource

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "src" / "proxmox_mcp"

# Minimum line coverage and minimum branch coverage, in percent, applied to every
# module (T-131, SR-39). Line and branch are enforced separately: a combined figure
# would let a fully-covered line set hide untested branches.
MIN_LINE = 90.0
MIN_BRANCH = 90.0


def gated_modules() -> list[str]:
    """Every module under the package, so a new file cannot land ungated (T-131)."""
    return sorted(p.relative_to(PKG).as_posix() for p in PKG.rglob("*.py"))


def module_percents(cov: coverage.Coverage, path: Path) -> tuple[float, float]:
    """Return (line %, branch %) for one file. No data counts as 0 %; no branches as 100 %."""
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "cov.json"
        try:
            cov.json_report(include=[str(path)], outfile=str(report))
        except (NoDataError, NoSource):
            return 0.0, 0.0
        files = json.loads(report.read_text())["files"]
    if not files:
        return 0.0, 0.0
    summary = next(iter(files.values()))["summary"]
    stmts = summary["num_statements"]
    branches = summary["num_branches"]
    line = 100.0 * summary["covered_lines"] / stmts if stmts else 100.0
    branch = 100.0 * summary["covered_branches"] / branches if branches else 100.0
    return line, branch


def check(cov: coverage.Coverage, modules: list[str], min_line: float, min_branch: float) -> bool:
    """Write one line per module to stderr; return True when every module passes."""
    passed = True
    for name in modules:
        line, branch = module_percents(cov, PKG / name)
        ok = line >= min_line and branch >= min_branch
        passed = passed and ok
        status = "ok  " if ok else "FAIL"
        sys.stderr.write(
            f"coverage gate: {status} {name}: line {line:.1f}% (min {min_line:.0f}%), "
            f"branch {branch:.1f}% (min {min_branch:.0f}%)\n"
        )
    return passed


def main(argv: list[str]) -> int:
    data_file = argv[1] if len(argv) > 1 else str(ROOT / ".coverage")
    cov = coverage.Coverage(data_file=data_file, config_file=str(ROOT / "pyproject.toml"))
    cov.load()
    return 0 if check(cov, gated_modules(), MIN_LINE, MIN_BRANCH) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
