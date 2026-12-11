"""Per-module coverage gate for security-critical modules (D-03 F-05; owned by QA).

Reads the ``.coverage`` data written by ``pytest --cov`` (line + branch, as
configured in pyproject.toml) and fails if any module in ``GATES`` is below
its threshold. A gated module with no data (not imported by any test) counts
as 0 %. Each module's QA task adds its own entry as the module lands.

Usage: ``python scripts/coverage_gate.py [.coverage]``. Exit status 0 when
every gate passes, 1 otherwise.
"""

from __future__ import annotations

import io
import sys
from pathlib import Path

import coverage
from coverage.exceptions import NoDataError, NoSource

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "src" / "proxmox_mcp"

# module file -> minimum combined line+branch coverage, in percent
GATES: dict[str, float] = {
    "errors.py": 90.0,  # T-029
    "validation.py": 90.0,  # T-022
    "output.py": 90.0,  # T-025
    "config.py": 90.0,  # T-020
    "auth.py": 90.0,  # T-021
    "tls.py": 90.0,  # T-023
    "audit.py": 90.0,  # T-024
    "logsetup.py": 90.0,  # T-041
    "policy.py": 90.0,  # D-03 F-05
    "client.py": 90.0,  # D-03 F-05
    "endpoints.py": 90.0,  # D-03 F-05
    "privcheck.py": 90.0,  # D-03 F-05
    "server.py": 90.0,  # D-03 F-05
    "task_tracker.py": 90.0,  # T-085
    "guards.py": 90.0,  # T-089
    "confirm.py": 90.0,  # T-100
    "target_guard.py": 90.0,  # T-116
    # tool modules (charter 90% rule); stub modules are gated so real code cannot land untested
    "tools/__init__.py": 90.0,
    "tools/_support.py": 90.0,
    "tools/_destroy.py": 90.0,  # T-101 to T-103
    "tools/_power.py": 90.0,  # T-081
    "tools/cluster.py": 90.0,
    "tools/server_status.py": 90.0,
    "tools/storage.py": 90.0,
    "tools/tasks.py": 90.0,
    "tools/snapshots.py": 90.0,
    "tools/qemu_read.py": 90.0,
    "tools/lxc_read.py": 90.0,
    "tools/qemu_config.py": 90.0,
    "tools/qemu_destroy.py": 90.0,
    "tools/qemu_power.py": 90.0,
    "tools/lxc_config.py": 90.0,
    "tools/lxc_destroy.py": 90.0,
    "tools/lxc_power.py": 90.0,
}


def module_percent(cov: coverage.Coverage, path: Path) -> float:
    try:
        return cov.report(include=[str(path)], file=io.StringIO(), show_missing=False)
    except (NoDataError, NoSource):
        return 0.0


def main(argv: list[str]) -> int:
    data_file = argv[1] if len(argv) > 1 else str(ROOT / ".coverage")
    cov = coverage.Coverage(data_file=data_file, config_file=str(ROOT / "pyproject.toml"))
    cov.load()
    failed = False
    for name, minimum in GATES.items():
        path = PKG / name
        if not path.is_file():
            sys.stderr.write(f"coverage gate: FAIL {name}: module file is missing\n")
            failed = True
            continue
        pct = module_percent(cov, path)
        ok = pct >= minimum
        failed = failed or not ok
        status = "ok  " if ok else "FAIL"
        sys.stderr.write(f"coverage gate: {status} {name}: {pct:.1f}% (minimum {minimum:.0f}%)\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
