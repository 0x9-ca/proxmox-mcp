"""Fail if a direct dependency is not documented in docs/DEPENDENCIES.md (SR-38, T-009).

Checks every name in ``[project.dependencies]`` and every ``[dependency-groups]``
group of ``pyproject.toml``. A dependency counts as documented when its name
appears in backticks (e.g. ``hypothesis``) in docs/DEPENDENCIES.md. Names are
compared after PEP 503 normalization, so ``Foo_Bar`` matches ``foo-bar``.

Usage: ``python scripts/check_deps_documented.py [pyproject.toml] [DEPENDENCIES.md]``.
Exit status 0 when all are documented, 1 otherwise.
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_BACKTICK_RE = re.compile(r"`([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^`\]]*\])?`")


def normalize(name: str) -> str:
    """PEP 503 normalized project name."""
    return re.sub(r"[-_.]+", "-", name).lower()


def requirement_name(requirement: str) -> str:
    match = _NAME_RE.match(requirement)
    if match is None:
        raise ValueError(f"cannot parse requirement {requirement!r}")  # noqa: TRY003
    return normalize(match.group(1))


def declared_dependencies(pyproject: dict[str, object]) -> dict[str, str]:
    """Map normalized name -> where it is declared."""
    found: dict[str, str] = {}
    project = pyproject.get("project", {})
    groups = pyproject.get("dependency-groups", {})
    if not isinstance(project, dict) or not isinstance(groups, dict):
        raise TypeError("unexpected pyproject.toml shape")  # noqa: TRY003
    for req in project.get("dependencies", []):
        found[requirement_name(req)] = "project.dependencies"
    for group, reqs in groups.items():
        for req in reqs:
            if isinstance(req, str):  # skip {include-group = ...} tables
                found.setdefault(requirement_name(req), f"dependency-groups.{group}")
    return found


def documented_names(markdown: str) -> set[str]:
    return {normalize(m.group(1)) for m in _BACKTICK_RE.finditer(markdown)}


def missing(pyproject_path: Path, deps_doc_path: Path) -> list[tuple[str, str]]:
    pyproject = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    documented = documented_names(deps_doc_path.read_text(encoding="utf-8"))
    return sorted(
        (name, where)
        for name, where in declared_dependencies(pyproject).items()
        if name not in documented
    )


def unbounded_runtime(pyproject: dict[str, object]) -> list[str]:
    """Runtime dependencies whose version range has no upper bound (``<`` or ``==``)."""
    project = pyproject.get("project", {})
    if not isinstance(project, dict):
        raise TypeError("unexpected pyproject.toml shape")  # noqa: TRY003
    return sorted(
        requirement_name(req)
        for req in project.get("dependencies", [])
        if not re.search(r"<|==|~=", req)
    )


def main(argv: list[str]) -> int:
    pyproject_path = Path(argv[1]) if len(argv) > 1 else ROOT / "pyproject.toml"
    deps_doc_path = Path(argv[2]) if len(argv) > 2 else ROOT / "docs" / "DEPENDENCIES.md"
    gaps = missing(pyproject_path, deps_doc_path)
    for name, where in gaps:
        sys.stderr.write(f"undocumented dependency: {name} ({where}) not in {deps_doc_path}\n")
    unbounded = unbounded_runtime(tomllib.loads(pyproject_path.read_text(encoding="utf-8")))
    for name in unbounded:
        sys.stderr.write(f"runtime dependency without an upper bound: {name}\n")
    if gaps or unbounded:
        return 1
    sys.stderr.write("dependency documentation: OK\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
