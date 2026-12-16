"""Check docs/security/TRACEABILITY.md against the repository (T-130).

Every ``- Code:``, ``- Tests:`` and ``- Code and tests:`` bullet lists references
written as ```path::symbol```. The label may carry a tag before the colon, for
example ``- Code (T-256, what it is):``; a bullet with a tag is read like any other.
This script fails when

* a file does not exist,
* a ``.py`` file does not define the symbol (function, class, constant or method;
  ``Class.method`` needs both names), or a non-Python file lacks the text,
* a section SR-01 to SR-51 is missing, has no ``Status:`` line, or (unless the
  status is ``deferred``, ``docs-only`` or ``ci-only``) lists no test reference.

It proves the names exist, not that the tests pass or that they are strong; the
mutation results in the document are the evidence for that.

Usage: ``python scripts/check_traceability.py [path-to-TRACEABILITY.md]``.
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DOC = ROOT / "docs" / "security" / "TRACEABILITY.md"
SR_COUNT = 51
STATUSES = frozenset({"covered", "partial", "deferred", "docs-only", "ci-only"})
NO_TEST_OK = frozenset({"deferred", "docs-only", "ci-only"})

_SECTION_RE = re.compile(r"^### SR-(\d\d)\b", re.MULTILINE)
_STATUS_RE = re.compile(r"^- Status: (\S+)", re.MULTILINE)
_BULLET_RE = re.compile(
    r"^- (Code and tests|Code|Tests)(?: \([^\n]*?\))?:(.*(?:\n  .*)*)", re.MULTILINE
)
_REF_RE = re.compile(r"`([^`\s:]+)::([^`\s]+)`")


def _defined_names(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            names.update(t.id for t in node.targets if isinstance(t, ast.Name))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
    return names


def _check_ref(rel: str, symbol: str, cache: dict[Path, set[str]]) -> str | None:
    path = ROOT / rel
    if not path.is_file():
        return f"{rel}: no such file"
    if path.suffix == ".py":
        if path not in cache:
            cache[path] = _defined_names(path)
        missing = [part for part in symbol.split(".") if part not in cache[path]]
        return f"{rel}::{symbol}: not defined" if missing else None
    return None if symbol in path.read_text(encoding="utf-8") else f"{rel}: text {symbol!r} absent"


def check(doc: Path) -> list[str]:
    text = doc.read_text(encoding="utf-8")
    problems: list[str] = []
    cache: dict[Path, set[str]] = {}
    marks = list(_SECTION_RE.finditer(text))
    found = {m.group(1) for m in marks}
    problems += [
        f"SR-{n:02d}: no section" for n in range(1, SR_COUNT + 1) if f"{n:02d}" not in found
    ]
    for i, mark in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(text)
        body, sr = text[mark.start() : end], f"SR-{mark.group(1)}"
        status = _STATUS_RE.search(body)
        if status is None or status.group(1) not in STATUSES:
            problems.append(f"{sr}: missing or unknown Status")
            continue
        refs = {"Code": 0, "Tests": 0}
        for bullet in _BULLET_RE.finditer(body):
            for rel, symbol in _REF_RE.findall(bullet.group(2)):
                kind = bullet.group(1)
                if kind == "Code and tests":
                    kind = "Tests" if rel.startswith("tests/") else "Code"
                refs[kind] += 1
                error = _check_ref(rel, symbol, cache)
                if error is not None:
                    problems.append(f"{sr}: {error}")
        if status.group(1) not in NO_TEST_OK and refs["Tests"] == 0:
            problems.append(f"{sr}: no test reference")
    return problems


def main(argv: list[str]) -> int:
    doc = Path(argv[1]) if len(argv) > 1 else DEFAULT_DOC
    problems = check(doc)
    for problem in problems:
        sys.stderr.write(f"{problem}\n")
    sys.stderr.write(f"traceability: {len(problems)} problem(s)\n")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
