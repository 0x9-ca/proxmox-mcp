"""Check that every "SR-NN item N" pointer resolves to a numbered item (T-283, RA-38).

A reference such as ``SR-41 item 7`` or ``SR-41, item 7`` points at the section
``### SR-41`` of ``docs/security/SECURITY_REQUIREMENTS.md`` and at its numbered item 7
(a line that starts ``7.`` or ``7)``, at most three spaces in). This script fails when
the section is missing or has no such item (SR-35 has none; SR-41 has items 1 to 7).

Shapes read, found by looking at the tree before the pattern was written:

* ``SR-41 item 7``, ``SR-41, item 7``, ``SR-41 items 3 and 5``, ``SR-41 items 2, 3, 7``;
* the same across one line break in running text, with the continuation prefix of
  markdown quotes and code comments (``> ``, ``# ``, ``// ``, indentation);
* the reverse shape ``item 7 of SR-41`` and ``item 7 in SR-41``.

Not read (none occurs in the tree today): ranges such as ``SR-41 items 3-5``, bracketed or bold
pointers, a possessive (``SR-41's item 7``), ``items 3 and 99 of SR-41`` (the reverse shape
takes one number) and a blank line between the section and the item.

Not read, on purpose: ``SR-41 verify (e)``, ``SR-41, ruling 4.2 item 3`` and
``SR-35, T-113 item 5`` (the item belongs to another record, not to the section).

Every tracked-looking text file is scanned (``docs/``, ``tests/``, ``src/``, ``scripts/``,
``README.md`` and the rest of the tree; hidden folders, build output and virtual
environments are skipped). The script prints how many references it checked and fails
when that number is zero, so a pattern that matches nothing cannot pass silently.

Historical review records (``docs/security/reviews/``) quote a wrong pointer on purpose,
to say that it was wrong. A reference that stands inside double quotes there
(the pointer in double quotes, with the comma form) is a quotation, not a pointer: it is
counted as quoted and not resolved. An unquoted reference in those records is checked like
any other, and a quoted one anywhere else in the tree is checked too.

Usage: ``python scripts/check_sr_items.py [root]``. Runs in well under a second.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REQUIREMENTS = Path("docs/security/SECURITY_REQUIREMENTS.md")
RECORDS = "docs/security/reviews/"
SKIP_DIRS = frozenset({"__pycache__", "build", "dist", "node_modules", "site-packages"})
SUFFIXES = frozenset({".md", ".py", ".toml", ".yml", ".yaml", ".txt", ".sh", ".json", ".cfg"})

_SECTION_RE = re.compile(r"^#{1,3} SR-(\d+)\b", re.MULTILINE)
_HEADING_RE = re.compile(r"^#{1,3} ", re.MULTILINE)
_ITEM_RE = re.compile(r"^ {0,3}(\d+)[.)][ \t]", re.MULTILINE)
# One break in running text: a newline, then only the prefix a quote or comment adds.
_GAP = r"(?:[ \t]*,?[ \t]+|[ \t]*,?[ \t]*\n[ \t>#/]*)"
_NUMBERS = r"\d+(?:\s*(?:,|and|or)\s*\d+)*"
_FORWARD_RE = re.compile(rf"SR-(\d+){_GAP}items?[ \t]+({_NUMBERS})\b", re.IGNORECASE)
_REVERSE_RE = re.compile(r"\bitems?[ \t]+(\d+)[ \t]+(?:of|in)[ \t]+SR-(\d+)\b", re.IGNORECASE)
_QUOTES = '"“'
_CLOSE_QUOTES = '"”'


@dataclass
class Result:
    checked: int = 0
    quoted: int = 0
    problems: list[str] = field(default_factory=list)


def section_items(requirements: str) -> dict[int, set[int]]:
    """Map each ``SR-NN`` section to the set of its numbered items."""
    marks = list(_SECTION_RE.finditer(requirements))
    headings = [m.start() for m in _HEADING_RE.finditer(requirements)]
    out: dict[int, set[int]] = {}
    for mark in marks:
        end = next((h for h in headings if h > mark.start()), len(requirements))
        body = requirements[mark.end() : end]
        out[int(mark.group(1))] = {int(m.group(1)) for m in _ITEM_RE.finditer(body)}
    return out


def _numbers(text: str) -> list[int]:
    return [int(n) for n in re.findall(r"\d+", text)]


def references(text: str) -> list[tuple[int, int, int, bool]]:
    """Each reference as (line, section, item, quoted)."""
    found: list[tuple[int, int, int, bool]] = []
    for m in _FORWARD_RE.finditer(text):
        before = text[m.start() - 1] if m.start() else ""
        after = text[m.end()] if m.end() < len(text) else ""
        quoted = before in _QUOTES and after in _CLOSE_QUOTES
        line = text.count("\n", 0, m.start()) + 1
        found += [(line, int(m.group(1)), n, quoted) for n in _numbers(m.group(2))]
    for m in _REVERSE_RE.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        found.append((line, int(m.group(2)), int(m.group(1)), False))
    return found


def _files(root: Path) -> list[Path]:
    out: list[Path] = []
    for path in sorted(root.rglob("*")):
        parts = path.relative_to(root).parts
        if any(p.startswith(".") or p in SKIP_DIRS or p.endswith(".egg-info") for p in parts):
            continue
        if path.is_file() and path.suffix in SUFFIXES:
            out.append(path)
    return out


def check(root: Path = ROOT) -> Result:
    result = Result()
    requirements = (root / REQUIREMENTS).read_text(encoding="utf-8")
    items = section_items(requirements)
    for path in _files(root):
        rel = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for line, section, item, quoted in references(text):
            if quoted and rel.startswith(RECORDS):
                result.quoted += 1
                continue
            result.checked += 1
            name = f"SR-{section}"
            if section not in items:
                result.problems.append(f"{rel}:{line}: {name} item {item}: no section {name}")
            elif item not in items[section]:
                have = sorted(items[section])
                shown = f"items {have[0]} to {have[-1]}" if have else "no numbered items"
                result.problems.append(f"{rel}:{line}: {name} item {item}: the section has {shown}")
    return result


def main(argv: list[str]) -> int:
    result = check(Path(argv[1]) if len(argv) > 1 else ROOT)
    for problem in result.problems:
        sys.stderr.write(f"{problem}\n")
    sys.stderr.write(
        f"sr-items: {result.checked} reference(s) checked, {result.quoted} quoted in records "
        f"and skipped, {len(result.problems)} problem(s)\n"
    )
    if result.checked == 0:
        sys.stderr.write("sr-items: no reference found at all; the pattern or the tree is wrong\n")
        return 1
    return 1 if result.problems else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
