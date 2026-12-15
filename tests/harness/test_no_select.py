"""No test calls ``select.select()`` (T-233).

``select()`` raises ``ValueError`` for a descriptor numbered 1024 or more, and a long test
worker reaches that. The reliable wait is ``tests.fakes.waiting.readable`` (``poll``).
"""

from __future__ import annotations

import ast
from pathlib import Path

TESTS = Path(__file__).resolve().parents[1]


def select_calls(source: str) -> list[int]:
    """Line numbers of ``select.select`` uses and ``from select import select``."""
    lines = []
    for node in ast.walk(ast.parse(source)):
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "select"
            and isinstance(node.value, ast.Name)
            and node.value.id == "select"
        ) or (
            isinstance(node, ast.ImportFrom)
            and node.module == "select"
            and any(alias.name == "select" for alias in node.names)
        ):
            lines.append(node.lineno)
    return lines


def test_no_test_file_calls_select() -> None:
    found = [
        f"{path.relative_to(TESTS)}:{line}"
        for path in sorted(TESTS.rglob("*.py"))
        if path.name != Path(__file__).name
        for line in select_calls(path.read_text(encoding="utf-8"))
    ]
    assert not found, f"select.select() refuses descriptors from 1024 up; use poll: {found}"


def test_the_scan_sees_each_way_to_call_select() -> None:
    assert select_calls("import select\nselect.select([1], [], [], 0)\n") == [2]
    assert select_calls("from select import select\n") == [1]
    assert select_calls("import select\nselect.poll()\nselect.epoll()\n") == []
