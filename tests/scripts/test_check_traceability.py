"""The traceability gate reads every Code and Tests bullet, tagged or not (T-130)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
REAL_FILE = "src/proxmox_mcp/errors.py"
REAL_SYMBOL = "ConfigError"
REAL_TEST = "tests/scripts/test_check_traceability.py"


def _gate() -> Any:
    spec = importlib.util.spec_from_file_location(
        "check_traceability", ROOT / "scripts" / "check_traceability.py"
    )
    assert spec is not None
    assert spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _doc(tmp_path: Path, bullets: str) -> Path:
    """A document with all 51 sections; SR-01 carries ``bullets``, the rest are docs-only."""
    parts = []
    for n in range(1, 52):
        body = bullets if n == 1 else "- Status: docs-only\n"
        status = "- Status: covered\n" if n == 1 else ""
        parts.append(f"### SR-{n:02d} Title\n\n{status}{body}\n")
    path = tmp_path / "TRACEABILITY.md"
    path.write_text("".join(parts), encoding="utf-8")
    return path


GOOD_TEST = f"`{REAL_TEST}::test_a_well_formed_document_passes`"
GOOD_CODE = f"`{REAL_FILE}::{REAL_SYMBOL}`"


def test_a_well_formed_document_passes(tmp_path: Path) -> None:
    doc = _doc(tmp_path, f"- Code: {GOOD_CODE}\n- Tests: {GOOD_TEST}\n")
    assert _gate().check(doc) == []


@pytest.mark.parametrize(
    "label",
    [
        "Code:",
        "Code (T-1):",
        "Code (T-1, T-2 `dropped`, more words):",
        "Code and tests:",
        "Code and tests (T-1, free-number read):",
    ],
)
def test_a_bullet_naming_a_missing_symbol_is_reported_in_every_form(
    tmp_path: Path, label: str
) -> None:
    """Plain, tagged and combined bullets are all read; a dead name is reported for each."""
    missing = f"`{REAL_FILE}::NoSuchSymbolAnywhere`"
    doc = _doc(tmp_path, f"- Tests: {GOOD_TEST}\n- {label} {missing}\n")
    assert _gate().check(doc) == [f"SR-01: {REAL_FILE}::NoSuchSymbolAnywhere: not defined"]


@pytest.mark.parametrize("label", ["Tests:", "Tests (T-1, T-2):", "Code and tests (T-9):"])
def test_a_missing_file_in_a_test_bullet_is_reported(tmp_path: Path, label: str) -> None:
    doc = _doc(tmp_path, f"- Code: {GOOD_CODE}\n- {label} `tests/no_such_file.py::test_x`\n")
    assert _gate().check(doc) == ["SR-01: tests/no_such_file.py: no such file"]


def test_a_tagged_continuation_line_is_read(tmp_path: Path) -> None:
    doc = _doc(
        tmp_path,
        f"- Tests: {GOOD_TEST}\n- Code (T-1):\n  {GOOD_CODE}, `{REAL_FILE}::Gone`\n",
    )
    assert _gate().check(doc) == [f"SR-01: {REAL_FILE}::Gone: not defined"]


def test_a_tagged_tests_bullet_counts_as_the_test_reference(tmp_path: Path) -> None:
    ok = _doc(tmp_path, f"- Code: {GOOD_CODE}\n- Tests (T-1): {GOOD_TEST}\n")
    assert _gate().check(ok) == []
    none = _doc(tmp_path, f"- Code (T-1): {GOOD_CODE}\n")
    assert _gate().check(none) == ["SR-01: no test reference"]


def test_a_combined_bullet_counts_its_test_paths_only(tmp_path: Path) -> None:
    """Code in a combined bullet is not a test reference; a path under tests/ is."""
    code_only = _doc(tmp_path, f"- Code and tests (T-1): {GOOD_CODE}\n")
    assert _gate().check(code_only) == ["SR-01: no test reference"]
    both = _doc(tmp_path, f"- Code and tests (T-1): {GOOD_CODE}, {GOOD_TEST}\n")
    assert _gate().check(both) == []


def test_text_after_a_bullet_that_is_not_a_label_is_not_read(tmp_path: Path) -> None:
    doc = _doc(
        tmp_path,
        f"- Code: {GOOD_CODE}\n- Tests: {GOOD_TEST}\n"
        f"- Codes (T-1): `{REAL_FILE}::NotChecked`\n- Proof: `{REAL_FILE}::AlsoNot`\n",
    )
    assert _gate().check(doc) == []


def test_the_shipped_document_has_no_unread_reference_bullet() -> None:
    """Every bullet of the real document that holds a reference is one the gate reads."""
    text = (ROOT / "docs" / "security" / "TRACEABILITY.md").read_text(encoding="utf-8")
    gate = _gate()
    read = {m.start() for m in gate._BULLET_RE.finditer(text)}
    unread = []
    offset = 0
    for line in text.splitlines(keepends=True):
        if (
            line.startswith(("- Code", "- Tests"))
            and gate._REF_RE.search(line)
            and offset not in read
        ):
            unread.append(line[:60])
        offset += len(line)
    assert unread == []
