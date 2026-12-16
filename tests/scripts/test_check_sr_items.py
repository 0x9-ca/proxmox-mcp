"""The item-pointer gate resolves "SR-NN item N" against the requirement text (T-283, RA-38).

Pointers are built from parts (`ref`), never written whole in this file, so the gate has
nothing to find here when it scans the tree. Mutants, each applied by hand and killed by
the named test:

* resolve against the wrong section (union of all sections, or the next one):
  `test_an_item_of_another_section_is_not_found`, `test_a_section_does_not_run_into_the_next`;
* skip the comma form: `test_the_comma_form_is_checked`;
* skip the line-break form: `test_a_reference_across_a_line_break_is_checked`.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]

REQUIREMENTS = """\
# Requirements

### SR-35 No items here
Plain text, no numbered list.

### SR-36 Next section
1. First.
2. Second.
3. Third.

### SR-41 Pools
Text.
1. **One.** text
2. **Two.** text
7. **Seven.** text

### SR-42 Stop
1) One.
2) Two.
"""


def _gate() -> Any:
    spec = importlib.util.spec_from_file_location(
        "check_sr_items", ROOT / "scripts" / "check_sr_items.py"
    )
    assert spec is not None
    assert spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # a dataclass looks its module up here
    spec.loader.exec_module(mod)
    return mod


def ref(section: int, item: int, *, comma: bool = False, word: str = "item") -> str:
    return f"SR-{section}{',' if comma else ''} {word} {item}"


def tree(tmp_path: Path, **files: str) -> Path:
    """A repository with the requirements and the given files (``__`` stands for ``/``)."""
    req = tmp_path / "docs" / "security" / "SECURITY_REQUIREMENTS.md"
    req.parent.mkdir(parents=True)
    req.write_text(REQUIREMENTS, encoding="utf-8")
    for name, text in files.items():
        path = tmp_path / name.replace("__", "/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp_path


def test_good_references_pass_and_are_counted(tmp_path: Path) -> None:
    text = f"See {ref(41, 7)} and {ref(41, 2, comma=True)}; {ref(42, 2)}.\n"
    result = _gate().check(tree(tmp_path, **{"docs__a.md": text}))
    assert result.problems == []
    assert result.checked == 3


def test_an_item_that_does_not_exist_is_found(tmp_path: Path) -> None:
    result = _gate().check(tree(tmp_path, **{"x.md": f"{ref(41, 8)}\n"}))
    assert len(result.problems) == 1
    assert "x.md:1" in result.problems[0]


def test_a_section_without_items_is_found(tmp_path: Path) -> None:
    result = _gate().check(tree(tmp_path, **{"x.md": f"{ref(35, 7)}\n"}))
    assert len(result.problems) == 1
    assert "no numbered items" in result.problems[0]


def test_a_missing_section_is_found(tmp_path: Path) -> None:
    result = _gate().check(tree(tmp_path, **{"x.md": f"{ref(99, 1)}\n"}))
    assert len(result.problems) == 1
    assert "no section" in result.problems[0]


def test_an_item_of_another_section_is_not_found(tmp_path: Path) -> None:
    """Item 7 exists in one section only. Mutant: resolve against all sections together."""
    result = _gate().check(tree(tmp_path, **{"x.md": f"{ref(42, 7)}\n{ref(36, 7)}\n"}))
    assert len(result.problems) == 2


def test_a_section_does_not_run_into_the_next(tmp_path: Path) -> None:
    """The section before a numbered list has none of its items. Mutant: section ends at EOF."""
    result = _gate().check(tree(tmp_path, **{"x.md": f"{ref(35, 2)}\n"}))
    assert len(result.problems) == 1


def test_the_comma_form_is_checked(tmp_path: Path) -> None:
    """Mutant: the comma form skipped."""
    result = _gate().check(tree(tmp_path, **{"x.md": f"{ref(41, 8, comma=True)}\n"}))
    assert len(result.problems) == 1
    assert result.checked == 1


@pytest.mark.parametrize("prefix", ["", "> ", "# ", "// ", "    "])
def test_a_reference_across_a_line_break_is_checked(tmp_path: Path, prefix: str) -> None:
    """Mutant: only references on one line are read."""
    text = f"as SR-{41}\n{prefix}item 8 says\n"
    result = _gate().check(tree(tmp_path, **{"x.md": text}))
    assert len(result.problems) == 1
    assert result.problems[0].startswith("x.md:1:")


def test_a_blank_line_ends_the_reference(tmp_path: Path) -> None:
    result = _gate().check(tree(tmp_path, **{"x.md": f"about SR-{41}\n\nitem 8 of something\n"}))
    assert result.checked == 0


def test_a_list_of_items_checks_each(tmp_path: Path) -> None:
    result = _gate().check(tree(tmp_path, **{"x.md": f"SR-{41} items 1, 2 and 8\n"}))
    assert result.checked == 3
    assert len(result.problems) == 1


def test_the_reverse_shape_is_checked(tmp_path: Path) -> None:
    result = _gate().check(tree(tmp_path, **{"x.md": f"item 8 of SR-{41}; item 7 in SR-{41}\n"}))
    assert result.checked == 2
    assert len(result.problems) == 1


def test_another_record_s_item_is_not_a_pointer(tmp_path: Path) -> None:
    text = f"SR-{41}, ruling 4.2 item 3; SR-{35}, T-113 item 5; SR-{41} verify (e)\n"
    result = _gate().check(tree(tmp_path, **{"x.md": text}))
    assert result.checked == 0


def test_a_quoted_wrong_pointer_in_a_review_record_is_skipped_and_counted(tmp_path: Path) -> None:
    quoted = f'it points to "{ref(35, 7, comma=True)}"; the right one is {ref(41, 7)}\n'
    result = _gate().check(tree(tmp_path, **{"docs__security__reviews__gate.md": quoted}))
    assert result.problems == []
    assert result.quoted == 1
    assert result.checked == 1


def test_a_quoted_wrong_pointer_outside_the_records_is_checked(tmp_path: Path) -> None:
    quoted = f'it points to "{ref(35, 7, comma=True)}"\n'
    result = _gate().check(tree(tmp_path, **{"docs__other.md": quoted}))
    assert len(result.problems) == 1
    assert result.quoted == 0


def test_an_unquoted_wrong_pointer_in_a_record_is_checked(tmp_path: Path) -> None:
    text = f"it points to {ref(35, 7, comma=True)} here\n"
    result = _gate().check(tree(tmp_path, **{"docs__security__reviews__gate.md": text}))
    assert len(result.problems) == 1


def test_hidden_folders_and_other_file_types_are_not_read(tmp_path: Path) -> None:
    bad = f"{ref(41, 8)}\n"
    root = tree(tmp_path, **{".hidden__x.md": bad, "bin.dat": bad, "build__x.md": bad})
    assert _gate().check(root).checked == 0


def test_a_run_that_finds_no_reference_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _gate().main(["x", str(tree(tmp_path))]) == 1
    assert "0 reference(s) checked" in capsys.readouterr().err


def test_a_planted_bad_pointer_fails_the_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = tree(tmp_path, **{"x.md": f"{ref(41, 7)} {ref(41, 9)}\n"})
    assert _gate().main(["x", str(root)]) == 1
    err = capsys.readouterr().err
    assert "x.md:1" in err
    assert "2 reference(s) checked" in err


def test_the_real_tree_passes_with_references_found() -> None:
    """Zero findings today; and a pattern that matched nothing could not get here (RA-38)."""
    result = _gate().check(ROOT)
    assert result.problems == []
    assert result.checked >= 20
