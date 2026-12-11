"""Developer tests for scripts/check_deps_documented.py (T-009, SR-38)."""

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "check_deps_documented", ROOT / "scripts" / "check_deps_documented.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cdd = _load()

PYPROJECT = """
[project]
name = "x"
dependencies = ["mcp>=2.3.0,<3", "Pydantic_Core[extra]>=2,<3; python_version>'3'"]
[dependency-groups]
dev = ["pytest>=9", {include-group = "lint"}]
lint = ["ruff"]
"""


def _write(tmp_path: Path, doc: str) -> tuple[Path, Path]:
    py = tmp_path / "pyproject.toml"
    py.write_text(PYPROJECT, encoding="utf-8")
    md = tmp_path / "DEPENDENCIES.md"
    md.write_text(doc, encoding="utf-8")
    return py, md


def test_all_documented(tmp_path: Path) -> None:
    py, md = _write(tmp_path, "- `mcp`\n- `pydantic-core`\n- `pytest`\n- `ruff`\n")
    assert cdd.missing(py, md) == []
    assert cdd.main(["x", str(py), str(md)]) == 0


def test_reports_missing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    py, md = _write(tmp_path, "- `mcp` and plain ruff without backticks\n")
    assert [n for n, _ in cdd.missing(py, md)] == ["pydantic-core", "pytest", "ruff"]
    assert cdd.main(["x", str(py), str(md)]) == 1
    assert "undocumented dependency: ruff" in capsys.readouterr().err


def test_normalization() -> None:
    assert cdd.normalize("Foo_Bar.baz") == "foo-bar-baz"
    assert cdd.requirement_name("  Typing_Extensions >=4") == "typing-extensions"
    with pytest.raises(ValueError, match="parse"):
        cdd.requirement_name(">=1")


def test_real_repository_is_documented() -> None:
    assert cdd.main([sys.argv[0]]) == 0
