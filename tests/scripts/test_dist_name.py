"""The PyPI distribution is ``proxmox-mcp-0x9``; the command and import package keep their names.

The bare ``proxmox-mcp`` on PyPI belongs to someone else (lookalike risk). These tests pin the
published name where it matters: the project metadata, the release workflow, the Trusted
Publisher instructions and the version lookup.
"""

from __future__ import annotations

import tomllib
from importlib import metadata
from pathlib import Path

import pytest

import proxmox_mcp

REPO = Path(__file__).resolve().parents[2]
DIST = "proxmox-mcp-0x9"


def _pyproject() -> dict[str, object]:
    return tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))


def test_distribution_name_is_pinned() -> None:
    project = _pyproject()["project"]
    assert isinstance(project, dict)
    assert project["name"] == DIST


def test_command_and_import_package_keep_their_names() -> None:
    project = _pyproject()["project"]
    assert isinstance(project, dict)
    assert project["scripts"] == {"proxmox-mcp": "proxmox_mcp.__main__:main"}
    backend = _pyproject()["tool"]["uv"]["build-backend"]  # type: ignore[index]
    assert backend["module-name"] == "proxmox_mcp"
    assert (REPO / "src" / "proxmox_mcp" / "__init__.py").is_file()


def test_release_environment_url_names_the_distribution() -> None:
    text = (REPO / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert f"https://pypi.org/project/{DIST}/" in text
    assert "/project/proxmox-mcp/" not in text


def test_releasing_doc_names_the_trusted_publisher_project() -> None:
    text = (REPO / "docs" / "RELEASING.md").read_text(encoding="utf-8")
    assert f"Trusted Publisher for project `{DIST}`" in text
    assert "project `proxmox-mcp`" not in text
    assert "no required\nreviewer" in text.replace("**", "")


def test_supply_chain_note_warns_about_the_bare_name() -> None:
    text = (REPO / "docs" / "DEPENDENCIES.md").read_text(encoding="utf-8")
    assert "lookalike" in text
    assert f"`{DIST}` only" in text


def test_version_comes_from_the_distribution_metadata() -> None:
    try:
        installed = metadata.version(DIST)
    except metadata.PackageNotFoundError:
        pytest.skip("the project is not installed")
    assert proxmox_mcp.__version__ == installed


def test_old_distribution_name_is_not_installed_as_this_project() -> None:
    # If a distribution called proxmox-mcp is present it is not ours; __version__ must not use it.
    source = (REPO / "src" / "proxmox_mcp" / "__init__.py").read_text(encoding="utf-8")
    assert f'version("{DIST}")' in source
