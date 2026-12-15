"""Fail unless a release tag matches the project version (T-136).

Usage: ``python scripts/check_release_version.py v1.1.0 [pyproject.toml]``. The tag must be
``v<version>`` where ``<version>`` is exactly ``[project].version`` and is a plain
``MAJOR.MINOR.PATCH`` release (no pre-release suffix). ``[project].name`` must be the
published distribution name, ``proxmox-mcp-0x9`` (the bare ``proxmox-mcp`` on PyPI belongs to
someone else). Exit status 0 on match, 1 otherwise.
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_TAG_RE = re.compile(r"v(\d+\.\d+\.\d+)")
DIST_NAME = "proxmox-mcp-0x9"


def check(tag: str, pyproject: Path) -> str | None:
    """Return an error message, or None when the tag matches the project version."""
    match = _TAG_RE.fullmatch(tag)
    if match is None:
        return f"tag {tag!r} is not of the form vMAJOR.MINOR.PATCH"
    project = tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]
    if project["name"] != DIST_NAME:
        return f"pyproject project name {project['name']!r} is not {DIST_NAME!r}"
    version = project["version"]
    if match.group(1) != version:
        return f"tag {tag!r} does not match pyproject version {version!r}"
    return None


def main(argv: list[str]) -> int:
    if not 2 <= len(argv) <= 3:
        sys.stderr.write(__doc__ or "")
        return 2
    pyproject = Path(argv[2]) if len(argv) == 3 else ROOT / "pyproject.toml"
    error = check(argv[1], pyproject)
    if error is not None:
        sys.stderr.write(f"check_release_version: {error}\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
