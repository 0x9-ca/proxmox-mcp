"""Offline GitHub Actions workflow lint (SR-40, D-03 F-06, T-136).

A small, dependency-free check that runs in ``make check``. It is not a replacement
for ``zizmor``/``actionlint`` (T-133 runs those where a network is available); it
enforces the rules this project relies on:

* every non-local ``uses:`` is pinned to a full 40-hex commit SHA (a placeholder such
  as ``UNRESOLVED-SHA`` fails, and is listed);
* a top-level ``permissions:`` block exists and is not ``write-all``;
* every ``actions/checkout`` step sets ``persist-credentials: false``;
* no ``pull_request_target`` or ``workflow_run`` trigger;
* no untrusted ``github.event.*`` / ``github.head_ref`` expression inside ``run:`` text;
* ``id-token: write`` / ``attestations: write`` / ``contents: write`` only in a job that
  also names an ``environment:`` (the protected publish gate);
* ``release.yml`` triggers only on tag pushes.

Usage: ``python scripts/lint_workflows.py [workflow ...]`` (default: all files in
``.github/workflows``). Exit status 0 when clean, 1 otherwise.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_USES_RE = re.compile(r"^(?P<indent>\s*)(?:-\s+)?uses:\s*(?P<ref>\S+)")
_SHA_RE = re.compile(r"^[\w.-]+/[\w.-]+(?:/[\w./-]+)?@[0-9a-f]{40}$")
_UNTRUSTED_RE = re.compile(
    r"\$\{\{[^}]*(github\.event\.|github\.head_ref|github\.ref_name|inputs\.)[^}]*\}\}"
)
_WRITE_RE = re.compile(r"^\s*(id-token|attestations|contents|packages):\s*write\b")


def _job_blocks(lines: list[str]) -> list[tuple[str, list[tuple[int, str]]]]:
    """Split the ``jobs:`` section into (job name, [(lineno, text)]) blocks."""
    blocks: list[tuple[str, list[tuple[int, str]]]] = []
    in_jobs = False
    for number, line in enumerate(lines, start=1):
        if re.match(r"^jobs:\s*$", line):
            in_jobs = True
            continue
        if in_jobs and re.match(r"^\S", line) and line.strip() and not line.startswith("#"):
            in_jobs = False
        if not in_jobs:
            continue
        head = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if head is not None:
            blocks.append((head.group(1), []))
        elif blocks:
            blocks[-1][1].append((number, line))
    return blocks


def lint(path: Path) -> list[str]:
    """Return a list of human-readable problems found in one workflow file."""
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    name = path.name
    problems: list[str] = []

    if not re.search(r"^permissions:", text, re.MULTILINE):
        problems.append(f"{name}: no top-level 'permissions:' block")
    if re.search(r"^\s*permissions:\s*write-all", text, re.MULTILINE):
        problems.append(f"{name}: 'permissions: write-all'")
    if re.search(r"^\s*(pull_request_target|workflow_run)\b", text, re.MULTILINE):
        problems.append(f"{name}: forbidden trigger pull_request_target/workflow_run")

    in_run = False
    run_indent = 0
    for number, line in enumerate(lines, start=1):
        code = line.split(" #", 1)[0]
        uses = _USES_RE.match(code)
        if uses is not None:
            ref = uses.group("ref").strip("'\"")
            if not ref.startswith("./") and _SHA_RE.match(ref) is None:
                problems.append(f"{name}:{number}: action not pinned to a full commit SHA: {ref}")
            if ref.startswith("actions/checkout@"):
                window = "\n".join(lines[number - 1 : number + 8])
                step_end = re.search(r"\n\s*- ", window[1:])
                step = window if step_end is None else window[: step_end.start() + 1]
                if not re.search(r"persist-credentials:\s*false\b", step):
                    problems.append(f"{name}:{number}: checkout without persist-credentials: false")
        run = re.match(r"^(\s*)(?:-\s+)?run:\s*(.*)$", line)
        if run is not None:
            in_run = True
            run_indent = len(run.group(1))
            body = run.group(2)
            if _UNTRUSTED_RE.search(body):
                problems.append(f"{name}:{number}: untrusted expression interpolated into run:")
            continue
        if in_run:
            indent = len(line) - len(line.lstrip())
            if line.strip() and indent <= run_indent:
                in_run = False
            elif _UNTRUSTED_RE.search(line):
                problems.append(f"{name}:{number}: untrusted expression interpolated into run:")

    for job, body in _job_blocks(lines):
        block = "\n".join(text for _, text in body)
        for number, line in body:
            if _WRITE_RE.match(line) and not re.search(r"^\s+environment:", block, re.MULTILINE):
                problems.append(
                    f"{name}:{number}: write permission in job '{job}' without a protected "
                    "'environment:'"
                )

    if name == "release.yml":
        if not re.search(r"^\s+tags:\s*$|^\s+tags:\s*\[", text, re.MULTILINE):
            problems.append(f"{name}: release workflow must trigger on tag pushes")
        if re.search(r"^\s+branches:", text, re.MULTILINE) or re.search(
            r"^\s+(pull_request|workflow_dispatch|schedule):", text, re.MULTILINE
        ):
            problems.append(f"{name}: release workflow may only trigger on a tag push")
    return problems


def main(argv: list[str]) -> int:
    paths = (
        [Path(arg) for arg in argv[1:]]
        if len(argv) > 1
        else sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))
    )
    if not paths:
        sys.stderr.write("lint_workflows: no workflow files found\n")
        return 1
    problems = [problem for path in paths for problem in lint(path)]
    for problem in problems:
        sys.stderr.write(f"lint_workflows: {problem}\n")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
