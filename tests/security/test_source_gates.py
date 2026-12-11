"""Source gate: the server never samples or announces list changes (T65-8; SR-33).

``test_mcp_surface.py`` shows that no such capability is advertised. This one backs
it at the source: nothing under ``src/`` may even name the calls that would do it.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[2] / "src"

# ``tools.listChanged`` (the capability flag, named in policy.py's docs) is not a call.
FORBIDDEN = re.compile(r"create_?message|list_changed|ListChangedNotification|sampling", re.I)


def violations(root: Path) -> list[str]:
    return [
        f"{path.relative_to(root)}:{number}: {line.strip()}"
        for path in sorted(root.rglob("*.py"))
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1)
        if FORBIDDEN.search(line)
    ]


def test_src_never_samples_or_announces_list_changes() -> None:
    assert (SRC / "proxmox_mcp" / "server.py").is_file(), "gate is looking in the wrong place"
    assert violations(SRC) == []


@pytest.mark.parametrize(
    "line",
    [
        "await ctx.session.create_message(messages=[], max_tokens=1)",
        "request = types.CreateMessageRequest(params=params)",
        "await ctx.session.send_tool_list_changed()",
        "await session.send_resource_list_changed()",
        "note = types.ToolListChangedNotification()",
        "capabilities.sampling = SamplingCapability()",
    ],
)
def test_the_gate_sees_each_forbidden_form_in_any_module(tmp_path: Path, line: str) -> None:
    nested = tmp_path / "pkg" / "tools"
    nested.mkdir(parents=True)
    (nested / "planted.py").write_text(f"x = 1\n{line}\n", encoding="utf-8")
    assert violations(tmp_path) == [f"pkg/tools/planted.py:2: {line}"]
