"""QA tests for the ``confirm`` echo guard through the MCP client (T-117, D-02).

``test_target_guard_dev.py`` tests `check_confirm` on its own. These tests check
that nothing between the client and that comparison repairs a wrong string, and
where the check sits among the policy steps. The echo is a wrong-target guard,
not a security control.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from mcp.client.client import Client
from tests.fakes.canary import SecretCanary
from tests.fakes.destructive import APPROVAL, TOOL, Destructive, args, error_code
from tests.fakes.pve import FakePVE

from proxmox_mcp.target_guard import CONFIRM_MAX

MODES = pytest.mark.parametrize("mode", ["legacy", "auto"])
EXACT = "delete vm 101 on pve1"


@pytest.fixture
async def rig(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    fake_pve: FakePVE,
    secret_canary: SecretCanary,
) -> AsyncIterator[Destructive]:
    built = await Destructive.start(
        monkeypatch, tmp_path, fake_pve, secret_canary, allowed_vmids="101,102"
    )
    yield built
    await built.started.aclose()


@MODES
@pytest.mark.parametrize(
    "given",
    [
        "DELETE VM 101 ON PVE1",
        f"{EXACT} ",
        f"\t{EXACT}",
        f"{EXACT}\r\n",
        EXACT.replace(" ", " "),  # noqa: RUF001 - no-break spaces
        EXACT.replace(" ", "　", 1),  # ideographic space
        EXACT.replace("e", "е"),  # noqa: RUF001 - Cyrillic ie: looks the same, NFKC keeps it
        EXACT.replace("o", "о"),  # noqa: RUF001 - Cyrillic o
        EXACT.replace("1", "١"),  # noqa: RUF001 - Arabic-Indic one: int() would read it as 1
        f"‮{EXACT}",  # right-to-left override
        f"{EXACT}\x00",
        f'"{EXACT}"',  # JSON-quoted
    ],
    ids=ascii,
)
async def test_a_near_miss_is_refused_before_the_question(
    rig: Destructive, mode: str, given: str
) -> None:
    async with Client(
        rig.started.server, mode=mode, elicitation_callback=rig.answering(APPROVAL)
    ) as c:
        result = await c.call_tool(TOOL, args(given))
    assert error_code(result) == "invalid_input"
    assert rig.prompts == []
    assert rig.sent() == []
    assert rig.events() == [("outcome", "denied")]


async def test_the_allowlist_answers_before_the_echo(rig: Destructive) -> None:
    """A target outside the allowlist is reported as such, whatever the echo says."""
    async with Client(rig.started.server, elicitation_callback=rig.answering(APPROVAL)) as c:
        result = await c.call_tool(TOOL, args("wrong", vmid=999))
    assert error_code(result) == "target_not_allowed"


async def test_an_over_long_echo_is_stopped_at_the_input_schema(rig: Destructive) -> None:
    async with Client(rig.started.server, elicitation_callback=rig.answering(APPROVAL)) as c:
        (tool,) = [t for t in (await c.list_tools()).tools if t.name == TOOL]
        result = await c.call_tool(TOOL, args("x" * (CONFIRM_MAX + 1)))
    assert "confirm" in tool.input_schema["required"]
    assert tool.input_schema["properties"]["confirm"]["maxLength"] == CONFIRM_MAX == 128
    # Refused by the SDK's argument model: no policy error, no audit record.
    assert result.is_error
    assert result.structured_content is None
    assert rig.events() == []
    assert rig.sent() == []
