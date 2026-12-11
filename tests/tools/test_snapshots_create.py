"""QA tests for ``pve_create_snapshot`` (T-088; SR-07, SR-09, SR-18, SR-31).

The developer suite (``test_snapshots_create_dev.py``) covers the happy path, tier
gating, allowlists, rate limit, audit-write failures and a read timeout.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx2
import pytest
from mcp.client.client import Client
from tests.fakes.harness import HarnessFactory, ToolHarness
from tests.fakes.pve import FakePVE, Status
from tests.fixtures import hostile

from proxmox_mcp.guards import MutationGuard

TOOL = "pve_create_snapshot"
ARGS: dict[str, Any] = {"node": "pve1", "guest_type": "qemu", "vmid": 100, "snapname": "qa_snap"}
MARKER = "qa-desc-marker-51c2"


def lifecycle(harness: HarnessFactory, **settings: Any) -> ToolHarness:
    return harness(tier="lifecycle", **settings)


# ---------------------------------------------------------------- names (SR-07)


@pytest.mark.parametrize(
    "name",
    [pytest.param(i.value, id=i.id[:60]) for i in hostile.invalid_identifiers("snapshot")]
    + ["current", "CURRENT"],
)
async def test_invalid_snapshot_name_sends_nothing(
    harness: HarnessFactory, fake_pve: FakePVE, name: Any
) -> None:
    h = lifecycle(harness)
    assert (await h.call(TOOL, {**ARGS, "snapname": name})).is_error
    fake_pve.assert_no_requests()
    assert h.policy.rate_limiter.used == 0


@pytest.mark.parametrize(
    "name",
    [pytest.param(i.value, id=i.id[:60]) for i in hostile.valid_identifiers("snapshot")]
    + ["ab", "a" + "b" * 39, "currently", "Current_2"],
)
async def test_valid_boundary_name_is_sent_verbatim(
    harness: HarnessFactory, fake_pve: FakePVE, name: str
) -> None:
    h = lifecycle(harness)
    h.ok(await h.call(TOOL, {**ARGS, "vmid": 101, "snapname": name}))  # no snapshots yet
    [post] = fake_pve.requests
    assert post.form() == {"snapname": [name]}


@pytest.mark.parametrize("guest_type", ["QEMU", "", "qemu/100", "qemu/../lxc", "storage", 1])
async def test_invalid_guest_type_sends_nothing(
    harness: HarnessFactory, fake_pve: FakePVE, guest_type: Any
) -> None:
    assert (await lifecycle(harness).call(TOOL, {**ARGS, "guest_type": guest_type})).is_error
    fake_pve.assert_no_requests()


# ---------------------------------------------------------------- arguments (SR-09)


@pytest.mark.parametrize(
    "extra",
    [{"vmstate": 1}, {"vmstate": 0}, {"force": True}, {"skiplock": True}, {"snaptime": 1}],
    ids=str,
)
async def test_unknown_argument_is_refused_with_no_request(
    harness: HarnessFactory, fake_pve: FakePVE, extra: dict[str, Any]
) -> None:
    h = lifecycle(harness)
    assert (await h.call(TOOL, {**ARGS, **extra})).is_error
    fake_pve.assert_no_requests()
    assert h.policy.rate_limiter.used == 0
    h.ok(await h.call(TOOL, ARGS))  # the extra argument was the only fault


@pytest.mark.parametrize("description", [5, True, ["x"], {"vmstate": 1}], ids=repr)
async def test_non_string_description_sends_nothing(
    harness: HarnessFactory, fake_pve: FakePVE, description: Any
) -> None:
    assert (await lifecycle(harness).call(TOOL, {**ARGS, "description": description})).is_error
    fake_pve.assert_no_requests()


# ---------------------------------------------------------------- description


async def test_description_at_the_cap_is_sent_whole(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    text = "d" * 1023 + "e"
    h = lifecycle(harness)
    h.ok(await h.call(TOOL, {**ARGS, "description": text}))
    assert fake_pve.requests[0].form()["description"] == [text]


async def test_description_cannot_add_form_fields(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    text = "x&vmstate=1&snapname=other;force=1\r\nvmstate=1 %26vmstate%3D1"
    h = lifecycle(harness)
    h.ok(await h.call(TOOL, {**ARGS, "description": text}))
    form = fake_pve.requests[0].form()
    assert set(form) == {"snapname", "description"}
    assert form["snapname"] == ["qa_snap"]
    assert "&vmstate=1&snapname=other;force=1" in form["description"][0]
    assert "%26vmstate%3D1" in form["description"][0]


@pytest.mark.parametrize("item", hostile.params(hostile.control_strings(sr23_only=True)))
async def test_control_characters_never_reach_proxmox(
    harness: HarnessFactory, fake_pve: FakePVE, item: hostile.HostileString
) -> None:
    """Either the description is refused with nothing sent, or it is sent clean."""
    h = lifecycle(harness)
    result = await h.call(TOOL, {**ARGS, "description": f"a{item.value}b"[:1024]})
    if result.is_error:
        fake_pve.assert_no_requests()
        return
    [post] = fake_pve.requests
    hostile.assert_clean_text(post.form()["description"][0], multiline=True)


@pytest.mark.parametrize(
    "fault",
    [
        Status(500, f"snapshot failed: {MARKER}"),
        Status(400, "Parameter verification failed.", errors={"description": MARKER}),
    ],
    ids=["500", "400"],
)
async def test_a_description_proxmox_echoes_stays_untrusted_and_unlogged(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tmp_path: Path,
    capfd: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
    fault: Status,
) -> None:
    fake_pve.inject(fault, method="POST")
    h = lifecycle(harness)
    result = await h.call(TOOL, {**ARGS, "description": MARKER})
    assert result.is_error
    audit = (tmp_path / "audit.jsonl").read_text()
    assert [json.loads(line)["outcome"] for line in audit.splitlines()][-1] == "error"
    captured = capfd.readouterr()
    assert result.structured_content is not None
    error = dict(result.structured_content["error"])
    error.pop("untrusted_text", None)  # where upstream error text belongs
    assert MARKER not in str(error) + audit + captured.out + captured.err + caplog.text


# ---------------------------------------------------------------- one mutation per guest (SR-18)


class HeldPost:
    """Holds the first POST until released, then lets the route answer it."""

    def __init__(self) -> None:
        self.reached = asyncio.Event()
        self.release = asyncio.Event()

    async def respond(self, request: httpx2.Request) -> httpx2.Response | None:
        self.reached.set()
        await self.release.wait()
        return None


@pytest.mark.parametrize(
    ("first", "second"),
    [(TOOL, "pve_stop_vm"), ("pve_stop_vm", TOOL)],
    ids=["snapshot-then-stop", "stop-then-snapshot"],
)
async def test_snapshot_and_power_exclude_each_other_on_one_guest(
    harness: HarnessFactory, fake_pve: FakePVE, first: str, second: str
) -> None:
    calls = {TOOL: ARGS, "pve_stop_vm": {"node": "pve1", "vmid": 100}}
    held = HeldPost()
    fake_pve.inject(held, method="POST", times=1)
    h = lifecycle(harness)
    h.policy.pre_mutation.append(MutationGuard())  # as `server.startup` installs it
    async with Client(h.server) as client:
        running = asyncio.create_task(client.call_tool(first, calls[first]))
        async with asyncio.timeout(5):
            await held.reached.wait()
        refused = await client.call_tool(second, calls[second])
        assert h.error_code(refused) == "policy_denied"
        assert len(fake_pve.requests) == 1
        held.release.set()
        h.ok(await running)
        h.ok(await client.call_tool(second, calls[second]))
    assert len(fake_pve.requests) == 2
