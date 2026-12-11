"""A tool error's correlation ID is on a stderr log line, nothing else of extra (T-144; SR-22)."""

from __future__ import annotations

import logging
import re
import uuid

import pytest
from tests.fakes.canary import SecretCanary
from tests.fakes.harness import HarnessFactory
from tests.fakes.pve import Status

from proxmox_mcp import logsetup

CID = re.compile(r"\[correlation_id=([0-9a-f-]{36})\]")


def _log_line(capfd: pytest.CaptureFixture[str], **extra: object) -> str:
    logsetup.configure_logging(logging.DEBUG)
    logging.getLogger("proxmox_mcp.test").info("something happened", extra=extra)
    return capfd.readouterr().err


def test_a_server_made_id_is_printed(capfd: pytest.CaptureFixture[str]) -> None:
    cid = str(uuid.uuid4())
    assert f"something happened [correlation_id={cid}]\n" in _log_line(capfd, correlation_id=cid)


@pytest.mark.parametrize(
    "value",
    [
        "not-a-uuid",
        "x\nINFO forged line",
        "0A1B2C3D-0000-4000-8000-0123456789AB",
        7,
        None,
        "A" * 500,
        "\x1b[31m",
    ],
)
def test_any_other_value_is_dropped(capfd: pytest.CaptureFixture[str], value: object) -> None:
    out = _log_line(capfd, correlation_id=value)
    assert "correlation_id" not in out
    assert out.count("\n") == 1


def test_no_other_extra_field_is_printed(capfd: pytest.CaptureFixture[str]) -> None:
    out = _log_line(
        capfd,
        tool="pve_start_vm",
        error_code="x",
        http_status=500,
        detail="CNRYEXTRA",
        endpoint="e",
    )
    assert out.endswith("something happened\n")


async def test_the_id_in_a_tool_error_is_on_a_stderr_line(
    harness: HarnessFactory,
    capfd: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
    secret_canary: SecretCanary,
) -> None:
    logsetup.configure_logging(logging.DEBUG)
    h = harness(tier="destructive")
    h.fake.inject(Status(500, "boom"), method="GET", path="/nodes/{node}/qemu")
    ids = []
    for args in ({"node": "pve1"}, {"node": "pve9"}):
        result = await h.call("pve_list_vms", args)
        assert result.is_error
        assert result.structured_content is not None
        ids.append(result.structured_content["error"]["correlation_id"])
    err = capfd.readouterr().err
    printed = CID.findall(err)
    assert ids[0] in printed
    # The line that carries it is the one for that failed call, and it names no upstream text.
    line = next(x for x in err.splitlines() if ids[0] in x)
    assert "tool call refused or failed" in line
    assert "boom" not in line
    assert not secret_canary.find(err)
