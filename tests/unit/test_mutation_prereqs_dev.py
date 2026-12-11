"""Developer tests for the mutation-path prerequisites (T-097; T-090-prereview G-1, G-2,
G-4, G-6; SR-11, SR-22, SR-31). C-4 (pinned timeouts) is in test_endpoints_dev.py."""

# ruff: noqa: TRY003

from __future__ import annotations

import asyncio
import json
import ssl
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from typing import Any

import httpx2
import pytest
from mcp_types import CallToolResult
from pydantic import SecretStr
from tests.fakes.canary import SecretCanary
from tests.fakes.pve import Behaviour, FakePVE, Hang, Json, Raise, RawBody, Redirect, Status

from proxmox_mcp.audit import AuditLogger
from proxmox_mcp.auth import ApiToken, TokenId
from proxmox_mcp.client import ProxmoxClient
from proxmox_mcp.config import Settings, Tier
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.errors import OUTCOME_UNKNOWN_MESSAGE, TierNotEnabled
from proxmox_mcp.policy import Policy, ToolEnv, ToolRegistry
from proxmox_mcp.server import ServerClient
from proxmox_mcp.task_tracker import TaskRef, TaskStarted
from proxmox_mcp.tools._support import api_client, tracker_for
from proxmox_mcp.validation import VMID, NodeName

NODE = "pve1"

Body = Callable[[ToolEnv], Awaitable[Any]]  # guest 100 is running in the fake: stop it


class Rig:
    def __init__(self, fake: FakePVE, canary: SecretCanary, tmp_path: Path) -> None:
        self.fake = fake
        self.audit_path = tmp_path / "audit.jsonl"
        self.settings = Settings.model_validate(
            {
                "base_url": "https://pve.test:8006",
                "token_id": canary.token_id,
                "tier": "destructive",
                "max_response_bytes": 4096,
            }
        )
        token = ApiToken(token_id=TokenId(canary.token_id), secret=SecretStr(canary.secret))
        self.api = ProxmoxClient(self.settings, token, transport=fake.transport, retry_delay=0)
        self.policy = Policy(
            self.settings,
            client=ServerClient(self.api, pve_version=None),
            audit=AuditLogger(
                tls_verify=True, token_id=canary.token_id, path=self.audit_path, to_stderr=False
            ),
        )

    async def run(self, body: Body, tier: Tier = Tier.LIFECYCLE) -> CallToolResult:
        """Call a throw-away tool of *tier* whose handler is *body*."""
        registry = ToolRegistry()
        read = tier is Tier.READ

        @registry.tool(
            "pve_start_vm",
            tier=tier,
            description="Test tool.",
            read_only=read,
            destructive=tier is Tier.DESTRUCTIVE,
            idempotent=False,
            open_world=False,
            targets={"node": "node", "vmid": "vmid"},
        )
        async def tool(env: ToolEnv, node: NodeName, vmid: VMID) -> TaskStarted:
            result: TaskStarted = await body(env)
            return result

        spec = registry.get("pve_start_vm")
        assert spec is not None
        return await self.policy.call(spec, {"node": NodeName(NODE), "vmid": VMID(100)}, None)

    def outcome(self) -> dict[str, Any]:
        record: dict[str, Any] = json.loads(self.audit_path.read_text().splitlines()[-1])
        assert record["event"] == "outcome"
        return record


@pytest.fixture
async def rig(fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path) -> AsyncIterator[Rig]:
    rig = Rig(fake_pve, secret_canary, tmp_path)
    yield rig
    await rig.api.aclose()


async def start_task(env: ToolEnv) -> TaskRef:
    upid = await api_client(env).start_task(
        EndpointId.QEMU_STOP, node=NODE, vmid=VMID(100), correlation_id=env.correlation_id
    )
    return TaskRef.from_upstream(upid, node=NodeName(NODE), vmid=VMID(100))


def start(*, wait: bool = False) -> Body:
    async def body(env: ToolEnv) -> TaskStarted:
        ref = await start_task(env)
        return await tracker_for(env).follow(ref, wait=wait, timeout_s=4)

    return body


def error_of(result: CallToolResult) -> dict[str, Any]:
    assert result.is_error, result.structured_content
    assert result.structured_content is not None
    error: dict[str, Any] = result.structured_content["error"]
    return error


def upid_in(fake: FakePVE) -> str:
    (upid,) = [u for u in fake.state.tasks if ":qmstop:100:" in u]
    return upid


# ---------------------------------------------------------------- G-1 / G-2


@pytest.mark.parametrize("poll", ["ok", "fails"])
@pytest.mark.parametrize("wait", [False, True])
async def test_success_records_upid_and_status(rig: Rig, wait: bool, poll: str) -> None:
    if poll == "fails":
        rig.fake.inject(Status(500), method="GET")
    result = await rig.run(start(wait=wait))
    assert not result.is_error, result.structured_content
    record = rig.outcome()
    assert (record["outcome"], record["http_status"]) == ("success", 200)  # not the poll's 500
    assert record["upid"] == upid_in(rig.fake)


async def test_cancel_during_wait_records_upid_and_status(rig: Rig) -> None:
    polled = asyncio.Event()

    class SignalAndHang(Hang):
        async def respond(self, request: httpx2.Request) -> httpx2.Response | None:
            polled.set()
            return await super().respond(request)

    rig.fake.inject(SignalAndHang(), method="GET")
    task = asyncio.ensure_future(rig.run(start(wait=True)))
    async with asyncio.timeout(5):
        await polled.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    record = rig.outcome()
    assert (record["outcome"], record["http_status"]) == ("error", 200)
    assert record["upid"] == upid_in(rig.fake)


async def test_failure_after_the_upid_is_known_records_it(rig: Rig) -> None:
    async def body(env: ToolEnv) -> TaskStarted:
        await start(wait=False)(env)
        raise RuntimeError("bug after the change")

    error = error_of(await rig.run(body))
    assert error["outcome_unknown"] is True
    record = rig.outcome()
    assert (record["error_code"], record["http_status"]) == ("internal_error", 200)
    assert record["upid"] == upid_in(rig.fake)


async def test_upid_for_another_guest_is_not_recorded(rig: Rig) -> None:
    other = f"UPID:{NODE}:00005001:00ABCDEF:6757B041:vzdump:999:root@pam:"
    rig.fake.inject(Json(other), method="POST")
    error = error_of(await rig.run(start()))
    assert (error["code"], error["outcome_unknown"]) == ("upstream_invalid_data", True)
    assert rig.outcome()["upid"] is None
    assert other not in rig.audit_path.read_text()


# ---------------------------------------------------------------- G-4


@pytest.mark.parametrize(
    ("tool_tier", "endpoint_id"),
    [
        (Tier.READ, EndpointId.QEMU_START),
        (Tier.LIFECYCLE, EndpointId.QEMU_DELETE),
    ],
)
async def test_endpoint_above_the_tool_tier_is_refused(
    rig: Rig, tool_tier: Tier, endpoint_id: EndpointId
) -> None:
    async def body(env: ToolEnv) -> Any:
        await api_client(env).request(endpoint_id, node=NODE, vmid=VMID(100))

    error = error_of(await rig.run(body, tool_tier))  # the server itself allows destructive
    assert error["code"] == "tier_not_enabled"
    assert "outcome_unknown" not in error
    rig.fake.assert_no_requests()
    if tool_tier is not Tier.READ:
        assert rig.outcome()["outcome"] == "denied"


async def test_tool_tier_does_not_leak_out_of_the_call(rig: Rig) -> None:
    async def body(env: ToolEnv) -> Any:
        raise RuntimeError("x")

    await rig.run(body, Tier.READ)
    await rig.api.request(EndpointId.QEMU_STOP, node=NODE, vmid=VMID(100))
    assert [r.method for r in rig.fake.requests] == ["POST"]


async def test_server_tier_applies_outside_a_tool_call(
    fake_pve: FakePVE, secret_canary: SecretCanary
) -> None:
    settings = Settings.model_validate(
        {"base_url": "https://pve.test:8006", "token_id": secret_canary.token_id}
    )
    token = ApiToken(
        token_id=TokenId(secret_canary.token_id), secret=SecretStr(secret_canary.secret)
    )
    async with ProxmoxClient(settings, token, transport=fake_pve.transport) as api:
        with pytest.raises(TierNotEnabled):
            await api.request(EndpointId.QEMU_START, node=NODE, vmid=VMID(100))
    fake_pve.assert_no_requests()


# ---------------------------------------------------------------- G-6


def _tls_failure() -> Raise:
    exc = httpx2.ConnectError("handshake")
    exc.__cause__ = ssl.SSLCertVerificationError("bad certificate")
    return Raise(exc)


AMBIGUOUS: dict[str, Behaviour] = {
    "read timeout": Raise(httpx2.ReadTimeout("t")),
    "write timeout": Raise(httpx2.WriteTimeout("t")),
    "broken connection": Raise(httpx2.ReadError("reset")),
    "server disconnected": Raise(httpx2.RemoteProtocolError("closed")),
    "500": Status(500),
    "595": Status(595),
    "redirect": Redirect(),
    "oversized": RawBody(b"x" * 5000, content_type="application/json"),
    "unparseable": RawBody(b"{not json", content_type="application/json"),
    "wrong content type": RawBody(b"<html>"),
    "bad upid": Json("not-a-upid"),
}
CERTAIN: dict[str, Behaviour] = {
    "400": Status(400),
    "401": Status(401),
    "403": Status(403),
    "404": Status(404),
    "connect": Raise(httpx2.ConnectError("refused")),
    "connect timeout": Raise(httpx2.ConnectTimeout("t")),
    "pool timeout": Raise(httpx2.PoolTimeout("t")),
    "proxy": Raise(httpx2.ProxyError("502")),
    "tls": _tls_failure(),
}


@pytest.mark.parametrize("case", list(AMBIGUOUS))
async def test_ambiguous_failure_says_outcome_unknown(rig: Rig, case: str) -> None:
    rig.fake.inject(AMBIGUOUS[case], method="POST")
    error = error_of(await rig.run(start()))
    assert error["outcome_unknown"] is True
    assert error["message"] == OUTCOME_UNKNOWN_MESSAGE
    assert len(rig.fake.requests) == 1


@pytest.mark.parametrize("case", list(CERTAIN))
async def test_certain_failure_does_not(rig: Rig, case: str) -> None:
    rig.fake.inject(CERTAIN[case], method="POST")
    error = error_of(await rig.run(start()))
    assert "outcome_unknown" not in error
    assert error["message"] != OUTCOME_UNKNOWN_MESSAGE


async def test_status_of_a_failed_mutation_is_recorded(rig: Rig) -> None:
    rig.fake.inject(Json("not-a-upid"), method="POST")
    await rig.run(start())
    assert rig.outcome()["http_status"] == 200


async def test_failed_read_before_any_mutation_is_not_unknown(rig: Rig) -> None:
    rig.fake.inject(Status(500), method="GET")

    async def body(env: ToolEnv) -> Any:
        await api_client(env).request(EndpointId.QEMU_STATUS, node=NODE, vmid=VMID(100))

    assert "outcome_unknown" not in error_of(await rig.run(body))
    assert rig.outcome()["http_status"] == 500


async def test_a_later_rejection_does_not_clear_an_earlier_change(rig: Rig) -> None:
    async def body(env: ToolEnv) -> Any:
        await start_task(env)
        rig.fake.inject(Status(403), method="POST")
        await start_task(env)

    assert error_of(await rig.run(body))["outcome_unknown"] is True


async def test_request_cancelled_in_flight_is_unknown(rig: Rig) -> None:
    rig.fake.inject(Hang(), method="POST")

    async def body(env: ToolEnv) -> Any:
        async with asyncio.timeout(0.05):
            await start_task(env)

    assert error_of(await rig.run(body))["outcome_unknown"] is True
