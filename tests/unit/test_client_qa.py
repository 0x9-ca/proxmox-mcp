"""QA regression tests for the HTTP client and upstream-value validation (T-074; SR-22, SR-29).

Kept apart from ``test_client_dev.py`` on purpose: these must keep passing even if the
developer tests are reorganised.
"""

from __future__ import annotations

import contextlib
import json
import signal
from collections.abc import Iterator
from typing import Any

import httpx2
import pytest
from pydantic import SecretStr
from tests.fakes.canary import SecretCanary

from proxmox_mcp.auth import ApiToken, TokenId
from proxmox_mcp.client import ProxmoxClient
from proxmox_mcp.config import Settings
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.errors import UpstreamError

BODY_SIZE = 2 * 1024 * 1024


def _settings() -> Settings:
    return Settings.model_validate(
        {
            "base_url": "https://pve.test:8006",
            "token_id": "mcp@pve!qa-canary",
            "max_response_bytes": 4 * 1024 * 1024,
        }
    )


@contextlib.contextmanager
def _hang_guard(seconds: int = 10) -> Iterator[None]:
    """Coarse hang guard (not a speed assertion): fail instead of hanging the suite."""

    def _fire(_signum: int, _frame: object) -> None:
        raise TimeoutError("client did not finish: unbounded work on a hostile body")  # noqa: TRY003

    previous = signal.signal(signal.SIGALRM, _fire)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


@pytest.mark.parametrize("status", [200, 500])
async def test_cl1_unterminated_quote_string_body_is_rejected(
    secret_canary: SecretCanary, status: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CL-1: a 2 MiB string that opens with a quote and never closes fails with a client error.

    Bounded work is shown by completion under a coarse hang guard and by at most one
    JSON parse of the body per request (no retry or re-scan).
    """
    body = b'{"data": "' + b'\\"' * (BODY_SIZE // 2)  # escaped quotes, never terminated
    plain = b'{"data": "' + b"a" * BODY_SIZE

    for payload in (body, plain, b'"' * BODY_SIZE):

        async def handler(request: httpx2.Request, payload: bytes = payload) -> httpx2.Response:
            return httpx2.Response(
                status, headers={"Content-Type": "application/json"}, content=payload
            )

        parses: list[int] = []
        real_loads = json.loads

        def counting_loads(
            text: str, *, _parses: list[int] = parses, _real: Any = real_loads, **kw: Any
        ) -> object:
            _parses.append(len(text))
            return _real(text, **kw)

        monkeypatch.setattr(json, "loads", counting_loads)
        token = ApiToken(
            token_id=TokenId(secret_canary.token_id), secret=SecretStr(secret_canary.secret)
        )
        async with ProxmoxClient(
            _settings(), token, transport=httpx2.MockTransport(handler)
        ) as client:
            with _hang_guard(), pytest.raises(UpstreamError) as info:
                await client.request(EndpointId.NODES)
            assert info.value.http_status == status
        assert len(parses) <= 1
