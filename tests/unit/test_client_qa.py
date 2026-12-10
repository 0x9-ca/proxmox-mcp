"""QA regression tests for the HTTP client and upstream-value validation (T-074; SR-22, SR-29).

Kept apart from ``test_client_dev.py`` on purpose: these must keep passing even if the
developer tests are reorganised.
"""

from __future__ import annotations

import time
import unicodedata

import httpx2
import pytest
from pydantic import SecretStr
from tests.fakes.canary import SecretCanary

from proxmox_mcp.auth import ApiToken, TokenId
from proxmox_mcp.client import ProxmoxClient
from proxmox_mcp.config import Settings
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.errors import ProxmoxMCPError, UpstreamDataError
from proxmox_mcp.validation import NodeName, revalidate_upstream

BODY_SIZE = 2 * 1024 * 1024


def _settings() -> Settings:
    return Settings.model_validate(
        {
            "base_url": "https://pve.test:8006",
            "token_id": "mcp@pve!qa-canary",
            "max_response_bytes": 4 * 1024 * 1024,
        }
    )


@pytest.mark.parametrize("status", [200, 500])
async def test_cl1_unterminated_quote_string_body_finishes_under_one_second(
    secret_canary: SecretCanary, status: int
) -> None:
    """CL-1: a 2 MiB string that opens with a quote and never closes must fail fast."""
    body = b'{"data": "' + b'\\"' * (BODY_SIZE // 2)  # escaped quotes, never terminated
    plain = b'{"data": "' + b"a" * BODY_SIZE

    for payload in (body, plain, b'"' * BODY_SIZE):

        async def handler(request: httpx2.Request, payload: bytes = payload) -> httpx2.Response:
            return httpx2.Response(
                status, headers={"Content-Type": "application/json"}, content=payload
            )

        token = ApiToken(
            token_id=TokenId(secret_canary.token_id), secret=SecretStr(secret_canary.secret)
        )
        async with ProxmoxClient(
            _settings(), token, transport=httpx2.MockTransport(handler)
        ) as client:
            start = time.perf_counter()
            with pytest.raises(ProxmoxMCPError):
                await client.request(EndpointId.NODES)
            elapsed = time.perf_counter() - start
        assert elapsed < 1.0, f"{elapsed:.2f}s"


def _fullwidth(text: str) -> str:
    return "".join(chr(ord(c) + 0xFEE0) for c in text)


@pytest.mark.parametrize(
    "raw", [_fullwidth("pve1"), _fullwidth("pve") + "1", "pve" + _fullwidth("1")]
)
def test_v4_fullwidth_node_from_upstream_is_rejected(raw: str) -> None:
    """V-4: NFKC would make the fullwidth value a valid name; the raw value must be refused."""
    assert unicodedata.normalize("NFKC", raw) in {"pve1"}
    NodeName("pve1")  # the folded form is valid, which is exactly why folding first is a bypass
    with pytest.raises(UpstreamDataError):
        revalidate_upstream(NodeName, raw)
