"""Security tests of the SR-19 endpoint denylist (T-043; T65-9)."""

from __future__ import annotations

import pytest

from proxmox_mcp.endpoints import Method, forbidden_matches


@pytest.mark.parametrize("method", list(Method))
def test_wake_on_lan_is_forbidden_for_every_method(method: Method) -> None:
    assert forbidden_matches("/nodes/{node}/wakeonlan", method)
