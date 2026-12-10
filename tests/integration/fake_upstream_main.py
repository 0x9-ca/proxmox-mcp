"""Run ``proxmox_mcp.server.main`` against the in-memory fake PVE (T-028 subprocess harness).

Not a test module. ``test_stdio_smoke.py`` starts it as
``python -m tests.integration.fake_upstream_main [server args]`` with
``PYTHONPATH`` set to the repo root and ``src``. The only change to the real
entry point: `ProxmoxClient` gets the fake's ``httpx2.MockTransport``, so no
socket is ever opened. ``QA_FAKE_SCENARIO`` (JSON, removed from the
environment before the server starts) picks permissions and an upstream fault.
"""

from __future__ import annotations

import json
import os
import ssl
import sys
from collections.abc import Callable
from typing import Any

import httpx2

from proxmox_mcp import server
from tests.fakes.pve import Behaviour, FakePVE, Raise, Status, node_unreachable, unauthorized

SCENARIO_VAR = "QA_FAKE_SCENARIO"


def _tls_failure() -> Raise:
    exc = httpx2.ConnectError("TLS handshake failed")
    exc.__cause__ = ssl.SSLCertVerificationError(1, "certificate verify failed")
    return Raise(exc)


FAULTS: dict[str, Callable[[], Behaviour]] = {
    "auth": lambda: unauthorized(),
    "forbidden": lambda: Status(403, "Permission check failed (/, Sys.Audit)"),
    "unreachable": lambda: Raise(httpx2.ConnectError("connection refused")),
    "timeout": lambda: Raise(httpx2.ConnectTimeout("timed out")),
    "595": lambda: node_unreachable(),
    "tls": _tls_failure,
    "garbage": lambda: Status(200, None),
}


def main() -> int:
    scenario: dict[str, Any] = json.loads(os.environ.pop(SCENARIO_VAR, "{}"))
    fake = FakePVE()
    if "permissions" in scenario:
        fake.state.permissions = scenario["permissions"]
    fault = scenario.get("fault")
    if fault is not None:
        fake.inject(FAULTS[fault](), path=scenario.get("fault_path", "/version"))
    real_client = vars(server)["ProxmoxClient"]

    def patched(settings: Any, token: Any, *, transport: Any = None) -> Any:
        del transport
        return real_client(settings, token, transport=fake.transport)

    vars(server)["ProxmoxClient"] = patched
    return server.main(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(main())
