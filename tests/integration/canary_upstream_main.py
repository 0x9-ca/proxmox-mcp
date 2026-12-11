"""Run ``proxmox_mcp.server.main`` against a fake PVE full of canary text (T-134).

Not a test module. ``test_leakage_stdio.py`` starts it as
``python -m tests.integration.canary_upstream_main [server args]``. Like
``fake_upstream_main`` it only swaps in the fake's transport, so ``main``'s own argument
parsing, logging set-up, stderr handler, stdio transport and last-resort handler all
run. ``QA_CANARIES`` (JSON, removed from the environment first) holds the `Canaries`
strings; ``QA_FAULT`` may be ``errors`` (every call answers with a canary error) or
``raise`` (the transport raises an exception holding a canary).
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any

from proxmox_mcp import server
from tests.fakes.leakage import PERMISSIONS, Canaries, plant
from tests.fakes.pve import FakePVE, Status

SCENARIO_VAR = "QA_CANARIES"


def main() -> int:
    scenario: dict[str, Any] = json.loads(os.environ.pop(SCENARIO_VAR, "{}"))
    canaries = Canaries(**scenario["canaries"])
    fake = FakePVE()
    fake.state.permissions = PERMISSIONS
    plant(fake, canaries)
    text = f"{canaries.error} {scenario['header']}"
    fault = scenario.get("fault")
    if fault in ("errors", "raise"):
        # Start-up must get through; every later request fails.
        ok = {"/version", "/access/permissions"}

        class Late:
            def __init__(self) -> None:
                self.inner = Status(500, text, errors={"x": text}) if fault == "errors" else None

            async def respond(self, request: Any) -> Any:
                if request.url.path.removeprefix("/api2/json") in ok:
                    return None
                if self.inner is None:
                    raise RuntimeError(text)
                return await self.inner.respond(request)

        fake.inject(Late(), stack=True)
    real_client = vars(server)["ProxmoxClient"]

    def patched(settings: Any, token: Any, *, transport: Any = None) -> Any:
        del transport
        return real_client(settings, token, transport=fake.transport, retry_delay=0)

    vars(server)["ProxmoxClient"] = patched
    return server.main(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(main())
