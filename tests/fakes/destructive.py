"""A destructive call on the server as `server.startup` wires it (T-106, T-117).

Everything is production code: the ``pve_delete_vm`` tool, policy, rate limiter,
mutation guard, confirmer, audit file and `ProxmoxClient`. ``requests`` shows what
a call really sent to the fake Proxmox.
"""

from __future__ import annotations

import io
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from mcp_types import CallToolResult, ElicitRequestParams, ElicitResult, ErrorData

from proxmox_mcp import server as server_mod
from tests.fakes.canary import SecretCanary
from tests.fakes.pve import FakePVE

TOOL = "pve_delete_vm"
VMID_UNDER_TEST = 101
APPROVAL = ElicitResult(action="accept", content={"approve": True})


def args(confirm: object = None, *, vmid: int = VMID_UNDER_TEST) -> dict[str, Any]:
    echo = f"delete vm {vmid} on pve1" if confirm is None else confirm
    return {"node": "pve1", "vmid": vmid, "confirm": echo}


def error_code(result: object) -> str:
    assert isinstance(result, CallToolResult), result
    assert result.is_error, result.structured_content
    assert result.structured_content is not None
    return str(cast("dict[str, Any]", result.structured_content["error"])["code"])


@dataclass
class Destructive:
    fake: FakePVE
    started: server_mod.Started
    audit_path: Path
    prompts: list[str] = field(default_factory=list)
    requests_when_asked: list[int] = field(default_factory=list)

    @classmethod
    async def start(
        cls,
        tmp_path: Path,
        fake: FakePVE,
        canary: SecretCanary,
        **env: str,
    ) -> Destructive:
        audit_path = tmp_path / "audit.jsonl"
        environ = {
            "BASE_URL": "https://pve.test:8006",
            "TOKEN_ID": canary.token_id,
            "TOKEN_SECRET": canary.secret,
            "TIER": "destructive",
            "AUDIT_LOG_PATH": str(audit_path),
            "MUTATIONS_PER_MINUTE": "60",
            **{key.upper(): value for key, value in env.items()},
        }
        started = await server_mod.startup(
            environ={f"PROXMOX_MCP_{key}": value for key, value in environ.items()},
            transport=fake.transport,
            stderr=io.StringIO(),
        )
        fake.reset_requests()  # the start-up checks are not what a test is about
        return cls(fake, started, audit_path)

    def answering(self, answer: ElicitResult | ErrorData) -> Any:
        async def callback(context: Any, params: ElicitRequestParams) -> ElicitResult | ErrorData:
            self.prompts.append(params.message)
            self.requests_when_asked.append(len(self.fake.requests))
            return answer

        return callback

    def sent(self) -> list[str]:
        return [f"{r.method} {r.path.removeprefix('/api2/json')}" for r in self.fake.requests]

    def events(self) -> list[tuple[str, str | None]]:
        if not self.audit_path.exists():
            return []
        lines = self.audit_path.read_text().splitlines()
        return [(r["event"], r["outcome"]) for r in map(json.loads, lines)]


DELETED = [
    f"GET /nodes/pve1/qemu/{VMID_UNDER_TEST}/status/current",
    f"GET /nodes/pve1/qemu/{VMID_UNDER_TEST}/config",
    f"DELETE /nodes/pve1/qemu/{VMID_UNDER_TEST}",
]
