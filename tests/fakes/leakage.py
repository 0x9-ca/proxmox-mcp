"""Canary data for the leakage sweep (T-134): strings, a fake Proxmox full of them, a poisoner.

Used by ``tests/security/test_leakage_e2e.py`` (in process) and by
``tests/integration/canary_upstream_main.py`` (the real ``main`` in a subprocess).
Each `Canaries` string stands for one kind of text, with its own rule for where it may
appear; the rules are in the docstring of the test module.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx2

from tests.fakes.pve import FakePVE

__all__ = ["PERMISSIONS", "Canaries", "Poisoner", "Rewrite", "plant"]

PERMISSIONS = {
    "/vms": dict.fromkeys(
        (
            "VM.Audit",
            "VM.PowerMgmt",
            "VM.Snapshot",
            "VM.Snapshot.Rollback",
            "VM.Allocate",
            "VM.Config.Options",
            "VM.Config.CPU",
            "VM.Config.Memory",
        ),
        1,
    ),
    "/storage": {"Datastore.Audit": 1},
    "/nodes/pve1": {"Sys.Audit": 1},
}


def _suffix() -> str:
    """Twelve hex characters with at least one letter and one digit.

    A canary is searched for as written. With a letter in it, a change of case always gives
    another string, so a name built from the upper-cased canary (an environment variable,
    which the server may show) is never the canary itself. Twelve digits would be: one draw
    in about 280.
    """
    while True:
        text = uuid.uuid4().hex[:12]
        if not text.isdigit() and not text.isalpha():
            return text


@dataclass(frozen=True)
class Canaries:
    """Fresh unique strings for one test. Each is long and unlikely to occur by chance."""

    name: str = field(default_factory=lambda: f"CNRYNAME{_suffix()}")
    free: str = field(default_factory=lambda: f"CNRYFREE{_suffix()}")
    task: str = field(default_factory=lambda: f"CNRYTASK{_suffix()}")
    error: str = field(default_factory=lambda: f"CNRYERROR{_suffix()}")
    argument: str = field(default_factory=lambda: f"CNRYARG~{_suffix()}")
    poison: str = field(default_factory=lambda: f"CNRYPOISON{_suffix()}")

    def all(self) -> list[str]:
        return [self.name, self.free, self.task, self.error, self.argument, self.poison]


def plant(fake: FakePVE, c: Canaries) -> list[str]:
    """Put canary names and free text into every part of the fake that a tool reads."""
    for guest in fake.state.guests.values():
        guest.set(
            name=f"{c.name}-g{guest.vmid}",
            description=f"{c.free} g{guest.vmid}",
            tags=f"{c.name}-tag",
        )
        for snap in guest.snapshots:
            snap["description"] = f"{c.free} snap"
    for rows in fake.state.storage_content.values():
        for row in rows:
            row["notes"] = f"{c.free} note"
    for rows in fake.state.storage.values():
        for row in rows:
            row["storage"] = f"{row['storage']}"
    fake.state.cluster_name = f"{c.name}-cluster"
    upids = []
    for exit_text in ("OK", f"ERROR: {c.task} exit"):
        task = fake.add_task(
            "pve1",
            "qmstart",
            "100",
            exitstatus=exit_text,
            log=[f"{c.task} line 1", f"{c.task} line 2", f"TASK {exit_text}"],
            polls_until_done=0,
        )
        upids.append(task.upid)
    return upids


Rewrite = Callable[[str], str]


class Poisoner:
    """Rewrites every string of every JSON answer of the fake Proxmox (identity until set)."""

    def __init__(self, fake: FakePVE) -> None:
        self.fake = fake
        self.values: Rewrite | None = None
        self.keys: Rewrite | None = None
        self.transport = httpx2.MockTransport(self._handle)

    def _walk(self, node: Any) -> Any:
        if isinstance(node, str):
            return self.values(node) if self.values else node
        if isinstance(node, list):
            return [self._walk(x) for x in node]
        if isinstance(node, dict):
            return {(self.keys(k) if self.keys else k): self._walk(v) for k, v in node.items()}
        return node

    async def _handle(self, request: httpx2.Request) -> httpx2.Response:
        response = await self.fake._handle(request)
        if self.values is None and self.keys is None:
            return response
        if not response.is_success:
            return response
        body = self._walk(json.loads(response.content))
        return httpx2.Response(
            response.status_code,
            content=json.dumps(body).encode(),
            headers={"Content-Type": response.headers["Content-Type"]},
            extensions=response.extensions,
        )
