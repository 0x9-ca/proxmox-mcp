"""The live suite puts guest descriptions back (T162-6), proven without a lab.

The live test functions themselves are run, unchanged, with their server session
served in this process by `FakePVE` instead of a child process and a real node.
"""

from __future__ import annotations

import contextlib
import io
import threading
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from mcp.client.client import Client

from proxmox_mcp import server as server_mod
from tests.fakes.fastbuild import fast_build
from tests.fakes.leakage import PERMISSIONS
from tests.fakes.pve import FakePVE, Guest, GuestKind
from tests.integration.live import _support as sup
from tests.integration.live import test_t3_destructive as t3
from tests.unit.test_tls import make_ca

BASE = 9100
TEXT = "mcp-lab: keep me\nsecond line\n"


class _BodyError(Exception):
    """What a failing live test raises."""


class _Config(dict[str, Any]):
    """A guest config that stores tags sorted, as Proxmox does and the fake does not."""

    def update(self, *args: Any, **kwargs: Any) -> None:
        super().update(*args, **kwargs)
        if "tags" in self:
            self["tags"] = ";".join(sorted(self["tags"].split(";")))


@pytest.fixture
def lab(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_pve: FakePVE) -> sup.LiveEnv:
    """The three guests whose descriptions the live tests touch, and a session on them."""
    guests = fake_pve.state.guests
    seeded: tuple[tuple[int, GuestKind, bool], ...] = (
        (0, "qemu", False),
        (2, "qemu", True),
        (10, "lxc", False),
    )
    for offset, kind, protected in seeded:
        config: dict[str, Any] = {
            "cores": 1,
            "memory": 64,
            "tags": "mcp-lab",
            "description": TEXT,
        }
        if kind == "qemu":
            config |= {"name": f"g{offset}", "sockets": 1}
        else:
            config |= {"hostname": f"g{offset}", "swap": 0}
        if protected:
            config["protection"] = 1
        guests[BASE + offset] = Guest(BASE + offset, "pve1", kind, "stopped", _Config(config))
    fake_pve.state.permissions = PERMISSIONS
    ca = tmp_path / "ca.pem"
    ca.write_bytes(make_ca("live restore CA").pem)
    secret = tmp_path / "token.secret"
    secret.write_text("00000000-1111-2222-3333-444444444444\n")
    secret.chmod(0o600)

    @contextlib.asynccontextmanager
    async def session(
        live: sup.LiveEnv, directory: Path, tier: str, **config: Any
    ) -> AsyncIterator[sup.Session]:
        cfg, audit = sup.write_config(live, directory, tier, tier, **config)
        started = await server_mod.startup(
            config_path=cfg, environ={}, transport=fake_pve.transport, stderr=io.StringIO()
        )
        prompts: list[str] = []
        callback = sup._callback(prompts, sup.APPROVE)
        try:
            async with Client(started.server, elicitation_callback=callback) as client:
                yield sup.Session(live, client, audit, tier, prompts)
        finally:
            await started.aclose()

    monkeypatch.setattr(sup, "live_session", session)
    monkeypatch.setattr(sup, "_OBSERVATIONS", [])
    monkeypatch.setattr(server_mod, "_SERVER_PATH", threading.Event())
    tiers = sup.TIERS
    return sup.LiveEnv(
        base_url="https://pve.test:8006",
        node="pve1",
        ca_bundle=ca,
        token_ids={t: f"mcp@pve!{t}" for t in tiers},
        secret_files=dict.fromkeys(tiers, secret),
        vmid_base=BASE,
        mode="auto",
        allow_delete=False,
        storage=None,
        overpriv_token_id=None,
        overpriv_secret_file=None,
    )


def descriptions(fake: FakePVE) -> list[str | None]:
    return [fake.guest(BASE + o).config.get("description") for o in (0, 2, 10)]


@pytest.mark.parametrize(
    "live_test",
    [
        t3.test_config_keys_vm_each_changed_and_restored,
        t3.test_config_keys_container_each_changed_and_restored,
        t3.test_description_set_clear_and_stale_digest,
        t3.test_config_update_on_protected_guest_is_not_blocked,
    ],
    ids=lambda f: f.__name__,
)
async def test_a_live_config_test_leaves_the_descriptions_as_it_found_them(
    lab: sup.LiveEnv, fake_pve: FakePVE, tmp_path: Path, live_test: Any
) -> None:
    with fast_build():
        await live_test(lab, tmp_path / "live")
    assert descriptions(fake_pve) == [TEXT] * 3


async def test_a_failing_body_still_puts_the_description_back(
    lab: sup.LiveEnv, fake_pve: FakePVE, tmp_path: Path
) -> None:
    async def failing() -> None:
        async with sup.keep_description(lab, tmp_path / "live", sup.VM, BASE):
            fake_pve.guest(BASE).config["description"] = "changed by the test"
            raise _BodyError

    with fast_build(), pytest.raises(_BodyError):
        await failing()
    assert descriptions(fake_pve)[0] == TEXT


async def test_a_description_that_cannot_be_put_back_is_not_touched(
    lab: sup.LiveEnv, fake_pve: FakePVE, tmp_path: Path
) -> None:
    long = "x" * 2000
    fake_pve.guest(BASE).config["description"] = long

    async def body() -> None:
        async with sup.keep_description(lab, tmp_path / "live", sup.VM, BASE):
            raise _BodyError

    with fast_build(), pytest.raises(AssertionError, match="not changed"):
        await body()
    assert descriptions(fake_pve)[0] == long
