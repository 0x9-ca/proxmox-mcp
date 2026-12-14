"""T-135 checklist items that need more than one tier or the pre-checks switched off (T-063).

* SR-35: a token of a lower tier is refused (403) by Proxmox for the higher tier's tools.
* SR-26: `HTTPS_PROXY` and friends are ignored.
* SR-37: the start-up privilege check accepts the real tokens (and refuses an over-privileged
  one, when PVE_LIVE_OVERPRIV_* names one).
* T-113 follow-up 1 and 2: Proxmox itself refuses to delete a running or protected guest, and
  to roll back a protected one, when the server's own pre-checks are switched off (in-process
  only; the delete cases need PVE_LIVE_ALLOW_DELETE=1).
* T-113 follow-up 5 and D-01.3: what a lifecycle token can do to snapshots through the API.
"""

from __future__ import annotations

import asyncio
import contextlib
from pathlib import Path

import pytest

from tests.integration.live import _support as sup
from tests.integration.live._support import CT, VM, err_code
from tests.integration.live.test_t3_destructive import (
    TMP,
    create_snapshot,
    delete_snapshot,
    rollback,
    update_config,
)

PROXY_VARS = (
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
)


def _any_stderr_says(cfgdir: Path, text: str) -> bool:
    return any(text in p.read_text() for p in cfgdir.glob("*.stderr"))


async def _proxy_listener(hits: list[bytes]) -> asyncio.Server:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        hits.append(await reader.read(64))
        writer.close()

    return await asyncio.start_server(handle, "127.0.0.1", 0)


async def test_proxy_environment_variables_are_ignored(live: sup.LiveEnv, cfgdir: Path) -> None:
    """SR-26: with every proxy variable pointing at a listener, nothing reaches it."""
    hits: list[bytes] = []
    server = await _proxy_listener(hits)
    port = server.sockets[0].getsockname()[1]
    proxy = f"http://127.0.0.1:{port}"
    try:
        async with sup.live_session(
            live, cfgdir, "read", child_env=dict.fromkeys(PROXY_VARS, proxy)
        ) as s:
            nodes = await s.ok("pve_list_nodes")
            assert [n["node"] for n in nodes["nodes"]] == [live.node]
        assert hits == []
        # Control: the listener does see a connection when the config file asks for the proxy.
        with contextlib.suppress(BaseException):  # the server cannot start through it
            async with sup.live_session(live, cfgdir, "read", proxy=proxy):
                pass
        assert hits, "control failed: the listener never saw the configured proxy"
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.parametrize("tier", sup.TIERS)
async def test_start_up_privilege_check_accepts_each_real_token(
    live: sup.LiveEnv, cfgdir: Path, tier: str
) -> None:
    async with sup.live_session(live, cfgdir, tier) as s:
        status = await s.ok("pve_server_status")
    assert status["security"]["tier"] == tier


async def test_overprivileged_token_is_refused_at_start_up(live: sup.LiveEnv, cfgdir: Path) -> None:
    if live.overpriv_token_id is None or live.overpriv_secret_file is None:
        pytest.skip("PVE_LIVE_OVERPRIV_TOKEN_ID / PVE_LIVE_OVERPRIV_SECRET_FILE not set")
    live2 = sup.LiveEnv(
        **{
            **live.__dict__,
            "token_ids": {**live.token_ids, "read": live.overpriv_token_id},
            "secret_files": {**live.secret_files, "read": live.overpriv_secret_file},
        }
    )
    with pytest.raises(BaseException):  # noqa: B017, PT011 - any start-up failure of the child
        async with sup.live_session(live2, cfgdir, "read"):
            pass
    # A start that fails for another reason (node unreachable, wrong secret) is not a pass.
    assert _any_stderr_says(cfgdir, "code=token_refused")


async def test_read_token_is_refused_at_the_destructive_tier(
    live: sup.LiveEnv, cfgdir: Path
) -> None:
    vmid = live.vmid(0)
    try:
        async with sup.live_session(live, cfgdir, "destructive") as s:
            await create_snapshot(s, VM, vmid, TMP)
        async with sup.live_session(live, cfgdir, "destructive", as_tier="read") as s:
            assert err_code(await update_config(s, VM, vmid, description="livetmp")) == (
                "permission_denied"
            )
            assert err_code(await rollback(s, VM, vmid, TMP)) == "permission_denied"
            assert err_code(await delete_snapshot(s, VM, vmid, TMP)) == "permission_denied"
            assert TMP in await sup.snapshot_names(s, VM, vmid)
    finally:
        await sup.clean_snapshot(live, cfgdir, VM, vmid, [TMP])


async def test_lifecycle_token_is_refused_for_config_updates_and_deletes(
    live: sup.LiveEnv, cfgdir: Path
) -> None:
    """SR-35, T-113 item 5. The delete is aimed at protected guests with the pre-checks off, so a
    token that were allowed would still meet Proxmox's protection (and the code differs)."""
    async with sup.live_session(live, cfgdir, "destructive", as_tier="lifecycle") as s:
        res = await update_config(s, VM, live.vmid(0), description="livetmp")
        assert err_code(res) == "permission_denied"
        res = await update_config(s, CT, live.vmid(10), description="livetmp")
        assert err_code(res) == "permission_denied"
    async with sup.inprocess_session(
        live, cfgdir, "destructive", as_tier="lifecycle", bypass_prechecks=True
    ) as s:
        for kind, offset in ((VM, 2), (CT, 12)):
            word = "vm" if kind == VM else "container"
            vmid = live.vmid(offset)
            res = await s.call(
                f"pve_delete_{word}",
                node=live.node,
                vmid=vmid,
                confirm=f"delete {word} {vmid} on {live.node}",
            )
            assert err_code(res) == "permission_denied", (kind, res.structured_content)
    async with sup.live_session(live, cfgdir, "read") as s:
        assert (await sup.config_of(s, VM, live.vmid(2)))["protection"] is True


async def test_what_a_lifecycle_token_can_do_to_snapshots(live: sup.LiveEnv, cfgdir: Path) -> None:
    """D-01.3 accepted risk: VM.Snapshot allows rollback and delete through the API. Recorded."""
    vmid = live.vmid(0)
    try:
        async with sup.live_session(live, cfgdir, "destructive", as_tier="lifecycle") as s:
            await s.ok(
                "pve_create_snapshot",
                node=live.node,
                guest_type=VM,
                vmid=vmid,
                snapname=TMP,
                wait=True,
            )
            back = await rollback(s, VM, vmid, TMP)
            sup.observe(
                "lifecycle_token_rollback",
                result=err_code(back) if back.is_error else "allowed",
            )
            gone = await delete_snapshot(s, VM, vmid, TMP)
            sup.observe(
                "lifecycle_token_delete_snapshot",
                result=err_code(gone) if gone.is_error else "allowed",
            )
    finally:
        await sup.clean_snapshot(live, cfgdir, VM, vmid, [TMP])
        await sup.settle_power(live, cfgdir)


async def test_proxmox_refuses_rollback_of_a_protected_guest_or_not(
    live: sup.LiveEnv, cfgdir: Path
) -> None:
    """T-113 item 2: is our pre-check the only guard? What does a rollback do to `protection`
    (S-2)? The pre-check is switched off for this test (in process); stopped guests, no data."""
    targets = [(VM, live.vmid(2)), (CT, live.vmid(12))]
    try:
        async with sup.live_session(live, cfgdir, "destructive") as s:
            for kind, vmid in targets:
                await create_snapshot(s, kind, vmid, TMP)
        async with sup.inprocess_session(live, cfgdir, "destructive", bypass_prechecks=True) as s:
            for kind, vmid in targets:
                res = await rollback(s, kind, vmid, TMP)
                protection = (await sup.config_of(s, kind, vmid))["protection"]
                sup.observe(
                    f"rollback_of_protected_{kind}",
                    result=err_code(res) if res.is_error else "allowed",
                    task_ok=None if res.is_error else sup.task_ok(sup.ok(res)),
                    protection_after=protection,
                )
                assert protection is True, "rollback changed the protection flag (S-2)"
    finally:
        for kind, vmid in targets:
            await sup.clean_snapshot(live, cfgdir, kind, vmid, [TMP])


@pytest.mark.parametrize(
    ("kind", "offset", "why"),
    [(VM, 2, "protected"), (CT, 12, "protected"), (VM, 1, "running"), (CT, 11, "running")],
)
async def test_proxmox_itself_refuses_delete_of_protected_and_running_guests(
    live: sup.LiveEnv, cfgdir: Path, kind: str, offset: int, why: str
) -> None:
    """T-113 item 1 (the only guard against the P-4 race): DELETE without force or skiplock.
    The server's pre-checks are off, so if Proxmox does not refuse, a lab guest is lost."""
    if not live.allow_delete:
        pytest.skip("set PVE_LIVE_ALLOW_DELETE=1 to risk a lab guest on this check")
    vmid = live.vmid(offset)
    word = "vm" if kind == VM else "container"
    async with sup.inprocess_session(live, cfgdir, "destructive", bypass_prechecks=True) as s:
        before = (await sup.status_of(s, kind, vmid))["status"]
        res = await s.call(
            f"pve_delete_{word}",
            node=live.node,
            vmid=vmid,
            confirm=f"delete {word} {vmid} on {live.node}",
            wait=True,
            timeout_s=60,
        )
        after = (await sup.status_of(s, kind, vmid))["status"]
    sup.observe(
        "proxmox_delete_guard",
        guest=f"{kind} {why}",
        result=err_code(res) if res.is_error else "task started",
        task_ok=None if res.is_error else sup.task_ok(sup.ok(res)),
    )
    assert before == after
    assert res.is_error or not sup.task_ok(sup.ok(res)), "Proxmox deleted a guarded guest"


async def test_a_tool_errors_correlation_id_is_on_a_stderr_line(
    live: sup.LiveEnv, cfgdir: Path
) -> None:
    """T-144: the id in a client error also appears on the server's stderr, for an error the
    server made (allowlist) and one Proxmox made (403 for a read token at the lifecycle tier)."""
    ids: dict[str, str] = {}
    text = ""
    try:
        async with sup.live_session(live, cfgdir, "lifecycle", as_tier="read") as s:
            ours = await s.client.call_tool(
                "pve_get_vm_status", {"node": live.node, "vmid": live.vmid_base - 1}
            )
            ids["allowlist"] = str(sup.err(ours)["correlation_id"])
            theirs = await s.call("pve_start_vm", node=live.node, vmid=live.vmid(0))
            assert sup.err_code(theirs) == "permission_denied"
            ids["proxmox_403"] = str(sup.err(theirs)["correlation_id"])
            text = s.stderr_text()
    finally:
        await sup.settle_power(live, cfgdir)
    for name, cid in ids.items():
        lines = [x for x in text.splitlines() if f"[correlation_id={cid}]" in x]
        assert lines, f"no stderr line carries the id of the {name} error"
    assert "Traceback" not in text
