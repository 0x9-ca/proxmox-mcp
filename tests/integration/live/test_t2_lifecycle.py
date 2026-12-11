"""Lifecycle tier against a real Proxmox (T-063, T-135; SR-35). Token: the lifecycle token.

Every test ends with every lab guest back in its starting power state (`settle_power`) and
every snapshot it made deleted (`clean_snapshot`, destructive token).
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from tests.integration.live import _support as sup
from tests.integration.live._support import CT, VM, err, err_code

LIFECYCLE_TOOLS = 26
TMP_SNAP = "livetmp"
LONG_TMP_SNAP = ("livetmp-" + "0123456789abcdefghijklmnopqrstuvwxyz")[:40]


async def _power(
    s: sup.Session, kind: str, vmid: int, action: str, **extra: object
) -> dict[str, object]:
    return await s.ok(
        sup.tool_for(kind, action),
        node=s.live.node,
        vmid=vmid,
        wait=True,
        timeout_s=120,
        **extra,
    )


async def test_lifecycle_tier_tool_set(live: sup.LiveEnv, cfgdir: Path) -> None:
    async with sup.live_session(live, cfgdir, "lifecycle") as s:
        names = await s.tool_names()
    assert len(names) == LIFECYCLE_TOOLS
    assert "pve_create_snapshot" in names
    assert not names & {"pve_delete_vm", "pve_rollback_snapshot", "pve_update_vm_config"}


async def test_read_token_is_refused_by_proxmox_at_the_lifecycle_tier(
    live: sup.LiveEnv, cfgdir: Path
) -> None:
    """SR-35: the next tier's tools get 403 from Proxmox itself, for both guest types."""
    seen: dict[str, str] = {}
    try:
        async with sup.live_session(live, cfgdir, "lifecycle", as_tier="read") as s:
            for kind in (VM, CT):
                vmid = live.vmid(0 if kind == VM else 10)
                for action in ("start", "shutdown"):
                    res = await s.call(sup.tool_for(kind, action), node=live.node, vmid=vmid)
                    seen[f"{kind}-{action}"] = err_code(res)
            res = await s.call(
                "pve_create_snapshot",
                node=live.node,
                guest_type=VM,
                vmid=live.vmid(0),
                snapname="shouldnot",
            )
            seen["snapshot"] = err_code(res)
            assert err(res)["http_status"] == 403
    finally:
        await sup.settle_power(live, cfgdir)
        await sup.clean_snapshot(live, cfgdir, VM, live.vmid(0), ["shouldnot"])
    assert set(seen.values()) == {"permission_denied"}, seen


async def test_vm_start_stop_stopped_vm(live: sup.LiveEnv, cfgdir: Path) -> None:
    vmid = live.vmid(0)
    try:
        async with sup.live_session(live, cfgdir, "lifecycle") as s:
            started = await _power(s, VM, vmid, "start")
            assert sup.task_ok(started), started
            assert (await sup.status_of(s, VM, vmid))["status"] == "running"
            sup.observe("vm_start_no_os", exitstatus=started["task_status"])
            again = await s.call("pve_start_vm", node=live.node, vmid=vmid, wait=True)
            sup.observe("vm_start_when_running", error=again.is_error)
            stopped = await _power(s, VM, vmid, "stop")
            assert sup.task_ok(stopped), stopped
            assert (await sup.status_of(s, VM, vmid))["status"] == "stopped"
    finally:
        await sup.settle_power(live, cfgdir)


async def test_vm_hard_stop_and_restart_of_running_vm(live: sup.LiveEnv, cfgdir: Path) -> None:
    vmid = live.vmid(1)
    try:
        async with sup.live_session(live, cfgdir, "lifecycle") as s:
            assert sup.task_ok(await _power(s, VM, vmid, "stop"))
            assert (await sup.status_of(s, VM, vmid))["status"] == "stopped"
            assert sup.task_ok(await _power(s, VM, vmid, "start"))
            assert (await sup.status_of(s, VM, vmid))["status"] == "running"
            records = [r for r in s.audit() if r["tool"] == "pve_stop_vm"]
            assert [r["outcome"] for r in records if r["event"] == "outcome"] == ["success"]
    finally:
        await sup.settle_power(live, cfgdir)


async def test_vm_without_an_os_does_not_shut_down_gracefully(
    live: sup.LiveEnv, cfgdir: Path
) -> None:
    """Lab README: no ACPI handler, so the shutdown task fails after its timeout (180 s)."""
    vmid = live.vmid(1)
    try:
        async with sup.live_session(live, cfgdir, "lifecycle") as s:
            out = await s.ok("pve_shutdown_vm", node=live.node, vmid=vmid)
            upid = out["task"]["upid"]
            running = await s.ok("pve_get_task_status", node=live.node, upid=upid)
            assert running["task"]["status"] == "running"
            done = await s.ok("pve_wait_for_task", node=live.node, upid=upid, timeout_s=240)
            sup.observe(
                "vm_shutdown_without_os",
                task_status=done["task"]["status"],
                exitstatus=done["task"]["exitstatus"],
                timed_out=done.get("timed_out"),
            )
            assert done["task"]["status"] == "stopped"
            assert done["task"]["exitstatus"] != "OK"
            assert (await sup.status_of(s, VM, vmid))["status"] == "running"
    finally:
        await sup.settle_power(live, cfgdir)


async def test_hard_stop_during_a_running_shutdown(live: sup.LiveEnv, cfgdir: Path) -> None:
    """T-135 (D-18, T-090 section 9): what Proxmox does with a stop while a shutdown runs."""
    vmid = live.vmid(1)
    try:
        async with sup.live_session(live, cfgdir, "lifecycle") as s:
            shut = await s.ok("pve_shutdown_vm", node=live.node, vmid=vmid)
            await asyncio.sleep(2)  # let the shutdown task take its lock
            stop = await s.call("pve_stop_vm", node=live.node, vmid=vmid, wait=True, timeout_s=120)
            sup.observe(
                "stop_during_shutdown",
                is_error=stop.is_error,
                code=err_code(stop) if stop.is_error else None,
                task_status=None if stop.is_error else sup.ok(stop).get("task_status"),
            )
            await s.ok(
                "pve_wait_for_task", node=live.node, upid=shut["task"]["upid"], timeout_s=240
            )
    finally:
        await sup.settle_power(live, cfgdir)


async def test_container_shutdown_reboot_stop_start(live: sup.LiveEnv, cfgdir: Path) -> None:
    vmid = live.vmid(11)
    try:
        async with sup.live_session(live, cfgdir, "lifecycle") as s:
            shut = await _power(s, CT, vmid, "shutdown")
            sup.observe("ct_shutdown", task_status=shut["task_status"])
            assert sup.task_ok(shut), shut
            assert (await sup.status_of(s, CT, vmid))["status"] == "stopped"
            assert sup.task_ok(await _power(s, CT, vmid, "start"))
            reboot = await _power(s, CT, vmid, "reboot")
            sup.observe("ct_reboot", task_status=reboot["task_status"])
            assert sup.task_ok(reboot), reboot
            assert (await sup.status_of(s, CT, vmid))["status"] == "running"
            assert sup.task_ok(await _power(s, CT, vmid, "stop"))
            assert (await sup.status_of(s, CT, vmid))["status"] == "stopped"
    finally:
        await sup.settle_power(live, cfgdir)


async def test_stopped_container_start_and_hard_stop(live: sup.LiveEnv, cfgdir: Path) -> None:
    vmid = live.vmid(10)
    try:
        async with sup.live_session(live, cfgdir, "lifecycle") as s:
            assert sup.task_ok(await _power(s, CT, vmid, "start"))
            assert (await sup.status_of(s, CT, vmid))["status"] == "running"
            assert sup.task_ok(await _power(s, CT, vmid, "stop"))
    finally:
        await sup.settle_power(live, cfgdir)


async def test_create_snapshots_of_vm_and_container(live: sup.LiveEnv, cfgdir: Path) -> None:
    targets = [(VM, live.vmid(0)), (CT, live.vmid(10)), (CT, live.vmid(11))]
    try:
        async with sup.live_session(live, cfgdir, "lifecycle") as s:
            for kind, vmid in targets:
                out = await s.ok(
                    "pve_create_snapshot",
                    node=live.node,
                    guest_type=kind,
                    vmid=vmid,
                    snapname=TMP_SNAP,
                    description="live harness",
                    wait=True,
                    timeout_s=120,
                )
                assert sup.task_ok(out), out
                assert TMP_SNAP in await sup.snapshot_names(s, kind, vmid)
            dup = await s.call(
                "pve_create_snapshot",
                node=live.node,
                guest_type=VM,
                vmid=live.vmid(0),
                snapname=TMP_SNAP,
                wait=True,
            )
            sup.observe(
                "duplicate_snapshot_name",
                code=err_code(dup) if dup.is_error else "accepted",
                task_ok=None if dup.is_error else sup.task_ok(sup.ok(dup)),
            )
    finally:
        for kind, vmid in targets:
            await sup.clean_snapshot(live, cfgdir, kind, vmid, [TMP_SNAP])
        await sup.settle_power(live, cfgdir)


async def test_snapshot_name_of_exactly_forty_characters(live: sup.LiveEnv, cfgdir: Path) -> None:
    assert len(LONG_TMP_SNAP) == 40
    try:
        async with sup.live_session(live, cfgdir, "lifecycle") as s:
            out = await s.ok(
                "pve_create_snapshot",
                node=live.node,
                guest_type=VM,
                vmid=live.vmid(0),
                snapname=LONG_TMP_SNAP,
                wait=True,
                timeout_s=120,
            )
            assert sup.task_ok(out), out
            assert LONG_TMP_SNAP in await sup.snapshot_names(s, VM, live.vmid(0))
    finally:
        await sup.clean_snapshot(live, cfgdir, VM, live.vmid(0), [LONG_TMP_SNAP])


async def test_lifecycle_audit_log_has_attempt_and_outcome(live: sup.LiveEnv, cfgdir: Path) -> None:
    try:
        async with sup.live_session(live, cfgdir, "lifecycle") as s:
            await _power(s, CT, live.vmid(10), "start")
            await _power(s, CT, live.vmid(10), "stop")
            records = s.audit()
    finally:
        await sup.settle_power(live, cfgdir)
    assert [(r["event"], r["outcome"]) for r in records] == [
        ("attempt", None),
        ("outcome", "success"),
        ("attempt", None),
        ("outcome", "success"),
    ]
    assert {r["token_id"] for r in records} == {live.token_ids["lifecycle"]}
    assert all(r["upid"] for r in records if r["event"] == "outcome")
