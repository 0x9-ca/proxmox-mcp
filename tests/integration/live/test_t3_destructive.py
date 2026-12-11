"""Destructive tier against a real Proxmox, except deletes of guests (T-063, T-135, T-113 list).

Token: the destructive token. Snapshot rollback and delete, configuration updates (every key,
restored afterwards), the confirmation flow and the refusals that need no guest to be deleted.
Guest deletion is in test_t5_delete.py, behind PVE_LIVE_ALLOW_DELETE=1.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from tests.integration.live import _support as sup
from tests.integration.live._support import CT, DECLINE, VM, err_code

DESTRUCTIVE_TOOLS = 32
TMP = "livetmp"


def confirm_snap(live: sup.LiveEnv, action: str, kind: str, vmid: int, name: str) -> str:
    if action == "rollback":
        return f"rollback {kind} {vmid} on {live.node} to {name}"
    return f"delete snapshot {name} of {kind} {vmid} on {live.node}"


async def rollback(s: sup.Session, kind: str, vmid: int, name: str, **extra: Any) -> Any:
    return await s.call(
        "pve_rollback_snapshot",
        node=s.live.node,
        guest_type=kind,
        vmid=vmid,
        snapname=name,
        confirm=confirm_snap(s.live, "rollback", kind, vmid, name),
        wait=True,
        timeout_s=180,
        **extra,
    )


async def delete_snapshot(s: sup.Session, kind: str, vmid: int, name: str, **extra: Any) -> Any:
    return await s.call(
        "pve_delete_snapshot",
        node=s.live.node,
        guest_type=kind,
        vmid=vmid,
        snapname=name,
        confirm=confirm_snap(s.live, "delete", kind, vmid, name),
        wait=True,
        timeout_s=180,
        **extra,
    )


async def create_snapshot(s: sup.Session, kind: str, vmid: int, name: str) -> dict[str, Any]:
    return await s.ok(
        "pve_create_snapshot",
        node=s.live.node,
        guest_type=kind,
        vmid=vmid,
        snapname=name,
        wait=True,
        timeout_s=180,
    )


async def update_config(s: sup.Session, kind: str, vmid: int, **fields: Any) -> Any:
    word = "vm" if kind == VM else "container"
    return await s.call(
        f"pve_update_{word}_config",
        node=s.live.node,
        vmid=vmid,
        confirm=f"update {word} {vmid} on {s.live.node}",
        **fields,
    )


async def test_destructive_tier_tool_set(live: sup.LiveEnv, cfgdir: Path) -> None:
    async with sup.live_session(live, cfgdir, "destructive") as s:
        names = await s.tool_names()
    assert len(names) == DESTRUCTIVE_TOOLS
    assert {"pve_delete_vm", "pve_delete_container", "pve_rollback_snapshot"} <= names


async def test_snapshot_create_and_delete_cycle_binds_the_task(
    live: sup.LiveEnv, cfgdir: Path
) -> None:
    """T-113 item 6: create and delete task IDs pass the node/VMID binding (no outcome_unknown)."""
    targets = [(VM, live.vmid(0)), (CT, live.vmid(10))]
    try:
        async with sup.live_session(live, cfgdir, "destructive") as s:
            for kind, vmid in targets:
                assert sup.task_ok(await create_snapshot(s, kind, vmid, TMP))
                res = await delete_snapshot(s, kind, vmid, TMP)
                out = sup.ok(res)
                assert sup.task_ok(out), out
                assert TMP not in await sup.snapshot_names(s, kind, vmid)
            (prompt, *_rest) = s.prompts
            assert prompt.startswith("Confirm a destructive Proxmox operation.")
            assert prompt.isascii()
            assert len(prompt) <= 600
            assert "tool: pve_delete_snapshot" in prompt
    finally:
        for kind, vmid in targets:
            await sup.clean_snapshot(live, cfgdir, kind, vmid, [TMP])


async def test_declined_and_mismatched_calls_change_nothing(
    live: sup.LiveEnv, cfgdir: Path
) -> None:
    vmid = live.vmid(0)
    try:
        async with sup.live_session(live, cfgdir, "destructive") as s:
            await create_snapshot(s, VM, vmid, TMP)
        async with sup.live_session(live, cfgdir, "destructive", answer=DECLINE) as s:
            declined = await delete_snapshot(s, VM, vmid, TMP)
            assert err_code(declined) == "declined"
            assert len(s.prompts) == 1
        async with sup.live_session(live, cfgdir, "destructive") as s:
            wrong = await s.call(
                "pve_delete_snapshot",
                node=live.node,
                guest_type=VM,
                vmid=vmid,
                snapname=TMP,
                confirm="delete snapshot other of qemu 9100 on pve",
            )
            assert err_code(wrong) == "invalid_input"
            assert s.prompts == []
            assert TMP in await sup.snapshot_names(s, VM, vmid)
        async with sup.live_session(live, cfgdir, "destructive", elicit=False) as s:
            nobody = await delete_snapshot(s, VM, vmid, TMP)
            assert err_code(nobody) == "declined"  # no elicitation, confirm_destructive=require
            assert TMP in await sup.snapshot_names(s, VM, vmid)
    finally:
        await sup.clean_snapshot(live, cfgdir, VM, vmid, [TMP])


async def test_rollback_with_ram_state_starts_the_vm(live: sup.LiveEnv, cfgdir: Path) -> None:
    """T-113 item 4: a RAM-state snapshot starts the guest despite start=0."""
    vmid = live.vmid(3)
    try:
        async with sup.live_session(live, cfgdir, "destructive") as s:
            assert (await sup.status_of(s, VM, vmid))["status"] == "stopped"
            res = await rollback(s, VM, vmid, "ram")
            out = sup.ok(res)
            after = (await sup.status_of(s, VM, vmid))["status"]
            sup.observe("rollback_vmstate_snapshot", task_ok=sup.task_ok(out), status_after=after)
            assert sup.task_ok(out), out
            assert after == "running"
            assert await sup.snapshot_names(s, VM, vmid) == ["ram"]
    finally:
        await sup.settle_power(live, cfgdir)


async def test_rollback_without_ram_state_leaves_the_vm_stopped(
    live: sup.LiveEnv, cfgdir: Path
) -> None:
    try:
        async with sup.live_session(live, cfgdir, "destructive") as s:
            for offset, name in ((4, "plain"), (5, sup.BASELINE_SNAPSHOTS[5][0])):
                vmid = live.vmid(offset)
                out = sup.ok(await rollback(s, VM, vmid, name))
                assert sup.task_ok(out), out
                assert (await sup.status_of(s, VM, vmid))["status"] == "stopped"
            # the long name: confirm string and prompt stay within their limits
            assert all(len(p) <= 600 for p in s.prompts)
            assert any(sup.BASELINE_SNAPSHOTS[5][0] in p for p in s.prompts)
    finally:
        await sup.settle_power(live, cfgdir)


async def test_container_rollback_accepts_start_zero(live: sup.LiveEnv, cfgdir: Path) -> None:
    """T-135 (D-12): LXC rollback with the pinned start=0 is accepted; what state results."""
    try:
        async with sup.live_session(live, cfgdir, "destructive") as s:
            stopped = sup.ok(await rollback(s, CT, live.vmid(13), "plain"))
            assert sup.task_ok(stopped), stopped
            assert (await sup.status_of(s, CT, live.vmid(13)))["status"] == "stopped"
            running = sup.ok(await rollback(s, CT, live.vmid(14), "plain"))
            assert sup.task_ok(running), running
            sup.observe(
                "ct_rollback_of_running_ct",
                status_after=(await sup.status_of(s, CT, live.vmid(14)))["status"],
            )
    finally:
        await sup.settle_power(live, cfgdir)


async def test_server_refuses_rollback_and_delete_of_protected_or_running_guests(
    live: sup.LiveEnv, cfgdir: Path
) -> None:
    prot = [(VM, live.vmid(2)), (CT, live.vmid(12))]
    try:
        async with sup.live_session(live, cfgdir, "lifecycle") as s:
            for kind, vmid in prot:
                await s.ok(
                    "pve_create_snapshot",
                    node=live.node,
                    guest_type=kind,
                    vmid=vmid,
                    snapname=TMP,
                    wait=True,
                )
        async with sup.live_session(live, cfgdir, "destructive") as s:
            for kind, vmid in prot:
                assert err_code(await rollback(s, kind, vmid, TMP)) == "policy_denied"
                word = "vm" if kind == VM else "container"
                gone = await s.call(
                    f"pve_delete_{word}",
                    node=live.node,
                    vmid=vmid,
                    confirm=f"delete {word} {vmid} on {live.node}",
                )
                assert err_code(gone) == "policy_denied"
            for kind, offset in ((VM, 1), (CT, 11)):
                word = "vm" if kind == VM else "container"
                vmid = live.vmid(offset)
                res = await s.call(
                    f"pve_delete_{word}",
                    node=live.node,
                    vmid=vmid,
                    confirm=f"delete {word} {vmid} on {live.node}",
                )
                assert err_code(res) == "policy_denied"
                assert (await sup.status_of(s, kind, vmid))["status"] == "running"
    finally:
        for kind, vmid in prot:
            await sup.clean_snapshot(live, cfgdir, kind, vmid, [TMP])


async def test_config_keys_vm_each_changed_and_restored(live: sup.LiveEnv, cfgdir: Path) -> None:
    """T-113 item 5/7: the destructive role suffices for every VM config key; PUT is synchronous."""
    vmid = live.vmid(0)
    name = sup.BASELINE[0][1]
    async with sup.live_session(live, cfgdir, "destructive") as s:
        original = await sup.config_of(s, VM, vmid)
        steps: list[tuple[dict[str, Any], str, Any]] = [
            ({"cores": 2}, "cores", 2),
            ({"sockets": 2}, "sockets", 2),
            ({"memory": 80}, "memory", 80),
            ({"balloon": 32}, "balloon", 32),
            ({"onboot": True}, "onboot", True),
            ({"tags": "mcp-lab;livetmp"}, "tags", ["livetmp", "mcp-lab"]),
            ({"name": "lab-vm-stopped-tmp"}, "name", "lab-vm-stopped-tmp"),
        ]
        restore: dict[str, Any] = {
            "cores": original["cores"] or 1,
            "sockets": original["sockets"] or 1,
            "memory": int(original["memory"] or 64),
            "balloon": original["balloon"] if original["balloon"] is not None else 64,
            "onboot": bool(original["onboot"]),
            "tags": ";".join(original["tags"]),  # sorted by Proxmox
            "name": name,
        }
        try:
            for change, key, expected in steps:
                out = sup.ok(await update_config(s, VM, vmid, **change))
                assert out["changed"] == [key]
                now = (await sup.config_of(s, VM, vmid))[key]
                assert (int(now) if key == "memory" else now) == expected, (key, now)
        finally:
            for key, value in restore.items():
                await update_config(s, VM, vmid, **{key: value})
            await update_config(s, VM, vmid, description="")
        final = await sup.config_of(s, VM, vmid)
    assert final["name"] == name
    assert final["tags"] == ["mcp-lab"]
    assert final["cores"] == 1
    sup.observe(
        "vm_config_restored_residue",
        sockets=final["sockets"],
        balloon=final["balloon"],
        onboot=final["onboot"],
    )


async def test_config_keys_container_each_changed_and_restored(
    live: sup.LiveEnv, cfgdir: Path
) -> None:
    vmid = live.vmid(10)
    async with sup.live_session(live, cfgdir, "destructive") as s:
        original = await sup.config_of(s, CT, vmid)
        steps: list[tuple[dict[str, Any], str, Any]] = [
            ({"cores": 2}, "cores", 2),
            ({"memory": 80}, "memory", 80),
            ({"swap": 16}, "swap", 16),
            ({"onboot": True}, "onboot", True),
            ({"tags": "mcp-lab;livetmp"}, "tags", ["livetmp", "mcp-lab"]),
        ]
        restore: dict[str, Any] = {
            "cores": original["cores"] or 1,
            "memory": original["memory"],
            "swap": original["swap"] or 0,
            "onboot": bool(original["onboot"]),
            "tags": ";".join(original["tags"]),
        }
        try:
            for change, key, expected in steps:
                out = sup.ok(await update_config(s, CT, vmid, **change))
                assert out["changed"] == [key]
                assert (await sup.config_of(s, CT, vmid))[key] == expected
        finally:
            for key, value in restore.items():
                await update_config(s, CT, vmid, **{key: value})
            await update_config(s, CT, vmid, description="")
        final = await sup.config_of(s, CT, vmid)
    assert final["tags"] == ["mcp-lab"]
    assert (final["cores"], final["memory"], final["swap"]) == (1, 64, 0)


async def test_description_set_clear_and_stale_digest(live: sup.LiveEnv, cfgdir: Path) -> None:
    """T-113 item 7: empty clears; a stale digest is refused; the real digest is accepted."""
    for kind, vmid in ((VM, live.vmid(0)), (CT, live.vmid(10))):
        async with sup.live_session(live, cfgdir, "destructive") as s:
            try:
                d1 = (await sup.config_of(s, kind, vmid))["digest"]
                assert sup.ok(await update_config(s, kind, vmid, description="livetmp", digest=d1))
                d2 = (await sup.config_of(s, kind, vmid))["digest"]
                assert d2 != d1
                stale = await update_config(s, kind, vmid, description="livetmp2", digest=d1)
                sup.observe(
                    "stale_digest",
                    kind=kind,
                    code=err_code(stale) if stale.is_error else "accepted",
                )
                assert stale.is_error
                fresh = await update_config(s, kind, vmid, description="livetmp3", digest=d2)
                assert not fresh.is_error
                nothing = await s.call(
                    f"pve_update_{'vm' if kind == VM else 'container'}_config",
                    node=live.node,
                    vmid=vmid,
                    confirm=f"update {'vm' if kind == VM else 'container'} {vmid} on {live.node}",
                )
                assert nothing.is_error
            finally:
                await update_config(s, kind, vmid, description="")
            cleared = await update_config(s, kind, vmid, description="")
            assert not cleared.is_error
            assert any("(cleared)" in p for p in s.prompts)


async def test_pending_config_change_on_a_running_guest(live: sup.LiveEnv, cfgdir: Path) -> None:
    """T-113 item 7: a change on a running guest; what the read tools show; then reverted."""
    vmid = live.vmid(1)
    try:
        async with sup.live_session(live, cfgdir, "destructive") as s:
            out = await update_config(s, VM, vmid, cores=2)
            sup.observe("running_vm_config_change", is_error=out.is_error)
            assert not out.is_error
            sup.observe(
                "running_vm_config_read_after",
                cores=(await sup.config_of(s, VM, vmid))["cores"],
                status=(await sup.status_of(s, VM, vmid))["status"],
            )
    finally:
        async with sup.live_session(live, cfgdir, "destructive") as s:
            await update_config(s, VM, vmid, cores=1)


async def test_config_update_on_protected_guest_is_not_blocked(
    live: sup.LiveEnv, cfgdir: Path
) -> None:
    """Docs: protection does not block config changes (and the tool does not clear it)."""
    async with sup.live_session(live, cfgdir, "destructive") as s:
        try:
            res = await update_config(s, VM, live.vmid(2), description="livetmp")
            sup.observe("protected_vm_config_update", is_error=res.is_error)
            assert not res.is_error
        finally:
            await update_config(s, VM, live.vmid(2), description="")
        assert (await sup.config_of(s, VM, live.vmid(2)))["protection"] is True
