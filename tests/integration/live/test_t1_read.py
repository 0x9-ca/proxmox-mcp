"""Read tier against a real Proxmox (T-063, T-135; SR-35). Read token; changes nothing."""

from __future__ import annotations

import re
from pathlib import Path

from tests.integration.live import _support as sup
from tests.integration.live._support import VM, err_code

READ_TOOLS = 22


async def test_read_tier_serves_only_read_tools(live: sup.LiveEnv, cfgdir: Path) -> None:
    async with sup.live_session(live, cfgdir, "read") as s:
        names = await s.tool_names()
    assert len(names) == READ_TOOLS
    assert not names & {"pve_start_vm", "pve_create_snapshot", "pve_delete_vm"}


async def test_server_status_and_version(live: sup.LiveEnv, cfgdir: Path) -> None:
    async with sup.live_session(live, cfgdir, "read") as s:
        out = await s.ok("pve_server_status")
    assert out["security"]["tier"] == "read"
    assert out["security"]["tls_verify"] is True
    assert out["allowlists"]["vmids_restricted"] is True
    assert out["server"]["pve_version"]
    sup.observe("pve_version", version=out["server"]["pve_version"])


async def test_nodes_and_node_status(live: sup.LiveEnv, cfgdir: Path) -> None:
    async with sup.live_session(live, cfgdir, "read") as s:
        nodes = await s.ok("pve_list_nodes")
        status = await s.ok("pve_get_node_status", node=live.node)
    assert [n["node"] for n in nodes["nodes"]] == [live.node]
    assert status["status"]["node"] == live.node
    sup.observe("node_status", pveversion=status["status"].get("pveversion"))


async def test_cluster_status_with_the_documented_read_role(
    live: sup.LiveEnv, cfgdir: Path
) -> None:
    """T-135: which privilege GET /cluster/status needs. Docs say Sys.Audit on /nodes/<node>."""
    async with sup.live_session(live, cfgdir, "read") as s:
        result = await s.call("pve_get_cluster_status")
    sup.observe(
        "cluster_status_read_token",
        is_error=result.is_error,
        code=err_code(result) if result.is_error else None,
    )
    assert not result.is_error, "pve_get_cluster_status is refused for the documented read role"


async def test_guest_lists_are_the_lab_and_nothing_else(live: sup.LiveEnv, cfgdir: Path) -> None:
    async with sup.live_session(live, cfgdir, "read") as s:
        vms = await s.ok("pve_list_vms")
        cts = await s.ok("pve_list_containers")
        vms_node = await s.ok("pve_list_vms", node=live.node)
    assert {g["vmid"] for g in vms["vms"]} == {
        live.vmid(o) for o, b in sup.BASELINE.items() if b[0] == VM
    }
    assert {g["vmid"] for g in cts["containers"]} == {
        live.vmid(o) for o, b in sup.BASELINE.items() if b[0] != VM
    }
    assert {g["vmid"] for g in vms_node["vms"]} == {g["vmid"] for g in vms["vms"]}
    assert vms["truncated"] is False


async def test_guest_status_and_config_shapes(live: sup.LiveEnv, cfgdir: Path) -> None:
    async with sup.live_session(live, cfgdir, "read") as s:
        for offset, (kind, name, running, protected) in sup.BASELINE.items():
            vmid = live.vmid(offset)
            st = await sup.status_of(s, kind, vmid)
            cfg = await sup.config_of(s, kind, vmid)
            assert st["status"] == ("running" if running else "stopped")
            assert type(cfg["protection"]) is bool or cfg["protection"] is None
            assert type(cfg["memory"]) is int  # F-4: same type for VMs and containers
            assert bool(cfg["protection"]) is protected
            assert re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", cfg["digest"])
            assert cfg["disks"], name
            assert cfg["networks"] == []
        sup.observe("config_shapes", protection_type="bool", digest_form="hex40")


async def test_allowlists_hold_against_the_real_server(live: sup.LiveEnv, cfgdir: Path) -> None:
    async with sup.live_session(live, cfgdir, "read") as s:
        outside = await s.client.call_tool(
            "pve_get_vm_status", {"node": live.node, "vmid": live.vmid_base - 1}
        )
        other_node = await s.client.call_tool(
            "pve_get_vm_status", {"node": "elsewhere", "vmid": live.vmid(0)}
        )
    assert err_code(outside) == "target_not_allowed"
    assert err_code(other_node) == "target_not_allowed"


async def test_snapshots_as_reported_by_proxmox(live: sup.LiveEnv, cfgdir: Path) -> None:
    async with sup.live_session(live, cfgdir, "read") as s:
        ram = await s.ok("pve_list_snapshots", node=live.node, guest_type="qemu", vmid=live.vmid(3))
        plain = await s.ok(
            "pve_list_snapshots", node=live.node, guest_type="qemu", vmid=live.vmid(4)
        )
        long = await s.ok(
            "pve_list_snapshots", node=live.node, guest_type="qemu", vmid=live.vmid(5)
        )
        ct = await s.ok("pve_list_snapshots", node=live.node, guest_type="lxc", vmid=live.vmid(14))
    by = {x["name"]: x for x in ram["snapshots"]}
    assert by["ram"]["vmstate"] is True
    assert {x["name"]: x for x in plain["snapshots"]}["plain"]["vmstate"] in (False, None)
    (name,) = [x["name"] for x in long["snapshots"] if not x["is_current"]]
    assert len(name) == 40
    assert [x["name"] for x in ct["snapshots"] if not x["is_current"]] == ["plain"]
    assert sum(x["is_current"] for x in ram["snapshots"]) == 1


async def test_storage_and_content_filtered_by_vmid(live: sup.LiveEnv, cfgdir: Path) -> None:
    async with sup.live_session(live, cfgdir, "read") as s:
        storages = (await s.ok("pve_list_storage", node=live.node))["storages"]
        assert storages
        storage = live.storage or storages[0]["storage"]
        content = await s.ok(
            "pve_list_storage_content", node=live.node, storage=storage, vmid=live.vmid(0)
        )
        no_filter = await s.ok("pve_list_storage_content", node=live.node, storage=storage)
    sup.observe("storage_content", storage=storage, volumes_for_9100=len(content["volumes"]))
    assert all(live.in_lab(v["vmid"]) for v in no_filter["volumes"] if v["vmid"] is not None)


async def test_storage_content_lists_no_guest_disks_or_backups(
    live: sup.LiveEnv, cfgdir: Path
) -> None:
    """The documented limit (TEST_REPORT F-2, TOOLS.md).

    Proxmox lists guest disks only to a caller with VM.Config.Disk on the guest, and
    backups only with Datastore.AllocateSpace and VM.Backup. The tool roles hold none
    of them (SR-35), so neither kind of volume is ever listed. ISOs and templates are.
    """
    async with sup.live_session(live, cfgdir, "read") as s:
        storages = (await s.ok("pve_list_storage", node=live.node))["storages"]
        storage = live.storage or storages[0]["storage"]
        content = await s.ok("pve_list_storage_content", node=live.node, storage=storage)
    kinds = {v["content"] for v in content["volumes"]}
    assert not kinds & {"images", "rootdir", "backup"}


async def test_tasks_list_status_log_wait(live: sup.LiveEnv, cfgdir: Path) -> None:
    async with sup.live_session(live, cfgdir, "read") as s:
        listed = await s.ok("pve_list_tasks", node=live.node, vmid=live.vmid(0), limit=20)
        everything = await s.ok("pve_list_tasks", node=live.node, limit=200)
        assert listed["tasks"]
        # The newest task may have failed on purpose (an aborted start, an earlier run).
        upid = next(t["upid"] for t in listed["tasks"] if t.get("status") == "OK")
        status = await s.ok("pve_get_task_status", node=live.node, upid=upid)
        log = await s.ok("pve_get_task_log", node=live.node, upid=upid, start=0, limit=50)
        waited = await s.ok("pve_wait_for_task", node=live.node, upid=upid, timeout_s=10)
        denied = await s.client.call_tool(
            "pve_list_tasks", {"node": live.node, "vmid": live.vmid_base - 1}
        )
    assert status["task"]["status"] == "stopped"
    assert status["task"]["exitstatus"] in ("OK",) or status["task"]["exitstatus"].startswith(
        "WARNINGS"
    )
    assert "lines" in log or "log" in log or log
    assert waited["task"]["status"] == "stopped"
    assert err_code(denied) == "target_not_allowed"
    sup.observe("task_listing", tasks_visible_under_allowlist=len(everything["tasks"]))
    assert all(t["id"].isdigit() and live.in_lab(int(t["id"])) for t in everything["tasks"])
