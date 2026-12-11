"""Guest deletion against a real Proxmox (T-063, T-135, T-113 follow-up 3). DESTROYS lab guests.

Runs only with PVE_LIVE_ALLOW_DELETE=1. Deletes two guests the lab script made, each only
after checking that it carries the lab name and tag: VM 9104 (it has a snapshot) and
container 9110. Afterwards the lab is incomplete: run `pve-lab.sh setup` to rebuild it
(setup completes a half-built lab). Nothing else in the suite needs those two guests to exist
after this module, and this module sorts last.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.integration.live import _support as sup
from tests.integration.live._support import CT, VM, err_code


@pytest.mark.parametrize(("kind", "offset"), [(VM, 4), (CT, 10)])
async def test_delete_a_stopped_unprotected_guest(
    live: sup.LiveEnv, cfgdir: Path, kind: str, offset: int
) -> None:
    if not live.allow_delete:
        pytest.skip("set PVE_LIVE_ALLOW_DELETE=1 to delete lab guests")
    vmid = live.vmid(offset)
    name = sup.BASELINE[offset][1]
    word = "vm" if kind == VM else "container"
    async with sup.live_session(live, cfgdir, "destructive") as s:
        cfg = await sup.config_of(s, kind, vmid)
        assert cfg["tags"] == ["mcp-lab"], "refusing to delete a guest that is not a lab guest"
        assert (await sup.status_of(s, kind, vmid))["name"] == name
        assert (await sup.status_of(s, kind, vmid))["status"] == "stopped"
        storages = (await s.ok("pve_list_storage", node=live.node))["storages"]
        disks_before = [
            v["volid"]
            for st in storages
            for v in (
                await s.ok(
                    "pve_list_storage_content", node=live.node, storage=st["storage"], vmid=vmid
                )
            )["volumes"]
        ]
        res = await s.call(
            f"pve_delete_{word}",
            node=live.node,
            vmid=vmid,
            confirm=f"delete {word} {vmid} on {live.node}",
            wait=True,
            timeout_s=180,
        )
        out = sup.ok(res)
        assert sup.task_ok(out), out
        listing = await s.ok("pve_list_vms" if kind == VM else "pve_list_containers")
        key = "vms" if kind == VM else "containers"
        assert vmid not in {g["vmid"] for g in listing[key]}
        gone = await s.call(
            "pve_get_vm_status" if kind == VM else "pve_get_container_status",
            node=live.node,
            vmid=vmid,
        )
        sup.observe(
            f"delete_{word}",
            task_ok=True,
            status_after=err_code(gone) if gone.is_error else "still readable",
            listed_volumes_before=len(disks_before),
            audit_outcomes=[r["outcome"] for r in s.audit() if r["event"] == "outcome"],
        )
        assert gone.is_error
        for st in storages:
            left = (
                await s.ok(
                    "pve_list_storage_content",
                    node=live.node,
                    storage=st["storage"],
                    vmid=vmid,
                )
            )["volumes"]
            assert left == [], "listed disks were not removed with the guest"
