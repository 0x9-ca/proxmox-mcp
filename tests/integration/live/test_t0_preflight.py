"""Preflight (T-063): the lab is in the documented starting state, or nothing else runs.

Read token only. A failure here sets a flag that makes every later live test fail fast, so a
half-built or already-damaged lab is never tested (and never made worse).
"""

from __future__ import annotations

from pathlib import Path

from tests.integration.live import _support as sup


async def test_lab_is_in_its_starting_state(live: sup.LiveEnv, cfgdir: Path) -> None:
    problems: list[str] = []
    try:
        async with sup.live_session(live, cfgdir, "read") as s:
            for offset, (kind, name, running, protected) in sup.BASELINE.items():
                vmid = live.vmid(offset)
                st = await sup.status_of(s, kind, vmid)
                cfg = await sup.config_of(s, kind, vmid)
                if st["name"] != name:
                    problems.append(f"{vmid}: name {st['name']!r}")
                if (st["status"] == "running") is not running:
                    problems.append(f"{vmid}: status {st['status']}")
                if bool(cfg.get("protection")) is not protected:
                    problems.append(f"{vmid}: protection {cfg.get('protection')}")
                if cfg["tags"] != ["mcp-lab"]:
                    problems.append(f"{vmid}: tags {cfg['tags']}")
                want = sup.BASELINE_SNAPSHOTS.get(offset, ())
                have = tuple(await sup.snapshot_names(s, kind, vmid))
                if have != want:
                    problems.append(f"{vmid}: snapshots {have}")
            vms = await s.ok("pve_list_vms")
            cts = await s.ok("pve_list_containers")
            seen = {g["vmid"] for g in vms["vms"] + cts["containers"]}
            outside = {v for v in seen if not live.in_lab(v)}
            if outside:
                problems.append(f"guests outside the lab range are visible: {sorted(outside)}")
    finally:
        sup.STATE["preflight_failed"] = bool(problems)
    assert not problems, problems
