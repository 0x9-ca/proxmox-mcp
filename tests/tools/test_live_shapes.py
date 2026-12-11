"""Responses of a real Proxmox VE 9.2 lab, scrubbed and replayed (T-143; TEST_REPORT F-1 to F-4)."""

from __future__ import annotations

from typing import Any

import pytest
from tests.fakes.pve import FakePVE, forbidden
from tests.tools.conftest import HarnessFactory

VM_CFG = "/nodes/pve1/qemu/100/config"
VM_STATUS = "/nodes/pve1/qemu/100/status/current"
CT_STATUS = "/nodes/pve1/lxc/200/status/current"
CT_CFG = "/nodes/pve1/lxc/200/config"
LIVE_403 = forbidden("/", "Sys.Audit")  # "Permission check failed (/, Sys.Audit)"


async def test_cluster_status_degrades_to_the_node_list_on_403(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.inject(LIVE_403, path="/cluster/status")
    hn = harness()
    out = hn.ok(await hn.call("pve_get_cluster_status"))
    assert out["cluster"] is None
    nodes = {n["name"]: n["online"] for n in out["nodes"]}
    assert nodes["pve1"] is True
    assert out["total"] == len(nodes) >= 1
    assert set(fake_pve.request_paths) == {"/cluster/status", "/nodes"}


async def test_cluster_status_refused_twice_is_a_permission_error(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.inject(LIVE_403, path="/cluster/status")
    fake_pve.inject(LIVE_403, path="/nodes")
    hn = harness()
    assert hn.error_code(await hn.call("pve_get_cluster_status")) == "permission_denied"


# A container just after its start: Proxmox reports a negative cpu (real value).
CT_JUST_STARTED = {
    "status": "running", "name": "lab-ct", "cpu": -0.0103905092908225, "cpus": 1,
    "mem": 1000, "maxmem": 536870912, "uptime": 1,
}  # fmt: skip


async def test_negative_cpu_after_start_is_clamped_to_zero(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.set_json("GET", CT_STATUS, CT_JUST_STARTED)
    hn = harness()
    out = hn.ok(await hn.call("pve_get_container_status", {"node": "pve1", "vmid": 200}))
    assert out["status"]["cpu"] == 0.0


async def test_negative_cpu_in_a_vm_status_is_clamped_to_zero(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.set_json("GET", VM_STATUS, {**CT_JUST_STARTED, "qmpstatus": "running"})
    hn = harness()
    out = hn.ok(await hn.call("pve_get_vm_status", {"node": "pve1", "vmid": 100}))
    assert out["status"]["cpu"] == 0.0


@pytest.mark.parametrize("bad", ["nan", "inf", "-inf", "x", None])
async def test_other_bad_cpu_is_still_refused_or_absent(
    harness: HarnessFactory, fake_pve: FakePVE, bad: Any
) -> None:
    fake_pve.set_json("GET", CT_STATUS, {**CT_JUST_STARTED, "cpu": bad})
    hn = harness()
    res = await hn.call("pve_get_container_status", {"node": "pve1", "vmid": 200})
    assert res.is_error or (res.structured_content or {})["status"]["cpu"] is None


async def test_vm_and_container_memory_are_both_integers(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.set_json("GET", VM_CFG, {"name": "lab-vm", "memory": "64", "cores": 1})
    fake_pve.set_json("GET", CT_CFG, {"hostname": "lab-ct", "memory": 64, "swap": 0})
    hn = harness()
    vm = hn.ok(await hn.call("pve_get_vm_config", {"node": "pve1", "vmid": 100}))
    ct = hn.ok(await hn.call("pve_get_container_config", {"node": "pve1", "vmid": 200}))
    assert vm["config"]["memory"] == 64
    assert ct["config"]["memory"] == 64


@pytest.mark.parametrize("bad", ["64,hotplug=1", "-5", "", "0x40"])
async def test_non_numeric_vm_memory_is_refused(
    harness: HarnessFactory, fake_pve: FakePVE, bad: str
) -> None:
    fake_pve.set_json("GET", VM_CFG, {"name": "lab-vm", "memory": bad})
    hn = harness()
    res = await hn.call("pve_get_vm_config", {"node": "pve1", "vmid": 100})
    assert hn.error_code(res) == "upstream_invalid_data"


async def test_storage_content_passes_an_empty_real_response_through(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """F-2: the live ``[]`` for ``local-zfs`` is Proxmox's own ACL filtering; nothing to repair."""
    fake_pve.set_json("GET", "/nodes/pve1/storage/local-zfs/content", [])
    hn = harness()
    out = hn.ok(await hn.call("pve_list_storage_content", {"node": "pve1", "storage": "local-zfs"}))
    assert (out["volumes"], out["total"], out["truncated"]) == ([], 0, False)


@pytest.mark.parametrize(
    ("memory", "expected"),
    [
        ("current=2048,max=4096", 2048),
        ("max=4096,current=2048", 2048),
        ("current=1024,max=2048,virtio=512", 1024),
        ("current=8388608", 8388608),
        ("2048", 2048),
    ],
)
async def test_vm_memory_property_string_returns_current(
    harness: HarnessFactory, fake_pve: FakePVE, memory: str, expected: int
) -> None:
    fake_pve.set_json("GET", VM_CFG, {"name": "lab-vm", "memory": memory})
    hn = harness()
    out = hn.ok(await hn.call("pve_get_vm_config", {"node": "pve1", "vmid": 100}))
    assert out["config"]["memory"] == expected


@pytest.mark.parametrize(
    "bad",
    [
        "max=4096",
        "current=2048,max=4096,max=8192",
        "current=2048,hugepages=1024",
        "current=2048,max=",
        "current=-1",
        "current=1e3",
        "current=8388609",
        "current=0x10",
        "current=2048,",
        "current=2048;max=4096",
        "current=2048, max=4096",
        "current=1234567890",
        "=2048",
        "current",
    ],
)
async def test_other_vm_memory_property_strings_are_refused(
    harness: HarnessFactory, fake_pve: FakePVE, bad: str
) -> None:
    fake_pve.set_json("GET", VM_CFG, {"name": "lab-vm", "memory": bad})
    hn = harness()
    res = await hn.call("pve_get_vm_config", {"node": "pve1", "vmid": 100})
    assert hn.error_code(res) == "upstream_invalid_data"
