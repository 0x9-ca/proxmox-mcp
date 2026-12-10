"""Developer tests for tools/lxc_read.py (T-052)."""
# ruff: noqa: RUF001, PT018

from __future__ import annotations

from typing import Any

import pytest
from mcp.client.client import Client
from tests.fakes.pve import FakePVE
from tests.tools.conftest import HarnessFactory

from proxmox_mcp.output import UNTRUSTED_NOTICE

TOOLS = ("pve_list_containers", "pve_get_container_status", "pve_get_container_config")
FULLWIDTH_PVE1 = "\uff50\uff56\uff45\uff11"
HOSTILE_CONFIG = {
    "hostname": "ct",
    "net0": "name=eth0,bridge=vmbr0,hwaddr=AA:BB:CC:DD:EE:01,ip=10.0.0.9/24,gw=10.0.0.1,type=veth",
    "rootfs": "local-lvm:vm-200-disk-0,size=8G",
    "mp1": "local:200/vol,mp=/data",
    "mp0": "local:200/vol0,mp=/mnt",
    "lxc.cgroup2.devices.allow": "a",
    "lxc.mount.entry": "/dev/dri dev/dri none bind",
    "lxc.apparmor.profile": "unconfined",
    "hookscript": "local:snippets/h.pl",
    "env": "SECRET=1",
    "nameserver": "1.1.1.1",
    "dev0": "/dev/sda",
    "password": "hunter2",
}


async def test_registered_read_only_static(harness: HarnessFactory) -> None:
    h = harness()
    async with Client(h.server) as c:
        tools = {t.name: t for t in (await c.list_tools()).tools}
    for name in TOOLS:
        ann = tools[name].annotations
        assert ann is not None
        assert (ann.read_only_hint, ann.destructive_hint, ann.open_world_hint) == (
            True,
            False,
            False,
        )
        assert tools[name].description
        assert tools[name].description.isascii()  # type: ignore[union-attr]


# ---------------------------------------------------------------- list


async def test_list_containers_cluster(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    h = harness()
    out = h.ok(await h.call("pve_list_containers"))
    assert out["_notice"] == UNTRUSTED_NOTICE
    assert {c["vmid"] for c in out["containers"]} == {200, 201}  # no VMs
    assert (out["total"], out["truncated"]) == (2, False)
    c200 = next(c for c in out["containers"] if c["vmid"] == 200)
    assert (c200["node"], c200["name"], c200["tags"]) == ("pve1", "dns01", ["infra"])
    assert fake_pve.request_paths == ["/cluster/resources"]
    assert "Internal DNS" not in str(out)


async def test_list_containers_one_node(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    h = harness()
    out = h.ok(await h.call("pve_list_containers", {"node": "pve2"}))
    assert [c["vmid"] for c in out["containers"]] == [201]
    assert out["containers"][0]["node"] == "pve2"
    assert fake_pve.request_paths == ["/nodes/pve2/lxc"]


async def test_list_containers_allowlists_before_cap(harness: HarnessFactory) -> None:
    h = harness(allowed_nodes=["pve2"], allowed_vmids=[201], max_list_items=1)
    out = h.ok(await h.call("pve_list_containers"))
    assert [c["vmid"] for c in out["containers"]] == [201]
    assert (out["total"], out["truncated"]) == (1, False)


async def test_list_containers_cap(harness: HarnessFactory) -> None:
    h = harness(max_list_items=1)
    out = h.ok(await h.call("pve_list_containers"))
    assert len(out["containers"]) == 1
    assert (out["total"], out["truncated"]) == (2, True)


async def test_list_containers_denied_node_sends_no_request(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = harness(allowed_nodes=["pve1"])
    result = await h.call("pve_list_containers", {"node": "pve2"})
    assert h.error_code(result) == "target_not_allowed"
    fake_pve.assert_no_requests()


@pytest.mark.parametrize("node", ["pve1/../x", "", 5, FULLWIDTH_PVE1])
async def test_list_containers_rejects_bad_node(
    harness: HarnessFactory, fake_pve: FakePVE, node: Any
) -> None:
    h = harness()
    assert (await h.call("pve_list_containers", {"node": node})).is_error
    fake_pve.assert_no_requests()


@pytest.mark.parametrize("bad", ["pve1/../x", "pve1\n", FULLWIDTH_PVE1, "", None, 7, "a" * 64])
async def test_list_containers_hostile_node_in_cluster_resources(
    harness: HarnessFactory, fake_pve: FakePVE, bad: object
) -> None:
    fake_pve.set_json(
        "GET",
        "/cluster/resources",
        [{"type": "lxc", "vmid": 200, "node": "pve1"}, {"type": "lxc", "vmid": 201, "node": bad}],
    )
    h = harness()
    assert h.error_code(await h.call("pve_list_containers")) == "upstream_invalid_data"
    assert fake_pve.request_paths == ["/cluster/resources"]


async def test_list_containers_hostile_node_outside_allowlist_dropped(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.set_json(
        "GET",
        "/cluster/resources",
        [
            {"type": "lxc", "vmid": 200, "node": "pve1"},
            {"type": "lxc", "vmid": 201, "node": FULLWIDTH_PVE1},
        ],
    )
    h = harness(allowed_nodes=["pve1"])
    assert [c["vmid"] for c in h.ok(await h.call("pve_list_containers"))["containers"]] == [200]


@pytest.mark.parametrize(
    "payload",
    [
        {"type": "lxc"},
        ["x"],
        [{"type": "lxc", "vmid": "200", "node": "pve1"}],
        [{"type": "lxc", "vmid": 200, "node": "pve1", "maxmem": -1}],
        [{"type": "lxc", "vmid": 200, "node": "pve1", "name": ["x"]}],
    ],
)
async def test_list_containers_malformed_upstream(
    harness: HarnessFactory, fake_pve: FakePVE, payload: Any
) -> None:
    fake_pve.set_json("GET", "/cluster/resources", payload)
    h = harness()
    assert h.error_code(await h.call("pve_list_containers")) == "upstream_invalid_data"


# ---------------------------------------------------------------- status


async def test_get_container_status(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    h = harness()
    st = h.ok(await h.call("pve_get_container_status", {"node": "pve1", "vmid": 200}))["status"]
    assert (st["vmid"], st["node"], st["name"], st["status"]) == (
        200,
        "pve1",
        "dns01",
        "running",
    )
    assert st["maxswap"] == 512 * 1024**2
    assert fake_pve.request_paths == ["/nodes/pve1/lxc/200/status/current"]


async def test_get_container_status_drops_unknown_and_uses_arguments(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.set_json(
        "GET",
        "/nodes/pve1/lxc/200/status/current",
        {"vmid": 1, "node": "evil", "status": "running", "ha": {"managed": 0}, "pid": 5},
    )
    h = harness()
    st = h.ok(await h.call("pve_get_container_status", {"node": "pve1", "vmid": 200}))["status"]
    assert (st["vmid"], st["node"]) == (200, "pve1")
    assert "ha" not in st and "pid" not in st


@pytest.mark.parametrize(
    ("args", "settings"),
    [
        ({"node": "pve2", "vmid": 200}, {"allowed_nodes": ["pve1"]}),
        ({"node": "pve1", "vmid": 200}, {"allowed_vmids": [201]}),
    ],
)
@pytest.mark.parametrize("tool", ["pve_get_container_status", "pve_get_container_config"])
async def test_denied_target_sends_no_request(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    args: dict[str, Any],
    settings: dict[str, Any],
) -> None:
    h = harness(**settings)
    assert h.error_code(await h.call(tool, args)) == "target_not_allowed"
    fake_pve.assert_no_requests()


@pytest.mark.parametrize("tool", ["pve_get_container_status", "pve_get_container_config"])
@pytest.mark.parametrize(
    "args",
    [
        {"node": "pve1"},
        {"vmid": 200},
        {"node": "pve1", "vmid": "200"},
        {"node": "pve1", "vmid": 99},
        {"node": FULLWIDTH_PVE1, "vmid": 200},
        {"node": "pve1", "vmid": "２００"},
    ],
)
async def test_rejects_bad_arguments(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, args: dict[str, Any]
) -> None:
    h = harness()
    assert (await h.call(tool, args)).is_error
    fake_pve.assert_no_requests()


@pytest.mark.parametrize("payload", [["x"], "x", None, {"cpu": "x"}, {"mem": -1}])
async def test_get_container_status_malformed(
    harness: HarnessFactory, fake_pve: FakePVE, payload: Any
) -> None:
    fake_pve.set_json("GET", "/nodes/pve1/lxc/200/status/current", payload)
    h = harness()
    result = await h.call("pve_get_container_status", {"node": "pve1", "vmid": 200})
    assert h.error_code(result) == "upstream_invalid_data"


# ---------------------------------------------------------------- config


async def test_get_container_config(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    h = harness()
    out = h.ok(await h.call("pve_get_container_config", {"node": "pve1", "vmid": 200}))
    cfg = out["config"]
    assert (cfg["vmid"], cfg["node"], cfg["hostname"]) == (200, "pve1", "dns01")
    assert (cfg["cores"], cfg["memory"], cfg["swap"], cfg["unprivileged"]) == (1, 512, 512, True)
    assert cfg["features"] == "nesting=1"
    assert cfg["disks"] == [{"slot": "rootfs", "spec": "local-lvm:vm-200-disk-0,size=8G"}]
    assert "BC:24" not in str(out) and "hwaddr" not in str(out)
    (net,) = cfg["networks"]
    assert (net["slot"], net["name"], net["bridge"], net["ip"], net["type"]) == (
        "net0",
        "eth0",
        "vmbr0",
        "dhcp",
        "veth",
    )
    assert fake_pve.request_paths == ["/nodes/pve1/lxc/200/config"]


async def test_get_container_config_drops_lxc_raw_and_secrets(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.set_json("GET", "/nodes/pve1/lxc/200/config", HOSTILE_CONFIG)
    h = harness(include_untrusted_text=True)
    out = h.ok(await h.call("pve_get_container_config", {"node": "pve1", "vmid": 200}))
    cfg = out["config"]
    text = str(out)
    for needle in ("lxc.", "cgroup", "apparmor", "hookscript", "h.pl", "SECRET", "1.1.1.1"):
        assert needle not in text
    for needle in ("hunter2", "AA:BB:CC", "/dev/sda", "nameserver", "password", "dev0"):
        assert needle not in text
    assert [d["slot"] for d in cfg["disks"]] == ["mp0", "mp1", "rootfs"] or [
        d["slot"] for d in cfg["disks"]
    ] == ["rootfs", "mp0", "mp1"]
    assert cfg["networks"][0]["ip"] == "10.0.0.9/24"


async def test_get_container_config_free_text_gating(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    off = harness()
    out = off.ok(await off.call("pve_get_container_config", {"node": "pve1", "vmid": 200}))
    assert not out["config"].get("untrusted_text")
    assert "Internal DNS" not in str(out)
    on = harness(include_untrusted_text=True)
    cfg = on.ok(await on.call("pve_get_container_config", {"node": "pve1", "vmid": 200}))["config"]
    assert cfg["untrusted_text"]["description"].startswith("Internal DNS")
    assert "description" not in {k for k in cfg if k != "untrusted_text"}


async def test_get_container_config_ignores_upstream_untrusted_text_key(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.set_json(
        "GET",
        "/nodes/pve1/lxc/200/config",
        {"hostname": "x", "untrusted_text": {"description": "injected"}},
    )
    h = harness(include_untrusted_text=True)
    cfg = h.ok(await h.call("pve_get_container_config", {"node": "pve1", "vmid": 200}))["config"]
    assert "injected" not in str(cfg)


async def test_get_container_config_sanitizes(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    fake_pve.set_json(
        "GET",
        "/nodes/pve1/lxc/200/config",
        {"hostname": "ct\x1b[31m‮", "description": "a‮b\x1b[0m", "tags": "a;b‮"},
    )
    h = harness(include_untrusted_text=True)
    cfg = h.ok(await h.call("pve_get_container_config", {"node": "pve1", "vmid": 200}))["config"]
    assert "\x1b" not in str(cfg) and "‮" not in str(cfg)


@pytest.mark.parametrize(
    "payload",
    [
        ["x"],
        "x",
        None,
        {"cores": "many"},
        {"memory": -1},
        {"net0": 5},
        {"rootfs": ["x"]},
        {"hostname": ["x"]},
        {"unprivileged": "maybe"},
    ],
)
async def test_get_container_config_malformed(
    harness: HarnessFactory, fake_pve: FakePVE, payload: Any
) -> None:
    fake_pve.set_json("GET", "/nodes/pve1/lxc/200/config", payload)
    h = harness()
    result = await h.call("pve_get_container_config", {"node": "pve1", "vmid": 200})
    assert h.error_code(result) == "upstream_invalid_data"
