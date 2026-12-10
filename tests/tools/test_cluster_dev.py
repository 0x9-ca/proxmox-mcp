"""Developer tests for tools/cluster.py (T-050): the reference tool pattern."""

from __future__ import annotations

from typing import Any

import pytest
from mcp.client.client import Client
from tests.fakes.pve import FakePVE, forbidden, node_unreachable
from tests.tools.conftest import HarnessFactory

from proxmox_mcp.output import UNTRUSTED_NOTICE

NODE_FIELDS = {"node", "status", "cpu", "maxcpu", "mem", "maxmem", "disk", "maxdisk", "uptime"}


# ---------------------------------------------------------------- registration


async def test_tools_registered_with_read_only_annotations(harness: HarnessFactory) -> None:
    h = harness()
    assert {"pve_list_nodes", "pve_get_node_status", "pve_get_cluster_status"} <= (
        await h.tool_names()
    )
    async with Client(h.server) as c:
        tools = {t.name: t for t in (await c.list_tools()).tools}
    for name in ("pve_list_nodes", "pve_get_node_status", "pve_get_cluster_status"):
        ann = tools[name].annotations
        assert ann is not None
        assert (ann.read_only_hint, ann.destructive_hint, ann.open_world_hint) == (
            True,
            False,
            False,
        )
        assert tools[name].description
        assert tools[name].description.isascii()  # type: ignore[union-attr]


# ---------------------------------------------------------------- pve_list_nodes


async def test_list_nodes(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    h = harness()
    out = h.ok(await h.call("pve_list_nodes"))
    assert out["_notice"] == UNTRUSTED_NOTICE
    assert (out["total"], out["truncated"]) == (3, False)
    by_name = {n["node"]: n for n in out["nodes"]}
    assert set(by_name) == {"pve1", "pve2", "pve3"}
    assert by_name["pve1"]["status"] == "online"
    assert by_name["pve1"]["maxcpu"] == 16
    assert set(by_name["pve1"]) <= NODE_FIELDS | {"level"}
    assert "ssl_fingerprint" not in by_name["pve1"]  # field allowlist
    assert "cpu" not in by_name["pve3"] or by_name["pve3"]["cpu"] is None  # offline
    fake_pve.assert_requested("GET", "/nodes", times=1)
    assert fake_pve.request_paths == ["/nodes"]


async def test_list_nodes_filtered_by_allowlist_before_cap(
    harness: HarnessFactory,
) -> None:
    h = harness(allowed_nodes=["pve2", "pve3"], max_list_items=1)
    out = h.ok(await h.call("pve_list_nodes"))
    assert [n["node"] for n in out["nodes"]] == ["pve2"]
    # total counts only what the allowlist lets through: pve1's existence is not revealed.
    assert (out["total"], out["truncated"]) == (2, True)


async def test_list_nodes_cap_sets_truncated(harness: HarnessFactory) -> None:
    h = harness(max_list_items=2)
    out = h.ok(await h.call("pve_list_nodes"))
    assert len(out["nodes"]) == 2
    assert (out["total"], out["truncated"]) == (3, True)


async def test_list_nodes_sanitizes_strings(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    fake_pve.set_json(
        "GET",
        "/nodes",
        [{"node": "pve1", "status": "on\x1b[31mline‮" + "x" * 1000, "level": "​"}],
    )
    h = harness()
    out = h.ok(await h.call("pve_list_nodes"))
    node = out["nodes"][0]
    assert "\x1b" not in node["status"]
    assert "‮" not in node["status"]
    assert len(node["status"]) <= 256
    assert node["status"].endswith("[truncated]")
    assert node["level"] == ""


@pytest.mark.parametrize(
    "bad_node",
    [
        "pve1/../x",
        "pve1\n",
        "\uff50\uff56\uff45\uff11",  # fullwidth "pve1": NFKC would turn it into a valid name (V-4)
        "",
        None,
        7,
        "a" * 64,
    ],
)
async def test_list_nodes_revalidates_raw_node(
    harness: HarnessFactory, fake_pve: FakePVE, bad_node: object
) -> None:
    fake_pve.set_json("GET", "/nodes", [{"node": "pve1"}, {"node": bad_node}])
    h = harness()
    assert h.error_code(await h.call("pve_list_nodes")) == "upstream_invalid_data"


async def test_list_nodes_invalid_node_outside_allowlist_is_dropped(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.set_json(
        "GET", "/nodes", [{"node": "pve1"}, {"node": "\uff50\uff56\uff45\uff11"}, {"node": "pve9"}]
    )
    h = harness(allowed_nodes=["pve1"])
    out = h.ok(await h.call("pve_list_nodes"))
    assert [n["node"] for n in out["nodes"]] == ["pve1"]
    assert out["total"] == 1


@pytest.mark.parametrize(
    "payload",
    [
        {"node": "pve1"},  # not a list
        "pve1",
        None,
        ["pve1"],  # items not objects
        [{"node": "pve1", "cpu": "lots"}],  # wrong field type
        [{"node": "pve1", "maxcpu": -1}],
        [{"node": "pve1", "mem": [1]}],
        [{"status": "online"}],  # no node
    ],
)
async def test_list_nodes_malformed_upstream(
    harness: HarnessFactory, fake_pve: FakePVE, payload: Any
) -> None:
    fake_pve.set_json("GET", "/nodes", payload)
    h = harness()
    assert h.error_code(await h.call("pve_list_nodes")) == "upstream_invalid_data"


async def test_list_nodes_upstream_forbidden(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    fake_pve.inject(forbidden("/nodes", "Sys.Audit"), path="/nodes")
    h = harness()
    assert h.error_code(await h.call("pve_list_nodes")) == "permission_denied"


# ---------------------------------------------------------------- pve_get_node_status


async def test_get_node_status(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    h = harness()
    out = h.ok(await h.call("pve_get_node_status", {"node": "pve1"}))
    assert out["_notice"] == UNTRUSTED_NOTICE
    st = out["status"]
    assert st["node"] == "pve1"
    assert st["loadavg"] == [0.42, 0.37, 0.3]
    assert st["memory"]["total"] == 64 * 1024**3
    assert st["cpuinfo"]["model"].startswith("AMD EPYC")
    assert st["pveversion"].startswith("pve-manager/")
    assert st["rootfs"]["avail"] == 85 * 1024**3
    fake_pve.assert_requested("GET", "/nodes/pve1/status", times=1)
    assert fake_pve.request_paths == ["/nodes/pve1/status"]


async def test_get_node_status_drops_unknown_fields(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.set_json(
        "GET",
        "/nodes/pve1/status",
        {
            "cpu": 0.5,
            "node": "evil",
            "cipassword": "hunter2",
            "boot-info": {"mode": "efi"},
            "memory": {"total": 10, "used": 1, "free": 9, "sshkeys": "x"},
        },
    )
    h = harness()
    st = h.ok(await h.call("pve_get_node_status", {"node": "pve1"}))["status"]
    assert st["node"] == "pve1"  # the validated argument wins over upstream data
    assert st["memory"] == {"total": 10, "used": 1, "free": 9}
    assert "hunter2" not in str(st)
    assert set(st) <= {
        "node", "cpu", "uptime", "loadavg", "kversion", "pveversion",
        "cpuinfo", "memory", "swap", "rootfs",
    }  # fmt: skip


async def test_get_node_status_denied_node_sends_no_request(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = harness(allowed_nodes=["pve1"])
    assert h.error_code(await h.call("pve_get_node_status", {"node": "pve2"})) == (
        "target_not_allowed"
    )
    fake_pve.assert_no_requests()


@pytest.mark.parametrize("node", ["pve1/../x", "pve 1", "", "a" * 64, 5, ["pve1"], None])
async def test_get_node_status_rejects_bad_node(
    harness: HarnessFactory, fake_pve: FakePVE, node: Any
) -> None:
    h = harness()
    assert (await h.call("pve_get_node_status", {"node": node})).is_error
    fake_pve.assert_no_requests()


async def test_get_node_status_requires_node(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    h = harness()
    assert (await h.call("pve_get_node_status", {})).is_error
    fake_pve.assert_no_requests()


async def test_get_node_status_offline_node(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    fake_pve.inject(node_unreachable(), path="/nodes/pve3/status")
    h = harness()
    result = await h.call("pve_get_node_status", {"node": "pve3"})
    assert result.is_error
    assert h.error_code(result) in {"upstream_error", "upstream_unreachable"}


async def test_get_node_status_malformed_upstream(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = harness()
    for payload in (["x"], "x", None, {"cpu": "x"}, {"memory": "x"}, {"loadavg": [1, 2, 3, 4]}):
        fake_pve.clear_injections()
        fake_pve.set_json("GET", "/nodes/pve1/status", payload)
        assert h.error_code(await h.call("pve_get_node_status", {"node": "pve1"})) == (
            "upstream_invalid_data"
        )


# ---------------------------------------------------------------- pve_get_cluster_status


async def test_get_cluster_status(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    h = harness()
    out = h.ok(await h.call("pve_get_cluster_status"))
    assert out["_notice"] == UNTRUSTED_NOTICE
    assert out["cluster"] == {"name": "lab", "quorate": True, "version": 4}
    assert [n["name"] for n in out["nodes"]] == ["pve1", "pve2", "pve3"]
    assert out["nodes"][0]["online"] is True
    assert out["nodes"][2]["online"] is False
    assert out["nodes"][0]["local"] is True
    assert (out["total"], out["truncated"]) == (3, False)
    assert fake_pve.request_paths == ["/cluster/status"]


async def test_get_cluster_status_filtered_by_allowlist(harness: HarnessFactory) -> None:
    h = harness(allowed_nodes=["pve2"])
    out = h.ok(await h.call("pve_get_cluster_status"))
    assert [n["name"] for n in out["nodes"]] == ["pve2"]
    assert out["total"] == 1
    assert "nodes" not in out["cluster"]  # the cluster-wide node count would leak hidden nodes


async def test_get_cluster_status_standalone_node(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.set_json(
        "GET",
        "/cluster/status",
        [{"type": "node", "id": "node/solo", "name": "solo", "nodeid": 0, "online": 1, "local": 1}],
    )
    h = harness()
    out = h.ok(await h.call("pve_get_cluster_status"))
    assert out["cluster"] is None
    assert [n["name"] for n in out["nodes"]] == ["solo"]


async def test_get_cluster_status_cap(harness: HarnessFactory) -> None:
    h = harness(max_list_items=1)
    out = h.ok(await h.call("pve_get_cluster_status"))
    assert len(out["nodes"]) == 1
    assert (out["total"], out["truncated"]) == (3, True)


@pytest.mark.parametrize(
    "payload",
    [
        {"type": "node"},
        [{"type": "node", "name": "pve1/../x"}],
        [{"type": "node", "name": "\uff50\uff56\uff45\uff11"}],
        [{"type": "node", "name": "pve1", "online": "maybe"}],
        [{"type": "cluster"}],  # cluster without a name
        ["x"],
    ],
)
async def test_get_cluster_status_malformed_upstream(
    harness: HarnessFactory, fake_pve: FakePVE, payload: Any
) -> None:
    fake_pve.set_json("GET", "/cluster/status", payload)
    h = harness()
    assert h.error_code(await h.call("pve_get_cluster_status")) == "upstream_invalid_data"


async def test_get_cluster_status_unknown_entry_types_ignored(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.set_json(
        "GET",
        "/cluster/status",
        [{"type": "quorum-device", "name": "q‮"}, {"type": "node", "name": "pve1"}],
    )
    h = harness()
    out = h.ok(await h.call("pve_get_cluster_status"))
    assert [n["name"] for n in out["nodes"]] == ["pve1"]
