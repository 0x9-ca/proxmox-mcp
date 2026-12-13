"""Developer tests for pve_get_vm_metrics and pve_get_container_metrics (T-157; SR-12, SR-25).

T-152 sections R-1, R-2, R-7 and the read-tool mutation list of 6.2 (lines 1, 2 and 5).
"""

from __future__ import annotations

from typing import Any

import pytest
from tests.fakes.pve import FakePVE
from tests.tools.conftest import HarnessFactory

from proxmox_mcp.errors import UpstreamDataError
from proxmox_mcp.output import UNTRUSTED_NOTICE
from proxmox_mcp.tools.qemu_read import metrics_output
from proxmox_mcp.validation import VMID, NodeName

TOOLS = (
    ("pve_get_vm_metrics", "qemu", 100),
    ("pve_get_container_metrics", "lxc", 200),
)
SERIES = (
    "cpu", "maxcpu", "mem", "maxmem", "disk", "maxdisk", "diskread", "diskwrite", "netin",
    "netout",
)  # fmt: skip
BY_TOOL = pytest.mark.parametrize(("tool", "kind", "vmid"), TOOLS, ids=[t[0] for t in TOOLS])


def _args(vmid: int, **extra: Any) -> dict[str, Any]:
    return {"node": "pve1", "vmid": vmid, **extra}


def _points(count: int, **extra: Any) -> list[dict[str, Any]]:
    return [{"time": 1_700_000_000 + i, "cpu": 0.5, **extra} for i in range(count)]


@BY_TOOL
async def test_metrics_default_request_and_shape(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, kind: str, vmid: int
) -> None:
    h = harness()
    out = h.ok(await h.call(tool, _args(vmid)))
    (req,) = fake_pve.requests
    assert (req.method, req.path) == ("GET", f"/nodes/pve1/{kind}/{vmid}/rrddata")
    assert req.query == [("timeframe", "hour"), ("cf", "AVERAGE")] or req.params == {
        "timeframe": "hour",
        "cf": "AVERAGE",
    }
    assert req.body == b""
    assert out["_notice"] == UNTRUSTED_NOTICE
    assert out["target"] == {"node": "pve1", "vmid": vmid}
    assert (out["timeframe"], out["cf"]) == ("hour", "AVERAGE")
    assert (out["total"], out["truncated"]) == (70, False)
    first, last = out["points"][0], out["points"][-1]
    assert first["time"] < last["time"]
    assert set(first) == {"time", *SERIES}
    assert "description" not in str(out)


@BY_TOOL
@pytest.mark.parametrize("timeframe", ["hour", "day", "week", "month", "year"])
@pytest.mark.parametrize("cf", ["AVERAGE", "MAX"])
async def test_metrics_sends_exactly_the_validated_enums(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    kind: str,
    vmid: int,
    timeframe: str,
    cf: str,
) -> None:
    h = harness()
    out = h.ok(await h.call(tool, _args(vmid, timeframe=timeframe, cf=cf)))
    (req,) = fake_pve.requests
    assert req.params == {"timeframe": timeframe, "cf": cf}
    assert len(req.query) == 2
    assert (out["timeframe"], out["cf"]) == (timeframe, cf)


@BY_TOOL
@pytest.mark.parametrize(
    "bad",
    [
        {"timeframe": "decade"},
        {"timeframe": "HOUR"},
        {"timeframe": "hour&ds=x"},
        {"timeframe": ""},
        {"timeframe": 1},
        {"cf": "MIN"},
        {"cf": "LAST"},
        {"cf": "average"},
        {"cf": "AVERAGE,MAX"},
        {"ds": "cpu"},
        {"unknown": 1},
    ],
)
async def test_metrics_free_values_never_reach_the_wire(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    kind: str,
    vmid: int,
    bad: dict[str, Any],
) -> None:
    h = harness()
    assert (await h.call(tool, _args(vmid, **bad))).is_error
    fake_pve.assert_no_requests()


@BY_TOOL
async def test_metrics_never_asks_for_the_png_graph(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, kind: str, vmid: int
) -> None:
    h = harness()
    h.ok(await h.call(tool, _args(vmid, timeframe="year", cf="MAX")))
    assert all(not r.path.endswith("/rrd") for r in fake_pve.requests)
    assert all("ds" not in r.params for r in fake_pve.requests)


@BY_TOOL
async def test_metrics_unknown_keys_dropped_and_null_kept(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, kind: str, vmid: int
) -> None:
    canary = "UNKNOWN-SERIES-CANARY-77"
    fake_pve.set_json(
        "GET",
        f"/nodes/pve1/{kind}/{vmid}/rrddata",
        [
            {"time": 10, "cpu": 0.25, "mem": None, "swap": 5, "newseries": 1.5, "name": canary},
            {"time": 20},
        ],
    )
    h = harness()
    out = h.ok(await h.call(tool, _args(vmid)))
    assert canary not in str(out)
    assert out["points"][0] == {"time": 10, **dict.fromkeys(SERIES), "cpu": 0.25}
    assert out["points"][1] == {"time": 20, **dict.fromkeys(SERIES)}
    for point in out["points"]:
        assert set(point) == {"time", *SERIES}


@BY_TOOL
@pytest.mark.parametrize(
    "point",
    [
        {"time": 1, "cpu": "0.5"},
        {"time": 1, "cpu": "x"},
        {"time": 1, "mem": {"a": 1}},
        {"time": 1, "mem": [1]},
        {"time": 1, "cpu": True},
        {"time": "1", "cpu": 0.5},
        {"time": None, "cpu": 0.5},
        {"time": True, "cpu": 0.5},
        {"time": 1.5, "cpu": 0.5},
        {"cpu": 0.5},
        {"time": -1},
        ["x"],
        "x",
    ],
)
async def test_metrics_non_numbers_are_upstream_invalid(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, kind: str, vmid: int, point: Any
) -> None:
    fake_pve.set_json("GET", f"/nodes/pve1/{kind}/{vmid}/rrddata", [{"time": 0}, point])
    h = harness()
    assert h.error_code(await h.call(tool, _args(vmid))) == "upstream_invalid_data"


@BY_TOOL
@pytest.mark.parametrize("payload", [None, "x", {"time": 1}, 5])
async def test_metrics_not_a_list_is_upstream_invalid(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, kind: str, vmid: int, payload: Any
) -> None:
    fake_pve.set_json("GET", f"/nodes/pve1/{kind}/{vmid}/rrddata", payload)
    h = harness()
    assert h.error_code(await h.call(tool, _args(vmid))) == "upstream_invalid_data"


@BY_TOOL
async def test_metrics_negative_value_is_clamped(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, kind: str, vmid: int
) -> None:
    fake_pve.set_json(
        "GET", f"/nodes/pve1/{kind}/{vmid}/rrddata", [{"time": 1, "cpu": -0.5, "netin": -3}]
    )
    h = harness()
    point = h.ok(await h.call(tool, _args(vmid)))["points"][0]
    assert (point["cpu"], point["netin"]) == (0.0, 0.0)


@BY_TOOL
@pytest.mark.parametrize(("count", "truncated"), [(499, False), (500, False), (501, True)])
async def test_metrics_cap_is_500_and_total_is_exact(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    kind: str,
    vmid: int,
    count: int,
    truncated: bool,
) -> None:
    fake_pve.set_json("GET", f"/nodes/pve1/{kind}/{vmid}/rrddata", _points(count))
    h = harness()
    out = h.ok(await h.call(tool, _args(vmid)))
    assert len(out["points"]) == min(count, 500)
    assert (out["total"], out["truncated"]) == (count, truncated)


@BY_TOOL
async def test_metrics_5000_points_cut_to_the_newest_500_oldest_first(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, kind: str, vmid: int
) -> None:
    points = _points(5000)
    fake_pve.set_json("GET", f"/nodes/pve1/{kind}/{vmid}/rrddata", points)
    h = harness(max_list_items=10000)
    out = h.ok(await h.call(tool, _args(vmid)))
    times = [p["time"] for p in out["points"]]
    assert times == [p["time"] for p in points[-500:]]
    assert times == sorted(times)
    assert (out["total"], out["truncated"]) == (5000, True)


@BY_TOOL
async def test_metrics_unsorted_answer_is_sorted_before_the_newest_are_kept(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, kind: str, vmid: int
) -> None:
    points = list(reversed(_points(600)))
    fake_pve.set_json("GET", f"/nodes/pve1/{kind}/{vmid}/rrddata", points)
    h = harness()
    out = h.ok(await h.call(tool, _args(vmid)))
    assert [p["time"] for p in out["points"]] == [1_700_000_000 + i for i in range(100, 600)]


@BY_TOOL
async def test_metrics_operator_list_cap_below_500_applies(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, kind: str, vmid: int
) -> None:
    h = harness(max_list_items=5)
    out = h.ok(await h.call(tool, _args(vmid)))
    assert len(out["points"]) == 5
    assert (out["total"], out["truncated"]) == (70, True)
    assert out["points"][-1]["time"] == 1_700_000_000 + 60 * 69


@BY_TOOL
async def test_metrics_target_comes_from_the_arguments_not_from_proxmox(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, kind: str, vmid: int
) -> None:
    fake_pve.set_json(
        "GET",
        f"/nodes/pve1/{kind}/{vmid}/rrddata",
        [{"time": 1, "node": "evil", "vmid": 999, "timeframe": "decade", "cf": "MIN"}],
    )
    h = harness()
    out = h.ok(await h.call(tool, _args(vmid, timeframe="day", cf="MAX")))
    assert out["target"] == {"node": "pve1", "vmid": vmid}
    assert (out["timeframe"], out["cf"]) == ("day", "MAX")
    assert "evil" not in str(out)


@BY_TOOL
async def test_metrics_oversize_answer_is_refused(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, kind: str, vmid: int
) -> None:
    fake_pve.set_json(
        "GET", f"/nodes/pve1/{kind}/{vmid}/rrddata", [{"time": 1, "x": "A" * (5 * 1024 * 1024)}]
    )
    h = harness()
    assert h.error_code(await h.call(tool, _args(vmid))) == "response_too_large"


@BY_TOOL
@pytest.mark.parametrize(
    ("node", "settings"),
    [
        ("pve2", {"allowed_nodes": ["pve1"]}),
        ("pve1", {"allowed_vmids": ["300-310"]}),
    ],
)
async def test_metrics_outside_the_allowlists_send_no_request(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    kind: str,
    vmid: int,
    node: str,
    settings: dict[str, Any],
) -> None:
    h = harness(**settings)
    result = await h.call(tool, {"node": node, "vmid": vmid})
    assert h.error_code(result) == "target_not_allowed"
    fake_pve.assert_no_requests()


@BY_TOOL
@pytest.mark.parametrize(
    "args",
    [
        {"node": "pve1"},
        {"vmid": 100},
        {"node": "pve1", "vmid": "100"},
        {"node": "p/../x", "vmid": 1},
    ],
)
async def test_metrics_bad_target_arguments(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, kind: str, vmid: int, args: Any
) -> None:
    h = harness()
    assert (await h.call(tool, args)).is_error
    fake_pve.assert_no_requests()


@BY_TOOL
async def test_metrics_forbidden_is_permission_denied(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, kind: str, vmid: int
) -> None:
    from tests.fakes.pve import forbidden

    fake_pve.inject(forbidden(), method="GET", path=f"/nodes/pve1/{kind}/{vmid}/rrddata")
    h = harness()
    assert h.error_code(await h.call(tool, _args(vmid))) == "permission_denied"


@BY_TOOL
async def test_metrics_input_schema_has_the_two_enums_and_defaults(
    harness: HarnessFactory, tool: str, kind: str, vmid: int
) -> None:
    from mcp.client.client import Client

    h = harness()
    async with Client(h.server) as c:
        spec = next(t for t in (await c.list_tools()).tools if t.name == tool)
    props = spec.input_schema["properties"]
    assert set(props) == {"node", "vmid", "timeframe", "cf"}
    assert props["timeframe"]["enum"] == ["hour", "day", "week", "month", "year"]
    assert props["timeframe"]["default"] == "hour"
    assert props["cf"]["enum"] == ["AVERAGE", "MAX"]
    assert props["cf"]["default"] == "AVERAGE"
    from proxmox_mcp.tools.qemu_read import MetricsOutput

    assert MetricsOutput.model_json_schema()["properties"]["points"]["maxItems"] == 500


@pytest.mark.parametrize("value", [float("inf"), float("-inf"), float("nan")], ids=str)
def test_metrics_non_finite_values_are_upstream_invalid(
    harness: HarnessFactory, value: float
) -> None:
    """JSON from Proxmox cannot say these, but a decoder can: the shaper refuses them."""
    with pytest.raises(UpstreamDataError):
        metrics_output(
            [{"time": 1, "cpu": value}],
            node=NodeName("pve1"),
            vmid=VMID(100),
            timeframe="hour",
            cf="AVERAGE",
            settings=harness().settings,
        )
