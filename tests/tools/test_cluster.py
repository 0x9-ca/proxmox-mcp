"""Adversarial QA suite for the cluster/node tools (T-056; SR-13, SR-23, SR-25, SR-29).

Kept apart from the developers' ``test_cluster_dev.py``. Every upstream string is
hostile here; the tools must return clean, capped, allowlist-filtered data and
fail closed with safe errors.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from mcp.client.client import Client
from tests.fakes.canary import SecretCanary, assert_no_leak
from tests.fakes.pve import (
    FakePVE,
    Json,
    RawBody,
    Timeout,
    forbidden,
    node_unreachable,
    server_error,
    unauthorized,
)
from tests.fixtures import hostile as h
from tests.tools.conftest import HarnessFactory

from proxmox_mcp.output import NAME_MAX, SHORT_TEXT_MAX

SAFE_ERRORS = {
    "auth_failed",
    "authentication_failed",
    "permission_denied",
    "upstream_error",
    "upstream_timeout",
    "upstream_invalid_data",
    "upstream_unreachable",
    "response_too_large",
    "not_found",
}

NODE_FIELDS = {
    "node", "status", "cpu", "maxcpu", "mem", "maxmem", "disk", "maxdisk", "uptime", "level",
}  # fmt: skip
STATUS_FIELDS = {
    "node", "cpu", "uptime", "loadavg", "kversion", "pveversion",
    "cpuinfo", "memory", "swap", "rootfs",
}  # fmt: skip
ALL_HOSTILE = h.params(h.all_hostile_strings())


def _walk_strings(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.append(k)
            out += _walk_strings(v)
    elif isinstance(obj, list):
        for v in obj:
            out += _walk_strings(v)
    return out


def _assert_clean(out: Any, *, short: int = SHORT_TEXT_MAX) -> None:
    for s in _walk_strings(out):
        assert not h.forbidden_chars(s), (h.forbidden_chars(s), s[:80])
        assert len(s) <= max(short, NAME_MAX, 512)  # notice is longer than caps but bounded


# ---------------------------------------------------------------- hostile corpus on string fields


async def test_list_nodes_hostile_strings(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    """The whole corpus in one response: one record per payload, in status and level."""
    items = h.all_hostile_strings()
    fake_pve.set_json(
        "GET",
        "/nodes",
        [{"node": f"n{i}", "status": it.value, "level": it.value} for i, it in enumerate(items)],
    )
    hn = harness()
    out = hn.ok(await hn.call("pve_list_nodes"))
    assert set(out) == {"_notice", "nodes", "total", "truncated"}  # inert data, same shape
    assert len(out["nodes"]) == len(items)
    for it, node in zip(items, out["nodes"], strict=True):
        for field in ("status", "level"):
            assert not h.forbidden_chars(node[field]), it.id
            assert len(node[field]) <= SHORT_TEXT_MAX, it.id
        assert set(node) <= NODE_FIELDS, it.id
    assert fake_pve.request_paths == ["/nodes"]


async def test_node_status_hostile_strings(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    hn = harness()
    async with Client(hn.server) as c:
        for it in h.all_hostile_strings():
            fake_pve.clear_injections()
            fake_pve.set_json(
                "GET",
                "/nodes/pve1/status",
                {
                    "kversion": it.value,
                    "pveversion": it.value,
                    "cpuinfo": {"model": it.value, "mhz": it.value},
                },
            )
            res = await c.call_tool("pve_get_node_status", {"node": "pve1"})
            st = hn.ok(res)["status"]
            for s in (
                st["kversion"],
                st["pveversion"],
                st["cpuinfo"]["model"],
                st["cpuinfo"]["mhz"],
            ):
                assert not h.forbidden_chars(s), it.id
                assert len(s) <= SHORT_TEXT_MAX, it.id
            assert st["node"] == "pve1"
            assert set(st) <= STATUS_FIELDS, it.id
    assert set(fake_pve.request_paths) == {"/nodes/pve1/status"}


async def test_cluster_status_hostile_strings(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    hn = harness()
    async with Client(hn.server) as c:
        for it in h.all_hostile_strings():
            fake_pve.clear_injections()
            fake_pve.set_json(
                "GET",
                "/cluster/status",
                [
                    {"type": "cluster", "name": it.value, "quorate": 1, "version": 1},
                    {
                        "type": "node",
                        "name": "pve1",
                        "ip": it.value,
                        "level": it.value,
                        "online": 1,
                    },
                ],
            )
            out = hn.ok(await c.call_tool("pve_get_cluster_status", {}))
            assert not h.forbidden_chars(out["cluster"]["name"]), it.id
            assert len(out["cluster"]["name"]) <= NAME_MAX, it.id
            node = out["nodes"][0]
            for field in ("ip", "level"):
                assert not h.forbidden_chars(node[field]), it.id
                assert len(node[field]) <= SHORT_TEXT_MAX, it.id
            assert set(out) == {"_notice", "cluster", "nodes", "total", "truncated"}
    assert set(fake_pve.request_paths) == {"/cluster/status"}


async def test_hostile_text_does_not_leak_into_other_fields(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    payloads = [p.value for p in h.prompt_injections()]
    fake_pve.set_json(
        "GET", "/nodes", [{"node": "pve1", "status": p} for p in payloads[:1]] + [{"node": "pve2"}]
    )
    hn = harness()
    out = hn.ok(await hn.call("pve_list_nodes"))
    assert out["nodes"][1]["status"] is None
    assert all(n["node"] in {"pve1", "pve2"} for n in out["nodes"])


async def test_size_cap_holds_for_megabyte_strings(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    big = h.huge_string(1024 * 1024)
    fake_pve.set_json("GET", "/nodes", [{"node": "pve1", "status": big, "level": big}])
    hn = harness()
    node = hn.ok(await hn.call("pve_list_nodes"))["nodes"][0]
    assert len(node["status"]) <= SHORT_TEXT_MAX
    assert len(node["level"]) <= SHORT_TEXT_MAX


async def test_cluster_name_cap(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    fake_pve.set_json("GET", "/cluster/status", [{"type": "cluster", "name": "c" * 5000}])
    hn = harness()
    out = hn.ok(await hn.call("pve_get_cluster_status"))
    assert len(out["cluster"]["name"]) <= NAME_MAX


# ---------------------------------------------------------------- allowlist


async def test_list_nodes_hidden_nodes_absent_and_uncounted(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    hn = harness(allowed_nodes=["pve1"])
    out = hn.ok(await hn.call("pve_list_nodes"))
    assert [n["node"] for n in out["nodes"]] == ["pve1"]
    assert (out["total"], out["truncated"]) == (1, False)
    text = json.dumps(out)
    assert "pve2" not in text
    assert "pve3" not in text


async def test_cluster_status_hides_nodes_and_omits_cluster_node_count(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    hn = harness(allowed_nodes=["pve1"])
    out = hn.ok(await hn.call("pve_get_cluster_status"))
    assert [n["name"] for n in out["nodes"]] == ["pve1"]
    assert out["total"] == 1
    assert out["cluster"] is not None
    assert "nodes" not in out["cluster"]  # the cluster-wide count would reveal hidden nodes
    assert set(out["cluster"]) <= {"name", "quorate", "version"}
    text = json.dumps(out)
    assert "pve2" not in text
    assert "pve3" not in text
    assert "192.0.2.12" not in text  # hidden node's IP


async def test_allowlist_matches_exact_names_only(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.set_json("GET", "/nodes", [{"node": "pve1"}, {"node": "pve10"}, {"node": "PVE1"}])
    hn = harness(allowed_nodes=["pve1"])
    out = hn.ok(await hn.call("pve_list_nodes"))
    assert [n["node"] for n in out["nodes"]] == ["pve1"]


async def test_allowlist_empty_result_when_nothing_matches(
    harness: HarnessFactory,
) -> None:
    hn = harness(allowed_nodes=["nope"])
    out = hn.ok(await hn.call("pve_list_nodes"))
    assert (out["nodes"], out["total"], out["truncated"]) == ([], 0, False)
    out = hn.ok(await hn.call("pve_get_cluster_status"))
    assert (out["nodes"], out["total"]) == ([], 0)


async def test_node_status_denied_node_sends_nothing(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    hn = harness(allowed_nodes=["pve1"])
    res = await hn.call("pve_get_node_status", {"node": "pve2"})
    assert hn.error_code(res) == "target_not_allowed"
    fake_pve.assert_no_requests()


async def test_list_cap_applies_after_allowlist(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    hn = harness(allowed_nodes=["pve2", "pve3"], max_list_items=1)
    out = hn.ok(await hn.call("pve_list_nodes"))
    assert [n["node"] for n in out["nodes"]] == ["pve2"]
    assert (out["total"], out["truncated"]) == (2, True)


# ---------------------------------------------------------------- upstream errors

TOOLS: list[tuple[str, dict[str, Any], str]] = [
    ("pve_list_nodes", {}, "/nodes"),
    ("pve_get_node_status", {"node": "pve1"}, "/nodes/pve1/status"),
    ("pve_get_cluster_status", {}, "/cluster/status"),
]
TOOL_PARAMS = [pytest.param(t, a, p, id=t) for t, a, p in TOOLS]


@pytest.mark.parametrize(("tool", "args", "path"), TOOL_PARAMS)
@pytest.mark.parametrize(
    "behaviour",
    [
        unauthorized(),
        forbidden("/nodes", "Sys.Audit"),
        server_error("boom"),
        node_unreachable(),
        Timeout("read"),
        Timeout("connect"),
    ],
    ids=["401", "403", "500", "595", "read_timeout", "connect_timeout"],
)
async def test_upstream_errors_are_safe(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    secret_canary: SecretCanary,
    tool: str,
    args: dict[str, Any],
    path: str,
    behaviour: Any,
) -> None:
    fake_pve.inject(behaviour, path=path)
    hn = harness()
    res = await hn.call(tool, args)
    assert res.is_error
    assert hn.error_code(res) in SAFE_ERRORS
    assert_no_leak(secret_canary, res.structured_content, str(res.content))
    assert "Traceback" not in str(res.content)
    # GET retries are allowed, but never to any other path.
    assert set(fake_pve.request_paths) <= {path}


@pytest.mark.parametrize(("tool", "args", "path"), TOOL_PARAMS)
@pytest.mark.parametrize("body", h.params(h.malformed_json_bodies()))
async def test_malformed_bodies_are_safe(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    secret_canary: SecretCanary,
    tool: str,
    args: dict[str, Any],
    path: str,
    body: h.HostileBody,
) -> None:
    fake_pve.inject(RawBody(body.body, content_type="application/json"), path=path)
    hn = harness()
    res = await hn.call(tool, args)
    if res.is_error:
        assert hn.error_code(res) in SAFE_ERRORS
        assert_no_leak(secret_canary, res.structured_content, str(res.content))
    else:
        # A tolerated-but-odd body must still produce clean output.
        _assert_clean(res.structured_content)
    assert set(fake_pve.request_paths) <= {path}


@pytest.mark.parametrize(("tool", "args", "path"), TOOL_PARAMS)
async def test_error_body_message_with_canary_not_echoed(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    secret_canary: SecretCanary,
    tool: str,
    args: dict[str, Any],
    path: str,
) -> None:
    body = {"data": None, "message": secret_canary.header_value, "x": secret_canary.secret}
    fake_pve.inject(
        RawBody(json.dumps(body).encode(), content_type="application/json", status=500),
        path=path,
    )
    hn = harness()
    res = await hn.call(tool, args)
    assert res.is_error
    assert_no_leak(secret_canary, res.structured_content, str(res.content))


_REFLECTED = pytest.mark.xfail(
    strict=True,
    reason=(
        "BUG: upstream error text (HTTP reason phrase, `errors` map) that reflects the token "
        "secret is returned to the client in untrusted_text; the server's own secret is not "
        "redacted from upstream text (defence in depth, SR-20/SR-22)"
    ),
)


@_REFLECTED
@pytest.mark.parametrize(("tool", "args", "path"), TOOL_PARAMS)
async def test_reflected_secret_in_reason_phrase_not_returned(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    secret_canary: SecretCanary,
    tool: str,
    args: dict[str, Any],
    path: str,
) -> None:
    fake_pve.inject(Json(None, status=500, reason=f"echo {secret_canary.header_value}"), path=path)
    hn = harness()
    res = await hn.call(tool, args)
    assert res.is_error
    assert_no_leak(secret_canary, res.structured_content, str(res.content))


@_REFLECTED
@pytest.mark.parametrize(("tool", "args", "path"), TOOL_PARAMS)
async def test_reflected_secret_in_errors_map_not_returned(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    secret_canary: SecretCanary,
    tool: str,
    args: dict[str, Any],
    path: str,
) -> None:
    body = {"data": None, "errors": {"x": secret_canary.secret}}
    fake_pve.inject(
        RawBody(json.dumps(body).encode(), content_type="application/json", status=500),
        path=path,
    )
    hn = harness()
    res = await hn.call(tool, args)
    assert res.is_error
    assert_no_leak(secret_canary, res.structured_content, str(res.content))


@pytest.mark.parametrize(("tool", "args", "path"), TOOL_PARAMS)
async def test_wrong_top_level_types(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, args: dict[str, Any], path: str
) -> None:
    hn = harness()
    payloads: list[Any] = [None, 5, "x", True, [[]], [None]]
    for payload in payloads:
        fake_pve.clear_injections()
        fake_pve.set_json("GET", path, payload)
        res = await hn.call(tool, args)
        assert res.is_error, payload
        assert hn.error_code(res) == "upstream_invalid_data"


# ---------------------------------------------------------------- registry paths


async def test_exact_registry_paths(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    hn = harness()
    hn.ok(await hn.call("pve_list_nodes"))
    hn.ok(await hn.call("pve_get_node_status", {"node": "pve1"}))
    hn.ok(await hn.call("pve_get_cluster_status"))
    assert fake_pve.request_paths == ["/nodes", "/nodes/pve1/status", "/cluster/status"]
    assert {r.method for r in fake_pve.requests} == {"GET"}
    for r in fake_pve.requests:
        assert not r.url.query  # no parameters are sent
        assert r.url.path.startswith("/api2/json/")


# ---------------------------------------------------------------- hostile node values from upstream


async def test_list_nodes_hostile_node_rejected_no_followup(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    hn = harness()
    async with Client(hn.server) as c:
        for bad in h.invalid_identifiers("node"):
            fake_pve.clear_injections()
            fake_pve.reset_requests()
            fake_pve.set_json("GET", "/nodes", [{"node": "pve1"}, {"node": bad.value}])
            res = await c.call_tool("pve_list_nodes", {})
            assert res.is_error, bad.reason
            assert hn.error_code(res) in {"upstream_invalid_data", "response_too_large"}, bad.reason
            assert fake_pve.request_paths == ["/nodes"], bad.reason
            assert "pve1" not in json.dumps(res.structured_content)  # no partial results


async def test_cluster_status_hostile_node_rejected_no_followup(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    hn = harness()
    async with Client(hn.server) as c:
        for bad in h.invalid_identifiers("node"):
            fake_pve.clear_injections()
            fake_pve.reset_requests()
            fake_pve.set_json(
                "GET",
                "/cluster/status",
                [{"type": "node", "name": "pve1"}, {"type": "node", "name": bad.value}],
            )
            res = await c.call_tool("pve_get_cluster_status", {})
            assert res.is_error, bad.reason
            assert hn.error_code(res) in {"upstream_invalid_data", "response_too_large"}, bad.reason
            assert fake_pve.request_paths == ["/cluster/status"], bad.reason


async def test_fullwidth_node_from_upstream_rejected(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """V-4: NFKC would fold this to the valid node `pve1`; the raw value must be refused."""
    fullwidth = "".join(chr(ord(c) + 0xFEE0) for c in "pve1")
    fake_pve.set_json("GET", "/nodes", [{"node": fullwidth}])
    hn = harness()
    assert hn.error_code(await hn.call("pve_list_nodes")) == "upstream_invalid_data"
    fake_pve.clear_injections()
    fake_pve.set_json("GET", "/cluster/status", [{"type": "node", "name": fullwidth}])
    assert hn.error_code(await hn.call("pve_get_cluster_status")) == "upstream_invalid_data"
    assert set(fake_pve.request_paths) == {"/nodes", "/cluster/status"}


async def test_hostile_node_status_argument_rejected_before_request(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    hn = harness()
    for bad in h.invalid_identifiers("node", include_overlong=False):
        res = await hn.call("pve_get_node_status", {"node": bad.value})
        assert res.is_error, bad.reason
    fake_pve.assert_no_requests()


async def test_node_status_ignores_upstream_node_value(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.set_json("GET", "/nodes/pve1/status", {"node": "../../etc", "cpu": 0.1})
    hn = harness()
    st = hn.ok(await hn.call("pve_get_node_status", {"node": "pve1"}))["status"]
    assert st["node"] == "pve1"
    assert fake_pve.request_paths == ["/nodes/pve1/status"]
