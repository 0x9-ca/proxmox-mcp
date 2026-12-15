"""Self-tests for the fake Proxmox VE API (tests/fakes/pve.py)."""

from __future__ import annotations

import asyncio
import re
import socket
from typing import Any

import httpx2
import pytest
from pydantic import SecretStr

from proxmox_mcp.auth import ApiToken, TokenId
from proxmox_mcp.client import ProxmoxClient
from proxmox_mcp.config import Settings
from proxmox_mcp.errors import UpstreamError
from tests.fakes.pve import (
    Delay,
    FakePVE,
    Hang,
    Json,
    PathTemplate,
    Raise,
    RawBody,
    Redirect,
    Status,
    Timeout,
    TimeoutKind,
    forbidden,
    make_upid,
    node_unreachable,
    oversized,
    pve_response,
    server_error,
    unauthorized,
)

UPID_RE = re.compile(
    r"UPID:([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?):[0-9A-F]{8}:[0-9A-F]{8,9}:"
    r"[0-9A-F]{8}:[a-z0-9_.-]+:[^:\s]*:[^:\s]+:",
    re.ASCII,
)


async def data(client: httpx2.AsyncClient, path: str, **kw: Any) -> Any:
    resp = await client.get(path, **kw)
    assert resp.status_code == 200, (resp.status_code, resp.reason_phrase)
    assert resp.headers["content-type"].startswith("application/json")
    body = resp.json()
    assert set(body) >= {"data"}
    return body["data"]


# --------------------------------------------------------------------------- shapes


async def test_version_shape(pve_client: httpx2.AsyncClient) -> None:
    v = await data(pve_client, "/version")
    assert set(v) == {"release", "repoid", "version"}
    assert all(isinstance(x, str) for x in v.values())


async def test_nodes_shape(pve_client: httpx2.AsyncClient) -> None:
    nodes = await data(pve_client, "/nodes")
    assert [n["node"] for n in nodes] == ["pve1", "pve2", "pve3"]
    online = nodes[0]
    assert online["status"] == "online"
    assert online["type"] == "node"
    assert isinstance(online["maxmem"], int)
    assert isinstance(online["cpu"], float)
    assert nodes[2]["status"] == "offline"
    assert "maxmem" not in nodes[2]


async def test_node_status_shape(pve_client: httpx2.AsyncClient) -> None:
    st = await data(pve_client, "/nodes/pve1/status")
    assert {"cpu", "uptime", "loadavg", "kversion", "pveversion", "memory", "rootfs"} <= set(st)
    assert st["pveversion"].startswith("pve-manager/8.")


async def test_a_blind_node_refuses_the_status_and_hides_other_users_tasks(
    fake_pve: FakePVE, pve_client: httpx2.AsyncClient
) -> None:
    """The privilege split of a token without ``Sys.Audit`` on a node (live check, 2026-12)."""
    fake_pve.add_task("pve1", "vzdump", "", user="other@pve", polls_until_done=10**6)
    fake_pve.blind_nodes.add("pve1")
    assert (await pve_client.get("/nodes/pve1/status")).status_code == 403
    assert (await pve_client.get("/nodes/pve2/status")).status_code == 200
    rows = (await pve_client.get("/nodes/pve1/tasks", params={"source": "all"})).json()["data"]
    assert all(r["user"] != "other@pve" for r in rows)
    fake_pve.blind_nodes.clear()
    rows = (await pve_client.get("/nodes/pve1/tasks", params={"source": "all"})).json()["data"]
    assert any(r["user"] == "other@pve" for r in rows)


@pytest.mark.parametrize("kind", ["qemu", "lxc"])
async def test_guest_list_shape(pve_client: httpx2.AsyncClient, kind: str) -> None:
    guests = await data(pve_client, f"/nodes/pve1/{kind}")
    assert guests
    for g in guests:
        assert isinstance(g["vmid"], int)
        assert {"name", "status", "maxmem", "mem", "cpus", "uptime"} <= set(g)
        assert ("pid" in g) == (g["status"] == "running")
        if kind == "lxc":
            assert g["type"] == "lxc"


async def test_status_current_and_config(pve_client: httpx2.AsyncClient) -> None:
    st = await data(pve_client, "/nodes/pve1/qemu/100/status/current")
    assert st["status"] == "running"
    assert st["qmpstatus"] == "running"
    assert st["vmid"] == 100
    assert st["ha"] == {"managed": 0}
    cfg = await data(pve_client, "/nodes/pve1/qemu/101/config")
    assert re.fullmatch(r"[0-9a-f]{40}", cfg["digest"])
    # sensitive keys are present in raw PVE output; tools must drop them (SR-25)
    assert {"cipassword", "sshkeys", "args", "hookscript"} <= set(cfg)
    ct = await data(pve_client, "/nodes/pve1/lxc/200/config")
    assert ct["hostname"] == "dns01"
    assert ct["unprivileged"] == 1


async def test_storage_and_content(pve_client: httpx2.AsyncClient) -> None:
    st = await data(pve_client, "/nodes/pve1/storage")
    assert {s["storage"] for s in st} == {"local", "local-lvm"}
    iso = await data(pve_client, "/nodes/pve1/storage/local/content", params={"content": "iso"})
    assert [i["content"] for i in iso] == ["iso"]
    resp = await pve_client.get("/nodes/pve1/storage/nope/content")
    assert resp.status_code == 500


async def test_tasks_status_and_log(pve_client: httpx2.AsyncClient) -> None:
    tasks = await data(pve_client, "/nodes/pve1/tasks", params={"limit": "2"})
    assert len(tasks) == 2
    assert all(UPID_RE.fullmatch(t["upid"]) for t in tasks)
    upid = tasks[0]["upid"]
    st = await data(pve_client, f"/nodes/pve1/tasks/{upid}/status")
    assert st["status"] == "stopped"
    assert st["exitstatus"] == "OK"
    resp = await pve_client.get(f"/nodes/pve1/tasks/{upid}/log", params={"limit": "1"})
    body = resp.json()
    assert body["total"] == 2
    assert body["data"] == [{"n": 1, "t": "starting aptupdate"}]


async def test_snapshots_include_current(pve_client: httpx2.AsyncClient) -> None:
    snaps = await data(pve_client, "/nodes/pve1/qemu/100/snapshot")
    assert [s["name"] for s in snaps] == ["pre_upgrade", "current"]
    assert snaps[-1]["parent"] == "pre_upgrade"
    assert snaps[-1]["running"] == 1


async def test_cluster_resources_and_status(pve_client: httpx2.AsyncClient) -> None:
    vms = await data(pve_client, "/cluster/resources", params={"type": "vm"})
    assert {v["id"] for v in vms} == {"qemu/100", "qemu/101", "qemu/102", "lxc/200", "lxc/201"}
    assert all("node" in v for v in vms)
    status = await data(pve_client, "/cluster/status")
    assert status[0]["type"] == "cluster"
    assert status[0]["quorate"] == 1


# --------------------------------------------------------------------------- PVE-like errors


@pytest.mark.parametrize(
    ("path", "status", "reason_part"),
    [
        ("/nodes/pve1/qemu/999/config", 500, "does not exist"),
        ("/nodes/pve1/lxc/100/config", 500, "does not exist"),  # 100 is qemu, not lxc
        ("/nodes/pve1/qemu/abc/config", 400, "Parameter verification failed"),
        ("/nodes/pve1/qemu/99/config", 400, "Parameter verification failed"),
        ("/nodes/bad_node/qemu", 400, "Parameter verification failed"),
        ("/nodes/ghost/qemu", 500, "hostname lookup"),
        ("/nodes/pve3/qemu", 595, "No route to host"),
        ("/nodes/pve1/tasks/not-a-upid/status", 400, "Parameter verification failed"),
        ("/nodes/pve1/qemu/100/snapshot/nope", 501, "not implemented"),
    ],
)
async def test_pve_errors(
    pve_client: httpx2.AsyncClient, path: str, status: int, reason_part: str
) -> None:
    resp = await pve_client.get(path)
    assert resp.status_code == status
    assert reason_part in resp.reason_phrase
    assert resp.json()["data"] is None


async def test_param_error_has_errors_map(pve_client: httpx2.AsyncClient) -> None:
    resp = await pve_client.get("/nodes/pve1/qemu/abc/status/current")
    assert resp.json()["errors"] == {"vmid": "type check ('integer') failed - got 'abc'"}


async def test_unmatched_route_is_501_and_recorded(
    fake_pve: FakePVE, pve_client: httpx2.AsyncClient
) -> None:
    resp = await pve_client.get("/nodes/pve1/execute")
    assert resp.status_code == 501
    assert [r.path for r in fake_pve.unmatched] == ["/nodes/pve1/execute"]


async def test_strict_mode_raises_on_unmatched() -> None:
    fake = FakePVE(strict=True)
    async with fake.client() as client:
        with pytest.raises(AssertionError, match="no route"):
            await client.get("/nope")


# --------------------------------------------------------------------------- wire-level paths


async def test_encoded_segment_stays_one_segment(
    fake_pve: FakePVE, pve_client: httpx2.AsyncClient
) -> None:
    resp = await pve_client.get("/nodes/a%2Fb/qemu")
    assert resp.status_code == 400  # matched /nodes/{node}/qemu with node "a/b"
    rec = fake_pve.requests[-1]
    assert rec.raw_path == "/api2/json/nodes/a%2Fb/qemu"
    assert rec.route == "/nodes/{node}/qemu"


def test_path_template_matching() -> None:
    tpl = PathTemplate.parse("/nodes/{node}/qemu/{vmid}")
    assert tpl.match("/nodes/pve1/qemu/100") == {"node": "pve1", "vmid": "100"}
    assert tpl.match("/nodes/pve%2F1/qemu/100") == {"node": "pve/1", "vmid": "100"}
    assert tpl.match("/nodes//qemu/100") is None
    assert tpl.match("/nodes/pve1/qemu") is None
    with pytest.raises(ValueError, match="must start"):
        PathTemplate.parse("nodes")


# --------------------------------------------------------------------------- recorder


async def test_recorder_starts_empty_and_records_everything(
    fake_pve: FakePVE, pve_client: httpx2.AsyncClient
) -> None:
    fake_pve.assert_no_requests()
    await pve_client.post(
        "/nodes/pve1/qemu/100/snapshot",
        data={"snapname": "s1", "description": "x"},
        headers={"Authorization": "PVEAPIToken=a@pve!b=c"},
        timeout=httpx2.Timeout(3.0, connect=1.0),
    )
    fake_pve.assert_requested("POST", "/nodes/{node}/qemu/{vmid}/snapshot", times=1)
    fake_pve.assert_not_requested("DELETE")
    rec = fake_pve.calls("POST")[0]
    assert rec.form() == {"snapname": ["s1"], "description": ["x"]}
    assert rec.headers["authorization"] == "PVEAPIToken=a@pve!b=c"
    assert rec.timeout is not None
    assert rec.timeout["connect"] == 1.0
    assert rec.route == "/nodes/{node}/qemu/{vmid}/snapshot"
    fake_pve.assert_same_origin()
    with pytest.raises(AssertionError, match="expected no HTTP requests"):
        fake_pve.assert_no_requests()
    fake_pve.reset_requests()
    fake_pve.assert_no_requests()


async def test_recorder_query_and_json_body(
    fake_pve: FakePVE, pve_client: httpx2.AsyncClient
) -> None:
    await pve_client.get("/nodes/pve1/tasks", params={"limit": "5", "vmid": "100"})
    await pve_client.put("/nodes/pve1/qemu/100/config", json={"cores": 4})
    get, put = fake_pve.requests
    assert get.params == {"limit": "5", "vmid": "100"}
    assert get.query == [("limit", "5"), ("vmid", "100")]
    assert put.json() == {"cores": 4}
    assert fake_pve.guest(100).config["cores"] == "4"


@pytest.mark.allow_other_origin  # plants a foreign-host request on purpose
async def test_same_origin_detects_foreign_host(
    fake_pve: FakePVE, pve_client: httpx2.AsyncClient
) -> None:
    await pve_client.get("https://evil.example/api2/json/version")
    with pytest.raises(AssertionError, match="left the configured origin"):
        fake_pve.assert_same_origin()


# --------------------------------------------------------------------------- fault injection


@pytest.mark.parametrize(
    ("behaviour", "status", "reason"),
    [
        (unauthorized(), 401, "authentication failure"),
        (forbidden(), 403, "Permission check failed (/vms/100, VM.Audit)"),
        (server_error("boom"), 500, "boom"),
        (node_unreachable(), 595, "No route to host"),
    ],
)
async def test_error_statuses(
    fake_pve: FakePVE, pve_client: httpx2.AsyncClient, behaviour: Status, status: int, reason: str
) -> None:
    fake_pve.inject(behaviour, method="GET", path="/nodes")
    resp = await pve_client.get("/nodes")
    assert (resp.status_code, resp.reason_phrase) == (status, reason)
    assert resp.json() == {"data": None}
    assert (await pve_client.get("/version")).status_code == 200  # other paths unaffected


async def test_injection_times_then_normal(
    fake_pve: FakePVE, pve_client: httpx2.AsyncClient
) -> None:
    fake_pve.inject(Status(500, "transient"), path="/version", times=1)
    assert (await pve_client.get("/version")).status_code == 500
    assert (await pve_client.get("/version")).status_code == 200


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ({"path": "/nodes"}, {"path": "/nodes"}),
        ({"path": "/nodes/{node}/qemu"}, {"path": "/nodes/pve1/qemu"}),
        ({"path": "/nodes/{node}/qemu"}, {"path": "/nodes/{n}/qemu"}),
        ({}, {"method": "GET", "path": "/version"}),
        ({"path": "/version"}, {"method": "GET", "path": "/version"}),
        ({"method": "get", "path": "/version"}, {"method": "GET", "path": "/version"}),
        ({"path": "/version"}, {"path": "/version", "times": 1}),
    ],
)
def test_shadowed_injection_refused(
    fake_pve: FakePVE, first: dict[str, Any], second: dict[str, Any]
) -> None:
    fake_pve.inject(Status(500), **first)
    with pytest.raises(AssertionError, match="shadowed"):
        fake_pve.inject(Status(403), **second)


def test_set_json_replant_without_clear_refused(fake_pve: FakePVE) -> None:
    fake_pve.set_json("GET", "/version", {"release": "1"})
    with pytest.raises(AssertionError, match="shadowed"):
        fake_pve.set_json("GET", "/version", {"release": "2"})


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ({"path": "/nodes/pve1/qemu"}, {"path": "/nodes/{node}/qemu"}),
        ({"path": "/nodes"}, {"path": "/version"}),
        ({"method": "GET", "path": "/version"}, {"method": "POST", "path": "/version"}),
        ({"method": "GET", "path": "/version"}, {"path": "/version"}),
        ({"path": "/version"}, {}),
        ({"path": "/version", "times": 1}, {"path": "/version"}),
    ],
)
def test_reachable_injection_accepted(
    fake_pve: FakePVE, first: dict[str, Any], second: dict[str, Any]
) -> None:
    fake_pve.inject(Status(500), **first)
    fake_pve.inject(Status(403), **second)


async def test_injection_after_delay_or_clear_fires(
    fake_pve: FakePVE, pve_client: httpx2.AsyncClient
) -> None:
    fake_pve.inject(Delay(0), path="/version")
    fake_pve.inject(Status(500), path="/version")
    assert (await pve_client.get("/version")).status_code == 500
    fake_pve.clear_injections()
    fake_pve.inject(Status(403), path="/version")
    assert (await pve_client.get("/version")).status_code == 403


async def test_stack_allows_a_deliberately_shadowed_injection(
    fake_pve: FakePVE, pve_client: httpx2.AsyncClient
) -> None:
    class PassThrough:
        async def respond(self, request: httpx2.Request) -> httpx2.Response | None:
            return None

    fake_pve.inject(PassThrough(), path="/version")
    fake_pve.inject(Status(403), path="/version", stack=True)
    assert (await pve_client.get("/version")).status_code == 403


async def test_redirect_not_followed(fake_pve: FakePVE, pve_client: httpx2.AsyncClient) -> None:
    fake_pve.inject(Redirect("https://evil.example/steal"), path="/nodes")
    resp = await pve_client.get("/nodes")
    assert resp.status_code == 302
    assert resp.headers["location"] == "https://evil.example/steal"
    assert len(fake_pve.requests) == 1


@pytest.mark.parametrize(
    ("kind", "exc"),
    [
        ("connect", httpx2.ConnectTimeout),
        ("read", httpx2.ReadTimeout),
        ("write", httpx2.WriteTimeout),
        ("pool", httpx2.PoolTimeout),
    ],
)
async def test_timeouts(
    fake_pve: FakePVE,
    pve_client: httpx2.AsyncClient,
    kind: TimeoutKind,
    exc: type[Exception],
) -> None:
    fake_pve.inject(Timeout(kind))
    with pytest.raises(exc):
        await pve_client.get("/version")
    assert len(fake_pve.requests) == 1  # recorded even though it "timed out"


async def test_raise_arbitrary_exception(fake_pve: FakePVE, pve_client: httpx2.AsyncClient) -> None:
    fake_pve.inject(Raise(httpx2.ConnectError("refused")))
    with pytest.raises(httpx2.ConnectError):
        await pve_client.get("/version")


async def test_delay_and_hang_respect_caller_deadline(
    fake_pve: FakePVE, pve_client: httpx2.AsyncClient
) -> None:
    fake_pve.inject(Delay(0.01), path="/version")
    assert (await pve_client.get("/version")).status_code == 200  # delay falls through
    fake_pve.inject(Hang(), path="/nodes")
    with pytest.raises(TimeoutError):
        async with asyncio.timeout(0.05):
            await pve_client.get("/nodes")


async def test_oversized_stream_is_lazy(fake_pve: FakePVE, pve_client: httpx2.AsyncClient) -> None:
    cap, chunk = 256 * 1024, 64 * 1024
    stream = oversized(10 * 1024 * 1024, chunk_size=chunk)
    fake_pve.inject(stream, path="/nodes")
    read = 0
    async with pve_client.stream("GET", "/nodes") as resp:
        assert "content-length" not in resp.headers
        async for part in resp.aiter_raw():
            read += len(part)
            if read > cap:
                break
    assert stream.bytes_sent <= cap + chunk
    assert stream.bytes_sent == read


async def test_oversized_full_read_and_lying_length(
    fake_pve: FakePVE, pve_client: httpx2.AsyncClient
) -> None:
    fake_pve.inject(oversized(300_000, chunk_size=10_000), path="/nodes", times=1)
    body = (await pve_client.get("/nodes")).json()
    assert len(body["data"]) == 300_000 - len('{"data":""}')
    fake_pve.inject(oversized(50_000, content_length=10), path="/nodes")
    async with pve_client.stream("GET", "/nodes") as resp:
        assert resp.headers["content-length"] == "10"


@pytest.mark.parametrize(
    ("content", "ctype"),
    [
        ("<html><body>502 Bad Gateway</body></html>", "text/html"),
        ('{"data": [1, 2', "application/json"),
        (b"\xff\xfe\x00garbage", None),
    ],
)
async def test_non_json_bodies(fake_pve: FakePVE, content: str | bytes, ctype: str | None) -> None:
    fake_pve.inject(RawBody(content, ctype), path="/version")
    expected = content.encode() if isinstance(content, str) else content
    async with fake_pve.client() as http:
        resp = await http.get("/version")
    assert resp.status_code == 200
    assert resp.content == expected
    assert resp.headers.get("content-type") == ctype
    # The real client must refuse this response as a data error, not parse it.
    settings = Settings.model_validate(
        {"base_url": "https://pve.test:8006", "token_id": "mcp@pve!harness"}
    )
    token = ApiToken(token_id=TokenId("mcp@pve!harness"), secret=SecretStr("harness-secret"))
    async with ProxmoxClient(settings, token, transport=fake_pve.transport) as client:
        with pytest.raises(UpstreamError):
            await client.get_version()


async def test_set_json_overrides_route(fake_pve: FakePVE, pve_client: httpx2.AsyncClient) -> None:
    fake_pve.set_json("GET", "/nodes/{node}/qemu", {"not": "a list"}, total=3)
    assert (await pve_client.get("/nodes/pve1/qemu")).json() == {
        "data": {"not": "a list"},
        "total": 3,
    }
    fake_pve.clear_injections()
    assert isinstance((await pve_client.get("/nodes/pve1/qemu")).json()["data"], list)
    fake_pve.inject(Json([], status=200), method="GET", path="/nodes")
    assert (await pve_client.get("/nodes")).json() == {"data": []}


async def test_custom_route(fake_pve: FakePVE, pve_client: httpx2.AsyncClient) -> None:
    @fake_pve.route("GET", "/pools/{poolid}")
    def pool(request: httpx2.Request, params: dict[str, str]) -> httpx2.Response:
        return pve_response({"poolid": params["poolid"], "members": []})

    assert (await pve_client.get("/pools/lab")).json()["data"]["poolid"] == "lab"


# --------------------------------------------------------------------------- auth, mutations


async def test_expected_auth() -> None:
    good = "PVEAPIToken=mcp@pve!t=11111111-2222-3333-4444-555555555555"
    fake = FakePVE(expected_auth=good)
    async with fake.client() as client:
        missing = await client.get("/version")
        wrong = await client.get("/version", headers={"Authorization": good + "x"})
        ok = await client.get("/version", headers={"Authorization": good})
    assert (missing.status_code, missing.reason_phrase) == (401, "No ticket")
    assert wrong.status_code == 401
    assert ok.status_code == 200


async def test_power_actions_create_tasks(
    fake_pve: FakePVE, pve_client: httpx2.AsyncClient
) -> None:
    resp = await pve_client.post(
        "/nodes/pve1/qemu/101/status/start",
        headers={"Authorization": "PVEAPIToken=mcp@pve!life=secret"},
    )
    upid = resp.json()["data"]
    assert UPID_RE.fullmatch(upid)
    assert ":qmstart:101:mcp@pve!life:" in upid
    assert fake_pve.guest(101).status == "running"
    again = await pve_client.post("/nodes/pve1/qemu/101/status/start")
    assert (again.status_code, again.reason_phrase) == (500, "VM 101 already running")
    status = await data(pve_client, f"/nodes/pve1/tasks/{upid}/status")
    assert status["tokenid"] == "life"
    assert status["user"] == "mcp@pve"


async def test_task_polls_until_done() -> None:
    fake = FakePVE(task_polls_until_done=2)
    async with fake.client() as client:
        upid = (await client.post("/nodes/pve1/lxc/200/status/shutdown")).json()["data"]
        states = [
            (await client.get(f"/nodes/pve1/tasks/{upid}/status")).json()["data"]["status"]
            for _ in range(3)
        ]
    assert states == ["running", "running", "stopped"]


async def test_add_task_with_failure(fake_pve: FakePVE, pve_client: httpx2.AsyncClient) -> None:
    task = fake_pve.add_task("pve1", "qmstop", "100", exitstatus="ERROR: boom", log=["x", "y"])
    errs = await data(pve_client, "/nodes/pve1/tasks", params={"errors": "1"})
    assert [t["upid"] for t in errs] == [task.upid]
    assert task.upid == make_upid("pve1", "qmstop", "100", pid=task.pid, starttime=task.starttime)


async def test_snapshot_lifecycle_and_destroy(
    fake_pve: FakePVE, pve_client: httpx2.AsyncClient
) -> None:
    base = "/nodes/pve1/qemu/101"
    assert (await pve_client.post(f"{base}/snapshot", data={"snapname": "s1"})).status_code == 200
    dup = await pve_client.post(f"{base}/snapshot", data={"snapname": "s1"})
    assert dup.status_code == 500
    assert (await pve_client.post(f"{base}/snapshot/s1/rollback")).status_code == 200
    assert (await pve_client.delete(f"{base}/snapshot/s1")).status_code == 200
    assert (await pve_client.delete(f"{base}/snapshot/s1")).status_code == 500
    running = await pve_client.delete("/nodes/pve1/qemu/100")
    assert running.reason_phrase == "VM 100 is running - destroy failed"
    assert (await pve_client.delete(base)).status_code == 200
    assert 101 not in fake_pve.state.guests


async def test_config_digest_mismatch(pve_client: httpx2.AsyncClient) -> None:
    resp = await pve_client.put(
        "/nodes/pve1/qemu/100/config", data={"cores": "8", "digest": "0" * 40}
    )
    assert resp.status_code == 500
    assert "modified configuration" in resp.reason_phrase


async def test_hostile_values_pass_through_verbatim(
    fake_pve: FakePVE, pve_client: httpx2.AsyncClient
) -> None:
    payload = "web‮exe\x1b[31m\U000e0041\ud800"
    fake_pve.guest(200).set(name=payload, description=payload, tags="a;b")
    listed = await data(pve_client, "/nodes/pve1/lxc")
    assert listed[0]["name"] == payload
    assert listed[0]["tags"] == "a;b"
    cfg = await data(pve_client, "/nodes/pve1/lxc/200/config")
    assert cfg["hostname"] == payload
    assert cfg["description"] == payload


# --------------------------------------------------------------------------- network guard


def test_real_network_is_blocked() -> None:
    with (
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s,
        pytest.raises(RuntimeError, match="network access is blocked"),
    ):
        s.connect(("192.0.2.1", 8006))
