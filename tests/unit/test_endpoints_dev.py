"""Developer unit tests for proxmox_mcp.endpoints (T-042, SR-05/09/19)."""

import dataclasses
import re
from types import MappingProxyType
from typing import Any

import pytest

from proxmox_mcp.endpoints import (
    FORBIDDEN_PATH_PATTERNS,
    REGISTRY,
    TAGS_MAX,
    Endpoint,
    EndpointId,
    Method,
    PreparedRequest,
    endpoint,
    forbidden_matches,
    is_registered,
)
from proxmox_mcp.errors import UNKNOWN_FIELD, InputValidationError
from proxmox_mcp.validation import SafePath

# Paths SR-19 forbids (positive controls for the denylist).
FORBIDDEN_SAMPLES = [
    "/access/users",
    "/access/ticket",
    "/access/acl",
    "/access/users/{node}/token",
    "/access",
    "/nodes/{node}/execute",
    "/nodes/{node}/termproxy",
    "/nodes/{node}/vncshell",
    "/nodes/{node}/qemu/{vmid}/vncproxy",
    "/nodes/{node}/qemu/{vmid}/vncwebsocket",
    "/nodes/{node}/qemu/{vmid}/spiceproxy",
    "/nodes/{node}/lxc/{vmid}/termproxy",
    "/nodes/{node}/qemu/{vmid}/agent/exec",
    "/nodes/{node}/qemu/{vmid}/agent/exec-status",
    "/nodes/{node}/qemu/{vmid}/agent/file-read",
    "/nodes/{node}/qemu/{vmid}/agent/file-write",
    "/nodes/{node}/qemu/{vmid}/agent/set-user-password",
    "/nodes/{node}/qemu/{vmid}/monitor",
    "/nodes/{node}/qemu/{vmid}/sendkey",
    "/nodes/{node}/qemu/{vmid}/firewall/rules",
    "/nodes/{node}/apt/update",
    "/cluster/acme/account",
    "/cluster/firewall/rules",
    "/nodes/{node}/qemu/{vmid}/migrate",
    "/nodes/{node}/qemu/{vmid}/mtunnel",
    "/nodes/{node}/vzdump",
    # M6 (T-152 C-3): only the two QEMU templates are allowed, and only as POST. LXC (CRIU)
    # suspend and resume and every near miss stay refused for every method.
    "/nodes/{node}/lxc/{vmid}/status/suspend",
    "/nodes/{node}/lxc/{vmid}/status/resume",
    "/nodes/{node}/{type}/{vmid}/status/suspend",
    "/nodes/{node}/{type}/{vmid}/status/resume",
    "/nodes/{node}/qemu/{vmid}/status/suspend/x",
    "/nodes/{node}/qemu/{vmid}/status/resume/x",
    "/nodes/{node}/qemu/{vmid}/suspend",
    "/nodes/{node}/qemu/{vmid}/resume",
    "/nodes/{node}/qemu/{vmid}/status/suspend\n",
    "/nodes/{node}/qemu/{vmid}/status/resume\n",
    "/nodes/{node}/suspendall",
    "/pools/{poolid}",
]

QEMU_PAUSE_POST = [
    "/nodes/{node}/qemu/{vmid}/status/suspend",
    "/nodes/{node}/qemu/{vmid}/status/resume",
]
# M6 templates that no pattern may match, for any method that the registry uses.
M6_ALLOWED = [
    (Method.DELETE, "/nodes/{node}/tasks/{upid}"),
    (Method.GET, "/nodes/{node}/qemu/{vmid}/rrddata"),
    (Method.GET, "/nodes/{node}/lxc/{vmid}/rrddata"),
    (Method.GET, "/nodes/{node}/qemu/{vmid}/pending"),
    (Method.GET, "/nodes/{node}/lxc/{vmid}/pending"),
]


def test_registry_covers_every_endpoint_id() -> None:
    # The exact endpoint set is pinned by tests/security/registry.golden.json.
    assert set(REGISTRY) == set(EndpointId)


def test_no_registry_template_matches_sr19_denylist() -> None:
    for eid, spec in REGISTRY.items():
        assert forbidden_matches(spec.template, spec.method) == [], eid


@pytest.mark.parametrize("path", FORBIDDEN_SAMPLES)
def test_denylist_catches_forbidden_paths(path: str) -> None:
    assert forbidden_matches(path), path


@pytest.mark.parametrize("path", [p for p in FORBIDDEN_SAMPLES if "suspend" in p or "resume" in p])
@pytest.mark.parametrize("method", list(Method))
def test_lxc_and_near_miss_suspend_resume_stay_refused_for_every_method(
    path: str, method: Method
) -> None:
    assert forbidden_matches(path, method), (method, path)


@pytest.mark.parametrize("path", QEMU_PAUSE_POST)
def test_qemu_suspend_and_resume_are_allowed_for_post_and_nothing_else(path: str) -> None:
    assert forbidden_matches(path, Method.POST) == []
    for method in (Method.GET, Method.PUT, Method.DELETE):
        assert forbidden_matches(path, method), (method, path)
    assert forbidden_matches(path), path  # "forbidden for at least one method"


@pytest.mark.parametrize(("method", "path"), M6_ALLOWED)
def test_m6_templates_match_no_denylist_pattern(method: Method, path: str) -> None:
    assert forbidden_matches(path, method) == []
    assert forbidden_matches(path) == []


def test_m6_endpoints_exist_with_the_planned_shape() -> None:
    """The seven entries of T-152 section 5.1; the golden file pins the rest."""
    suspend = endpoint(EndpointId.QEMU_SUSPEND)
    assert (suspend.method, suspend.tier) == (Method.POST, "lifecycle")
    assert dict(suspend.validate_params(None)) == {"todisk": 0}  # always sent, always 0
    assert dict(suspend.validate_params({"todisk": False})) == {"todisk": 0}
    for bad in ({"todisk": 1}, {"todisk": True}, {"todisk": "0"}):
        with pytest.raises(InputValidationError, match="fixed by the server"):
            suspend.validate_params(bad)
    for key in ("skiplock", "statestorage", "nocheck", "statefile", "force"):
        with pytest.raises(InputValidationError, match="not allowed"):
            suspend.validate_params({key: 1})
    for eid in (EndpointId.QEMU_RESUME, EndpointId.TASK_STOP):
        assert endpoint(eid).params == frozenset()
        with pytest.raises(InputValidationError, match="not allowed"):
            endpoint(eid).validate_params({"skiplock": 1})
    stop = endpoint(EndpointId.TASK_STOP)
    assert (stop.method, stop.tier, stop.template) == (
        Method.DELETE,
        "lifecycle",
        "/nodes/{node}/tasks/{upid}",
    )
    assert stop.mutating


@pytest.mark.parametrize("eid", [EndpointId.QEMU_RRDDATA, EndpointId.LXC_RRDDATA])
def test_rrddata_takes_only_the_two_enums(eid: EndpointId) -> None:
    spec = endpoint(eid)
    assert (spec.method, spec.tier) == (Method.GET, "read")
    assert spec.params == frozenset({"timeframe", "cf"})
    ok = spec.validate_params({"timeframe": "week", "cf": "MAX"})
    assert dict(ok) == {"timeframe": "week", "cf": "MAX"}
    for bad in ("decade", "Hour", "hour ", "", 1, None):
        with pytest.raises(InputValidationError):
            spec.validate_params({"timeframe": bad})
    for bad in ("MIN", "average", "AVERAGE,MAX", ""):
        with pytest.raises(InputValidationError):
            spec.validate_params({"cf": bad})
    with pytest.raises(InputValidationError, match="not allowed"):
        spec.validate_params({"ds": "cpu"})  # the free-form series of the PNG endpoint


def test_no_registry_template_is_a_png_graph_or_a_pool_path() -> None:
    for eid, spec in REGISTRY.items():
        assert not spec.template.endswith("/rrd"), eid
        assert not spec.template.startswith("/pool"), eid


def test_access_permissions_is_the_only_access_endpoint_and_get_only() -> None:
    access = [e for e in REGISTRY.values() if e.template.startswith("/access")]
    assert len(access) == 1
    assert access[0].template == "/access/permissions"
    assert access[0].method is Method.GET
    assert forbidden_matches("/access/permissions/extra")


def test_tier_and_mutating_follow_method() -> None:
    for spec in REGISTRY.values():
        assert spec.mutating is (spec.method is not Method.GET)
        assert (spec.tier == "read") is (not spec.mutating)


def test_check_params() -> None:
    spec = REGISTRY[EndpointId.QEMU_SHUTDOWN]
    spec.check_params({"timeout": 180, "forceStop": 0})
    with pytest.raises(InputValidationError, match="not allowed") as info:
        spec.check_params({"skiplock": 1})
    assert info.value.field == UNKNOWN_FIELD
    assert "skiplock" not in str(info.value)  # an attacker-chosen key is never echoed
    with pytest.raises(ValueError, match="not allowed"):
        REGISTRY[EndpointId.VERSION].check_params({"x": 1})


def test_registry_is_read_only() -> None:
    with pytest.raises(TypeError):
        REGISTRY[EndpointId.VERSION] = REGISTRY[EndpointId.NODES]  # type: ignore[index]
    with pytest.raises(dataclasses.FrozenInstanceError):
        REGISTRY[EndpointId.VERSION].template = "/access/users"  # type: ignore[misc]


def test_endpoint_path_builds_and_revalidates() -> None:
    spec = endpoint(EndpointId.SNAPSHOT_ROLLBACK)
    assert spec.placeholders == ("node", "type", "vmid", "snapname")
    assert (
        spec.path(node="pve1", type="lxc", vmid=101, snapname="pre-up")
        == "/nodes/pve1/lxc/101/snapshot/pre-up/rollback"
    )
    with pytest.raises(InputValidationError):
        spec.path(node="pve1/../../access", type="lxc", vmid=101, snapname="pre-up")
    with pytest.raises(ValueError, match="placeholders"):
        spec.path(node="pve1")


def test_endpoint_lookup_requires_enum() -> None:
    with pytest.raises(TypeError):
        endpoint("version")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("method", "template", "tier"),
    [
        (Method.POST, "/nodes/{node}/qemu/{vmid}/status/start", "read"),
        (Method.GET, "/nodes", "lifecycle"),
        (Method.GET, "/nodes/{bogus}", "read"),
        (Method.GET, "nodes", "read"),
    ],
)
def test_endpoint_invariants(method: Method, template: str, tier: str) -> None:
    with pytest.raises(ValueError):  # noqa: PT011
        Endpoint(method, template, tier, "x")  # type: ignore[arg-type]


def test_endpoint_params_must_be_frozenset() -> None:
    with pytest.raises(TypeError):
        Endpoint(Method.GET, "/nodes", "read", "x", {"a"})  # type: ignore[arg-type]


def test_denylist_patterns_are_ascii_compiled() -> None:
    assert FORBIDDEN_PATH_PATTERNS
    for pattern, methods in FORBIDDEN_PATH_PATTERNS:
        assert pattern.flags & re.ASCII, pattern.pattern
        assert methods


# ---------------------------------------------------------------- V-1 regression


def test_prepare_returns_validated_request() -> None:
    req = endpoint(EndpointId.QEMU_SHUTDOWN).prepare(
        {"timeout": 180, "forceStop": False}, node="pve1", vmid=100
    )
    assert isinstance(req, PreparedRequest)
    assert req.method is Method.POST
    assert req.mutating
    assert req.path == "/nodes/pve1/qemu/100/status/shutdown"
    assert type(req.path) is SafePath
    assert dict(req.params or {}) == {"timeout": 180, "forceStop": 0}
    with pytest.raises(TypeError):
        req.params["skiplock"] = 1  # type: ignore[index]


def test_prepare_rejects_bad_params_and_segments() -> None:
    spec = endpoint(EndpointId.QEMU_STOP)
    with pytest.raises(ValueError, match="not allowed"):
        spec.prepare({"skiplock": 1}, node="pve1", vmid=100)
    with pytest.raises(InputValidationError):
        spec.prepare(node="pve1/../access", vmid=100)
    with pytest.raises(InputValidationError, match="timeout"):
        endpoint(EndpointId.QEMU_SHUTDOWN).prepare(
            {"timeout": [1]},  # type: ignore[dict-item]
            node="pve1",
            vmid=100,
        )


def test_prepared_request_requires_registered_endpoint_identity() -> None:
    lookalike = Endpoint(Method.GET, "/nodes", "read", REGISTRY[EndpointId.NODES].privilege)
    assert lookalike == REGISTRY[EndpointId.NODES]  # equal...
    assert not is_registered(lookalike)  # ...but not the registry object
    with pytest.raises(ValueError, match="registry"):
        PreparedRequest(lookalike, {})
    assert is_registered(REGISTRY[EndpointId.NODES])


@pytest.mark.parametrize("template", ["/access/users", "/nodes/{node}/execute"])
def test_endpoint_cannot_be_built_for_forbidden_template(template: str) -> None:
    # T-031 V-1 reviewer example: build_path accepts these, Endpoint must not.
    with pytest.raises(ValueError, match="denylist"):
        Endpoint(Method.POST, template, "destructive", "x")


def test_access_permissions_only_as_get() -> None:
    with pytest.raises(ValueError, match="denylist"):
        Endpoint(Method.POST, "/access/permissions", "destructive", "x")


# ---------------------------------------------------------------- T-031 E-1: delete


def _cfg(eid: EndpointId, params: dict[str, Any]) -> PreparedRequest:
    return endpoint(eid).prepare(params, node="pve1", vmid=100)


@pytest.mark.parametrize("eid", [EndpointId.QEMU_CONFIG_UPDATE, EndpointId.LXC_CONFIG_UPDATE])
@pytest.mark.parametrize(
    "value",
    [
        "protection",
        "lock",
        "name,protection",
        "description;protection",
        "tags protection",
        "scsi0",
        "hostname",
        "delete",
        "digest",
        "",
        ",,;",
        "PROTECTION",
    ],
)
def test_e1_delete_only_lists_allowed_keys(eid: EndpointId, value: str) -> None:
    with pytest.raises(InputValidationError) as info:
        _cfg(eid, {"delete": value})
    assert info.value.field == "delete"
    assert "protection" not in str(info.value).lower()  # value never echoed


def test_e1_delete_is_normalized() -> None:
    req = _cfg(EndpointId.QEMU_CONFIG_UPDATE, {"delete": "description; tags ,description"})
    assert dict(req.params or {}) == {"delete": "description,tags"}


def test_e1_delete_must_be_a_string() -> None:
    with pytest.raises(InputValidationError, match="string"):
        _cfg(EndpointId.LXC_CONFIG_UPDATE, {"delete": 1})


def test_e1_cannot_set_and_delete_same_key() -> None:
    with pytest.raises(InputValidationError, match="same key"):
        _cfg(EndpointId.QEMU_CONFIG_UPDATE, {"delete": "tags", "tags": "a"})


# ---------------------------------------------------------------- T-031 E-2: pinned values

PINS = {
    EndpointId.QEMU_SHUTDOWN: {"forceStop": 0, "timeout": 180},
    EndpointId.LXC_SHUTDOWN: {"forceStop": 0, "timeout": 180},
    EndpointId.QEMU_REBOOT: {"timeout": 180},
    EndpointId.LXC_REBOOT: {"timeout": 180},
    EndpointId.SNAPSHOT_ROLLBACK: {"start": 0},
    EndpointId.QEMU_DELETE: {"purge": 0, "destroy-unreferenced-disks": 0},
    EndpointId.LXC_DELETE: {"purge": 0, "destroy-unreferenced-disks": 0},
}

_SEGMENTS: dict[EndpointId, dict[str, Any]] = {
    EndpointId.QEMU_SHUTDOWN: {"node": "pve1", "vmid": 100},
    EndpointId.LXC_SHUTDOWN: {"node": "pve1", "vmid": 100},
    EndpointId.QEMU_REBOOT: {"node": "pve1", "vmid": 100},
    EndpointId.LXC_REBOOT: {"node": "pve1", "vmid": 100},
    EndpointId.SNAPSHOT_ROLLBACK: {"node": "pve1", "type": "lxc", "vmid": 100, "snapname": "s1"},
    EndpointId.QEMU_DELETE: {"node": "pve1", "vmid": 100},
    EndpointId.LXC_DELETE: {"node": "pve1", "vmid": 100},
}


def test_e2_pinned_mapping_is_read_only() -> None:
    # Pinned values are sent by prepare() (see test_e2_pinned_values_always_sent).
    for eid in PINS:
        pinned = REGISTRY[eid].pinned
        assert isinstance(pinned, MappingProxyType), eid
        with pytest.raises(TypeError):
            pinned["timeout"] = 1  # type: ignore[index]


@pytest.mark.parametrize("eid", list(PINS))
def test_e2_pinned_values_always_sent(eid: EndpointId) -> None:
    req = endpoint(eid).prepare(**_SEGMENTS[eid])
    assert dict(req.params or {}) == PINS[eid]


@pytest.mark.parametrize("eid", list(PINS))
@pytest.mark.parametrize("bad", [1, True, "0", "1", 2, -1])
def test_e2_pinned_values_cannot_change(eid: EndpointId, bad: object) -> None:
    for key in PINS[eid]:
        with pytest.raises(InputValidationError, match="fixed") as info:
            endpoint(eid).prepare({key: bad}, **_SEGMENTS[eid])  # type: ignore[dict-item]
        assert info.value.field == key


@pytest.mark.parametrize("same", [0, False])
def test_e2_pinned_value_may_be_restated(same: int) -> None:
    req = endpoint(EndpointId.QEMU_DELETE).prepare({"purge": same}, node="pve1", vmid=100)
    assert dict(req.params or {})["purge"] == 0
    assert type(dict(req.params or {})["purge"]) is int


def test_e2_no_vmstate_on_snapshot_create() -> None:
    spec = REGISTRY[EndpointId.SNAPSHOT_CREATE]
    assert spec.params == {"snapname", "description"}
    with pytest.raises(ValueError, match="not allowed"):
        spec.prepare({"snapname": "s1", "vmstate": 1}, node="pve1", type="qemu", vmid=100)


def test_e2_pinned_and_bounds_keys_must_be_params() -> None:
    with pytest.raises(ValueError, match="pinned"):
        Endpoint(Method.POST, "/nodes/{node}/qemu/{vmid}/status/start", "lifecycle", "x",
                 pinned={"purge": 0})  # fmt: skip
    with pytest.raises(ValueError, match="pinned"):
        Endpoint(Method.GET, "/nodes", "read", "x", bounds={"limit": (1, 2)})
    with pytest.raises(TypeError, match="pinned"):
        Endpoint(Method.DELETE, "/nodes/{node}/qemu/{vmid}", "destructive", "x",
                 frozenset({"purge"}), pinned={"purge": False})  # fmt: skip
    with pytest.raises(ValueError, match="bounds"):
        Endpoint(Method.GET, "/nodes/{node}/tasks", "read", "x",
                 frozenset({"limit"}), bounds={"limit": (5, 1)})  # fmt: skip


def test_e2_every_param_has_a_value_rule() -> None:
    for spec in REGISTRY.values():
        for key in spec.params - set(spec.pinned) - {"delete"}:
            assert callable(spec.rule_for(key)), (spec.template, key)


# ---------------------------------------------------------------- T-031 E-2: value rules

_QCFG = EndpointId.QEMU_CONFIG_UPDATE
_LCFG = EndpointId.LXC_CONFIG_UPDATE
_GOOD_DIGEST = "a" * 40


@pytest.mark.parametrize(
    ("eid", "params", "expected"),
    [
        (_QCFG, {"name": "web-01.example"}, {"name": "web-01.example"}),
        (_QCFG, {"tags": "prod; web,db  x"}, {"tags": "prod;web;db;x"}),
        (_QCFG, {"tags": "a;a"}, {"tags": "a"}),
        (
            _QCFG,
            {"onboot": True, "cores": 4, "sockets": 2},
            {"onboot": 1, "cores": 4, "sockets": 2},
        ),
        (_QCFG, {"memory": 2048, "balloon": 0}, {"memory": 2048, "balloon": 0}),
        (_QCFG, {"digest": _GOOD_DIGEST}, {"digest": _GOOD_DIGEST}),
        (_LCFG, {"digest": "F" * 64, "swap": 512}, {"digest": "F" * 64, "swap": 512}),
        (_LCFG, {"description": "a‮b\nc"}, {"description": "ab\nc"}),
    ],
)
def test_e2_config_values_normalized(
    eid: EndpointId, params: dict[str, Any], expected: dict[str, Any]
) -> None:
    assert dict(_cfg(eid, params).params or {}) == expected


@pytest.mark.parametrize(
    ("eid", "params", "field"),
    [
        (_QCFG, {"name": "a" * 129}, "name"),
        (_QCFG, {"name": "bad name"}, "name"),
        (_QCFG, {"name": "-x"}, "name"),
        (_QCFG, {"name": "x..y"}, "name"),
        (_QCFG, {"name": 5}, "name"),
        (_QCFG, {"tags": "ok;bad/tag"}, "tags"),
        (_QCFG, {"tags": "+x"}, "tags"),
        (_QCFG, {"tags": ";".join(f"t{i}" for i in range(TAGS_MAX + 1))}, "tags"),
        (_QCFG, {"tags": "x" * 5000}, "tags"),
        (_QCFG, {"digest": "g" * 40}, "digest"),
        (_QCFG, {"digest": "a" * 39}, "digest"),
        (_QCFG, {"cores": 0}, "cores"),
        (_QCFG, {"cores": True}, "cores"),
        (_QCFG, {"cores": "4"}, "cores"),
        (_QCFG, {"sockets": 65}, "sockets"),
        (_QCFG, {"memory": 8}, "memory"),
        (_QCFG, {"balloon": -1}, "balloon"),
        (_QCFG, {"onboot": 2}, "onboot"),
        (_QCFG, {"onboot": "1"}, "onboot"),
        (_LCFG, {"swap": 2**40}, "swap"),
        (_LCFG, {"description": "x" * 1025}, "description"),
        (_LCFG, {"description": None}, "description"),
    ],
)
def test_e2_config_values_rejected(eid: EndpointId, params: dict[str, Any], field: str) -> None:
    with pytest.raises(InputValidationError) as info:
        _cfg(eid, params)
    assert info.value.field == field


def test_e2_snapshot_create_values() -> None:
    spec = endpoint(EndpointId.SNAPSHOT_CREATE)
    seg: dict[str, Any] = {"node": "pve1", "type": "qemu", "vmid": 100}
    req = spec.prepare({"snapname": "pre-up", "description": "x\x1b[31m"}, **seg)
    assert dict(req.params or {}) == {"snapname": "pre-up", "description": "x"}
    for bad in ("current", "1abc", "a/b", "x" * 41):
        with pytest.raises(InputValidationError) as info:
            spec.prepare({"snapname": bad}, **seg)
        assert info.value.field == "snapname"


@pytest.mark.parametrize(
    ("eid", "seg", "params", "ok"),
    [
        (EndpointId.TASK_LIST, {"node": "pve1"}, {"limit": 500, "start": 0, "errors": True}, True),
        (EndpointId.TASK_LIST, {"node": "pve1"}, {"limit": 501}, False),
        (EndpointId.TASK_LIST, {"node": "pve1"}, {"vmid": 100}, True),
        (EndpointId.TASK_LIST, {"node": "pve1"}, {"vmid": 99}, False),
        (EndpointId.TASK_LIST, {"node": "pve1"}, {"start": -1}, False),
        (EndpointId.TASK_LIST, {"node": "pve1"}, {"errors": "yes"}, False),
        (EndpointId.TASK_LIST, {"node": "pve1"}, {"source": "all"}, True),
        (EndpointId.TASK_LIST, {"node": "pve1"}, {"source": "active"}, False),
        (EndpointId.TASK_LIST, {"node": "pve1"}, {"source": "archive"}, False),
        (EndpointId.TASK_LIST, {"node": "pve1"}, {"source": "ALL"}, False),
        (EndpointId.TASK_LIST, {"node": "pve1"}, {"source": ""}, False),
        (EndpointId.TASK_LIST, {"node": "pve1"}, {"source": True}, False),
        (
            EndpointId.STORAGE_CONTENT,
            {"node": "pve1", "storage": "local"},
            {"content": "iso"},
            True,
        ),
        (EndpointId.STORAGE_CONTENT, {"node": "pve1", "storage": "local"}, {"content": "x"}, False),
        (EndpointId.CLUSTER_RESOURCES, {}, {"type": "vm"}, True),
        (EndpointId.CLUSTER_RESOURCES, {}, {"type": "sdn"}, False),
        (EndpointId.QEMU_REBOOT, {"node": "pve1", "vmid": 100}, {"timeout": 180}, True),
        (EndpointId.QEMU_REBOOT, {"node": "pve1", "vmid": 100}, {"timeout": 60}, False),
        (EndpointId.QEMU_SHUTDOWN, {"node": "pve1", "vmid": 100}, {"timeout": 301}, False),
    ],
)
def test_e2_read_and_lifecycle_values(
    eid: EndpointId, seg: dict[str, Any], params: dict[str, Any], ok: bool
) -> None:
    if ok:
        endpoint(eid).prepare(params, **seg)
    else:
        with pytest.raises(InputValidationError):
            endpoint(eid).prepare(params, **seg)


def test_e2_task_log_limit_override() -> None:
    spec = endpoint(EndpointId.TASK_LOG)
    upid = "UPID:pve1:0000ABCD:00012345:6578ABCD:qmstart:100:root@pam:"
    assert dict(spec.prepare({"limit": 200}, node="pve1", upid=upid).params or {}) == {"limit": 200}
    with pytest.raises(InputValidationError, match="200") as info:
        spec.prepare({"limit": 201}, node="pve1", upid=upid)
    assert info.value.field == "limit"
    assert dict(spec.bounds) == {"limit": (1, 200)}


def test_e2_validate_params_is_the_send_time_check() -> None:
    # The client re-runs this on a PreparedRequest made without its constructor.
    spec = REGISTRY[EndpointId.QEMU_DELETE]
    assert dict(spec.validate_params(None)) == {"purge": 0, "destroy-unreferenced-disks": 0}
    with pytest.raises(InputValidationError):
        spec.validate_params({"purge": 1})
    with pytest.raises(InputValidationError):
        REGISTRY[_QCFG].validate_params({"delete": "protection"})


# ---------------------------------------------------------------- T-031 E-3: denylist

E3_ANY_METHOD = [
    "/nodes/{node}/startall",
    "/nodes/{node}/stopall",
    "/nodes/{node}/migrateall",
    "/nodes/{node}/suspendall",
    "/cluster/bulk-action/guest/start",
    "/nodes/{node}/storage/{storage}/download-url",
    "/nodes/{node}/query-url-metadata",
    "/nodes/{node}/scan/nfs",
    "/nodes/{node}/aplinfo",
    "/nodes/{node}/storage/{storage}/upload",
    "/nodes/{node}/storage/{storage}/file-restore/list",
    "/nodes/{node}/report",
    "/nodes/{node}/journal",
    "/nodes/{node}/syslog",
    "/nodes/{node}/qemu/{vmid}/unlink",
    "/nodes/{node}/qemu/{vmid}/cloudinit",
    "/nodes/{node}/storage/{storage}/prunebackups",
    "/cluster/notifications/endpoints",
    "/cluster/config",
    "/cluster/mapping/pci",
    "/cluster/metrics/server",
    "/cluster/ha/resources",
    "/cluster/replication",
    "/cluster/jobs/realm-sync",
    "/cluster/options",
]

E3_WRITE_ONLY = [
    "/nodes/{node}/status",
    "/nodes/{node}/qemu",
    "/nodes/{node}/lxc",
    "/nodes",
    "/storage",
    "/storage/{storage}",
    "/pools",
    "/cluster/status",
    "/cluster/resources",
]


@pytest.mark.parametrize("template", E3_ANY_METHOD)
@pytest.mark.parametrize("method", list(Method))
def test_e3_new_patterns_forbid_every_method(template: str, method: Method) -> None:
    assert forbidden_matches(template, method), (method, template)


@pytest.mark.parametrize("template", E3_WRITE_ONLY)
def test_e3_write_only_patterns_are_method_aware(template: str) -> None:
    assert forbidden_matches(template, Method.GET) == []
    for method in (Method.POST, Method.PUT, Method.DELETE):
        assert forbidden_matches(template, method), (method, template)
    assert forbidden_matches(template)  # no method: forbidden for some method


@pytest.mark.parametrize(
    ("method", "template", "tier"),
    [
        (Method.POST, "/nodes/{node}/status", "destructive"),
        (Method.POST, "/nodes/{node}/qemu", "lifecycle"),
        (Method.PUT, "/storage/{storage}", "destructive"),
        (Method.POST, "/cluster/options", "destructive"),
        (Method.GET, "/nodes/{node}/syslog", "read"),
    ],
)
def test_e3_endpoint_constructor_is_method_aware(method: Method, template: Any, tier: Any) -> None:
    with pytest.raises(ValueError, match="denylist"):
        Endpoint(method, template, tier, "x")


def test_e3_gets_on_write_only_paths_still_build() -> None:
    Endpoint(Method.GET, "/nodes/{node}/status", "read", "Sys.Audit")
    Endpoint(Method.GET, "/storage", "read", "Datastore.Audit")


def test_e2_bool_accepts_int_zero_one() -> None:
    req = _cfg(_QCFG, {"onboot": 1})
    assert dict(req.params or {}) == {"onboot": 1}


@pytest.mark.parametrize(
    ("bad", "match"),
    [
        (Endpoint(Method.GET, "/nodes/{node}/tasks", "read", "x", frozenset({"skiplock"})),
         "dangerous"),
        (Endpoint(Method.GET, "/nodes/{node}/tasks", "read", "x", frozenset({"newkey"})),
         "value rule"),
        (Endpoint(Method.POST, "/nodes/{node}/qemu/{vmid}/status/start", "lifecycle", "x",
                  frozenset({"delete"})), "destructive"),
        (Endpoint(Method.GET, "/version", "read", "x"), "duplicate"),
        (None, "out of sync"),
    ],
)  # fmt: skip
def test_check_registry_rejects(
    monkeypatch: pytest.MonkeyPatch, bad: Endpoint | None, match: str
) -> None:
    import proxmox_mcp.endpoints as mod

    entries = dict(REGISTRY)
    if bad is None:
        del entries[EndpointId.NODES]
    else:
        entries[EndpointId.NODES] = bad
    monkeypatch.setattr(mod, "REGISTRY", MappingProxyType(entries))
    with pytest.raises(RuntimeError, match=match):
        mod._check_registry()
