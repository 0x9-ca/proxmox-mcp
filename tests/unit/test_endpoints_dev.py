"""Developer unit tests for proxmox_mcp.endpoints (T-042, SR-05/09/19)."""

import dataclasses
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

# PLAN.md section 3 (v1 tool set) + GET /version + GET /access/permissions.
EXPECTED: set[tuple[str, str, str]] = {
    ("GET", "/version", "read"),
    ("GET", "/access/permissions", "read"),
    ("GET", "/nodes", "read"),
    ("GET", "/nodes/{node}/status", "read"),
    ("GET", "/cluster/status", "read"),
    ("GET", "/cluster/resources", "read"),
    ("GET", "/nodes/{node}/qemu", "read"),
    ("GET", "/nodes/{node}/qemu/{vmid}/status/current", "read"),
    ("GET", "/nodes/{node}/qemu/{vmid}/config", "read"),
    ("GET", "/nodes/{node}/lxc", "read"),
    ("GET", "/nodes/{node}/lxc/{vmid}/status/current", "read"),
    ("GET", "/nodes/{node}/lxc/{vmid}/config", "read"),
    ("GET", "/nodes/{node}/storage", "read"),
    ("GET", "/nodes/{node}/storage/{storage}/content", "read"),
    ("GET", "/nodes/{node}/tasks", "read"),
    ("GET", "/nodes/{node}/tasks/{upid}/status", "read"),
    ("GET", "/nodes/{node}/tasks/{upid}/log", "read"),
    ("GET", "/nodes/{node}/{type}/{vmid}/snapshot", "read"),
    ("POST", "/nodes/{node}/qemu/{vmid}/status/start", "lifecycle"),
    ("POST", "/nodes/{node}/qemu/{vmid}/status/shutdown", "lifecycle"),
    ("POST", "/nodes/{node}/qemu/{vmid}/status/stop", "lifecycle"),
    ("POST", "/nodes/{node}/qemu/{vmid}/status/reboot", "lifecycle"),
    ("POST", "/nodes/{node}/lxc/{vmid}/status/start", "lifecycle"),
    ("POST", "/nodes/{node}/lxc/{vmid}/status/shutdown", "lifecycle"),
    ("POST", "/nodes/{node}/lxc/{vmid}/status/stop", "lifecycle"),
    ("POST", "/nodes/{node}/lxc/{vmid}/status/reboot", "lifecycle"),
    ("POST", "/nodes/{node}/{type}/{vmid}/snapshot", "lifecycle"),
    ("POST", "/nodes/{node}/{type}/{vmid}/snapshot/{snapname}/rollback", "destructive"),
    ("DELETE", "/nodes/{node}/{type}/{vmid}/snapshot/{snapname}", "destructive"),
    ("DELETE", "/nodes/{node}/qemu/{vmid}", "destructive"),
    ("DELETE", "/nodes/{node}/lxc/{vmid}", "destructive"),
    ("PUT", "/nodes/{node}/qemu/{vmid}/config", "destructive"),
    ("PUT", "/nodes/{node}/lxc/{vmid}/config", "destructive"),
}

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
    "/nodes/{node}/qemu/{vmid}/status/suspend",
    "/pools/{poolid}",
]


def test_registry_matches_plan_exactly() -> None:
    actual = {(e.method.value, e.template, e.tier) for e in REGISTRY.values()}
    assert actual == EXPECTED
    assert set(REGISTRY) == set(EndpointId)


def test_no_registry_template_matches_sr19_denylist() -> None:
    for eid, spec in REGISTRY.items():
        assert forbidden_matches(spec.template, spec.method) == [], eid


@pytest.mark.parametrize("path", FORBIDDEN_SAMPLES)
def test_denylist_catches_forbidden_paths(path: str) -> None:
    assert forbidden_matches(path), path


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


def test_no_dangerous_params() -> None:
    dangerous = {"skiplock", "force", "revert", "hookscript", "args", "lock", "protection"}
    for spec in REGISTRY.values():
        assert not (spec.params & dangerous), spec.template


def test_lxc_config_update_excludes_network_keys_d04() -> None:
    keys = REGISTRY[EndpointId.LXC_CONFIG_UPDATE].params
    assert not keys & {"hostname", "nameserver", "searchdomain"}
    assert keys == {"description", "tags", "onboot", "cores", "memory", "swap", "digest", "delete"}


def test_qemu_config_update_allowlist() -> None:
    assert REGISTRY[EndpointId.QEMU_CONFIG_UPDATE].params == {
        "name",
        "description",
        "tags",
        "onboot",
        "cores",
        "sockets",
        "memory",
        "balloon",
        "digest",
        "delete",
    }


def test_check_params() -> None:
    spec = REGISTRY[EndpointId.QEMU_SHUTDOWN]
    spec.check_params({"timeout": 60, "forceStop": 0})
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
        assert pattern.flags & 256  # re.ASCII
        assert methods


# ---------------------------------------------------------------- V-1 regression


def test_prepare_returns_validated_request() -> None:
    req = endpoint(EndpointId.QEMU_SHUTDOWN).prepare(
        {"timeout": 60, "forceStop": False}, node="pve1", vmid=100
    )
    assert isinstance(req, PreparedRequest)
    assert req.method is Method.POST
    assert req.mutating
    assert req.path == "/nodes/pve1/qemu/100/status/shutdown"
    assert type(req.path) is SafePath
    assert dict(req.params or {}) == {"timeout": 60, "forceStop": 0}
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


def test_e1_delete_only_on_destructive_endpoints() -> None:
    for spec in REGISTRY.values():
        if "delete" in spec.params:
            assert spec.tier == "destructive"


# ---------------------------------------------------------------- T-031 E-2: pinned values

PINS = {
    EndpointId.QEMU_SHUTDOWN: {"forceStop": 0},
    EndpointId.LXC_SHUTDOWN: {"forceStop": 0},
    EndpointId.SNAPSHOT_ROLLBACK: {"start": 0},
    EndpointId.QEMU_DELETE: {"purge": 0, "destroy-unreferenced-disks": 0},
    EndpointId.LXC_DELETE: {"purge": 0, "destroy-unreferenced-disks": 0},
}

_SEGMENTS: dict[EndpointId, dict[str, Any]] = {
    EndpointId.QEMU_SHUTDOWN: {"node": "pve1", "vmid": 100},
    EndpointId.LXC_SHUTDOWN: {"node": "pve1", "vmid": 100},
    EndpointId.SNAPSHOT_ROLLBACK: {"node": "pve1", "type": "lxc", "vmid": 100, "snapname": "s1"},
    EndpointId.QEMU_DELETE: {"node": "pve1", "vmid": 100},
    EndpointId.LXC_DELETE: {"node": "pve1", "vmid": 100},
}


def test_e2_pinned_table() -> None:
    actual = {eid: dict(spec.pinned) for eid, spec in REGISTRY.items() if spec.pinned}
    assert actual == PINS
    assert isinstance(REGISTRY[EndpointId.QEMU_DELETE].pinned, MappingProxyType)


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
        (
            EndpointId.STORAGE_CONTENT,
            {"node": "pve1", "storage": "local"},
            {"content": "iso"},
            True,
        ),
        (EndpointId.STORAGE_CONTENT, {"node": "pve1", "storage": "local"}, {"content": "x"}, False),
        (EndpointId.CLUSTER_RESOURCES, {}, {"type": "vm"}, True),
        (EndpointId.CLUSTER_RESOURCES, {}, {"type": "sdn"}, False),
        (EndpointId.QEMU_REBOOT, {"node": "pve1", "vmid": 100}, {"timeout": 300}, True),
        (EndpointId.QEMU_REBOOT, {"node": "pve1", "vmid": 100}, {"timeout": 0}, False),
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
