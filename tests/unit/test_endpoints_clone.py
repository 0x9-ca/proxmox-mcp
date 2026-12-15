"""The two clone registry entries and their denylist exemption (T-257; SR-05, SR-09, SR-19).

CL-03 (shape and pins), CL-04 (what the body can hold) and CL-05 (the denylist exemption).
Each test names the mutation it kills. The registry golden itself is Security's.
"""

from __future__ import annotations

from typing import Any

import pytest

from proxmox_mcp.endpoints import (
    FORBIDDEN_PATH_PATTERNS,
    REGISTRY,
    Endpoint,
    EndpointId,
    Method,
    endpoint,
    forbidden_matches,
)
from proxmox_mcp.errors import InputValidationError

QEMU = EndpointId.QEMU_CLONE
LXC = EndpointId.LXC_CLONE
TEMPLATES = {
    QEMU: "/nodes/{node}/qemu/{vmid}/clone",
    LXC: "/nodes/{node}/lxc/{vmid}/clone",
}
BOTH = [QEMU, LXC]
PIN = {"full": 1}
BODY: dict[str, Any] = {"newid": 150, "storage": "vmdisks"}


# ---------------------------------------------------------------- shape and pins (CL-03)


@pytest.mark.parametrize("eid", BOTH)
def test_each_entry_is_one_post_at_destructive(eid: EndpointId) -> None:
    spec = endpoint(eid)
    assert (spec.method, spec.template, spec.tier) == (Method.POST, TEMPLATES[eid], "destructive")
    assert spec.privilege.startswith("VM.Clone + VM.Allocate")
    assert spec.placeholders == ("node", "vmid")
    assert dict(spec.pinned) == PIN


def test_the_parameters_are_exactly_these() -> None:
    """Mutants: a key added (`target`, `snapname`, `bwlimit`, `format`, `description`)."""
    assert endpoint(QEMU).params == frozenset({"newid", "pool", "storage", "name", "full"})
    assert endpoint(LXC).params == frozenset({"newid", "pool", "storage", "full"})


def test_a_container_clone_has_no_name() -> None:
    """D-04: the host name stays out of the tool. Mutant: `name` added to the LXC entry."""
    assert "name" not in endpoint(LXC).params
    assert "hostname" not in endpoint(LXC).params
    with pytest.raises(InputValidationError, match="not allowed"):
        endpoint(LXC).validate_params({**BODY, "name": "web02"})
    with pytest.raises(InputValidationError, match="not allowed"):
        endpoint(LXC).validate_params({**BODY, "hostname": "web02"})


@pytest.mark.parametrize("eid", BOTH)
def test_the_pin_is_always_sent(eid: EndpointId) -> None:
    """Mutant: the pin dropped (a template clone with a storage is refused without it)."""
    out = dict(endpoint(eid).validate_params(BODY))
    assert out == {"newid": 150, "storage": "vmdisks", "full": 1}


@pytest.mark.parametrize("eid", BOTH)
@pytest.mark.parametrize("value", [0, False, "0", "1", None, 2, "", "true", [1]])
def test_a_caller_cannot_change_the_pin(eid: EndpointId, value: Any) -> None:
    """Mutants: a caller value wins over the pin; the pin check is skipped."""
    with pytest.raises(InputValidationError, match="fixed by the server"):
        endpoint(eid).validate_params({**BODY, "full": value})


@pytest.mark.parametrize("eid", BOTH)
def test_a_caller_may_repeat_the_pinned_value(eid: EndpointId) -> None:
    assert dict(endpoint(eid).validate_params({**BODY, "full": 1}))["full"] == 1
    assert dict(endpoint(eid).validate_params({**BODY, "full": True}))["full"] == 1


# ---------------------------------------------------------------- not parameters (CL-04)

NOT_PARAMETERS = [
    "target", "snapname", "bwlimit", "format", "description", "hostname", "vmid", "node",
    "protection", "lock", "force", "skiplock", "storage2", "disk", "newname", "tags", "onboot",
    "snapshot", "full2", "delete", "digest", "", "ID",
]  # fmt: skip


@pytest.mark.parametrize("eid", BOTH)
@pytest.mark.parametrize("key", NOT_PARAMETERS)
def test_every_other_key_is_refused_as_not_allowed(eid: EndpointId, key: str) -> None:
    """Mutant: unknown keys passed through."""
    assert key not in endpoint(eid).params
    with pytest.raises(InputValidationError, match="not allowed"):
        endpoint(eid).validate_params({**BODY, key: 1})


# ---------------------------------------------------------------- values


@pytest.mark.parametrize("eid", BOTH)
@pytest.mark.parametrize(
    "value",
    ["all", "", "150,151", "150 151", [150], (150,), {"a": 1}, -1, 0, 99, 1_000_000_000,
     150.0, 150.5, True, False, None, " 150", "150 ", "150\n", "\u0661\u0665\u0660", "1e2",
     "0x96", "0150"],
)  # fmt: skip
def test_the_new_guest_id_is_one_plain_integer(eid: EndpointId, value: Any) -> None:
    """Mutant: the rule for `newid` changed to accept a string or a list."""
    with pytest.raises(InputValidationError):
        endpoint(eid).validate_params({**BODY, "newid": value})


@pytest.mark.parametrize("eid", BOTH)
def test_a_plain_integer_in_range_is_sent_as_an_integer(eid: EndpointId) -> None:
    for value in (100, 150, 999_999_999):
        assert endpoint(eid).validate_params({**BODY, "newid": value})["newid"] == value


@pytest.mark.parametrize("eid", BOTH)
@pytest.mark.parametrize(
    "value",
    ["", "a", "1x", "x/y", "x y", "x,y", "x\n", "x" * 101, None, 5, ["x"], "a..b"],
)
def test_the_storage_is_one_storage_id(eid: EndpointId, value: Any) -> None:
    """Mutant: the storage rule dropped or loosened to any string."""
    with pytest.raises(InputValidationError):
        endpoint(eid).validate_params({**BODY, "storage": value})


@pytest.mark.parametrize("eid", BOTH)
@pytest.mark.parametrize(
    "value", ["", "../x", "a/b", "a b", "a,b", "a\n", "x" * 65, None, 5, ["lab"], "~", "a;b"]
)
def test_the_pool_is_one_pool_id(eid: EndpointId, value: Any) -> None:
    """Mutant: the pool rule missing (a plain string would pass)."""
    with pytest.raises(InputValidationError):
        endpoint(eid).validate_params({**BODY, "pool": value})
    out = endpoint(eid).validate_params({**BODY, "pool": "lab-1.a_b"})
    assert out["pool"] == "lab-1.a_b"


@pytest.mark.parametrize("value", ["", "-a", "a b", "a_b", "x" * 130, None, 5, "a/b", "a\n", "é"])
def test_the_qemu_name_follows_the_dns_name_rule(value: Any) -> None:
    """Mutant: the existing name rule dropped from `name`."""
    with pytest.raises(InputValidationError):
        endpoint(QEMU).validate_params({**BODY, "name": value})
    assert endpoint(QEMU).validate_params({**BODY, "name": "web-02.lab"})["name"] == "web-02.lab"


def test_every_key_has_a_rule_or_a_pin() -> None:
    for eid in BOTH:
        for key in endpoint(eid).params:
            assert key in endpoint(eid).pinned or endpoint(eid).rule_for(key) is not None


# ---------------------------------------------------------------- denylist (CL-05)


@pytest.mark.parametrize("template", TEMPLATES.values())
def test_the_exact_templates_are_allowed_for_post_and_nothing_else(template: str) -> None:
    """Mutants: the exemption widened to every method; the POST-only pattern dropped."""
    assert forbidden_matches(template, Method.POST) == []
    for method in (Method.GET, Method.PUT, Method.DELETE):
        assert forbidden_matches(template, method), method
    assert forbidden_matches(template)  # forbidden for at least one method


NEAR_MISSES = [
    "/nodes/{node}/qemu/{vmid}/clone/",
    "/nodes/{node}/qemu/{vmid}/clone/x",
    "/nodes/{node}/lxc/{vmid}/clone/",
    "/nodes/{node}/lxc/{vmid}/clone/x",
    "/nodes/{node}/qemu/{vmid}/clone/..",
    "/nodes/{node}/qemu/{vmid}/clone\n",
    "/nodes/{node}/qemu/{vmid}/x\n/clone",
    "/nodes/{node}/qemu/{vmid}/../clone",
    "/nodes/{node}/qemu/clone",
    "/nodes/{node}/qemu/{vmid}/snapshot/{snapname}/clone",
    "/nodes/{node}/{type}/{vmid}/snapshot/{snapname}/clone",
    "/nodes/{node}/{type}/{vmid}/clone",
    "/nodes/{node}/qemu/{vmid}/status/clone",
    "/nodes/{node}/qemu/{vmid}/config/clone",
    "/nodes/{node}/qemu/{vmid}/clone/clone",
    "/a/nodes/{node}/qemu/{vmid}/clone",
    "/nodes/{vmid}/qemu/{vmid}/clone",
    "/nodes/{node}/lxc/{node}/clone",
    "/nodes/{node}/storage/{storage}/clone",
    "/clone",
    "/cluster/clone",
    "/nodes/{node}/qemu/{vmid}/migrate",
    "/nodes/{node}/lxc/{vmid}/migrate",
    "/nodes/{node}/qemu/{vmid}/template",
    "/nodes/{node}/lxc/{vmid}/template",
    "/nodes/{node}/qemu/{vmid}/resize",
    "/nodes/{node}/qemu/{vmid}/move_disk",
    "/nodes/{node}/lxc/{vmid}/move_volume",
    "/nodes/{node}/qemu/{vmid}/remote_migrate",
]


@pytest.mark.parametrize("path", NEAR_MISSES)
@pytest.mark.parametrize("method", list(Method))
def test_near_misses_stay_refused_for_every_method(path: str, method: Method) -> None:
    """Mutants: an unanchored exemption (prefix or substring); a wildcard exemption; the other
    members of the denylist group (migrate, template, resize, ...) dropped by the edit."""
    assert forbidden_matches(path, method), (method, path)


def test_an_encoded_slash_cannot_be_a_template() -> None:
    """The path builder never decodes: such a template does not exist at all."""
    with pytest.raises(ValueError, match="template"):
        Endpoint(Method.POST, "/nodes/{node}/qemu/{vmid}/clone%2Fx", "destructive", "x")


def test_the_exemption_is_one_pattern_pair_and_names_only_these_templates() -> None:
    names = [p.pattern for p, _ in FORBIDDEN_PATH_PATTERNS if "clone" in p.pattern]
    assert len(names) == 2  # the any-method rule with its one exception, and the POST-only rule
    assert all(r"(?:qemu|lxc)/\{vmid\}/clone\Z" in n for n in names)


def test_no_other_registry_entry_is_on_a_clone_path() -> None:
    hits = [eid for eid, spec in REGISTRY.items() if "clone" in spec.template]
    assert sorted(hits) == sorted(BOTH)
