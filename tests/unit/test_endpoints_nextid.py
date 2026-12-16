"""The one free-number read and its registry entry (T-267; SR-05, SR-09, SR-12, SR-19).

``GET /cluster/nextid`` with the one parameter ``vmid``. Without ``vmid`` Proxmox chooses a number
itself, which would let it pick one outside the allowlist, so the server must never send the
read bare (the handler tests prove the call site; this file proves what the registry allows).
Each test names the mutation it kills. The registry golden itself is Security's.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Any

import pytest

from proxmox_mcp.endpoints import (
    REGISTRY,
    Endpoint,
    EndpointId,
    Method,
    endpoint,
    forbidden_matches,
)
from proxmox_mcp.errors import InputValidationError

NEXTID = EndpointId.CLUSTER_NEXTID


def test_the_entry_is_one_get_with_one_key() -> None:
    """Mutants: a second key (`type`, `node`); another method; a pinned value; a tier above read."""
    spec = endpoint(NEXTID)
    assert (spec.method, spec.template, spec.tier) == (Method.GET, "/cluster/nextid", "read")
    assert spec.params == frozenset({"vmid"})
    assert spec.placeholders == ()
    assert dict(spec.pinned) == {}
    assert dict(spec.bounds) == {}
    assert spec.mutating is False


def test_the_registry_holds_one_entry_on_the_path() -> None:
    """Mutant: a second entry (another method or a sibling path) added beside it."""
    hits = [eid for eid, spec in REGISTRY.items() if "nextid" in spec.template]
    assert hits == [NEXTID]


def test_the_path_is_allowed_for_get_only() -> None:
    """Mutant: the cluster write rule dropped, so a write to the path would pass the denylist."""
    assert forbidden_matches("/cluster/nextid", Method.GET) == []
    for method in (Method.POST, Method.PUT, Method.DELETE):
        assert forbidden_matches("/cluster/nextid", method), method


@pytest.mark.parametrize("value", [150, 100, 999_999_999])
def test_the_number_is_sent_as_an_integer(value: int) -> None:
    assert dict(endpoint(NEXTID).validate_params({"vmid": value})) == {"vmid": value}


@pytest.mark.parametrize(
    "value",
    ["150", "", "all", -1, 0, 99, 1_000_000_000, 150.0, True, False, None, [150], "1e2", "0150"],
)
def test_the_number_must_be_one_plain_integer(value: Any) -> None:
    """Mutants: the rule for `vmid` loosened; a string or boolean passes."""
    with pytest.raises(InputValidationError):
        endpoint(NEXTID).validate_params({"vmid": value})


@pytest.mark.parametrize("key", ["type", "node", "storage", "newid", "full", "force", "", "ID"])
def test_every_other_key_is_refused_as_not_allowed(key: str) -> None:
    """Mutant: unknown keys passed through."""
    with pytest.raises(InputValidationError, match="not allowed"):
        endpoint(NEXTID).validate_params({"vmid": 150, key: 1})


# ---------------------------------------------------------------- T-274: required key


def test_a_read_without_the_number_is_refused_naming_the_key() -> None:
    """Mutant M1: the required check removed from `validate_params`.

    Both the build step (`prepare`) and the client's send-time check go through `validate_params`.
    """
    bare: tuple[dict[str, Any] | None, ...] = (None, {})
    for params in bare:
        with pytest.raises(InputValidationError) as err:
            endpoint(NEXTID).prepare(params)
        assert err.value.field == "vmid"
    with pytest.raises(InputValidationError):
        endpoint(NEXTID).validate_params(None)


def test_the_entry_requires_exactly_the_number() -> None:
    assert endpoint(NEXTID).required == frozenset({"vmid"})
    assert endpoint(NEXTID).required <= endpoint(NEXTID).params


def test_other_entries_require_nothing() -> None:
    """Mutant: a default other than empty, which would make every other bare call fail."""
    assert [eid for eid, spec in REGISTRY.items() if spec.required] == [NEXTID]


def _entry(**changes: Any) -> Endpoint:
    base: dict[str, Any] = {
        "method": Method.POST,
        "template": "/nodes/{node}/qemu/{vmid}/config",
        "tier": "destructive",
        "privilege": "VM.Config.Options",
        "params": frozenset({"onboot", "description", "delete"}),
    }
    base.update(changes)
    return Endpoint(**base)


def test_a_required_key_must_be_an_allowed_key() -> None:
    """Mutant M2: the subset check removed from `__post_init__`."""
    with pytest.raises(ValueError, match="required"):
        _entry(required=frozenset({"vmid"}))
    _entry(required=frozenset({"onboot"}))  # the same shape, an allowed key, builds


def test_a_required_key_must_be_a_frozenset() -> None:
    """Mutant M3: the type check removed (a plain set, a list or a string slips in)."""
    for bad in ({"onboot"}, ["onboot"], "onboot"):
        with pytest.raises(TypeError, match="required"):
            _entry(required=bad)


def test_a_required_key_cannot_be_pinned() -> None:
    """Mutant M4: the pinned check removed; `validate_params` would demand a value it overwrites."""
    with pytest.raises(ValueError, match="required"):
        _entry(required=frozenset({"onboot"}), pinned={"onboot": 1})


def test_delete_cannot_be_required() -> None:
    """Mutant M5: the `delete` check removed."""
    with pytest.raises(ValueError, match="required"):
        _entry(required=frozenset({"delete"}))


def test_a_required_key_may_be_given_alone_or_with_others() -> None:
    spec = _entry(required=frozenset({"onboot"}))
    assert dict(spec.validate_params({"onboot": 1})) == {"onboot": 1}
    with pytest.raises(InputValidationError) as err:
        spec.validate_params({"description": "x"})
    assert err.value.field == "onboot"
    assert "x" not in str(err.value)


def _registry_with(monkeypatch: pytest.MonkeyPatch, entries: dict[EndpointId, Endpoint]) -> None:
    import proxmox_mcp.endpoints as mod

    monkeypatch.setattr(mod, "REGISTRY", MappingProxyType(entries))


def test_the_load_check_refuses_an_entry_that_lost_the_requirement(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mutant M6: the load check removed from `_check_registry`."""
    import proxmox_mcp.endpoints as mod

    entries = dict(REGISTRY)
    entries[NEXTID] = Endpoint(
        Method.GET, "/cluster/nextid", "read", "(authenticated)", frozenset({"vmid"})
    )
    _registry_with(monkeypatch, entries)
    with pytest.raises(RuntimeError, match="free-number"):
        mod._check_registry()


def test_the_load_check_keys_on_the_template_not_the_member(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mutant M7: the load check looks only at the `CLUSTER_NEXTID` member.

    A second entry on the same template, held under another member and carrying no requirement,
    is refused for that reason (not merely as a duplicate: the match below is on the free-number
    message).
    """
    import proxmox_mcp.endpoints as mod

    entries = dict(REGISTRY)
    entries[EndpointId.VERSION] = Endpoint(
        Method.GET, "/cluster/nextid", "read", "(authenticated)", frozenset({"vmid"})
    )
    _registry_with(monkeypatch, entries)
    with pytest.raises(RuntimeError, match="free-number"):
        mod._check_registry()
