"""The one free-number read and its registry entry (T-267; SR-05, SR-09, SR-12, SR-19).

``GET /cluster/nextid`` with the one parameter ``vmid``. Without ``vmid`` Proxmox chooses a number
itself, which would let it pick one outside the allowlist, so the server must never send the
read bare (the handler tests prove the call site; this file proves what the registry allows).
Each test names the mutation it kills. The registry golden itself is Security's.
"""

from __future__ import annotations

from typing import Any

import pytest

from proxmox_mcp.endpoints import REGISTRY, EndpointId, Method, endpoint, forbidden_matches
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
