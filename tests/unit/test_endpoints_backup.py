"""The create-backup registry entry and its denylist exemption (T-258; SR-05, SR-09, SR-19).

BK-03 (shape and pins), BK-06 (parameters that are not parameters), BK-08 (the denylist
exemption). Each test names the mutation it kills. The registry golden itself is Security's.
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

EID = EndpointId.BACKUP_CREATE
TEMPLATE = "/nodes/{node}/vzdump"
PINS = {"mode": "snapshot", "remove": 0, "compress": "zstd"}


# ---------------------------------------------------------------- shape and pins (BK-03)


def test_the_entry_is_one_post_at_lifecycle() -> None:
    spec = endpoint(EID)
    assert (spec.method, spec.template, spec.tier) == (Method.POST, TEMPLATE, "lifecycle")
    assert spec.privilege == "VM.Backup + Datastore.AllocateSpace"
    assert spec.params == frozenset({"vmid", "storage", "mode", "remove", "compress"})
    assert dict(spec.pinned) == PINS
    assert spec.placeholders == ("node",)


def test_the_pins_are_always_sent_and_the_body_is_exactly_five_keys() -> None:
    """Mutant: a pin dropped from the entry."""
    out = dict(endpoint(EID).validate_params({"vmid": 100, "storage": "bk"}))
    assert out == {"vmid": 100, "storage": "bk", **PINS}


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("mode", "stop"), ("mode", "suspend"), ("mode", ""), ("mode", None),
        ("remove", 1), ("remove", True), ("remove", "0"), ("remove", None),
        ("compress", "gzip"), ("compress", "0"), ("compress", 1), ("compress", "ZSTD"),
    ],
)  # fmt: skip
def test_a_caller_cannot_change_a_pin(key: str, value: Any) -> None:
    """Mutants: a caller value wins over the pin; the pin check is skipped."""
    with pytest.raises(InputValidationError, match="fixed by the server"):
        endpoint(EID).validate_params({"vmid": 100, "storage": "bk", key: value})


def test_a_caller_may_repeat_a_pinned_value() -> None:
    out = dict(endpoint(EID).validate_params({"vmid": 100, "storage": "bk", **PINS}))
    assert out == {"vmid": 100, "storage": "bk", **PINS}
    assert (
        dict(endpoint(EID).validate_params({"vmid": 100, "storage": "bk", "remove": False}))[
            "remove"
        ]
        == 0
    )


# The parameters of the vzdump API that this registry never lists (design sketch section 2),
# plus the selectors that would turn one guest into many (ruling 3.1).
NOT_PARAMETERS = [
    "all", "exclude", "pool", "dumpdir", "tmpdir", "script", "job-id", "prune-backups",
    "notes-template", "protected", "bwlimit", "performance", "ionice", "mailto",
    "mailnotification", "notification-mode", "notification-policy", "notification-target",
    "notification-channel", "stdexcludes", "zstd", "pigz", "lockwait", "stopwait", "quiet",
    "fleecing", "pbs-change-detection-mode", "maxfiles", "node", "storage2", "ID", "",
]  # fmt: skip


@pytest.mark.parametrize("key", NOT_PARAMETERS)
def test_every_other_key_is_refused_as_not_allowed(key: str) -> None:
    """Mutant: unknown keys passed through."""
    assert key not in endpoint(EID).params
    with pytest.raises(InputValidationError, match="not allowed"):
        endpoint(EID).validate_params({"vmid": 100, "storage": "bk", key: 1})


# ---------------------------------------------------------------- values (BK-05, BK-10)


@pytest.mark.parametrize(
    "value",
    ["all", "", "100,101", "100 101", [100], (100,), {"a": 1}, -100, 0, 99, 1_000_000_000,
     100.0, 100.5, True, False, None, " 100", "100 ", "100\n", "\u0661\u0660\u0660", "1e2",
     "0x64", "0100"],
)  # fmt: skip
def test_the_guest_id_is_one_plain_integer(value: Any) -> None:
    """Mutant: a list string or `all` accepted (the rule changed to str)."""
    with pytest.raises(InputValidationError):
        endpoint(EID).validate_params({"vmid": value, "storage": "bk"})


@pytest.mark.parametrize("value", [100, 101, 999_999_999])
def test_a_plain_integer_in_range_is_sent_as_an_integer(value: int) -> None:
    assert endpoint(EID).validate_params({"vmid": value, "storage": "bk"})["vmid"] == value


@pytest.mark.parametrize(
    "value",
    ["", "a", "1bk", "bk/x", "bk x", "bk,other", "bk\n", "x" * 101, None, 5, ["bk"], "a..b"],
)
def test_the_storage_is_one_storage_id(value: Any) -> None:
    """Mutant: the storage rule dropped or loosened to any string."""
    with pytest.raises(InputValidationError):
        endpoint(EID).validate_params({"vmid": 100, "storage": value})


def test_both_required_keys_have_a_rule() -> None:
    for key in ("vmid", "storage"):
        assert key in endpoint(EID).params


# ---------------------------------------------------------------- denylist (BK-08)


def test_the_exact_template_is_allowed_for_post_and_nothing_else() -> None:
    """Mutants: the exemption widened to every method; the POST-only pattern dropped."""
    assert forbidden_matches(TEMPLATE, Method.POST) == []
    for method in (Method.GET, Method.PUT, Method.DELETE):
        assert forbidden_matches(TEMPLATE, method), method
    assert forbidden_matches(TEMPLATE)  # forbidden for at least one method


NEAR_MISSES = [
    "/nodes/{node}/vzdump/",
    "/nodes/{node}/vzdump/x",
    "/nodes/{node}/vzdump/defaults",
    "/nodes/{node}/vzdump/extractconfig",
    "/nodes/{node}/vzdump/{vmid}",
    "/nodes/{node}/vzdump\n",
    "/nodes/{node}/x\n/vzdump",
    "/nodes/{node}/../vzdump",
    "/nodes/{node}/vzdump/..",
    "/nodes/{node}/qemu/{vmid}/vzdump",
    "/a/nodes/{node}/vzdump",
    "/nodes/{vmid}/vzdump",
    "/nodes/{node}/backup",
    "/nodes/{node}/backup/x",
    "/cluster/backup",
    "/cluster/backup/{vmid}",
    "/backup",
    "/vzdump",
    "/nodes/{node}/vzdump/vzdump",
]


@pytest.mark.parametrize("path", NEAR_MISSES)
@pytest.mark.parametrize("method", list(Method))
def test_near_misses_stay_refused_for_every_method(path: str, method: Method) -> None:
    """Mutants: an unanchored exemption (prefix or substring); a wildcard exemption."""
    assert forbidden_matches(path, method), (method, path)


def test_the_cluster_backup_job_paths_are_refused_for_post_too() -> None:
    for path in ("/cluster/backup", "/cluster/backup/{vmid}"):
        assert forbidden_matches(path, Method.POST), path


def test_an_encoded_slash_cannot_be_a_template() -> None:
    """The path builder never decodes: such a template does not exist at all."""
    with pytest.raises(ValueError, match="template"):
        Endpoint(Method.POST, "/nodes/{node}/vzdump%2Fdefaults", "lifecycle", "x")  # type: ignore[arg-type]


def test_the_exemption_is_one_pattern_pair_and_names_only_this_template() -> None:
    names = [p.pattern for p, _ in FORBIDDEN_PATH_PATTERNS if "vzdump" in p.pattern]
    assert len(names) == 2  # the any-method rule with its one exception, and the POST-only rule
    assert all(r"\{node\}/vzdump" in n for n in names)


def test_no_other_registry_entry_is_on_the_vzdump_or_backup_path() -> None:
    hits = [
        eid
        for eid, spec in REGISTRY.items()
        if "vzdump" in spec.template or "/backup" in spec.template
    ]
    assert hits == [EID]
