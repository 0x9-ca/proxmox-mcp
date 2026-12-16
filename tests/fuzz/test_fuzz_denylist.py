"""The path denylist backstop, class by class (T-274).

The registry is the list of the only calls this server can make; the denylist stops a future
registry entry on a path the project never offers. This file keeps that list honest in two ways.

* **Class table.** For each class the denylist must cover, every spelling of the node segment
  (the placeholder and a literal name), of the guest kind (both literals and the placeholder), with
  and without a trailing sub-path, and every method the class is forbidden for, must be refused.
  The product is small, so it is enumerated in full: no random draw, so no chance match is
  possible (RA-35) and the run is the same every time.
* **Must-stay-allowed table.** The reads the project can reasonably offer, and the registered
  reads nearest each pattern, must stay allowed for ``GET``, so a pattern written too wide fails
  here and not in review.

Each class has one test, so deleting that class's pattern fails exactly that test. The class
names are the ones in the Security Engineer's ruling for T-274.
"""

from __future__ import annotations

import itertools
from typing import Final

import pytest

from proxmox_mcp.endpoints import REGISTRY, Method, forbidden_matches

_NODES: Final = ("{node}", "pve1")
_KINDS: Final = ("qemu", "lxc", "{type}")
_STORAGES: Final = ("{storage}", "local")
_GUESTS: Final = ("{vmid}", "100")
_TAILS: Final = ("", "/sub", "/sub/deeper")
_ALL: Final = tuple(Method)
_WRITES: Final = (Method.POST, Method.PUT, Method.DELETE)


def _node_paths(*after: str) -> list[str]:
    return [f"/nodes/{n}/{'/'.join(after)}" for n in _NODES]


def _with_tails(bases: list[str]) -> list[str]:
    return [b + t for b, t in itertools.product(bases, _TAILS)]


def _cluster_log() -> list[str]:
    return _with_tails(["/cluster/log"])


def _node_config() -> list[str]:
    return _with_tails(_node_paths("config"))


def _volume_writes() -> list[str]:
    bases = [f"/nodes/{n}/storage/{s}/content" for n, s in itertools.product(_NODES, _STORAGES)] + [
        f"/storage/{s}/content" for s in _STORAGES
    ]
    return _with_tails(bases)


def _dbus_vmstate() -> list[str]:
    return _with_tails(
        [
            f"/nodes/{n}/{k}/{g}/dbus-vmstate"
            for n, k, g in itertools.product(_NODES, _KINDS, _GUESTS)
        ]
    )


def _replication() -> list[str]:
    return _with_tails(_node_paths("replication")) + [
        f"/nodes/{n}/replication/job-1/{leaf}"
        for n, leaf in itertools.product(_NODES, ("schedule_now", "log", "status"))
    ]


def _oci_fetches() -> list[str]:
    return _with_tails(_node_paths("query-oci-repo-tags")) + _with_tails(
        [
            f"/nodes/{n}/storage/{s}/oci-registry-pull"
            for n, s in itertools.product(_NODES, _STORAGES)
        ]
    )


def _node_and_guest_creation() -> list[str]:
    return _node_paths("status") + [
        f"/nodes/{n}/{k}" for n, k in itertools.product(_NODES, ("qemu", "lxc", "{type}"))
    ]


# (class name, templates, methods the class is forbidden for)
CLASSES: Final = (
    ("cluster_log", _cluster_log(), _ALL),
    ("node_config", _node_config(), _ALL),
    ("volume_writes", _volume_writes(), _WRITES),
    ("dbus_vmstate", _dbus_vmstate(), _ALL),
    ("replication", _replication(), _ALL),
    ("oci_fetches", _oci_fetches(), _ALL),
    ("node_and_guest_creation", _node_and_guest_creation(), _WRITES),
)


@pytest.mark.parametrize(("name", "templates", "methods"), CLASSES, ids=[c[0] for c in CLASSES])
def test_every_spelling_of_a_covered_class_is_forbidden(
    name: str, templates: list[str], methods: tuple[Method, ...]
) -> None:
    """Mutant per class: delete that class's pattern (or, for the last, narrow it back)."""
    assert templates, name
    missed = [(m.value, t) for t in templates for m in methods if not forbidden_matches(t, m)]
    assert missed == []


@pytest.mark.parametrize(
    ("name", "templates", "methods"),
    [c for c in CLASSES if c[2] == _WRITES],
    ids=[c[0] for c in CLASSES if c[2] == _WRITES],
)
def test_a_write_only_class_leaves_the_read_open(
    name: str, templates: list[str], methods: tuple[Method, ...]
) -> None:
    """Mutant: a write-only pattern moved to the any-method list (its read is a normal read)."""
    assert [t for t in templates if forbidden_matches(t, Method.GET)] == [], name


MUST_STAY_ALLOWED_GET: Final = (
    # the registered reads nearest each new pattern
    "/nodes/{node}/qemu/{vmid}/config",
    "/nodes/{node}/lxc/{vmid}/config",
    "/nodes/pve1/qemu/100/config",
    "/nodes/{node}/storage/{storage}/content",
    "/nodes/pve1/storage/local/content",
    "/nodes/{node}/storage/{storage}/content/vol",
    "/nodes/{node}/status",
    "/nodes/pve1/status",
    "/nodes/{node}/qemu",
    "/nodes/{node}/lxc",
    "/nodes/pve1/qemu",
    "/nodes/{node}/{type}",
    "/nodes/{node}/tasks",
    "/nodes/{node}/tasks/{upid}/log",
    "/nodes/{node}/tasks/{upid}/status",
    "/cluster/status",
    "/cluster/resources",
    "/cluster/nextid",
    # metrics reads beside any graph pattern
    "/nodes/{node}/rrddata",
    "/nodes/{node}/qemu/{vmid}/rrddata",
    "/nodes/{node}/lxc/{vmid}/rrddata",
    "/nodes/{node}/storage/{storage}/rrddata",
    # node and storage usage reads that roadmap rank 5 needs
    "/nodes/{node}/storage",
    "/nodes/{node}/storage/{storage}/status",
    "/storage",
    "/storage/{storage}",
    # left-out classes: plain reads, power actions of a registered class, or refused elsewhere
    "/cluster/tasks",
    "/cluster/backup-info/not-backed-up",
    "/nodes/{node}/netstat",
    "/nodes/{node}/hardware/pci",
    "/nodes/{node}/{type}/{vmid}/feature",
    "/nodes/{node}/lxc/{vmid}/interfaces",
    "/nodes/{node}/qemu/{vmid}/snapshot",
)


@pytest.mark.parametrize("template", MUST_STAY_ALLOWED_GET)
def test_reads_the_project_can_offer_stay_allowed(template: str) -> None:
    """Mutant: any new pattern widened until it also matches a neighbouring read."""
    assert forbidden_matches(template, Method.GET) == []


def test_every_registered_read_stays_allowed() -> None:
    assert [e.template for e in REGISTRY.values() if forbidden_matches(e.template, e.method)] == []


def test_the_registered_neighbours_are_in_the_allowed_table() -> None:
    """A table row that names a registered read must be a real registry template."""
    registered = {e.template for e in REGISTRY.values() if e.method is Method.GET}
    for template in (
        "/nodes/{node}/qemu/{vmid}/config",
        "/nodes/{node}/storage/{storage}/content",
        "/nodes/{node}/qemu/{vmid}/rrddata",
        "/nodes/{node}/lxc/{vmid}/rrddata",
    ):
        assert template in registered, template


# Writes the project could offer one day: real Proxmox calls, none registered (a pattern that
# hit a registered write already fails the import, so none is listed). Each row uses its own method.
MUST_STAY_ALLOWED_WRITES: Final = (
    (Method.POST, "/nodes/{node}/qemu/{vmid}/status/reset"),
    (Method.PUT, "/nodes/{node}/{type}/{vmid}/snapshot/{snapname}/config"),
    (Method.POST, "/nodes/{node}/qemu/{vmid}/config"),
)


@pytest.mark.parametrize(("method", "template"), MUST_STAY_ALLOWED_WRITES)
def test_writes_the_project_could_offer_stay_allowed(method: Method, template: str) -> None:
    """Mutants: a write pattern `/reset` or `/snapshot/[^/]+/config` added (rows 1 and 2).

    Row 3 shares its path with the registered config update, so any pattern that hits it also
    hits that entry and fails the import: the row guards a future method-aware pattern.
    """
    assert forbidden_matches(template, method) == []
    assert not any(e.template == template and e.method is method for e in REGISTRY.values())
