"""Static Proxmox endpoint registry (SR-05, SR-09, SR-19).

This module is the **only** source of Proxmox API paths. Every call the
server can make is listed in `REGISTRY` as a frozen `Endpoint`:

* ``method`` and ``template``: a static, literal path template consumed only by
  `proxmox_mcp.validation.build_path` (via `Endpoint.path`), whose
  placeholders map to the SR-07 validator types;
* ``tier``: the minimum capability tier of any tool that may use it;
* ``mutating``: derived from the method (anything other than ``GET``);
* ``params``: the exact set of query/body keys the client may send. Anything
  else is refused (SR-09). Dangerous flags (``skiplock``, ``force``, ...) are
  simply absent;
* ``pinned``: keys whose value is fixed by the registry (T-031 E-2), such as
  ``purge=0``. The pinned value is always sent; any other value is refused;
* ``bounds``: per-endpoint ``(min, max)`` overrides for integer parameters.

Every parameter *value* is checked by the rule for its key in `_PARAM_RULES`
(E-2): free text is sanitized and capped, identifiers use the SR-07 types,
enums and integer ranges are fixed, booleans become 0/1. ``delete`` (the list
of config keys to unset) may only name keys from the same endpoint's allowlist
(E-1), so ``delete=protection`` is refused here, in one place.
* ``privilege``: the minimum PVE privilege, for documentation (SR-35).

How the client (T-017) uses it (T-031 V-1): it never takes a template or a
path string. A tool calls ``endpoint(EndpointId.X).prepare(params, **segments)``
and passes the resulting `PreparedRequest` to the client, which checks
``isinstance(req, PreparedRequest)`` and sends ``req.method`` to ``req.path``
with ``req.params``. A `PreparedRequest` is valid by construction: its endpoint
must be the registered object itself (identity, not equality), its path is
computed from re-validated segments, and its parameter keys are checked
against the endpoint's allowlist.

There is no generic "call any path" entry, and the registry cannot be changed
at runtime (it is a read-only mapping of frozen objects). At import time the
registry is checked against `FORBIDDEN_PATH_PATTERNS` (SR-19, method-aware
since E-3), so a forbidden endpoint can never be added without the import
failing. The denylist is a backstop; the main control is Security's
golden-file test of the whole registry (tests/security/).

Coverage is the the internal project plan, section 3 v1 tool set plus ``GET /version`` (startup
connectivity check) and ``GET /access/permissions`` (startup privilege check,
SR-37), with decision D-04: the LXC config update does not allow
``hostname``, ``nameserver`` or ``searchdomain``.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Final, Literal, LiteralString

from proxmox_mcp.errors import UNKNOWN_FIELD, InputValidationError
from proxmox_mcp.validation import (
    VMID,
    PathValue,
    PoolId,
    SafePath,
    SnapshotName,
    StorageId,
    build_path,
    sanitize_description,
    template_placeholders,
)

__all__ = [
    "FORBIDDEN_PATH_PATTERNS",
    "REGISTRY",
    "TAGS_MAX",
    "Endpoint",
    "EndpointId",
    "Method",
    "ParamRule",
    "ParamValue",
    "PreparedRequest",
    "TierName",
    "endpoint",
    "forbidden_matches",
    "is_registered",
]

TierName = Literal["read", "lifecycle", "destructive"]
"""Minimum tier; `policy.py` owns the `Tier` enum and its ordering."""


class Method(StrEnum):
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"


_ANY_METHOD: Final = frozenset(Method)
_WRITES: Final = frozenset({Method.POST, Method.PUT, Method.DELETE})

_ANY_METHOD_PATTERNS: Final = (
    r"^/access(?!/permissions$)(?:/|$)",  # all of /access except GET permissions
    r"/execute(?:/|$)",
    r"/termproxy(?:/|$)",
    r"/vncproxy(?:/|$)",
    r"/wakeonlan(?:/|$)",  # T-071: node power-on via Wake-on-LAN (D-12)
    r"/spiceproxy(?:/|$)",
    r"/vncwebsocket(?:/|$)",
    r"/mtunnel",  # migration tunnels, incl. mtunnelwebsocket
    r"/agent(?:/|$)",  # whole guest-agent subtree: exec*, file-*, set-user-password
    r"/monitor(?:/|$)",  # QEMU HMP monitor (D-04)
    r"/sendkey(?:/|$)",
    r"/apt(?:/|$)",
    r"/acme(?:/|$)",
    r"/firewall(?:/|$)",
    r"/(?:spice|vnc|term)shell(?:/|$)",
    # T-258: the one exact template `/nodes/{node}/vzdump` is exempt here, and
    # `_BACKUP_CREATE_PATTERNS` then allows it for POST only. Every near miss (a trailing
    # slash, `defaults`, `extractconfig`, any sub-path, a prefix, the cluster backup job
    # paths and the bare `/backup` rule) stays refused for every method.
    r"^(?!/nodes/\{node\}/vzdump\Z)(?s:.*)/(?:vzdump|backup)(?:/|$)",
    r"/certificates(?:/|$)",
    r"/(?:dns|hosts|time|network|services|subscription|disks|ceph|sdn)(?:/|$)",
    r"/(?:migrate|template|resize|move_disk|move_volume|remote_migrate)(?:/|$)",
    # T-257: clone stays denied except the two exact guest templates, which `_CLONE_PATTERNS`
    # then allows for POST only. Every near miss (a trailing slash, an extra segment, `..`, a
    # snapshot sub-path, a prefix, any other node or storage path) stays refused for every method.
    r"^(?!/nodes/\{node\}/(?:qemu|lxc)/\{vmid\}/clone\Z)(?s:.*)/clone(?:/|$)",
    # M6 (T-153, C-1): suspend and resume stay denied except the two exact QEMU
    # templates, which `_QEMU_PAUSE_PATTERNS` then allows for POST only. LXC (CRIU)
    # suspend and resume, and every near miss, stay refused for every method.
    r"^(?!/nodes/\{node\}/qemu/\{vmid\}/status/(?:suspend|resume)\Z).*/(?:suspend|resume)(?:/|$)",
    r"\{(?!(?:node|vmid|storage|snapname|upid|type)\})",  # unexpected placeholders
    # T-031 E-3: bulk actions
    r"/(?:startall|stopall|migrateall|suspendall)(?:/|$)",
    r"^/cluster/bulk-action(?:/|$)",
    # E-3: SSRF / arbitrary writes from the PVE host
    r"/(?:download-url|query-url-metadata|scan|aplinfo|upload|file-restore)(?:/|$)",
    # E-3: host data, guest internals
    r"/(?:report|journal|syslog)(?:/|$)",
    r"/(?:unlink|cloudinit|prunebackups)(?:/|$)",
    # E-3: cluster settings that hold secrets or control the host
    r"^/cluster/(?:notifications|config|mapping|metrics|ha|replication|jobs|options|log)(?:/|$)",
    # T-274: host settings (any single node segment; the guest `config` paths sit deeper and
    # are not matched), guest D-Bus state, and node-level replication (its cluster twin is above)
    r"^/nodes/[^/]+/config(?:/|$)",
    r"/dbus-vmstate(?:/|$)",
    r"/replication(?:/|$)",
    # T-274: PVE 9.x fetches the host makes from a remote image registry (same class as the
    # URL downloads above)
    r"/(?:query-oci-repo-tags|oci-registry-pull)(?:/|$)",
)

# E-3: forbidden only for writes (the GET on the same path is a normal read).
_WRITE_PATTERNS: Final = (
    # T-274: any single node segment (placeholder or literal name), and the guest-type
    # placeholder as well as both literal kinds.
    r"^/nodes/[^/]+/(?:status|qemu|lxc|\{type\})$",  # POST reboots the node / creates a guest
    # T-274: volumes under storage content (allocate, copy, change attributes, delete) are
    # created and destroyed only by the offered tools; the content list read stays registered.
    r"/storage/[^/]+/content(?:/|$)",
    r"^/nodes$",
    r"^/storage(?:/|$)",
    r"^/pools?(?:/|$)",
    r"^/cluster(?:/|$)",  # no cluster-wide writes in v1
)

# M6 (C-1): the two QEMU pause templates are allowed for POST and nothing else.
_QEMU_PAUSE_PATTERNS: Final = (r"^/nodes/\{node\}/qemu/\{vmid\}/status/(?:suspend|resume)\Z",)
# T-257: the two clone templates are allowed for POST and nothing else.
_CLONE_PATTERNS: Final = (r"^/nodes/\{node\}/(?:qemu|lxc)/\{vmid\}/clone\Z",)
# T-258: the create-backup template is allowed for POST and nothing else.
_BACKUP_CREATE_PATTERNS: Final = (r"^/nodes/\{node\}/vzdump\Z",)
_NOT_POST: Final = frozenset({Method.GET, Method.PUT, Method.DELETE})

FORBIDDEN_PATH_PATTERNS: Final[tuple[tuple[re.Pattern[str], frozenset[Method]], ...]] = (
    *((re.compile(p, re.ASCII), _ANY_METHOD) for p in _ANY_METHOD_PATTERNS),
    *((re.compile(p, re.ASCII), _WRITES) for p in _WRITE_PATTERNS),
    *((re.compile(p, re.ASCII), _NOT_POST) for p in _QEMU_PAUSE_PATTERNS),
    *((re.compile(p, re.ASCII), _NOT_POST) for p in _CLONE_PATTERNS),
    *((re.compile(p, re.ASCII), _NOT_POST) for p in _BACKUP_CREATE_PATTERNS),
)
"""SR-19 denylist plus the internal project plan v1 non-goals: ``(pattern, methods it forbids)``.

No registry entry may match. A denylist is never complete; Security's
golden-file test of the registry is the main control (E-3)."""

# The one exception to the /access denylist, and only as a GET.
_ACCESS_PERMISSIONS: Final = "/access/permissions"


def forbidden_matches(template: str, method: Method | None = None) -> list[str]:
    """Return the denylist patterns that forbid *method* on *template* (empty if allowed).

    With no *method*, every pattern counts, including the write-only ones:
    the answer is then "forbidden for at least one method".
    """
    return [
        p.pattern
        for p, methods in FORBIDDEN_PATH_PATTERNS
        if (method is None or method in methods) and p.search(template)
    ]


ParamValue = str | int | bool
"""A query/body value as a tool passes it. `_PARAM_RULES` normalizes it."""


# ---------------------------------------------------------------- value rules (E-2)

ParamRule = Callable[[str, object], ParamValue]
"""``rule(key, value) -> normalized value``; raises `InputValidationError(field=key)`."""


def _bad(key: str, reason: str) -> InputValidationError:
    return InputValidationError(reason, field=key)


def _strict_int(key: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _bad(key, "must be an integer")
    return int(value)


def _int_range(lo: int, hi: int) -> ParamRule:
    def rule(key: str, value: object) -> ParamValue:
        n = _strict_int(key, value)
        if not lo <= n <= hi:
            raise _bad(key, f"must be between {lo} and {hi}")
        return n

    return rule


def _bool01(key: str, value: object) -> ParamValue:
    """A PVE boolean: ``True``/``False`` or 0/1, sent as 0/1."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int) and value in (0, 1):
        return int(value)
    raise _bad(key, "must be a boolean (0 or 1)")


def _require_str(key: str, value: object, max_len: int) -> str:
    if not isinstance(value, str):
        raise _bad(key, "must be a string")
    if len(value) > max_len:
        raise _bad(key, f"must be at most {max_len} characters")
    return value


def _regex(pattern: str, max_len: int, rule_text: str) -> ParamRule:
    compiled = re.compile(pattern, re.ASCII)

    def rule(key: str, value: object) -> ParamValue:
        raw = _require_str(key, value, max_len)  # length first: bounded regex work
        if not compiled.fullmatch(raw):
            raise _bad(key, rule_text)
        return raw

    return rule


def _enum(*allowed: str) -> ParamRule:
    choices = frozenset(allowed)
    text = "must be one of: " + ", ".join(sorted(choices))

    def rule(key: str, value: object) -> ParamValue:
        if not isinstance(value, str) or value not in choices:
            raise _bad(key, text)
        return value

    return rule


def _description(key: str, value: object) -> ParamValue:
    del key
    return sanitize_description(value)  # SR-07; field "description"


def _snapname(key: str, value: object) -> ParamValue:
    del key
    return str.__str__(SnapshotName(value))


def _vmid(key: str, value: object) -> ParamValue:
    del key
    return int(VMID(value))


def _storage(key: str, value: object) -> ParamValue:
    del key
    return str.__str__(StorageId(value))


def _pool(key: str, value: object) -> ParamValue:
    del key
    return str.__str__(PoolId(value))


TAGS_MAX: Final = 32
"""Most tags accepted in one ``tags`` value."""
_TAG_RE: Final = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_+.-]{0,63}", re.ASCII)  # pve-tag
_LIST_SPLIT_RE: Final = re.compile(r"[;, ]+", re.ASCII)


def _tags(key: str, value: object) -> ParamValue:
    raw = _require_str(key, value, TAGS_MAX * 65)
    tags = [t for t in _LIST_SPLIT_RE.split(raw) if t]
    if len(tags) > TAGS_MAX:
        raise _bad(key, f"must have at most {TAGS_MAX} tags")
    if not all(_TAG_RE.fullmatch(t) for t in tags):
        raise _bad(key, "each tag must be 1-64 of A-Z a-z 0-9 _ + . - (not starting with + . -)")
    return ";".join(dict.fromkeys(tags))


_MIB_MAX: Final = 8 * 1024 * 1024  # 8 TiB in MiB

_PARAM_RULES: Final[Mapping[str, ParamRule]] = MappingProxyType(
    {
        # free text and names (SR-07)
        "description": _description,
        "name": _regex(
            r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
            r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*",
            128,
            "must be a DNS name of at most 128 characters",
        ),
        "tags": _tags,
        "snapname": _snapname,
        "digest": _regex(
            r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", 64, "must be a 40 or 64 digit hex digest"
        ),
        # enums
        "content": _enum("images", "rootdir", "vztmpl", "iso", "backup", "snippets", "import"),
        "type": _enum("vm", "storage", "node"),
        # T-162: finished and running tasks. `archive` (Proxmox's default) is sent by leaving
        # the key out, and `active` is not used, so neither is accepted.
        "source": _enum("all"),
        # M6 rrddata: no `decade` (PVE 9 may add it) and no other value
        "timeframe": _enum("hour", "day", "week", "month", "year"),
        "cf": _enum("AVERAGE", "MAX"),
        # integers (an endpoint's `bounds` overrides the range)
        "timeout": _int_range(1, 300),
        "limit": _int_range(1, 500),
        "start": _int_range(0, 10_000_000),
        "cores": _int_range(1, 1024),
        "sockets": _int_range(1, 64),
        "memory": _int_range(16, _MIB_MAX),
        "balloon": _int_range(0, _MIB_MAX),
        "swap": _int_range(0, _MIB_MAX),
        "vmid": _vmid,
        "newid": _vmid,  # T-257: the new guest of a clone, one plain integer
        "storage": _storage,
        "pool": _pool,
        # booleans
        "onboot": _bool01,
        "errors": _bool01,
    }
)
"""Value rule for every non-pinned parameter key (E-2). ``delete`` is handled by
`Endpoint.validate_params`, since it depends on the endpoint's allowlist."""

_DELETE_KEY: Final = "delete"
_NOT_DELETABLE: Final = frozenset({_DELETE_KEY, "digest"})


@dataclass(frozen=True, slots=True)
class Endpoint:
    """One allowed Proxmox API call."""

    method: Method
    template: LiteralString
    tier: TierName
    privilege: str
    params: frozenset[str] = field(default_factory=frozenset)
    pinned: Mapping[str, ParamValue] = field(
        default_factory=lambda: MappingProxyType({}), hash=False
    )
    bounds: Mapping[str, tuple[int, int]] = field(
        default_factory=lambda: MappingProxyType({}), hash=False
    )
    required: frozenset[str] = field(default_factory=frozenset)
    """Keys a caller must always give (never sent bare); a subset of `params`, never pinned."""
    mutating: bool = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "mutating", self.method is not Method.GET)
        template_placeholders(self.template)  # raises ValueError if malformed
        if forbidden_matches(self.template, self.method) or (
            self.template == _ACCESS_PERMISSIONS and self.method is not Method.GET
        ):
            raise ValueError("endpoint template is on the SR-19 denylist")  # noqa: TRY003
        if (self.tier == "read") == self.mutating:
            raise ValueError("read tier iff GET")  # noqa: TRY003
        if not isinstance(self.params, frozenset):
            raise TypeError("params must be a frozenset")  # noqa: TRY003
        if not isinstance(self.required, frozenset):
            raise TypeError("required must be a frozenset")  # noqa: TRY003
        if (
            not self.required <= self.params
            or self.required & set(self.pinned)
            or _DELETE_KEY in self.required
        ):
            # An unallowed key can never be given; a pinned key is always sent by the server;
            # `delete` is an instruction to remove keys, never a value to demand.
            raise ValueError("required keys must be allowed, not pinned, not delete")  # noqa: TRY003
        pinned = dict(self.pinned)
        bounds = dict(self.bounds)
        if not set(pinned) <= self.params or not set(bounds) <= self.params:
            raise ValueError("pinned / bounds keys must be allowed params")  # noqa: TRY003
        if any(isinstance(v, bool) or not isinstance(v, int | str) for v in pinned.values()):
            raise TypeError("pinned values must be int or str (booleans as 0/1)")  # noqa: TRY003
        if any(
            not (isinstance(lo, int) and isinstance(hi, int) and lo <= hi)
            for lo, hi in bounds.values()
        ):
            raise ValueError("bounds must be (min, max) integers")  # noqa: TRY003
        object.__setattr__(self, "pinned", MappingProxyType(pinned))
        object.__setattr__(self, "bounds", MappingProxyType(bounds))

    @property
    def placeholders(self) -> tuple[str, ...]:
        return template_placeholders(self.template)

    def path(self, **segments: PathValue) -> SafePath:
        """Build this endpoint's path; every segment is re-validated and encoded."""
        return build_path(self.template, **segments)

    def prepare(
        self, params: Mapping[str, ParamValue] | None = None, **segments: PathValue
    ) -> PreparedRequest:
        """Validate *params* and *segments* and return the request the client sends."""
        return PreparedRequest(self, MappingProxyType(dict(segments)), params)

    def check_params(self, keys: Mapping[str, object]) -> None:
        """Raise `InputValidationError` if any key is not in this endpoint's allowlist (SR-09).

        The rejected key is not echoed: it may be attacker-chosen text.
        """
        if not set(keys) <= self.params:
            raise _bad(UNKNOWN_FIELD, "parameter not allowed for this endpoint")

    def rule_for(self, key: str) -> ParamRule:
        """The value rule for *key* on this endpoint (its `bounds` override first)."""
        if key in self.bounds:
            lo, hi = self.bounds[key]
            return _int_range(lo, hi)
        return _PARAM_RULES[key]

    def validate_params(self, params: Mapping[str, object] | None) -> Mapping[str, ParamValue]:
        """Check and normalize *params*; return exactly what is sent (SR-09, E-1, E-2).

        * every key must be allowed (`check_params`);
        * a pinned key may be omitted, or given its pinned value (``True``/``False``
          count as 1/0); the pinned value is always added;
        * every other value must pass its rule from `_PARAM_RULES`;
        * ``delete`` may only list keys that this endpoint also allows to be set.

        The client calls this again at send time, so a `PreparedRequest` built
        without its constructor still cannot carry unchecked values.

        Raises:
            InputValidationError: naming the parameter, never echoing its value.
        """
        raw = dict(params or {})
        self.check_params(raw)
        for key in sorted(self.required - set(raw)):
            raise _bad(key, "is required")
        out: dict[str, ParamValue] = {}
        for key, value in raw.items():
            if key in self.pinned:
                given = int(value) if isinstance(value, bool) else value
                if type(given) is not type(self.pinned[key]) or given != self.pinned[key]:
                    raise _bad(key, "is fixed by the server and cannot be changed")
                continue
            if key == _DELETE_KEY:
                out[key] = self._check_delete(value, raw)
                continue
            out[key] = self.rule_for(key)(key, value)
        out.update(self.pinned)
        return MappingProxyType(out)

    def _check_delete(self, value: object, params: Mapping[str, object]) -> str:
        deletable = self.params - _NOT_DELETABLE - set(self.pinned)
        raw = _require_str(_DELETE_KEY, value, 64 * max(len(deletable), 1))
        items = [k for k in _LIST_SPLIT_RE.split(raw) if k]
        if not items:
            raise _bad(_DELETE_KEY, "must list at least one key")
        if not set(items) <= deletable:
            raise _bad(_DELETE_KEY, "may only list keys this tool may change")
        if set(items) & set(params):
            raise _bad(_DELETE_KEY, "cannot set and delete the same key")
        return ",".join(dict.fromkeys(items))


class EndpointId(StrEnum):
    # infrastructure
    VERSION = "version"
    ACCESS_PERMISSIONS = "access_permissions"
    # Read tier, nodes and cluster
    NODES = "nodes"
    NODE_STATUS = "node_status"
    CLUSTER_STATUS = "cluster_status"
    CLUSTER_RESOURCES = "cluster_resources"
    CLUSTER_NEXTID = "cluster_nextid"
    # Read tier, guests
    QEMU_LIST = "qemu_list"
    QEMU_STATUS = "qemu_status"
    QEMU_CONFIG = "qemu_config"
    LXC_LIST = "lxc_list"
    LXC_STATUS = "lxc_status"
    LXC_CONFIG = "lxc_config"
    SNAPSHOT_LIST = "snapshot_list"
    QEMU_RRDDATA = "qemu_rrddata"
    LXC_RRDDATA = "lxc_rrddata"
    QEMU_PENDING = "qemu_pending"
    LXC_PENDING = "lxc_pending"
    # Read tier, storage and tasks
    STORAGE_LIST = "storage_list"
    STORAGE_CONTENT = "storage_content"
    TASK_LIST = "task_list"
    TASK_STATUS = "task_status"
    TASK_LOG = "task_log"
    # lifecycle
    QEMU_START = "qemu_start"
    QEMU_SHUTDOWN = "qemu_shutdown"
    QEMU_STOP = "qemu_stop"
    QEMU_REBOOT = "qemu_reboot"
    LXC_START = "lxc_start"
    LXC_SHUTDOWN = "lxc_shutdown"
    LXC_STOP = "lxc_stop"
    LXC_REBOOT = "lxc_reboot"
    SNAPSHOT_CREATE = "snapshot_create"
    QEMU_SUSPEND = "qemu_suspend"
    QEMU_RESUME = "qemu_resume"
    TASK_STOP = "task_stop"
    BACKUP_CREATE = "backup_create"
    # destructive
    SNAPSHOT_ROLLBACK = "snapshot_rollback"
    SNAPSHOT_DELETE = "snapshot_delete"
    QEMU_DELETE = "qemu_delete"
    LXC_DELETE = "lxc_delete"
    QEMU_CONFIG_UPDATE = "qemu_config_update"
    LXC_CONFIG_UPDATE = "lxc_config_update"
    QEMU_CLONE = "qemu_clone"
    LXC_CLONE = "lxc_clone"


_G, _P, _U, _D = Method.GET, Method.POST, Method.PUT, Method.DELETE


def _keys(*names: str) -> frozenset[str]:
    return frozenset(names)


# `delete` lists config keys to unset; the tool must check that every listed key
# is in the same allowlist. `revert` is never allowed.
_QEMU_CONFIG_KEYS: Final = _keys(
    "name", "description", "tags", "onboot", "cores", "sockets", "memory", "balloon",
    "digest", "delete",
)  # fmt: skip
# D-04: no hostname / nameserver / searchdomain (they need VM.Config.Network).
_LXC_CONFIG_KEYS: Final = _keys(
    "description", "tags", "onboot", "cores", "memory", "swap", "digest", "delete"
)

_GUEST_TIMEOUT_S: Final = 180
"""How long Proxmox waits for a guest to shut down (shutdown and reboot, C-4)."""

_E = Endpoint

REGISTRY: Final[Mapping[EndpointId, Endpoint]] = MappingProxyType(
    {
        EndpointId.VERSION: _E(_G, "/version", "read", "(authenticated)"),
        EndpointId.ACCESS_PERMISSIONS: _E(
            _G, "/access/permissions", "read", "(authenticated; own permissions)"
        ),
        EndpointId.NODES: _E(_G, "/nodes", "read", "(authenticated; ACL-filtered)"),
        EndpointId.NODE_STATUS: _E(_G, "/nodes/{node}/status", "read", "Sys.Audit"),
        EndpointId.CLUSTER_STATUS: _E(_G, "/cluster/status", "read", "Sys.Audit"),
        EndpointId.CLUSTER_RESOURCES: _E(
            _G, "/cluster/resources", "read", "(ACL-filtered)", _keys("type")
        ),
        # T-267: is this number free, cluster wide, for a guest of any kind? Used only by the
        # clone tools, always with `vmid` (without it Proxmox chooses a number itself, which
        # could be one outside the allowlist), so `vmid` is a required key and the registry
        # refuses the bare form (T-274). The privilege is a valid token and nothing more: the
        # live table records the same answer for five identities, including a token with no ACL
        # (docs/TEST_REPORT.md, Sprint 6 live run, "Block A: `GET /cluster/nextid` with `vmid`").
        EndpointId.CLUSTER_NEXTID: _E(
            _G,
            "/cluster/nextid",
            "read",
            "(authenticated)",
            _keys("vmid"),
            required=_keys("vmid"),
        ),
        EndpointId.QEMU_LIST: _E(_G, "/nodes/{node}/qemu", "read", "VM.Audit"),
        EndpointId.QEMU_STATUS: _E(
            _G, "/nodes/{node}/qemu/{vmid}/status/current", "read", "VM.Audit"
        ),
        EndpointId.QEMU_CONFIG: _E(_G, "/nodes/{node}/qemu/{vmid}/config", "read", "VM.Audit"),
        EndpointId.LXC_LIST: _E(_G, "/nodes/{node}/lxc", "read", "VM.Audit"),
        EndpointId.LXC_STATUS: _E(
            _G, "/nodes/{node}/lxc/{vmid}/status/current", "read", "VM.Audit"
        ),
        EndpointId.LXC_CONFIG: _E(_G, "/nodes/{node}/lxc/{vmid}/config", "read", "VM.Audit"),
        EndpointId.SNAPSHOT_LIST: _E(
            _G, "/nodes/{node}/{type}/{vmid}/snapshot", "read", "VM.Audit"
        ),
        EndpointId.QEMU_RRDDATA: _E(
            _G,
            "/nodes/{node}/qemu/{vmid}/rrddata",
            "read",
            "VM.Audit",
            _keys("timeframe", "cf"),
        ),
        EndpointId.LXC_RRDDATA: _E(
            _G,
            "/nodes/{node}/lxc/{vmid}/rrddata",
            "read",
            "VM.Audit",
            _keys("timeframe", "cf"),
        ),
        EndpointId.QEMU_PENDING: _E(_G, "/nodes/{node}/qemu/{vmid}/pending", "read", "VM.Audit"),
        EndpointId.LXC_PENDING: _E(_G, "/nodes/{node}/lxc/{vmid}/pending", "read", "VM.Audit"),
        EndpointId.STORAGE_LIST: _E(_G, "/nodes/{node}/storage", "read", "Datastore.Audit"),
        EndpointId.STORAGE_CONTENT: _E(
            _G,
            "/nodes/{node}/storage/{storage}/content",
            "read",
            "Datastore.Audit",
            _keys("content", "vmid"),
        ),
        EndpointId.TASK_LIST: _E(
            _G,
            "/nodes/{node}/tasks",
            "read",
            "(own tasks; Sys.Audit for all)",
            _keys("start", "limit", "vmid", "errors", "source"),
        ),
        EndpointId.TASK_STATUS: _E(
            _G, "/nodes/{node}/tasks/{upid}/status", "read", "(own tasks; Sys.Audit for all)"
        ),
        EndpointId.TASK_LOG: _E(
            _G,
            "/nodes/{node}/tasks/{upid}/log",
            "read",
            "(own tasks; Sys.Audit for all)",
            _keys("start", "limit"),
            bounds={"limit": (1, 200)},  # validation.LogLimit
        ),
        # ---------------------------------------------------- lifecycle
        EndpointId.QEMU_START: _E(
            _P, "/nodes/{node}/qemu/{vmid}/status/start", "lifecycle", "VM.PowerMgmt"
        ),
        EndpointId.QEMU_SHUTDOWN: _E(
            _P,
            "/nodes/{node}/qemu/{vmid}/status/shutdown",
            "lifecycle",
            "VM.PowerMgmt",
            _keys("timeout", "forceStop"),
            pinned={"forceStop": 0, "timeout": _GUEST_TIMEOUT_S},
        ),
        EndpointId.QEMU_STOP: _E(
            _P, "/nodes/{node}/qemu/{vmid}/status/stop", "lifecycle", "VM.PowerMgmt"
        ),
        EndpointId.QEMU_REBOOT: _E(
            _P,
            "/nodes/{node}/qemu/{vmid}/status/reboot",
            "lifecycle",
            "VM.PowerMgmt",
            _keys("timeout"),
            pinned={"timeout": _GUEST_TIMEOUT_S},
        ),
        EndpointId.LXC_START: _E(
            _P, "/nodes/{node}/lxc/{vmid}/status/start", "lifecycle", "VM.PowerMgmt"
        ),
        EndpointId.LXC_SHUTDOWN: _E(
            _P,
            "/nodes/{node}/lxc/{vmid}/status/shutdown",
            "lifecycle",
            "VM.PowerMgmt",
            _keys("timeout", "forceStop"),
            pinned={"forceStop": 0, "timeout": _GUEST_TIMEOUT_S},
        ),
        EndpointId.LXC_STOP: _E(
            _P, "/nodes/{node}/lxc/{vmid}/status/stop", "lifecycle", "VM.PowerMgmt"
        ),
        EndpointId.LXC_REBOOT: _E(
            _P,
            "/nodes/{node}/lxc/{vmid}/status/reboot",
            "lifecycle",
            "VM.PowerMgmt",
            _keys("timeout"),
            pinned={"timeout": _GUEST_TIMEOUT_S},
        ),
        EndpointId.SNAPSHOT_CREATE: _E(
            _P,
            "/nodes/{node}/{type}/{vmid}/snapshot",
            "lifecycle",
            "VM.Snapshot",
            _keys("snapname", "description"),  # no vmstate: no RAM snapshots in v1 (SR-35)
        ),
        # M6 (T-153, SR-42): `todisk` is pinned to 0, so nothing is written to storage;
        # skiplock, nocheck and statestorage are not parameters (S-3).
        EndpointId.QEMU_SUSPEND: _E(
            _P,
            "/nodes/{node}/qemu/{vmid}/status/suspend",
            "lifecycle",
            "VM.PowerMgmt",
            _keys("todisk"),
            pinned={"todisk": 0},
        ),
        EndpointId.QEMU_RESUME: _E(
            _P, "/nodes/{node}/qemu/{vmid}/status/resume", "lifecycle", "VM.PowerMgmt"
        ),
        # The only DELETE below the destructive tier (SR-42, K-1); the golden test
        # names this one entry as the single exemption. No parameters, no body.
        EndpointId.TASK_STOP: _E(
            _D,
            "/nodes/{node}/tasks/{upid}",
            "lifecycle",
            "(own tasks; Sys.Modify for others, never granted)",
        ),
        # T-258: one guest per call. `vmid` is a plain integer (never a list, `all` or a
        # pool), so the guest allowlists bind it; the body is these five keys and nothing
        # else. `remove=0` stops Proxmox pruning older backups by the storage's retention
        # (a deletion the token could not otherwise make); `mode` and `compress` do not
        # come from node settings. Needs `backup_tools`; see `tools/backup.py`.
        EndpointId.BACKUP_CREATE: _E(
            _P,
            "/nodes/{node}/vzdump",
            "lifecycle",
            "VM.Backup + Datastore.AllocateSpace",
            _keys("vmid", "storage", "mode", "remove", "compress"),
            pinned={"mode": "snapshot", "remove": 0, "compress": "zstd"},
        ),
        # ---------------------------------------------------- destructive
        EndpointId.SNAPSHOT_ROLLBACK: _E(
            _P,
            "/nodes/{node}/{type}/{vmid}/snapshot/{snapname}/rollback",
            "destructive",
            "VM.Snapshot.Rollback",
            _keys("start"),
            # Requests no start; a snapshot with RAM state (QEMU) starts the VM anyway.
            pinned={"start": 0},
        ),
        EndpointId.SNAPSHOT_DELETE: _E(
            _D, "/nodes/{node}/{type}/{vmid}/snapshot/{snapname}", "destructive", "VM.Snapshot"
        ),
        EndpointId.QEMU_DELETE: _E(
            _D,
            "/nodes/{node}/qemu/{vmid}",
            "destructive",
            "VM.Allocate",
            _keys("purge", "destroy-unreferenced-disks"),
            pinned={"purge": 0, "destroy-unreferenced-disks": 0},
        ),
        EndpointId.LXC_DELETE: _E(
            _D,
            "/nodes/{node}/lxc/{vmid}",
            "destructive",
            "VM.Allocate",
            _keys("purge", "destroy-unreferenced-disks"),
            pinned={"purge": 0, "destroy-unreferenced-disks": 0},
        ),
        EndpointId.QEMU_CONFIG_UPDATE: _E(
            _U,
            "/nodes/{node}/qemu/{vmid}/config",
            "destructive",
            "VM.Config.CPU, VM.Config.Memory, VM.Config.Options",
            _QEMU_CONFIG_KEYS,
        ),
        EndpointId.LXC_CONFIG_UPDATE: _E(
            _U,
            "/nodes/{node}/lxc/{vmid}/config",
            "destructive",
            "VM.Config.CPU, VM.Config.Memory, VM.Config.Options",
            _LXC_CONFIG_KEYS,
        ),
        # T-257: a full clone, never linked (`full=1` is pinned: a template source with a
        # target storage is refused by Proxmox without it). `newid` is the new guest, chosen by
        # the caller, one plain integer. No `target`, `snapname`, `bwlimit`, `format` or
        # `description`; an LXC clone has no name (D-04). Needs `clone_tools`; see
        # `tools/clone.py`.
        EndpointId.QEMU_CLONE: _E(
            _P,
            "/nodes/{node}/qemu/{vmid}/clone",
            "destructive",
            "VM.Clone + VM.Allocate + Datastore.AllocateSpace (+ SDN.Use for a network device)",
            _keys("newid", "pool", "storage", "name", "full"),
            pinned={"full": 1},
        ),
        EndpointId.LXC_CLONE: _E(
            _P,
            "/nodes/{node}/lxc/{vmid}/clone",
            "destructive",
            "VM.Clone + VM.Allocate + Datastore.AllocateSpace (+ SDN.Use for a network device)",
            _keys("newid", "pool", "storage", "full"),
            pinned={"full": 1},
        ),
    }
)


_NEVER_PARAMS: Final = frozenset(
    {
        "skiplock", "force", "revert", "hookscript", "args", "protection", "lock",
        "unprivileged", "vmstate", "keepActive", "migratedfrom", "stateuri",
        "hostname", "nameserver", "searchdomain", "download",
        "statestorage", "nocheck",
    }
)  # fmt: skip


_FREE_NUMBER_TEMPLATE: Final = "/cluster/nextid"


def _check_registry() -> None:
    """Fail the import if the registry breaks SR-05/SR-09/SR-19 invariants."""
    if set(REGISTRY) != set(EndpointId):
        raise RuntimeError("registry and EndpointId are out of sync")  # noqa: TRY003
    seen: set[tuple[Method, str]] = set()
    for spec in REGISTRY.values():
        if forbidden_matches(spec.template, spec.method):
            raise RuntimeError("forbidden endpoint in registry")  # noqa: TRY003
        if spec.template == _FREE_NUMBER_TEMPLATE and spec.required != {"vmid"}:
            # Keyed on the template, so a second entry on the same path cannot escape it.
            raise RuntimeError("free-number read must require vmid")  # noqa: TRY003
        if spec.template == _ACCESS_PERMISSIONS and spec.method is not Method.GET:
            raise RuntimeError("/access/permissions is GET only")  # noqa: TRY003
        if spec.params & _NEVER_PARAMS:
            raise RuntimeError("dangerous parameter allowed in registry")  # noqa: TRY003
        unruled = spec.params - set(spec.pinned) - set(_PARAM_RULES) - {_DELETE_KEY}
        if unruled:
            raise RuntimeError("parameter without a value rule in registry")  # noqa: TRY003
        if _DELETE_KEY in spec.params and spec.tier != "destructive":
            raise RuntimeError("'delete' only on destructive endpoints")  # noqa: TRY003
        key = (spec.method, spec.template)
        if key in seen:
            raise RuntimeError("duplicate endpoint in registry")  # noqa: TRY003
        seen.add(key)


_check_registry()


def endpoint(endpoint_id: EndpointId) -> Endpoint:
    """Look up an endpoint. Only `EndpointId` members are accepted."""
    if not isinstance(endpoint_id, EndpointId):
        raise TypeError("endpoint() takes an EndpointId")  # noqa: TRY003
    return REGISTRY[endpoint_id]


def is_registered(spec: object) -> bool:
    """True only for the `Endpoint` objects held by `REGISTRY` (identity check)."""
    return any(spec is registered for registered in REGISTRY.values())


@dataclass(frozen=True, slots=True)
class PreparedRequest:
    """A fully validated Proxmox call; the only thing the client accepts (V-1).

    Construct with `Endpoint.prepare`. Construction fails unless the endpoint
    is a registry entry, every path segment validates, and the parameters pass
    `Endpoint.validate_params`. ``params`` then holds the normalized values,
    including every pinned value.
    """

    endpoint: Endpoint
    segments: Mapping[str, PathValue]
    params: Mapping[str, ParamValue] | None = None
    path: SafePath = field(init=False)

    def __post_init__(self) -> None:
        if not is_registered(self.endpoint):
            raise ValueError("endpoint is not a registry entry")  # noqa: TRY003
        object.__setattr__(self, "segments", MappingProxyType(dict(self.segments)))
        object.__setattr__(self, "path", self.endpoint.path(**self.segments))
        object.__setattr__(self, "params", self.endpoint.validate_params(self.params))

    @property
    def method(self) -> Method:
        return self.endpoint.method

    @property
    def mutating(self) -> bool:
        return self.endpoint.mutating
