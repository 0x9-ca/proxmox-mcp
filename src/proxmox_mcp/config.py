"""Server settings (T-011): a frozen model from an optional TOML file plus ``PROXMOX_MCP_*`` env.

Sources and precedence
----------------------
1. Built-in defaults (secure, SR-01).
2. The TOML file named by the ``config_path`` argument or ``$PROXMOX_MCP_CONFIG``
   (optional). Flat top-level keys only. The file must be a regular file (not
   a symlink), owned by the effective UID or root, and **not group- or
   world-writable** (SR-02). It is read with ``O_NOFOLLOW`` and checked with
   ``fstat`` on the open descriptor. Max 1 MiB.
3. Environment variables ``PROXMOX_MCP_<KEY>`` (key upper-cased) override the
   file. Every ``PROXMOX_MCP_*`` variable must be a known key, except the
   reserved ``PROXMOX_MCP_CONFIG`` and ``PROXMOX_MCP_TOKEN_SECRET`` (the latter
   is read and scrubbed only by `proxmox_mcp.auth`, never by this module).
   ``tls_insecure_skip_verify``, ``i_understand_tls_risk``, ``ca_bundle``,
   ``proxy``, ``backup_tools`` and ``clone_tools`` are **file-only**: they change the trust anchor
   or network path, so setting them via env fails startup (SR-27, review T-030 C-1/C-2).

Unknown keys (file or env) and unknown tiers fail startup with `ConfigError`
(SR-01). Errors name the key and the rule, never the value. The model is
frozen (SR-14): tier, allowlists and TLS settings cannot change after startup.
The token **secret** is not a setting (see `proxmox_mcp.auth`); a
``token_secret`` key is rejected as unknown.

Env value syntax: booleans ``true``/``false``/``1``/``0``; integers and
decimal numbers in plain notation; lists comma-separated
(``PROXMOX_MCP_ALLOWED_VMIDS=100-109,200``). Empty values are rejected.

Keys
----
Env name: ``PROXMOX_MCP_`` + the upper-cased key. Format: key (type, default): rule.

* ``base_url`` (str, required): ``https://host[:port][/api2/json]``. Host is a
  DNS name, IPv4 or ``[IPv6]``; port 1-65535 (default 443; PVE normally uses
  8006). No userinfo, query, fragment or other path (SR-04).
* ``token_id`` (str, required): ``user@realm!tokenid``; ``root@pam`` refused (SR-37).
* ``token_secret_file`` (absolute path, unset): recommended secret source; a
  regular file owned by the server user, mode 0600/0400 (SR-02). If unset,
  the secret comes from ``$PROXMOX_MCP_TOKEN_SECRET`` (SR-03).
* ``tier`` (``read``|``lifecycle``|``destructive``, ``read``): SR-10.
* ``allowed_nodes`` (list of node names, unset = all visible): SR-12. Non-empty if set.
* ``allowed_vmids`` (list of ints or ``"N-M"`` strings, unset = all visible):
  inclusive ranges (SR-12). Non-empty if set.
* ``allowed_pools`` (list of pool IDs, unset = no pool restriction; env
  ``PROXMOX_MCP_ALLOWED_POOLS``, comma separated): SR-41. A guest is in scope only if
  it passes **every** list that is set (nodes and VMIDs and pools); a pool name is
  matched exactly (case-sensitive, no nested ``a/b`` parent matching) against the
  ``pool`` of the guest's ``/cluster/resources`` row, read afresh on every call and
  never cached. A guest with no pool, or one whose pool cannot be shown, is refused.
  Each entry is a pool ID (1-64 of ``[A-Za-z0-9_.-]``, no ``/``); at most 1024;
  duplicates collapse; non-empty if set. Pool scoping is not node scoping: nodes,
  storages and cluster status stay governed by ``allowed_nodes``.
* ``allowed_storages`` (list of storage IDs, unset = every storage the token sees; env
  ``PROXMOX_MCP_ALLOWED_STORAGES``, comma separated): SR-35, SR-37. When set it narrows the
  storage read tools to the listed storages. **Mandatory and non-empty when
  ``backup_tools`` is true**, and then it must come from the file: the environment variable
  is refused while the switch is on. Each entry is a storage ID; at most 1024; duplicates collapse.
* ``backup_tools`` (bool, false): accept the optional backup privilege pair
  (``Datastore.AllocateSpace`` on the listed storages, ``VM.Backup`` on guest paths) at start-up
  (SR-35, SR-37). Needs ``allowed_storages``. File only; warned. With it off, the privilege
  check is exactly as before.
* ``clone_tools`` (bool, false): register the two clone tools (``pve_clone_vm``,
  ``pve_clone_container``, destructive tier) and accept ``VM.Clone`` on guest paths,
  ``Datastore.AllocateSpace`` on the listed storages and, optionally, ``SDN.Use`` on bridge
  paths at start-up (T-257, SR-35, SR-37). Needs ``allowed_storages`` and ``allowed_vmids``
  or ``allowed_pools``. File only; warned. ``allowed_vmids``, ``allowed_pools`` and
  ``confirm_destructive`` may still come from the environment, which replaces the file's value;
  while the switch is on, each one that did gets one more warning line (the setting and the
  variable, never the value; `doctor` prints it too). Only the file can set the switch itself.
* ``backup_max_per_guest`` (int, 5): 1-50, file only. ``pve_create_backup`` (T-258) refuses
  when the guest already has this many backups on the storage. Counted through the
  ``pve_list_backups`` read; best effort across several server instances.
* ``ca_bundle`` (absolute path, unset): PEM CA bundle, e.g.
  ``/etc/pve/pve-root-ca.pem`` (SR-26). Must exist. File only; the path in
  effect is in `Settings.startup_summary`.
* ``proxy`` (str, unset): ``http://host[:port]`` only (CONNECT tunnel; TLS to
  PVE stays end-to-end); no userinfo or path (SR-26). File only; warned.
  Proxy env vars are never used.
* ``tls_insecure_skip_verify`` (bool, false): DISABLES TLS verification. File
  only, warned on every start, not with ``ca_bundle`` (SR-27).
* ``i_understand_tls_risk`` (bool, false): required with
  ``tls_insecure_skip_verify`` when ``tier`` is above ``read``. File only.
* ``include_untrusted_text`` (bool, false): return Proxmox free text under
  ``untrusted_text`` (SR-24). Warned.
* ``confirm_destructive`` (``require``|``client``, ``require``): without client
  elicitation support, ``require`` refuses destructive tools; ``client`` relies
  on the client's approval and is warned (SR-16, D-01.5).
* ``allow_overprivileged_token`` (bool, false): start despite dangerous token
  privileges (SR-37). Warned.
* ``timeout_connect`` / ``timeout_read`` / ``timeout_write`` / ``timeout_pool``
  (seconds, 5 / 30 / 10 / 5): > 0 and at most 30 / 300 / 60 / 30 (SR-30).
* ``max_concurrent_requests`` (int, 4): 1-16 (SR-30).
* ``max_response_bytes`` (int, 4194304): 1024-67108864 (SR-29).
* ``max_list_items`` (int, 500): 1-10000 (SR-29).
* ``mutations_per_minute`` (int, 10): 0-600; 0 disables mutations (SR-17).
* ``mutations_per_session`` (int, 100): 0-100000; 0 disables mutations (SR-17).
* ``audit_log_path`` (absolute path, unset): JSON-lines audit file (SR-31); its
  directory must exist. Unset: audit to stderr only.
"""

# ConfigError takes a server-authored message by design (errors.py); TRY003 does not apply.
# ruff: noqa: TRY003

from __future__ import annotations

import ipaddress
import logging
import os
import re
import stat
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Final, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    PrivateAttr,
    ValidationError,
    field_validator,
    model_validator,
)

from proxmox_mcp.auth import SECRET_ENV_VAR, TokenId
from proxmox_mcp.errors import ConfigError
from proxmox_mcp.output import LIST_ITEMS_HARD_MAX
from proxmox_mcp.validation import VMID, NodeName, PoolId, StorageId

__all__ = [
    "CONFIG_ENV_VAR",
    "ENV_PREFIX",
    "ConfirmMode",
    "Settings",
    "Tier",
    "VmidRange",
    "load_settings",
]

_log = logging.getLogger(__name__)

ENV_PREFIX: Final = "PROXMOX_MCP_"
CONFIG_ENV_VAR: Final = "PROXMOX_MCP_CONFIG"
"""Env var naming the optional TOML config file."""
_RESERVED_ENV: Final = frozenset({CONFIG_ENV_VAR, SECRET_ENV_VAR})
# The clone limits whose environment value replaces the file's: warned about, not refused (T-282.1).
_CLONE_ENV_LIMITS: Final = ("allowed_pools", "allowed_vmids", "confirm_destructive")

_FILE_ONLY_KEYS: Final = frozenset(
    {
        "tls_insecure_skip_verify",
        "i_understand_tls_risk",
        "ca_bundle",
        "proxy",
        "backup_tools",
        "clone_tools",
        "backup_max_per_guest",
    }
)
_CONFIG_FILE_MAX: Final = 1024 * 1024
_ALLOWLIST_MAX: Final = 1024
_PATH_MAX: Final = 4096
_URL_MAX: Final = 2048
_KEY_NAME_RE: Final = re.compile(r"[a-z][a-z0-9_]{0,63}", re.ASCII)


# ---------------------------------------------------------------- enums


class Tier(StrEnum):
    """Capability tier. Ordered by privilege: ``read`` < ``lifecycle`` < ``destructive``.

    Comparisons (``<``, ``<=``, ...) use the privilege order, not string order,
    and are only defined between `Tier` values (comparing with a plain ``str``
    raises `TypeError`).
    """

    READ = "read"
    LIFECYCLE = "lifecycle"
    DESTRUCTIVE = "destructive"

    @property
    def rank(self) -> int:
        """0 for ``read``, 1 for ``lifecycle``, 2 for ``destructive``."""
        return _TIER_RANK[self]

    def allows(self, required: Tier) -> bool:
        """True if a server at this tier may expose a tool of tier *required*."""
        return self.rank >= Tier(required).rank

    def _other_rank(self, other: object) -> int:
        # Raise instead of returning NotImplemented: Python would otherwise fall
        # back to str's reflected comparison and order tiers alphabetically.
        if not isinstance(other, Tier):
            raise TypeError("Tier can only be ordered against another Tier")
        return other.rank

    def __lt__(self, other: object) -> bool:
        return self.rank < self._other_rank(other)

    def __le__(self, other: object) -> bool:
        return self.rank <= self._other_rank(other)

    def __gt__(self, other: object) -> bool:
        return self.rank > self._other_rank(other)

    def __ge__(self, other: object) -> bool:
        return self.rank >= self._other_rank(other)


_TIER_RANK: Final = {Tier.READ: 0, Tier.LIFECYCLE: 1, Tier.DESTRUCTIVE: 2}


class ConfirmMode(StrEnum):
    """Behaviour for destructive tools when the client lacks elicitation (SR-16)."""

    REQUIRE = "require"
    """Refuse destructive calls unless the human confirms via elicitation (default)."""
    CLIENT = "client"
    """Rely on the MCP client's own approval prompt (weaker; warned at startup)."""


# ---------------------------------------------------------------- rule errors


def _fail(message: str) -> ConfigError:
    """A `ConfigError` with a server-authored *message* (key names and paths, never values)."""
    return ConfigError(message)


class _Rule(ValueError):  # noqa: N818 - internal marker, mapped to ConfigError
    """A server-authored rule violation raised by a field validator (no values inside)."""


# ---------------------------------------------------------------- field validators

_HOST_LABEL: Final = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOSTNAME_RE: Final = re.compile(rf"{_HOST_LABEL}(?:\.{_HOST_LABEL})*", re.ASCII)
_URL_CHARS_RE: Final = re.compile(r"[A-Za-z0-9.:/\[\]-]+", re.ASCII)
_NETLOC_RE: Final = re.compile(
    r"(?:\[(?P<v6>[0-9a-fA-F:.]{2,45})\]|(?P<name>[A-Za-z0-9.-]{1,253}))"
    r"(?::(?P<port>[1-9][0-9]{0,4}))?",
    re.ASCII,
)
_INET_ATON_LABEL_RE: Final = re.compile(r"0x[0-9a-f]*|[0-9]+", re.ASCII)
_API_PATHS: Final = frozenset({"", "/", "/api2/json", "/api2/json/"})


def _split_origin(value: object, *, schemes: tuple[str, ...]) -> tuple[str, str, int, str]:
    """Validate ``scheme://host[:port][/path]``; return (scheme, url-host, port, path).

    *path* is ``""`` when the URL has no ``/`` after the authority.
    """
    if not isinstance(value, str):
        raise _Rule("must be a string")
    if len(value) > _URL_MAX or not _URL_CHARS_RE.fullmatch(value):
        raise _Rule(
            "may only contain ASCII letters, digits and . : / [ ] - "
            "(no userinfo, query, fragment, spaces or percent-encoding)"
        )
    scheme, sep, rest = value.partition("://")
    if not sep or scheme not in schemes:
        raise _Rule(f"scheme must be {' or '.join(schemes)}")
    netloc, slash, tail = rest.partition("/")
    m = _NETLOC_RE.fullmatch(netloc)
    if m is None:
        raise _Rule("host or port is invalid")
    port = int(m["port"]) if m["port"] else (443 if scheme == "https" else 80)
    if not 1 <= port <= 65535:
        raise _Rule("port must be 1-65535")
    if m["v6"] is not None:
        try:
            v6 = ipaddress.IPv6Address(m["v6"])
        except ValueError:
            raise _Rule("host is not a valid IPv6 address") from None
        host = f"[{v6.compressed}]"
    else:
        name = m["name"].lower()
        if not _HOSTNAME_RE.fullmatch(name):
            raise _Rule("host must be a DNS name, an IPv4 address or a bracketed IPv6 address")
        labels = name.split(".")
        if name.rsplit(".", 1)[-1].isdigit() or all(
            _INET_ATON_LABEL_RE.fullmatch(x) for x in labels
        ):
            # Numeric-looking hosts must be a canonical dotted quad: inet_aton/getaddrinfo
            # would turn "127.1", "0x7f000001" or "127.0x1" into an IP address (SR-04).
            try:
                ipaddress.IPv4Address(name)
            except ValueError:
                raise _Rule("host is not a valid IPv4 address") from None
        host = name
    return scheme, host, port, slash + tail


def _check_base_url(value: object) -> str:
    """SR-04: https only, host/port validated, path empty or /api2/json. Normalized."""
    _scheme, host, port, path = _split_origin(value, schemes=("https",))
    if path not in _API_PATHS:
        raise _Rule("path must be empty or /api2/json")
    return f"https://{host}:{port}"


def _check_proxy(value: object) -> str:
    # http:// only: the proxy sees a CONNECT tunnel, TLS to PVE stays end-to-end (T-031 T-3).
    scheme, host, port, path = _split_origin(value, schemes=("http",))
    if path not in ("", "/"):
        raise _Rule("must not have a path")
    return f"{scheme}://{host}:{port}"


def _abs_path(value: object) -> Path:
    if isinstance(value, Path):
        value = str(value)
    if not isinstance(value, str):
        raise _Rule("must be a path string")
    if not value or len(value) > _PATH_MAX or "\x00" in value:
        raise _Rule(f"must be a non-empty path of at most {_PATH_MAX} characters")
    path = Path(value)
    if not path.is_absolute():
        raise _Rule("must be an absolute path")
    return path


def _existing_file(path: Path) -> Path:
    if not path.is_file():
        raise _Rule("must name an existing regular file")
    return path


def _parent_dir_exists(path: Path) -> Path:
    if not path.parent.is_dir():
        raise _Rule("directory must exist")
    if path.is_dir():
        raise _Rule("must be a file path, not a directory")
    return path


def _node_list(value: object) -> frozenset[NodeName] | None:
    if value is None:
        return None
    if not isinstance(value, list | tuple | frozenset | set):
        raise _Rule("must be a list of node names")
    if not value:
        raise _Rule("must not be empty (omit the key to allow all nodes)")
    if len(value) > _ALLOWLIST_MAX:
        raise _Rule(f"must have at most {_ALLOWLIST_MAX} entries")
    out: set[NodeName] = set()
    for item in value:
        try:
            out.add(NodeName(item))
        except ValueError:
            raise _Rule("each entry must be a valid node name (DNS label)") from None
    return frozenset(out)


def _storage_list(value: object) -> frozenset[StorageId] | None:
    if value is None:
        return None
    if not isinstance(value, list | tuple | frozenset | set):
        raise _Rule("must be a list of storage IDs")
    if not value:
        raise _Rule("must not be empty (omit the key to allow all storages)")
    if len(value) > _ALLOWLIST_MAX:
        raise _Rule(f"must have at most {_ALLOWLIST_MAX} entries")
    out: set[StorageId] = set()
    for item in value:
        try:
            out.add(StorageId(item))
        except ValueError:
            raise _Rule("each entry must be a valid storage ID") from None
    return frozenset(out)


def _pool_list(value: object) -> frozenset[PoolId] | None:
    if value is None:
        return None
    if not isinstance(value, list | tuple | frozenset | set):
        raise _Rule("must be a list of pool IDs")
    if not value:
        raise _Rule("must not be empty (omit the key to allow all pools)")
    if len(value) > _ALLOWLIST_MAX:
        raise _Rule(f"must have at most {_ALLOWLIST_MAX} entries")
    out: set[PoolId] = set()
    for item in value:
        try:
            out.add(PoolId(item))
        except ValueError:
            raise _Rule("each entry must be a valid pool ID") from None
    return frozenset(out)


@dataclass(frozen=True, slots=True, order=True)
class VmidRange:
    """An inclusive VMID range from the allowlist; a single VMID has ``first == last``."""

    first: VMID
    last: VMID

    def __contains__(self, vmid: object) -> bool:
        return (
            isinstance(vmid, int)
            and not isinstance(vmid, bool)
            and int(self.first) <= vmid <= int(self.last)
        )

    def __str__(self) -> str:
        return str(self.first) if self.first == self.last else f"{self.first}-{self.last}"

    @classmethod
    def parse(cls, item: object) -> Self:
        """Parse an int VMID, a ``"N"`` string or an inclusive ``"N-M"`` string."""
        bounds = _vmid_bounds(item)
        if bounds is None:
            raise _Rule('each entry must be a VMID (100-999999999) or a range "N-M"')
        if bounds[0] > bounds[1]:
            raise _Rule("range start must not exceed its end")
        return cls(*bounds)


def _vmid_bounds(item: object) -> tuple[VMID, VMID] | None:
    if isinstance(item, int) and not isinstance(item, bool):
        raw = (item, item)
    elif isinstance(item, str) and (m := _VMID_ITEM_RE.fullmatch(item.strip())) is not None:
        raw = (int(m[1]), int(m[2] or m[1]))
    else:
        return None
    try:
        return VMID(raw[0]), VMID(raw[1])
    except ValueError:
        return None


_VMID_ITEM_RE: Final = re.compile(r"([0-9]{3,9})(?:-([0-9]{3,9}))?", re.ASCII)


def _vmid_list(value: object) -> tuple[VmidRange, ...] | None:
    if value is None:
        return None
    if not isinstance(value, list | tuple):
        raise _Rule("must be a list of VMIDs or ranges")
    if not value:
        raise _Rule("must not be empty (omit the key to allow all VMIDs)")
    if len(value) > _ALLOWLIST_MAX:
        raise _Rule(f"must have at most {_ALLOWLIST_MAX} entries")
    return tuple(sorted({VmidRange.parse(item) for item in value}))


def _tier(value: object) -> object:
    # Only exact lower-case names; anything else is an unknown tier.
    if isinstance(value, Tier):
        return value
    if not isinstance(value, str) or value not in Tier._value2member_map_:
        raise _Rule("must be one of: read, lifecycle, destructive")
    return Tier(value)


def _confirm_mode(value: object) -> object:
    if isinstance(value, ConfirmMode):
        return value
    if not isinstance(value, str) or value not in ConfirmMode._value2member_map_:
        raise _Rule("must be one of: require, client")
    return ConfirmMode(value)


AbsPath = Annotated[Path, BeforeValidator(_abs_path)]
_Seconds = Annotated[float, Field(strict=True, gt=0, allow_inf_nan=False)]


# ---------------------------------------------------------------- settings model


class Settings(BaseModel):
    """Validated, immutable server settings (SR-01, SR-04, SR-14). Build with `load_settings`.

    Contains no secrets, so ``repr``/dumps are safe; the token secret lives in
    `proxmox_mcp.auth.ApiToken` only.
    """

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        hide_input_in_errors=True,
        validate_default=True,
        revalidate_instances="always",
    )

    # Which of the clone limits came from the environment (T-282.1). A private attribute, not a
    # field: it is in no dump, schema or repr, and `__eq__` and `__hash__` below ignore it.
    _clone_limits_from_env: tuple[str, ...] = PrivateAttr(default=())

    base_url: Annotated[str, BeforeValidator(_check_base_url)]
    token_id: TokenId
    token_secret_file: AbsPath | None = None

    tier: Annotated[Tier, BeforeValidator(_tier)] = Tier.READ
    allowed_nodes: Annotated[frozenset[NodeName] | None, BeforeValidator(_node_list)] = None
    allowed_vmids: Annotated[tuple[VmidRange, ...] | None, BeforeValidator(_vmid_list)] = None
    allowed_pools: Annotated[frozenset[PoolId] | None, BeforeValidator(_pool_list)] = None
    allowed_storages: Annotated[frozenset[StorageId] | None, BeforeValidator(_storage_list)] = None
    backup_tools: Annotated[bool, Field(strict=True)] = False
    clone_tools: Annotated[bool, Field(strict=True)] = False
    backup_max_per_guest: Annotated[int, Field(strict=True, ge=1, le=50)] = 5

    ca_bundle: Annotated[AbsPath, AfterValidator(_existing_file)] | None = None
    proxy: Annotated[str, BeforeValidator(_check_proxy)] | None = None
    tls_insecure_skip_verify: Annotated[bool, Field(strict=True)] = False
    i_understand_tls_risk: Annotated[bool, Field(strict=True)] = False

    include_untrusted_text: Annotated[bool, Field(strict=True)] = False
    confirm_destructive: Annotated[ConfirmMode, BeforeValidator(_confirm_mode)] = (
        ConfirmMode.REQUIRE
    )
    allow_overprivileged_token: Annotated[bool, Field(strict=True)] = False

    timeout_connect: Annotated[_Seconds, Field(le=30)] = 5.0
    timeout_read: Annotated[_Seconds, Field(le=300)] = 30.0
    timeout_write: Annotated[_Seconds, Field(le=60)] = 10.0
    timeout_pool: Annotated[_Seconds, Field(le=30)] = 5.0
    max_concurrent_requests: Annotated[int, Field(strict=True, ge=1, le=16)] = 4
    max_response_bytes: Annotated[int, Field(strict=True, ge=1024, le=64 * 1024 * 1024)] = (
        4 * 1024 * 1024
    )
    max_list_items: Annotated[int, Field(strict=True, ge=1, le=LIST_ITEMS_HARD_MAX)] = 500

    mutations_per_minute: Annotated[int, Field(strict=True, ge=0, le=600)] = 10
    mutations_per_session: Annotated[int, Field(strict=True, ge=0, le=100_000)] = 100

    audit_log_path: Annotated[AbsPath, AfterValidator(_parent_dir_exists)] | None = None

    @field_validator(
        "timeout_connect", "timeout_read", "timeout_write", "timeout_pool", mode="before"
    )
    @classmethod
    def _no_bool_seconds(cls, value: object) -> object:
        if isinstance(value, bool):
            raise _Rule("must be a number of seconds")
        return value

    @model_validator(mode="after")
    def _cross_checks(self) -> Self:
        if self.backup_tools and not self.allowed_storages:
            raise _Rule("backup_tools = true requires a non-empty allowed_storages (SR-37)")
        if self.clone_tools and not self.allowed_storages:
            raise _Rule("clone_tools = true requires a non-empty allowed_storages (SR-37)")
        if self.clone_tools and self.allowed_vmids is None and self.allowed_pools is None:
            raise _Rule("clone_tools = true requires allowed_vmids or allowed_pools (SR-41)")
        if self.tls_insecure_skip_verify and self.ca_bundle is not None:
            raise _Rule("ca_bundle and tls_insecure_skip_verify are mutually exclusive")
        if (
            self.tls_insecure_skip_verify
            and self.tier > Tier.READ
            and not self.i_understand_tls_risk
        ):
            raise _Rule(
                "tls_insecure_skip_verify with a tier above read also requires "
                "i_understand_tls_risk = true (SR-27)"
            )
        return self

    # ------------------------------------------------------------ derived values

    @property
    def tls_verify(self) -> bool:
        """False only when ``tls_insecure_skip_verify`` is set (reported by status/audit)."""
        return not self.tls_insecure_skip_verify

    @property
    def host(self) -> str:
        """Host of `base_url` (IPv6 in brackets)."""
        return self.base_url.removeprefix("https://").rpartition(":")[0]

    @property
    def port(self) -> int:
        """Port of `base_url`."""
        return int(self.base_url.rpartition(":")[2])

    @property
    def api_url(self) -> str:
        """``https://host:port/api2/json``: the only origin + prefix requests may use."""
        return f"{self.base_url}/api2/json"

    @property
    def mutations_enabled(self) -> bool:
        """False when either mutation limit is 0 (SR-17)."""
        return self.mutations_per_minute > 0 and self.mutations_per_session > 0

    def node_allowed(self, node: str) -> bool:
        """True if *node* passes the node allowlist (no allowlist = all visible nodes)."""
        return self.allowed_nodes is None or node in self.allowed_nodes

    def vmid_allowed(self, vmid: int) -> bool:
        """True if *vmid* passes the VMID allowlist (no allowlist = all visible guests)."""
        return self.allowed_vmids is None or any(vmid in r for r in self.allowed_vmids)

    def storage_allowed(self, storage: object) -> bool:
        """True if *storage* passes the storage allowlist (no allowlist = every storage).

        Exact, case-sensitive match. Anything that is not a valid `StorageId` string is not
        in the list.
        """
        if self.allowed_storages is None:
            return True
        if not isinstance(storage, str):
            return False
        try:
            return StorageId(storage) in self.allowed_storages
        except ValueError:
            return False

    def pool_allowed(self, pool: object) -> bool:
        """True if *pool* passes the pool allowlist (SR-41; no allowlist = every pool).

        Exact, case-sensitive match against the configured set. Anything that is not a
        valid `PoolId` string (``None`` for a guest with no pool, a nested pool ``a/b``)
        is not in any allowed pool. Does not look the guest up: see `proxmox_mcp.pools`.
        """
        if self.allowed_pools is None:
            return True
        if not isinstance(pool, str):
            return False
        try:
            return PoolId(pool) in self.allowed_pools
        except ValueError:
            return False

    @property
    def effective_tier(self) -> Tier:
        """The capability tier in effect (for the startup summary, D-09 C-3)."""
        return self.tier

    @property
    def trust_anchor(self) -> str:
        """What TLS trusts: ``ca_bundle:<path>``, ``system`` or ``DISABLED`` (logged at startup)."""
        if self.tls_insecure_skip_verify:
            return "DISABLED"
        return f"ca_bundle:{self.ca_bundle}" if self.ca_bundle is not None else "system"

    def startup_summary(self) -> tuple[str, ...]:
        """Server-authored INFO lines describing the effective security posture.

        Names keys and the configured values that are not secret (tier, CA
        path, limits). `load_settings` logs them at INFO; server.py may print them.
        """
        nodes = "all" if self.allowed_nodes is None else str(len(self.allowed_nodes))
        vmids = "all" if self.allowed_vmids is None else str(len(self.allowed_vmids))
        pools = "all" if self.allowed_pools is None else str(len(self.allowed_pools))
        storages = (
            ()
            if self.allowed_storages is None and not (self.backup_tools or self.clone_tools)
            else (
                "storages: allowed_storages = "
                f"{'all' if self.allowed_storages is None else len(self.allowed_storages)}, "
                f"backup_tools = {'true' if self.backup_tools else 'false'}"
                + (
                    f", backup_max_per_guest = {self.backup_max_per_guest}"
                    if self.backup_tools
                    else ""
                )
                + (", clone_tools = true" if self.clone_tools else ""),
            )
        )
        return (
            f"tier = {self.effective_tier.value}",
            f"proxmox = {self.base_url}",
            f"tls trust = {self.trust_anchor}",
            f"proxy = {self.proxy or 'none'}",
            f"allowlists: nodes = {nodes}, vmid ranges = {vmids}, pools = {pools}",
            f"mutations: {self.mutations_per_minute}/minute, {self.mutations_per_session}/session",
            f"confirm_destructive = {self.confirm_destructive.value}",
            f"audit log = {self.audit_log_path or 'stderr'}",
            *storages,
        )

    def __eq__(self, other: object) -> bool:
        """Equal when the settings are equal; where a value came from does not count."""
        if not isinstance(other, Settings):
            return NotImplemented
        return type(self) is type(other) and self.__dict__ == other.__dict__

    def __hash__(self) -> int:
        return hash((type(self), *self.__dict__.values()))

    def security_warnings(self) -> tuple[str, ...]:
        """Server-authored warnings, one per weakening setting (SR-27, D-08).

        server.py writes every entry straight to stderr at startup,
        independent of the log level. Covers: insecure TLS, proxy,
        ``confirm_destructive = client``, ``include_untrusted_text`` and
        ``allow_overprivileged_token``; and, with ``clone_tools`` on, one line for each of
        ``allowed_vmids``, ``allowed_pools`` and ``confirm_destructive`` that came from the
        environment (the line names the setting, never the value).
        """
        warnings: list[str] = []
        if self.tls_insecure_skip_verify:
            warnings.append(
                "TLS CERTIFICATE VERIFICATION IS DISABLED (tls_insecure_skip_verify = true). "
                "The API token can be intercepted by anyone on the network path. "
                "Use ca_bundle = /etc/pve/pve-root-ca.pem instead."
            )
        if self.proxy is not None and self.tls_insecure_skip_verify:
            warnings.append(
                "PROXY WITH TLS VERIFICATION DISABLED (proxy set, tls_insecure_skip_verify = "
                "true): the proxy operator can read and replay the API token."
            )
        elif self.proxy is not None:
            warnings.append(
                "proxy is set: traffic to Proxmox goes through a CONNECT proxy. TLS stays "
                "end-to-end, but the proxy sees which host is contacted and when."
            )
        if self.confirm_destructive is ConfirmMode.CLIENT:
            warnings.append(
                "confirm_destructive = client: destructive tools rely on the MCP client's "
                "approval when it lacks elicitation support."
            )
        if self.include_untrusted_text:
            warnings.append(
                "include_untrusted_text = true: Proxmox free text (descriptions, notes, "
                "task logs) is returned to the model and may carry prompt injection."
            )
        if self.backup_tools:
            warnings.append(
                "backup_tools = true: the token may hold Datastore.AllocateSpace on the listed "
                "storages and VM.Backup on guests. In Proxmox that pair also deletes the "
                "guest's backups, reads their content, starts backups, restores over the "
                "guest and allocates disk images on the storage; the server's own controls "
                "are the only boundary for these."
            )
        if self.clone_tools:
            warnings.append(
                "clone_tools = true: the token may hold VM.Clone on guests and "
                "Datastore.AllocateSpace on the listed storages, and optionally SDN.Use on "
                "bridge paths. In Proxmox, VM.Clone on a guest also lets a direct API user copy "
                "its disks and configuration to any storage they hold space on; the server's "
                "own controls are the only boundary for that."
            )
        if self.clone_tools:
            for key in self._clone_limits_from_env:
                warnings.append(
                    f"{key} comes from the environment variable {ENV_PREFIX}{key.upper()}, and "
                    f"while clone_tools is true it replaces the {key} in the config file, so "
                    f"the file may not show the limit in force. Unset the variable and set "
                    f"{key} in the config file."
                )
        if self.allow_overprivileged_token:
            warnings.append(
                "allow_overprivileged_token = true: the server will start even if the API "
                "token holds dangerous privileges."
            )
        return tuple(warnings)


# ---------------------------------------------------------------- loading

_BOOL_KEYS: Final = frozenset(
    {
        "tls_insecure_skip_verify",
        "i_understand_tls_risk",
        "include_untrusted_text",
        "allow_overprivileged_token",
    }
)
_FLOAT_KEYS: Final = frozenset({"timeout_connect", "timeout_read", "timeout_write", "timeout_pool"})
_INT_KEYS: Final = frozenset(
    {
        "max_concurrent_requests",
        "max_response_bytes",
        "max_list_items",
        "mutations_per_minute",
        "mutations_per_session",
    }
)
_LIST_KEYS: Final = frozenset(
    {"allowed_nodes", "allowed_vmids", "allowed_pools", "allowed_storages"}
)
_INT_RE: Final = re.compile(r"[0-9]{1,12}", re.ASCII)
_FLOAT_RE: Final = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,6})?", re.ASCII)


def _key_label(key: object) -> str:
    """A key name safe to show in an error (unknown keys are user input)."""
    return f"'{key}'" if isinstance(key, str) and _KEY_NAME_RE.fullmatch(key) else "a key"


def _env_value(key: str, raw: str) -> object:
    name = ENV_PREFIX + key.upper()
    text = raw.strip()
    if not text:
        raise _fail(f"Environment variable {name} must not be empty.")
    if key in _BOOL_KEYS:
        low = text.lower()
        if low in ("true", "1"):
            return True
        if low in ("false", "0"):
            return False
        raise _fail(f"Environment variable {name} must be true or false.")
    if key in _INT_KEYS:
        if not _INT_RE.fullmatch(text):
            raise _fail(f"Environment variable {name} must be a non-negative integer.")
        return int(text)
    if key in _FLOAT_KEYS:
        if not _FLOAT_RE.fullmatch(text):
            raise _fail(f"Environment variable {name} must be a number of seconds.")
        return float(text)
    if key in _LIST_KEYS:
        items = [part.strip() for part in text.split(",")]
        if any(not part for part in items):
            raise _fail(f"Environment variable {name} has an empty list entry.")
        if key == "allowed_vmids":
            return [int(p) if _INT_RE.fullmatch(p) else p for p in items]
        return items
    return text


def _from_env(environ: Mapping[str, str]) -> dict[str, object]:
    values: dict[str, object] = {}
    for name, raw in environ.items():
        if not name.startswith(ENV_PREFIX) or name in _RESERVED_ENV:
            continue
        key = name[len(ENV_PREFIX) :].lower()
        if key in _FILE_ONLY_KEYS:
            raise _fail(
                f"{name} is not accepted from the environment; set {key} in the config file."
            )
        if key not in Settings.model_fields:
            shown = name if _KEY_NAME_RE.fullmatch(key) else "a PROXMOX_MCP_ variable"
            raise _fail(f"Unknown setting in environment: {shown}.")
        values[key] = _env_value(key, raw)
    return values


def _read_config_file(path: Path) -> dict[str, object]:
    """Read the TOML config after SR-02 checks (regular file, owner, not group/world-writable)."""
    shown = str(path)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY
    try:
        pre = path.lstat()
    except OSError:
        raise _fail(f"Config file cannot be accessed: {shown}") from None
    if stat.S_ISLNK(pre.st_mode):
        raise _fail(f"Config file must not be a symlink: {shown}")
    if not stat.S_ISREG(pre.st_mode):
        raise _fail(f"Config file must be a regular file: {shown}")
    try:
        fd = os.open(path, flags)
    except OSError:
        raise _fail(f"Config file cannot be opened: {shown}") from None
    try:
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) != (pre.st_dev, pre.st_ino) or not stat.S_ISREG(st.st_mode):
            raise _fail(f"Config file changed while being opened: {shown}")
        if st.st_uid not in (os.geteuid(), 0):
            raise _fail(f"Config file must be owned by the server user or root: {shown}")
        if stat.S_IMODE(st.st_mode) & (stat.S_IWGRP | stat.S_IWOTH):
            raise _fail(f"Config file must not be group- or world-writable (chmod go-w): {shown}")
        if st.st_size > _CONFIG_FILE_MAX:
            raise _fail(f"Config file is larger than 1 MiB: {shown}")
        chunks: list[bytes] = []
        total = 0
        while total <= _CONFIG_FILE_MAX:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except OSError:
        raise _fail(f"Config file cannot be read: {shown}") from None
    finally:
        os.close(fd)
    if total > _CONFIG_FILE_MAX:
        raise _fail(f"Config file is larger than 1 MiB: {shown}")
    data = b"".join(chunks)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is None:
        raise _fail(f"Config file is not valid UTF-8: {shown}")
    try:
        parsed: dict[str, object] = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        where = re.search(r"\(at line [0-9]+, column [0-9]+\)|\(at end of document\)", str(exc))
        detail = f" {where.group(0)}" if where else ""
    else:
        return parsed
    raise _fail(f"Config file is not valid TOML{detail}: {shown}")


def _config_error(exc: ValidationError) -> ConfigError:
    """Map a pydantic error to a `ConfigError` naming the key and rule only (never the value)."""
    errors = exc.errors(include_url=False, include_input=False, include_context=True)
    if not errors:
        return ConfigError()
    first = errors[0]
    loc = first["loc"]
    key = _key_label(loc[0]) if loc else "the configuration"
    cause = (first.get("ctx") or {}).get("error")
    if first["type"] == "extra_forbidden":
        reason = "unknown setting"
    elif first["type"] == "missing":
        reason = "is required"
    elif isinstance(cause, _Rule):
        reason = str(cause)
    else:
        kind = first["type"] if re.fullmatch(r"[a-z_]{1,40}", first["type"]) else "invalid"
        reason = f"failed check '{kind}'"
    more = f" (and {len(errors) - 1} more error(s))" if len(errors) > 1 else ""
    if not loc:
        return ConfigError(f"Invalid configuration: {reason}{more}.")
    return ConfigError(f"Invalid configuration {key}: {reason}{more}.")


def load_settings(
    config_path: Path | None = None, *, environ: Mapping[str, str] | None = None
) -> Settings:
    """Load settings from the optional TOML file and ``PROXMOX_MCP_*`` env (env wins).

    *config_path* defaults to ``$PROXMOX_MCP_CONFIG`` (unset: no file).
    *environ* defaults to `os.environ` and is never modified here. Warnings are not
    logged here: `server.startup` writes them once to stderr (D-08, T-069). Raises `ConfigError`.
    """
    env = os.environ if environ is None else environ
    if config_path is None and env.get(CONFIG_ENV_VAR):
        config_path = Path(env[CONFIG_ENV_VAR])
    values: dict[str, object] = {}
    if config_path is not None:
        if not config_path.is_absolute():
            raise _fail("Config file path must be absolute.")
        values.update(_read_config_file(config_path))
    from_env = _from_env(env)
    for switch in ("backup_tools", "clone_tools"):
        if values.get(switch) is True and "allowed_storages" in from_env:
            raise _fail(
                f"{ENV_PREFIX}ALLOWED_STORAGES is not accepted from the environment while "
                f"{switch} is true; set allowed_storages in the config file."
            )
    values.update(from_env)
    try:
        settings = Settings.model_validate(values)
    except ValidationError as exc:
        err = _config_error(exc)
    else:
        if settings.clone_tools:
            # `clone_tools` is file-only, so it is known before the environment is merged.
            settings._clone_limits_from_env = tuple(
                key for key in _CLONE_ENV_LIMITS if key in from_env
            )
        for line in settings.startup_summary():
            _log.info("config: %s", line)
        return settings
    raise err
