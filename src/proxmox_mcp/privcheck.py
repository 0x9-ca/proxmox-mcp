"""Startup over-privilege check of the API token (SR-35, SR-37, D-04, D-10).

`check_privileges` is a pure function. It takes:

* the ``data`` object of ``GET /access/permissions``
  (`EndpointId.ACCESS_PERMISSIONS`): a mapping of ACL path to a mapping of
  privilege name to its propagate flag (``0``/``1``);
* the configured tier and token ID;
* the ``allow_overprivileged_token`` setting;
* optionally the ``data`` of ``GET /version``, used for the report only;
* optionally the configured ``allowed_pools`` (SR-41): when set, the token must
  hold ``Pool.Audit`` on every listed pool, or `FindingKind.POOL_AUDIT_MISSING`
  refuses with no override (item 7, T-162): Proxmox does not say which pool a guest
  is in without it. For pool ``p``, an entry for ``/pool/p`` decides; with no such
  entry ``/pool`` counts only if it propagates. A guest privilege (``VM.*``) granted
  on ``/``, ``/vms`` or on a pool outside the list is a
  `FindingKind.POOL_ACL_BROADER` warning (T-152 P-14).

* optionally ``backup_tools`` and ``allowed_storages`` (SR-35 optional roles, SR-37): with
  ``backup_tools`` false (the default) nothing below applies and the check is exactly the
  one above. With it true, the backup privilege pair is accepted on its own paths only:
  ``Datastore.AllocateSpace`` on ``/storage/<id>`` for an ID in ``allowed_storages``, and
  ``VM.Backup`` on ``/pool/<pool>`` or ``/vms/<id>``. The same privileges anywhere else are
  `FindingKind.OPTIONAL_PATH` (refuse), and a listed storage without the privilege, or no
  ``VM.Backup`` at all, is a `FindingKind.OPTIONAL_MISSING` warning. At tier lifecycle or
  above, a token with ``Sys.Audit`` on no ``/nodes/<node>`` path also gets one fixed warning,
  `FindingKind.BACKUP_NODE_AUDIT_MISSING`: ``pve_create_backup`` cannot see other users'
  running backups and refuses at call time (``backup_check_blind``). The server still starts.

* optionally ``clone_tools`` (T-257, SR-35, SR-37, security ruling 1): with it true the clone
  privileges are accepted on their own paths only: ``VM.Clone`` on ``/pool/<pool>`` or
  ``/vms/<id>``, ``Datastore.AllocateSpace`` on ``/storage/<id>`` for an ID in
  ``allowed_storages``, and ``SDN.Use`` on a bridge-level or vnet-level path below a zone
  (``/sdn/zones/<zone>/<bridge>``). ``SDN.Use`` on a whole zone is a warning
  (`FindingKind.CLONE_NETWORK_ZONE`); on any other path it is refused
  (`FindingKind.CLONE_NETWORK_PATH`); with no ``SDN.Use`` at all there is one info line
  (`FindingKind.CLONE_NETWORK_MISSING`). The three texts are fixed and name no path or ID.
  A refused ``SDN.Use`` grant on ``/``, ``/sdn`` or ``/sdn/zones`` drops the zone warning (T-268):
  when it propagates it covers every zone. The propagate flag is not looked at, so a separate
  zone grant next to a wide grant that does not propagate is shown once the wide grant is gone;
  the start-up is refused either way. With ``allow_overprivileged_token`` both lines stay.
  With ``clone_tools`` false every one of these is refused as before.

It returns a `PrivilegeReport`. ``server.py`` (T-019) logs
`PrivilegeReport.log_lines` and calls `PrivilegeReport.enforce`, which raises
`TokenRefused` when the server must not start.

Decisions (single table, `SEVERITY`; D-10 and D-11 supersede the SR-37 wording):

=================================  =========================================
Finding                            Outcome
=================================  =========================================
token ID starts with ``root@pam``  refuse, always
critical privilege (SR-37 list)    refuse; warning with the override
never-list privilege (SR-35)       refuse; warning with the override
privilege of a higher tier         refuse; warning with the override
known privilege no tier needs      refuse; warning with the override
``Sys.Audit`` on /, /vms, /pool    refuse; warning with the override (D-11, PC-1)
``SDN.Audit``, ``Mapping.Audit``   warning (D-11)
``Pool.Audit`` not on listed pool  refuse, always (``allowed_pools`` set)
backup pair off its paths          refuse; warning with the override (``backup_tools``)
backup pair missing                warning (``backup_tools``)
no ``Sys.Audit`` on a node         warning (``backup_tools``, tier lifecycle or above)
clone privilege off its paths      refuse; warning with the override (``clone_tools``)
``SDN.Use`` on a whole zone        warning (``clone_tools``)
``SDN.Use`` off bridge paths       refuse; warning with the override (``clone_tools``)
no ``SDN.Use`` held                info line (``clone_tools``)
clone privilege missing            warning (``clone_tools``)
``VM.*`` on /, /vms, other pool    warning, only with ``allowed_pools`` set (P-14)
tier privilege on another path     warning (e.g. ``Datastore.Audit`` on ``/nodes``)
unknown privilege name             warning
malformed response                 `UpstreamDataError` (the server refuses)
=================================  =========================================

PVE 8 and PVE 9 are handled without version detection (SR-37): privilege
names are compared as strings, so ``VM.Monitor`` (PVE 8 only) simply isn't
present on PVE 9, and ``VM.GuestAgent.*`` is matched by prefix, covering PVE
8's single privilege and PVE 9's split ones.

The response is untrusted (SR-06, T-031 V-4): its shape is validated, and
ACL paths and privilege names are checked in their raw form (ASCII
full-match, no normalization) before they appear in any log line.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final

from proxmox_mcp.endpoints import TierName
from proxmox_mcp.errors import TokenRefused, UpstreamDataError

__all__ = [
    "BACKUP_PRIVILEGES",
    "CLONE_NETWORK_PRIVILEGES",
    "CLONE_PRIVILEGES",
    "CRITICAL_PRIVILEGES",
    "KNOWN_PRIVILEGES",
    "NEVER_PRIVILEGES",
    "SEVERITY",
    "TIER_PRIVILEGES",
    "Finding",
    "FindingKind",
    "PrivilegeReport",
    "Severity",
    "check_privileges",
    "parse_permissions",
]

# ======== Tables (SR-35)

_TIER_ORDER: Final[tuple[TierName, ...]] = ("read", "lifecycle", "destructive")

TIER_PRIVILEGES: Final[Mapping[TierName, frozenset[str]]] = {
    "read": frozenset({"Sys.Audit", "Datastore.Audit", "VM.Audit"}),
    "lifecycle": frozenset({"VM.PowerMgmt", "VM.Snapshot"}),
    "destructive": frozenset(
        {
            "VM.Snapshot.Rollback",
            "VM.Allocate",
            "VM.Config.Options",
            "VM.Config.CPU",
            "VM.Config.Memory",
        }
    ),
}
"""Privileges each tier *adds* (cumulative upwards)."""

OPTIONAL_PRIVILEGES: Final = frozenset({"Pool.Audit"})
"""Allowed at every tier without a finding (SR-35: needed only with ``allowed_pools``)."""
BACKUP_PRIVILEGES: Final = frozenset({"Datastore.AllocateSpace", "VM.Backup"})
"""The optional backup pair (SR-35, roles ``MCPBackupStorage`` and ``MCPGuestBackup``).

Refused or not needed unless ``backup_tools`` is true; then accepted on its own paths only."""
CLONE_PRIVILEGES: Final = frozenset({"VM.Clone"})
"""The optional clone role (SR-35, role ``MCPGuestClone``): refused unless ``clone_tools``; then
accepted on pool and guest paths only. ``Datastore.AllocateSpace`` is shared with the backup
pair; ``VM.Allocate`` is a destructive-tier privilege and stays one."""
CLONE_NETWORK_PRIVILEGES: Final = frozenset({"SDN.Use"})
"""The optional network role (``MCPCloneNetwork``, ``SDN.Use`` only), checked apart from
`CLONE_PRIVILEGES` (ruling 1): accepted on bridge-level paths below a zone only."""
_UNNEEDED_AUDIT_PRIVILEGES: Final = frozenset({"SDN.Audit", "Mapping.Audit"})
"""Read-only and unneeded: a warning only (D-11)."""

CRITICAL_PRIVILEGES: Final = frozenset(
    {"Permissions.Modify", "User.Modify", "Sys.Modify", "Sys.Console"}
)
"""SR-37 refusal list; the ``Realm`` family is matched too (`_CRITICAL_FAMILIES`)."""
_CRITICAL_FAMILIES: Final = ("Realm",)

NEVER_PRIVILEGES: Final = frozenset(
    {
        # access and users
        "Permissions.Modify",
        "User.Modify",
        "Group.Allocate",
        "Realm.Allocate",
        "Realm.AllocateUser",
        # system
        "Sys.Modify",
        "Sys.PowerMgmt",
        "Sys.Console",
        "Sys.Syslog",
        "Sys.Incoming",
        "Sys.AccessNetwork",
        # guests (VM.Monitor exists on PVE 8 only)
        "VM.Console",
        "VM.Monitor",
        "VM.Migrate",
        "VM.Backup",
        "VM.Clone",
        # storage and pools
        "Datastore.Allocate",
        "Datastore.AllocateTemplate",
        "Pool.Allocate",
        # SDN and mappings
        "SDN.Allocate",
        "Mapping.Modify",
        "Mapping.Use",
    }
)
"""SR-35 never-grant list; the ``VM.GuestAgent`` family is matched too (`_NEVER_FAMILIES`)."""
_NEVER_FAMILIES: Final = ("VM.GuestAgent", "Realm")


def _in_family(priv: str, families: tuple[str, ...]) -> bool:
    """``VM.GuestAgent`` itself (PVE 8) or any ``VM.GuestAgent.<x>`` (PVE 9 split)."""
    return any(priv == f or priv.startswith(f + ".") for f in families)


KNOWN_PRIVILEGES: Final = frozenset(
    {
        *NEVER_PRIVILEGES,
        *(p for privs in TIER_PRIVILEGES.values() for p in privs),
        *OPTIONAL_PRIVILEGES,
        # Known privileges that no v1 tool needs (PVE 8 and 9).
        "Datastore.AllocateSpace",
        "Mapping.Audit",
        "SDN.Audit",
        "SDN.Use",
        "VM.Config.CDROM",
        "VM.Config.Cloudinit",
        "VM.Config.Disk",
        "VM.Config.HWType",
        "VM.Config.Network",
        "VM.Replicate",
    }
)
"""Every privilege name we recognise; anything else is `FindingKind.UNKNOWN_PRIVILEGE`."""


class FindingKind(StrEnum):
    ROOT_PAM = "root_pam"
    CRITICAL_PRIVILEGE = "critical_privilege"
    NEVER_PRIVILEGE = "never_privilege"
    ABOVE_TIER = "above_tier"
    NOT_NEEDED = "not_needed"
    NOT_NEEDED_AUDIT = "not_needed_audit"
    SYS_AUDIT_ON_GUEST_PATH = "sys_audit_on_guest_path"
    POOL_AUDIT_MISSING = "pool_audit_missing"
    MISPLACED = "misplaced"
    POOL_ACL_BROADER = "pool_acl_broader"
    UNKNOWN_PRIVILEGE = "unknown_privilege"
    OPTIONAL_PATH = "optional_path"
    OPTIONAL_MISSING = "optional_missing"
    BACKUP_NODE_AUDIT_MISSING = "backup_node_audit_missing"
    CLONE_MISSING = "clone_missing"
    CLONE_NETWORK_ZONE = "clone_network_zone"
    CLONE_NETWORK_PATH = "clone_network_path"
    CLONE_NETWORK_MISSING = "clone_network_missing"


class Severity(StrEnum):
    REFUSE = "refuse"
    """Refuse to start; `allow_overprivileged_token` downgrades it to a warning."""
    REFUSE_ALWAYS = "refuse_always"
    """Refuse to start; no override."""
    WARN = "warn"
    INFO = "info"
    """Shown, never a refusal and not counted as a warning."""


SEVERITY: Final[Mapping[FindingKind, Severity]] = {
    FindingKind.ROOT_PAM: Severity.REFUSE_ALWAYS,
    FindingKind.CRITICAL_PRIVILEGE: Severity.REFUSE,
    FindingKind.NEVER_PRIVILEGE: Severity.REFUSE,
    FindingKind.ABOVE_TIER: Severity.REFUSE,
    FindingKind.NOT_NEEDED: Severity.REFUSE,
    FindingKind.NOT_NEEDED_AUDIT: Severity.WARN,
    FindingKind.SYS_AUDIT_ON_GUEST_PATH: Severity.REFUSE,
    FindingKind.POOL_AUDIT_MISSING: Severity.REFUSE_ALWAYS,
    FindingKind.MISPLACED: Severity.WARN,
    FindingKind.POOL_ACL_BROADER: Severity.WARN,
    FindingKind.UNKNOWN_PRIVILEGE: Severity.WARN,
    FindingKind.OPTIONAL_PATH: Severity.REFUSE,
    FindingKind.OPTIONAL_MISSING: Severity.WARN,
    FindingKind.BACKUP_NODE_AUDIT_MISSING: Severity.WARN,
    FindingKind.CLONE_MISSING: Severity.WARN,
    FindingKind.CLONE_NETWORK_ZONE: Severity.WARN,
    FindingKind.CLONE_NETWORK_PATH: Severity.REFUSE,
    FindingKind.CLONE_NETWORK_MISSING: Severity.INFO,
}
"""The one place that decides refuse vs warn (D-10, amended by D-11)."""

_DESCRIPTIONS: Final[Mapping[FindingKind, str]] = {
    FindingKind.ROOT_PAM: "token belongs to root@pam",
    FindingKind.CRITICAL_PRIVILEGE: "critical privilege",
    FindingKind.NEVER_PRIVILEGE: "never-grant privilege",
    FindingKind.ABOVE_TIER: "privilege above the configured tier",
    FindingKind.NOT_NEEDED: "privilege no v1 tool needs",
    FindingKind.NOT_NEEDED_AUDIT: "read-only audit privilege no v1 tool needs",
    FindingKind.SYS_AUDIT_ON_GUEST_PATH: "Sys.Audit on a guest path (allows QEMU monitor info)",
    FindingKind.POOL_AUDIT_MISSING: (
        "allowed_pools is set and Proxmox will not say which guests are in a listed pool;"
        " missing privilege (no override)"
    ),
    FindingKind.MISPLACED: "privilege granted on an unexpected path",
    FindingKind.POOL_ACL_BROADER: (
        "the Proxmox ACL is broader than the pool allowlist; the allowlist is the only"
        " control: guest privileges on"
    ),
    FindingKind.UNKNOWN_PRIVILEGE: "unknown privilege name",
    FindingKind.OPTIONAL_PATH: (
        "backup privilege granted outside the paths backup_tools allows"
        " (/storage/<id> for a listed storage, /pool/<pool> or /vms/<id> for guests)"
    ),
    FindingKind.OPTIONAL_MISSING: (
        "backup_tools is on and the token lacks the privilege; the backup tools will list and"
        " start nothing"
    ),
    FindingKind.BACKUP_NODE_AUDIT_MISSING: (
        "backup_tools is on at tier lifecycle or above and the token holds no Sys.Audit on a "
        "node. pve_create_backup will refuse, because it cannot see other users' running "
        "backups. Grant the role MCPNodeAudit on /nodes/<node>."
    ),
    FindingKind.CLONE_MISSING: (
        "clone_tools is on and the token lacks the privilege; Proxmox will refuse the clone tools"
    ),
    FindingKind.CLONE_NETWORK_ZONE: (
        "SDN.Use is granted on a whole zone. A cloned guest can then use every bridge in that "
        "zone. Grant it on the bridge path instead."
    ),
    FindingKind.CLONE_NETWORK_PATH: (
        "SDN.Use on this path is not accepted with clone_tools. Grant it on a bridge path."
    ),
    FindingKind.CLONE_NETWORK_MISSING: (
        "clone_tools is on and the token holds no SDN.Use. Proxmox will refuse to clone any "
        "guest that has a network device. To allow it, grant the role MCPCloneNetwork (SDN.Use "
        "only) on the bridge path of each bridge those guests use (PROXMOX_SETUP.md, clone "
        "section). Guests without a network device are not affected."
    ),
}
_FIXED_TEXT: Final = frozenset(
    {
        FindingKind.BACKUP_NODE_AUDIT_MISSING,
        FindingKind.CLONE_NETWORK_ZONE,
        FindingKind.CLONE_NETWORK_PATH,
        FindingKind.CLONE_NETWORK_MISSING,
    }
)
"""Kinds whose text is the whole message: no privilege name, no path, no ID (ruling 1.2)."""

# Where each read-tier privilege belongs (SR-35 path-split roles).
_GUEST_PATH_RE: Final = re.compile(r"/vms(?:/[0-9]{3,9})?|/pool/[A-Za-z0-9._/-]+", re.ASCII)
_NODE_PATH_RE: Final = re.compile(r"/nodes/[A-Za-z0-9-]+", re.ASCII)
_STORAGE_PATH_RE: Final = re.compile(r"/storage/[A-Za-z0-9._-]+", re.ASCII)
_BACKUP_GUEST_PATH_RE: Final = re.compile(r"/vms/[0-9]{3,9}|/pool/[A-Za-z0-9._/-]+", re.ASCII)
"""Where ``VM.Backup`` and ``VM.Clone`` may sit: a guest or a pool, never ``/``, ``/vms`` or
``/pool``."""
_SDN_SEGMENT: Final = r"[A-Za-z0-9][A-Za-z0-9._-]*"
_SDN_ZONE_RE: Final = re.compile(rf"/sdn/zones/{_SDN_SEGMENT}", re.ASCII)
"""A whole zone: ``SDN.Use`` here is a warning."""
_SDN_BRIDGE_RE: Final = re.compile(
    rf"/sdn/zones/{_SDN_SEGMENT}(?:/{_SDN_SEGMENT}){{1,3}}", re.ASCII
)
"""A bridge or a vnet below a zone (and what is below that): where ``SDN.Use`` is accepted."""
_WIDE_SDN_PATHS: Final = frozenset({"/", "/sdn", "/sdn/zones"})
"""A grant on one of these covers every zone when it propagates. A refused one drops the zone
warning whatever its propagate flag says (T-268; the start-up is refused either way)."""
_STORAGE_ACL_PREFIX: Final = "/storage/"
# PC-1 (T-032 Part D): "/" counts too. An ACL on "/" (usually propagated, e.g.
# PVEAuditor) is inherited by every /vms/<id>, and /access/permissions lists only
# "/", so the check would never see a /vms path. Classified always, whatever the
# propagate flag says (simpler, and fail-closed).
_SYS_AUDIT_GUEST_RE: Final = re.compile(r"/|/(?:vms|pool)(?:/.*)?", re.ASCII)

# ======== Response shape

_MAX_PATHS: Final = 10_000
_MAX_PRIVS_PER_PATH: Final = 256
# P-14: where a guest privilege is wider than a pool allowlist. `/vms/<id>` is not listed:
# PVE 9 reports the members of a pool as `/vms/<id>`, so a start-up check cannot tell a
# pool member from a direct grant (documented in T-154).
_POOL_BROAD_RE: Final = re.compile(r"/|/vms", re.ASCII)
_POOL_PATH_RE: Final = re.compile(r"/pool/([A-Za-z0-9][A-Za-z0-9._/-]*)", re.ASCII)
_POOL_ACL_ROOT: Final = "/pool"
"""Root of the pool ACL paths: keys of ``/access/permissions``, never a request path."""
_ACL_PATH_RE: Final = re.compile(r"/|(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,127}){1,8}", re.ASCII)
_PRIV_NAME_RE: Final = re.compile(
    r"[A-Z][A-Za-z]{0,31}(?:\.[A-Za-z][A-Za-z0-9]{0,31}){1,3}", re.ASCII
)
_VERSION_RE: Final = re.compile(
    r"([0-9]{1,3})\.([0-9]{1,3})(?:[.-][0-9A-Za-z.~+-]{0,32})?", re.ASCII
)
_MAX_PATHS_PER_FINDING: Final = 20


def parse_permissions(data: object) -> dict[str, frozenset[str]]:
    """Validate the ``/access/permissions`` data; return path -> privilege names.

    Raises `UpstreamDataError` (never echoing the bad value) when the shape is
    wrong, a path or privilege name fails its raw ASCII full-match, or the
    size limits are exceeded. Privileges with a value of ``0`` are held, just
    not propagated, so they count.
    """
    return {path: frozenset(flags) for path, flags in _parse_flags(data).items()}


def _parse_flags(data: object) -> dict[str, dict[str, bool]]:
    """`parse_permissions` with each privilege's propagate flag (same checks)."""
    if not isinstance(data, Mapping) or len(data) > _MAX_PATHS:
        raise UpstreamDataError()
    result: dict[str, dict[str, bool]] = {}
    for path, privs in data.items():
        if (
            not isinstance(path, str)
            or len(path) > 1024
            or not _ACL_PATH_RE.fullmatch(path)
            or ".." in path
        ):
            raise UpstreamDataError()
        if not isinstance(privs, Mapping) or len(privs) > _MAX_PRIVS_PER_PATH:
            raise UpstreamDataError()
        names: dict[str, bool] = {}
        for name, flag in privs.items():
            if not isinstance(name, str) or len(name) > 100 or not _PRIV_NAME_RE.fullmatch(name):
                raise UpstreamDataError()
            if not (isinstance(flag, bool) or (isinstance(flag, int) and flag in (0, 1))):
                raise UpstreamDataError()
            names[name] = bool(flag)
        result[path] = names
    return result


def _pve_version(version: object) -> str | None:
    raw = version.get("version") if isinstance(version, Mapping) else version
    if isinstance(raw, str) and len(raw) <= 40:
        m = _VERSION_RE.fullmatch(raw)
        if m is not None:
            return f"{int(m.group(1))}.{int(m.group(2))}"
    return None


# ======== Report


@dataclass(frozen=True, slots=True)
class Finding:
    """One finding: a kind, the privilege (if any) and the ACL paths it was seen on."""

    kind: FindingKind
    privilege: str | None
    paths: tuple[str, ...] = ()

    @property
    def severity(self) -> Severity:
        return SEVERITY[self.kind]

    def describe(self) -> str:
        """Server-authored text; the privilege and paths are validated ASCII."""
        text = _DESCRIPTIONS[self.kind]
        if self.kind in _FIXED_TEXT:
            return text
        if self.privilege is not None:
            text += f": {self.privilege}"
        if self.paths:
            shown = ", ".join(self.paths[:_MAX_PATHS_PER_FINDING])
            more = len(self.paths) - _MAX_PATHS_PER_FINDING
            text += f" on {shown}" + (f" (+{more} more)" if more > 0 else "")
        return text


@dataclass(frozen=True, slots=True)
class PrivilegeReport:
    tier: TierName
    findings: tuple[Finding, ...]
    allow_overprivileged_token: bool
    pve_version: str | None = None
    refused_findings: tuple[Finding, ...] = field(init=False)
    warning_findings: tuple[Finding, ...] = field(init=False)
    info_findings: tuple[Finding, ...] = field(init=False)

    def __post_init__(self) -> None:
        refused = tuple(
            f
            for f in self.findings
            if f.severity is Severity.REFUSE_ALWAYS
            or (f.severity is Severity.REFUSE and not self.allow_overprivileged_token)
        )
        object.__setattr__(self, "refused_findings", refused)
        rest = tuple(f for f in self.findings if f not in refused)
        object.__setattr__(
            self, "warning_findings", tuple(f for f in rest if f.severity is not Severity.INFO)
        )
        object.__setattr__(
            self, "info_findings", tuple(f for f in rest if f.severity is Severity.INFO)
        )

    @property
    def refuse(self) -> bool:
        return bool(self.refused_findings)

    def log_lines(self) -> list[str]:
        """Lines for the stderr log: names and paths only, never values or secrets."""
        prefix = f"token privilege check (tier={self.tier}, pve={self.pve_version or 'unknown'})"
        lines = [f"{prefix}: REFUSED: {f.describe()}" for f in self.refused_findings]
        overridden = self.allow_overprivileged_token
        for f in self.warning_findings:
            note = (
                " [allowed by allow_overprivileged_token]"
                if overridden and f.severity is Severity.REFUSE
                else ""
            )
            lines.append(f"{prefix}: WARNING: {f.describe()}{note}")
        lines.extend(f"{prefix}: INFO: {f.describe()}" for f in self.info_findings)
        return lines

    def enforce(self) -> None:
        """Raise `TokenRefused` if the server must not start."""
        if self.refuse:
            raise TokenRefused()


# ======== The check


def _tier_set(tier: TierName) -> frozenset[str]:
    if tier not in _TIER_ORDER:
        raise ValueError("unknown tier")  # noqa: TRY003
    out: set[str] = set()
    for t in _TIER_ORDER[: _TIER_ORDER.index(tier) + 1]:
        out |= TIER_PRIVILEGES[t]
    return frozenset(out)


def _all_tiers() -> frozenset[str]:
    return _tier_set(_TIER_ORDER[-1])


def _backup_path_ok(priv: str, path: str, storages: frozenset[str]) -> bool:
    """SR-37, ``backup_tools`` on: is the backup privilege *priv* on an accepted path?"""
    if priv == "VM.Backup":
        return _BACKUP_GUEST_PATH_RE.fullmatch(path) is not None
    return (
        _STORAGE_PATH_RE.fullmatch(path) is not None
        and path.removeprefix(_STORAGE_ACL_PREFIX) in storages
    )


def _clone_network_kind(path: str) -> FindingKind | None:
    """``SDN.Use`` with ``clone_tools`` on: a bridge or vnet below a zone is accepted, a whole
    zone is a warning, every other path (the root, the SDN root, the zones root, anything
    else) is refused (ruling 1)."""
    if _SDN_BRIDGE_RE.fullmatch(path):
        return None
    if _SDN_ZONE_RE.fullmatch(path):
        return FindingKind.CLONE_NETWORK_ZONE
    return FindingKind.CLONE_NETWORK_PATH


def _classify(
    priv: str,
    path: str,
    allowed: frozenset[str],
    backup_storages: frozenset[str] | None = None,
    *,
    clone_storages: frozenset[str] | None = None,
) -> FindingKind | None:
    """*backup_storages* is set with ``backup_tools``, *clone_storages* with ``clone_tools``
    (each the ``allowed_storages``); a set one switches its optional privileges on."""
    if clone_storages is not None and priv in CLONE_NETWORK_PRIVILEGES:
        return _clone_network_kind(path)
    if clone_storages is not None and priv in CLONE_PRIVILEGES:
        return None if _BACKUP_GUEST_PATH_RE.fullmatch(path) else FindingKind.OPTIONAL_PATH
    if priv == "Datastore.AllocateSpace" and (
        backup_storages is not None or clone_storages is not None
    ):
        storages = (backup_storages or frozenset()) | (clone_storages or frozenset())
        return None if _backup_path_ok(priv, path, storages) else FindingKind.OPTIONAL_PATH
    if backup_storages is not None and priv in BACKUP_PRIVILEGES:
        return None if _backup_path_ok(priv, path, backup_storages) else FindingKind.OPTIONAL_PATH
    if priv in CRITICAL_PRIVILEGES or _in_family(priv, _CRITICAL_FAMILIES):
        return FindingKind.CRITICAL_PRIVILEGE
    if priv in NEVER_PRIVILEGES or _in_family(priv, _NEVER_FAMILIES):
        return FindingKind.NEVER_PRIVILEGE
    if priv in OPTIONAL_PRIVILEGES:
        return None
    if priv not in KNOWN_PRIVILEGES:
        return FindingKind.UNKNOWN_PRIVILEGE
    if priv in _all_tiers() and priv not in allowed:
        return FindingKind.ABOVE_TIER
    if priv in _UNNEEDED_AUDIT_PRIVILEGES:
        return FindingKind.NOT_NEEDED_AUDIT
    if priv not in allowed:
        return FindingKind.NOT_NEEDED
    # A privilege the tier needs: check it is on the right kind of path.
    if priv == "Sys.Audit":
        if _SYS_AUDIT_GUEST_RE.fullmatch(path):
            return FindingKind.SYS_AUDIT_ON_GUEST_PATH
        return None if _NODE_PATH_RE.fullmatch(path) else FindingKind.MISPLACED
    if priv == "Datastore.Audit":
        return None if _STORAGE_PATH_RE.fullmatch(path) else FindingKind.MISPLACED
    return None if _GUEST_PATH_RE.fullmatch(path) else FindingKind.MISPLACED


def _pool_acl_paths(
    permissions: Mapping[str, frozenset[str]], pools: frozenset[str]
) -> tuple[str, ...]:
    """ACL paths that give a guest privilege (``VM.*``) beyond the configured pools (P-14)."""
    out: list[str] = []
    for path, privs in sorted(permissions.items()):
        if not any(p.startswith("VM.") for p in privs):
            continue
        pool = _POOL_PATH_RE.fullmatch(path)
        if _POOL_BROAD_RE.fullmatch(path) or (pool is not None and pool.group(1) not in pools):
            out.append(path)
    return tuple(out)


def _pools_without_audit(
    flags: Mapping[str, Mapping[str, bool]], pools: frozenset[str]
) -> tuple[str, ...]:
    """The listed pools, as ``/pool/<p>``, on which the token lacks ``Pool.Audit``.

    SR-41 item 7: an entry for ``/pool/<p>`` decides (an ACL there replaces what is
    inherited); with no such entry, ``/pool`` counts only if it propagates.
    """
    inherited = flags.get(_POOL_ACL_ROOT, {}).get("Pool.Audit", False)
    out: list[str] = []
    for pool in sorted(pools):
        path = f"{_POOL_ACL_ROOT}/{pool}"
        entry = flags.get(path)
        if not (inherited if entry is None else "Pool.Audit" in entry):
            out.append(path)
    return tuple(out)


def _backup_missing(
    parsed: Mapping[str, frozenset[str]], storages: frozenset[str]
) -> list[Finding]:
    """``backup_tools`` on: warn about a listed storage without ``Datastore.AllocateSpace``
    and about a token with no ``VM.Backup`` on any path (the tools would list and start nothing)."""
    out: list[Finding] = []
    bare = tuple(
        f"{_STORAGE_ACL_PREFIX}{s}"
        for s in sorted(storages)
        if "Datastore.AllocateSpace" not in parsed.get(f"{_STORAGE_ACL_PREFIX}{s}", frozenset())
    )
    if bare:
        out.append(Finding(FindingKind.OPTIONAL_MISSING, "Datastore.AllocateSpace", bare))
    if not any("VM.Backup" in privs for privs in parsed.values()):
        out.append(Finding(FindingKind.OPTIONAL_MISSING, "VM.Backup"))
    return out


def _holds_on_a_node(parsed: Mapping[str, frozenset[str]], privilege: str) -> bool:
    """True if *privilege* is held on some ``/nodes/<node>`` path (not ``/nodes``, not ``/``)."""
    return any(
        privilege in privs and _NODE_PATH_RE.fullmatch(path) for path, privs in parsed.items()
    )


def _clone_missing(
    parsed: Mapping[str, frozenset[str]], storages: frozenset[str], *, backup_on: bool
) -> list[Finding]:
    """``clone_tools`` on: warn about a missing ``VM.Clone`` (on any path) and, unless the backup
    switch already says so, about a listed storage without ``Datastore.AllocateSpace``; add
    the one info line when no path holds ``SDN.Use`` (guests with a network device then fail)."""
    out: list[Finding] = []
    if not any("VM.Clone" in privs for privs in parsed.values()):
        out.append(Finding(FindingKind.CLONE_MISSING, "VM.Clone"))
    if not backup_on:
        bare = tuple(
            f"{_STORAGE_ACL_PREFIX}{s}"
            for s in sorted(storages)
            if "Datastore.AllocateSpace" not in parsed.get(f"{_STORAGE_ACL_PREFIX}{s}", frozenset())
        )
        if bare:
            out.append(Finding(FindingKind.CLONE_MISSING, "Datastore.AllocateSpace", bare))
    if not any("SDN.Use" in privs for privs in parsed.values()):
        out.append(Finding(FindingKind.CLONE_NETWORK_MISSING, None))
    return out


def check_privileges(
    permissions: object,
    *,
    tier: TierName,
    token_id: str,
    allow_overprivileged_token: bool = False,
    pve_version: object = None,
    allowed_pools: Collection[str] | None = None,
    backup_tools: bool = False,
    clone_tools: bool = False,
    allowed_storages: Collection[str] | None = None,
) -> PrivilegeReport:
    """Compare the token's effective permissions with SR-35 for *tier*.

    *permissions* is the ``data`` of ``GET /access/permissions``; a malformed
    value raises `UpstreamDataError`. The decision does not depend on
    *pve_version*, which is only reported. *backup_tools* switches on the optional backup
    pair (SR-35, SR-37) and *clone_tools* the clone privileges (T-257, see the module
    docstring); each needs a non-empty *allowed_storages*; without one the check
    raises `ValueError` (the configuration refuses that combination earlier).
    """
    backup_storages: frozenset[str] | None = None
    if backup_tools:
        backup_storages = frozenset(allowed_storages or ())
        if not backup_storages:
            raise ValueError("backup_tools needs allowed_storages")  # noqa: TRY003
    clone_storages: frozenset[str] | None = None
    if clone_tools:
        clone_storages = frozenset(allowed_storages or ())
        if not clone_storages:
            raise ValueError("clone_tools needs allowed_storages")  # noqa: TRY003
    allowed = _tier_set(tier)
    findings: list[Finding] = []
    if not isinstance(token_id, str) or token_id.lower().startswith("root@pam"):
        findings.append(Finding(FindingKind.ROOT_PAM, None))
    flags = _parse_flags(permissions)
    parsed = {path: frozenset(privs) for path, privs in flags.items()}
    grouped: dict[tuple[FindingKind, str], list[str]] = {}
    for path, privs in sorted(parsed.items()):
        for priv in sorted(privs):
            kind = _classify(priv, path, allowed, backup_storages, clone_storages=clone_storages)
            if kind is not None:
                grouped.setdefault((kind, priv), []).append(path)
    order = list(FindingKind)
    for (kind, priv), paths in sorted(
        grouped.items(), key=lambda i: (order.index(i[0][0]), i[0][1])
    ):
        findings.append(Finding(kind, priv, tuple(paths)))
    if backup_storages is not None:
        findings.extend(_backup_missing(parsed, backup_storages))
        if tier != "read" and not _holds_on_a_node(parsed, "Sys.Audit"):
            findings.append(Finding(FindingKind.BACKUP_NODE_AUDIT_MISSING, None))
    if clone_storages is not None:
        findings.extend(
            _clone_missing(parsed, clone_storages, backup_on=backup_storages is not None)
        )
    if not allow_overprivileged_token and any(
        f.kind is FindingKind.CLONE_NETWORK_PATH and _WIDE_SDN_PATHS.intersection(f.paths)
        for f in findings
    ):
        # T-268: a refused grant on /, /sdn or /sdn/zones, propagated or not, drops the zone line;
        # when it propagates it covers every zone. The refusal itself stays.
        findings = [f for f in findings if f.kind is not FindingKind.CLONE_NETWORK_ZONE]
    if allowed_pools is not None:
        pools = frozenset(allowed_pools)
        blind = _pools_without_audit(flags, pools)
        if blind:
            findings.append(Finding(FindingKind.POOL_AUDIT_MISSING, "Pool.Audit", blind))
        broad = _pool_acl_paths(parsed, pools)
        if broad:
            findings.append(Finding(FindingKind.POOL_ACL_BROADER, None, broad))
    return PrivilegeReport(
        tier=tier,
        findings=tuple(findings),
        allow_overprivileged_token=allow_overprivileged_token,
        pve_version=_pve_version(pve_version),
    )
