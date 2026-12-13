"""Developer unit tests for proxmox_mcp.privcheck (T-044, SR-35/37, D-04, D-10)."""

import pytest

from proxmox_mcp.endpoints import TierName
from proxmox_mcp.errors import TokenRefused, UpstreamDataError
from proxmox_mcp.privcheck import (
    SEVERITY,
    FindingKind,
    PrivilegeReport,
    Severity,
    check_privileges,
    parse_permissions,
)

TOKEN = "mcp@pve!read"  # noqa: S105 - token ID, not a secret
PVE8 = {"version": "8.4.1", "release": "8.4", "repoid": "abcdef12"}
PVE9 = {"version": "9.0.3", "release": "9.0", "repoid": "12345678"}

# `/access/permissions` data as PVE returns it for the setup guide's ACLs:
# path -> {privilege: propagate flag}. PVE 9 lists pool members as /vms/<id>.
READ_PVE8: dict[str, dict[str, int]] = {
    "/nodes/pve1": {"Sys.Audit": 1},
    "/storage/local-lvm": {"Datastore.Audit": 1},
    "/pool/mcp": {"VM.Audit": 1},
}
READ_PVE9: dict[str, dict[str, int]] = {
    **READ_PVE8,
    "/vms/100": {"VM.Audit": 1},
    "/vms/101": {"VM.Audit": 1},
    "/": {},
}
LIFECYCLE_GUEST = {"VM.Audit": 1, "VM.PowerMgmt": 1, "VM.Snapshot": 1}
DESTRUCTIVE_GUEST = {
    **LIFECYCLE_GUEST,
    "VM.Snapshot.Rollback": 1,
    "VM.Allocate": 1,
    "VM.Config.Options": 1,
    "VM.Config.CPU": 1,
    "VM.Config.Memory": 1,
}


def _with(base: dict[str, dict[str, int]], path: str, **privs: int) -> dict[str, dict[str, int]]:
    out = {k: dict(v) for k, v in base.items()}
    out.setdefault(path, {}).update(privs)
    return out


def _priv(name: str) -> dict[str, int]:
    return {name: 1}


def _check(
    perms: object,
    tier: TierName = "read",
    *,
    token: str = TOKEN,
    override: bool = False,
    version: object = PVE9,
) -> PrivilegeReport:
    return check_privileges(
        perms,
        tier=tier,
        token_id=token,
        allow_overprivileged_token=override,
        pve_version=version,
    )


def _kinds(report: PrivilegeReport) -> set[tuple[FindingKind, str | None]]:
    return {(f.kind, f.privilege) for f in report.findings}


# ======== Minimal tokens start cleanly


@pytest.mark.parametrize(("perms", "version"), [(READ_PVE8, PVE8), (READ_PVE9, PVE9)])
def test_minimal_read_token_no_findings(perms: dict[str, dict[str, int]], version: object) -> None:
    report = _check(perms, version=version)
    assert report.findings == ()
    assert not report.refuse
    assert report.log_lines() == []
    report.enforce()


@pytest.mark.parametrize(
    ("tier", "guest"), [("lifecycle", LIFECYCLE_GUEST), ("destructive", DESTRUCTIVE_GUEST)]
)
def test_minimal_higher_tier_tokens(tier: TierName, guest: dict[str, int]) -> None:
    perms = {**READ_PVE8, "/pool/mcp": guest, "/vms/100": guest}
    assert _check(perms, tier).findings == ()


def test_pool_audit_is_optional() -> None:
    assert _check(_with(READ_PVE8, "/pool/mcp", **{"Pool.Audit": 1})).findings == ()


def test_reports_pve_version_without_using_it() -> None:
    assert _check(READ_PVE8, version=PVE8).pve_version == "8.4"
    assert _check(READ_PVE8, version="9.0.3").pve_version == "9.0"
    assert _check(READ_PVE8, version={"version": "bogus\n"}).pve_version is None
    assert _check(READ_PVE8, version=None).pve_version is None


# ======== Refusals - D-10


_REFUSALS: list[tuple[str, str, FindingKind]] = [
    ("/pool/mcp", "VM.PowerMgmt", FindingKind.ABOVE_TIER),
    ("/pool/mcp", "VM.Monitor", FindingKind.NEVER_PRIVILEGE),  # PVE 8
    ("/vms/100", "VM.GuestAgent", FindingKind.NEVER_PRIVILEGE),  # PVE 8 single privilege
    ("/vms/100", "VM.GuestAgent.Unrestricted", FindingKind.NEVER_PRIVILEGE),  # PVE 9
    ("/vms/100", "VM.GuestAgent.FileRead", FindingKind.NEVER_PRIVILEGE),  # PVE 9
    ("/", "Permissions.Modify", FindingKind.CRITICAL_PRIVILEGE),
    ("/", "User.Modify", FindingKind.CRITICAL_PRIVILEGE),
    ("/access", "Realm.AllocateUser", FindingKind.CRITICAL_PRIVILEGE),
    ("/access", "Realm.SomethingNew", FindingKind.CRITICAL_PRIVILEGE),
    ("/", "Sys.Modify", FindingKind.CRITICAL_PRIVILEGE),
    ("/nodes/pve1", "Sys.Console", FindingKind.CRITICAL_PRIVILEGE),
    ("/pool/mcp", "VM.Config.Disk", FindingKind.NOT_NEEDED),
    ("/pool/mcp", "VM.Config.Network", FindingKind.NOT_NEEDED),
    ("/pool/mcp", "Sys.Audit", FindingKind.SYS_AUDIT_ON_GUEST_PATH),  # D-11
    ("/vms/100", "Sys.Audit", FindingKind.SYS_AUDIT_ON_GUEST_PATH),
    ("/vms", "Sys.Audit", FindingKind.SYS_AUDIT_ON_GUEST_PATH),
    ("/pool/mcp/sub", "Sys.Audit", FindingKind.SYS_AUDIT_ON_GUEST_PATH),
    ("/", "Sys.Audit", FindingKind.SYS_AUDIT_ON_GUEST_PATH),  # PC-1: inherited by /vms
]


@pytest.mark.parametrize(("path", "priv", "kind"), _REFUSALS)
def test_refused_unless_overridden(path: str, priv: str, kind: FindingKind) -> None:
    perms = _with(READ_PVE9, path, **_priv(priv))
    report = _check(perms)
    assert (kind, priv) in _kinds(report)
    assert report.refuse
    with pytest.raises(TokenRefused):
        report.enforce()
    assert any("REFUSED" in line and priv in line for line in report.log_lines())

    allowed = _check(perms, override=True)
    assert not allowed.refuse
    allowed.enforce()
    assert any(
        "WARNING" in line and priv in line and "allow_overprivileged_token" in line
        for line in allowed.log_lines()
    )


def test_never_privilege_at_destructive_tier_still_refused() -> None:
    perms = {**READ_PVE8, "/pool/mcp": {**DESTRUCTIVE_GUEST, "VM.Console": 1}}
    assert _kinds(_check(perms, "destructive")) == {(FindingKind.NEVER_PRIVILEGE, "VM.Console")}


def test_destructive_privilege_at_lifecycle_tier() -> None:
    perms = {**READ_PVE8, "/pool/mcp": {**LIFECYCLE_GUEST, "VM.Allocate": 1}}
    assert _kinds(_check(perms, "lifecycle")) == {(FindingKind.ABOVE_TIER, "VM.Allocate")}


@pytest.mark.parametrize("token", ["root@pam!x", "root@pam", "ROOT@PAM!mcp", "root@pam!read"])
def test_root_pam_always_refused(token: str) -> None:
    for override in (False, True):
        report = _check(READ_PVE8, token=token, override=override)
        assert (FindingKind.ROOT_PAM, None) in _kinds(report)
        assert report.refuse
        with pytest.raises(TokenRefused):
            report.enforce()
    # The token ID itself is never logged (only the fixed "root@pam" description).
    assert all("!" not in line and "ROOT@PAM" not in line for line in report.log_lines())


def test_root_at_other_realm_is_not_root_pam() -> None:
    assert not _check(READ_PVE8, token="root@pve!x").refuse  # noqa: S106 - token ID


# ======== Warnings only


@pytest.mark.parametrize("priv", ["SDN.Audit", "Mapping.Audit"])
def test_unneeded_audit_privileges_warn_only(priv: str) -> None:
    report = _check(_with(READ_PVE9, "/", **_priv(priv)))
    assert _kinds(report) == {(FindingKind.NOT_NEEDED_AUDIT, priv)}
    assert not report.refuse
    assert any("WARNING" in line and priv in line for line in report.log_lines())


@pytest.mark.parametrize(
    ("path", "priv"),
    [("/nodes", "Sys.Audit"), ("/", "Datastore.Audit"),
     ("/", "VM.Audit"), ("/nodes/pve1", "VM.Audit")],
)  # fmt: skip
def test_tier_privilege_on_wrong_path_warns(path: str, priv: str) -> None:
    report = _check(_with(READ_PVE8, path, **_priv(priv)))
    assert _kinds(report) == {(FindingKind.MISPLACED, priv)}
    assert not report.refuse


def test_unknown_privilege_warns() -> None:
    report = _check(_with(READ_PVE9, "/vms/100", **_priv("VM.FutureThing")))
    assert _kinds(report) == {(FindingKind.UNKNOWN_PRIVILEGE, "VM.FutureThing")}
    assert not report.refuse


def test_propagate_zero_still_counts() -> None:
    report = _check(_with(READ_PVE8, "/", **{"Sys.Modify": 0}))
    assert report.refuse


# ======== Version independence - SR-37


def test_decision_does_not_depend_on_version() -> None:
    perms = _with(READ_PVE8, "/pool/mcp", **_priv("VM.Monitor"))
    a, b, c = _check(perms, version=PVE8), _check(perms, version=PVE9), _check(perms, version=None)
    assert a.findings == b.findings == c.findings


def test_severity_table_covers_every_kind() -> None:
    assert set(SEVERITY) == set(FindingKind)
    assert SEVERITY[FindingKind.ROOT_PAM] is Severity.REFUSE_ALWAYS


# ======== Grouping and log safety


def test_paths_grouped_and_capped_in_log() -> None:
    perms = dict(READ_PVE8)
    for vmid in range(100, 130):
        perms[f"/vms/{vmid}"] = {"VM.Monitor": 1}
    report = _check(perms)
    (finding,) = report.findings
    assert len(finding.paths) == 30
    (line,) = report.log_lines()
    assert "(+10 more)" in line
    assert "/vms/100" in line


# ======== Untrusted response shape


@pytest.mark.parametrize(
    "bad",
    [
        None,
        [],
        "VM.Audit",
        {"/vms/100": ["VM.Audit"]},
        {"/vms/100": {"VM.Audit": "1"}},
        {"/vms/100": {"VM.Audit": 2}},
        {"/vms/100": {"VM.Audit": None}},
        {"/vms/../access": {"VM.Audit": 1}},
        {"vms/100": {"VM.Audit": 1}},
        {"/vms/100/": {"VM.Audit": 1}},
        {"/nodes/" + "".join(chr(ord(c) + 0xFEE0) for c in "pve1"): {"Sys.Audit": 1}},  # V-4
        {"/nodes/pve1\n": {"Sys.Audit": 1}},
        {"/nodes/pve 1": {"Sys.Audit": 1}},
        {"/vms/100": {"VM.Audit‮": 1}},
        {"/vms/100": {"VM Audit": 1}},
        {"/vms/100": {"vm.audit": 1}},
        {1: {"VM.Audit": 1}},
        {f"/vms/{i}": {"VM.Audit": 1} for i in range(10_001)},
        {"/vms/100": {f"VM.P{i}": 1 for i in range(257)}},
    ],
)
def test_malformed_permissions_rejected(bad: object) -> None:
    with pytest.raises(UpstreamDataError) as info:
        _check(bad)
    assert "pve1" not in str(info.value.to_client())


def test_parse_permissions_returns_sets() -> None:
    assert parse_permissions(READ_PVE9)["/vms/100"] == frozenset({"VM.Audit"})
    assert parse_permissions({"/": {}}) == {"/": frozenset()}


def test_unknown_tier_is_programming_error() -> None:
    with pytest.raises(ValueError, match="tier"):
        _check(READ_PVE8, "admin")  # type: ignore[arg-type]


@pytest.mark.parametrize("flag", [1, 0])
def test_pc1_sys_audit_on_root_refused_then_warned_under_override(flag: int) -> None:
    # T-032 PC-1: {"/": {"Sys.Audit": 1}} reaches every /vms/<id> by propagation.
    perms = _with(READ_PVE8, "/", **{"Sys.Audit": flag})
    report = _check(perms)
    assert (FindingKind.SYS_AUDIT_ON_GUEST_PATH, "Sys.Audit") in _kinds(report)
    assert report.refuse
    with pytest.raises(TokenRefused):
        report.enforce()
    overridden = _check(perms, override=True)
    assert (FindingKind.SYS_AUDIT_ON_GUEST_PATH, "Sys.Audit") in _kinds(overridden)
    assert not overridden.refuse
    overridden.enforce()
    assert any("WARNING" in ln and "Sys.Audit" in ln for ln in overridden.log_lines())


# ---------------------------------------------------------------- pool allowlist ACL (T-154, P-14)


def _pool_report(perms: object, pools: object) -> list[tuple[FindingKind, tuple[str, ...]]]:
    report = check_privileges(
        perms,
        tier="read",
        token_id=TOKEN,
        pve_version=PVE9,
        allowed_pools=pools,  # type: ignore[arg-type]
    )
    return [(f.kind, f.paths) for f in report.findings if f.kind is FindingKind.POOL_ACL_BROADER]


def test_pool_acl_on_the_listed_pool_only_is_quiet() -> None:
    perms = {"/pool/mcp": {"VM.Audit": 1}, "/nodes/pve1": {"Sys.Audit": 1}}
    assert _pool_report(perms, ["mcp"]) == []


@pytest.mark.parametrize("path", ["/", "/vms", "/pool/other", "/pool/mcp/web"])
def test_a_guest_privilege_wider_than_the_pools_is_a_warning(path: str) -> None:
    perms = {"/pool/mcp": {"VM.Audit": 1, "Pool.Audit": 1}, path: {"VM.Audit": 1}}
    found = _pool_report(perms, ["mcp"])
    assert found == [(FindingKind.POOL_ACL_BROADER, (path,))]
    report = check_privileges(
        perms, tier="read", token_id=TOKEN, pve_version=PVE9, allowed_pools=["mcp"]
    )
    assert not report.refuse  # a warning, not a refusal
    assert any("allowlist is the only control" in line for line in report.log_lines())


def test_the_pool_warning_needs_allowed_pools_and_a_guest_privilege() -> None:
    perms = {"/vms": {"VM.Audit": 1}, "/pool/other": {"Pool.Audit": 1}}
    assert _pool_report(perms, None) == []  # unset: nothing new
    assert _pool_report({"/pool/other": {"Pool.Audit": 1}}, ["mcp"]) == []  # not a guest privilege
    assert SEVERITY[FindingKind.POOL_ACL_BROADER] is Severity.WARN


def test_members_listed_as_vms_ids_are_not_flagged() -> None:
    """PVE 9 lists pool members as /vms/<id>: no way to tell them from a direct grant."""
    perms = {"/pool/mcp": {"VM.Audit": 1}, "/vms/100": {"VM.Audit": 1}}
    assert _pool_report(perms, ["mcp"]) == []


# ------------------------------------------ Pool.Audit on every listed pool (T-206, SR-41 item 7)

_HELD = {"Pool.Audit": 1}
_GUEST_ONLY = {"VM.Audit": 1}


def _pools_report(perms: object, *, override: bool = False) -> PrivilegeReport:
    return check_privileges(
        perms,
        tier="read",
        token_id=TOKEN,
        allow_overprivileged_token=override,
        pve_version=PVE9,
        allowed_pools=["a", "b"],
    )


def _lacking(report: PrivilegeReport) -> tuple[str, ...]:
    found = [f for f in report.findings if f.kind is FindingKind.POOL_AUDIT_MISSING]
    return found[0].paths if found else ()


@pytest.mark.parametrize(
    ("perms", "lacking"),
    [
        # every listed pool, not "at least one"
        ({"/pool/a": _HELD, "/pool/b": _GUEST_ONLY}, ("/pool/b",)),
        ({"/pool/a": _HELD}, ("/pool/b",)),
        ({}, ("/pool/a", "/pool/b")),
        # /pool counts only with the propagate flag
        ({"/pool": {"Pool.Audit": 0}}, ("/pool/a", "/pool/b")),
        # "/" is not looked at: Proxmox computes /pool, which already includes it
        ({"/": _HELD}, ("/pool/a", "/pool/b")),
        # an exact entry replaces what is inherited, it is never topped up
        ({"/pool": _HELD, "/pool/b": _GUEST_ONLY}, ("/pool/b",)),
        ({"/pool": _HELD, "/pool/b": {}}, ("/pool/b",)),
        # a nested pool or a longer name is another pool
        ({"/pool/a": _HELD, "/pool/b/web": _HELD, "/pool/b2": _HELD}, ("/pool/b",)),
    ],
)
def test_a_listed_pool_without_pool_audit_refuses_even_with_the_override(
    perms: dict[str, object], lacking: tuple[str, ...]
) -> None:
    perms = {**perms, "/pool/secretpool": _HELD}  # an unlisted pool is never named
    for override in (False, True):
        report = _pools_report(perms, override=override)
        assert _lacking(report) == lacking
        with pytest.raises(TokenRefused):
            report.enforce()
        refused = [ln for ln in report.log_lines() if "REFUSED" in ln and "Pool.Audit" in ln]
        assert len(refused) == 1
        assert refused[0].endswith("Pool.Audit on " + ", ".join(lacking))
        assert "secretpool" not in refused[0]
    assert SEVERITY[FindingKind.POOL_AUDIT_MISSING] is Severity.REFUSE_ALWAYS


@pytest.mark.parametrize(
    "perms",
    [
        {"/pool/a": _HELD, "/pool/b": _HELD},
        # held on the path itself, whether or not it propagates
        {"/pool/a": {"Pool.Audit": 0}, "/pool/b": {"Pool.Audit": 0}},
        {"/pool": _HELD},
        {"/pool": _HELD, "/pool/a": _HELD},
    ],
)
def test_pool_audit_on_every_listed_pool_starts_without_a_finding(
    perms: dict[str, object],
) -> None:
    report = _pools_report(perms)
    assert report.findings == ()
    report.enforce()


def test_pool_audit_is_not_required_without_allowed_pools() -> None:
    assert _check(READ_PVE9).findings == ()
