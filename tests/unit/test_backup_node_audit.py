"""The start-up warning for a backup token that cannot see other users' tasks (live check).

``pve_create_backup`` refuses at call time when the token has no ``Sys.Audit`` on the node
(`tests/tools/test_backup_create.py`). This file pins the start-up half: one fixed warning from
`check_privileges` when ``backup_tools`` is on, the tier is lifecycle or above and the token
holds ``Sys.Audit`` on no node path. The server still starts. Each test names its mutant.
"""

from __future__ import annotations

import pytest

from proxmox_mcp.privcheck import (
    SEVERITY,
    FindingKind,
    PrivilegeReport,
    Severity,
    check_privileges,
)

TOKEN = "mcp@pve!backup"  # noqa: S105 - token ID, not a secret
TEXT = (
    "backup_tools is on at tier lifecycle or above and the token holds no Sys.Audit on a node. "
    "pve_create_backup will refuse, because it cannot see other users' running backups. Grant "
    "the role MCPNodeAudit on /nodes/<node>."
)
# The token of section 13 of the setup guide, followed literally: the extra roles only.
NO_NODE_AUDIT = {
    "/storage/backups": {"Datastore.Audit": 1, "Datastore.AllocateSpace": 1},
    "/pool/mcp": {"VM.Audit": 1, "VM.Backup": 1, "VM.PowerMgmt": 1, "VM.Snapshot": 1},
}
WITH_NODE_AUDIT = {**NO_NODE_AUDIT, "/nodes/pve1": {"Sys.Audit": 1}}


def _check(perms: object, *, tier: str = "lifecycle", backup_tools: bool = True) -> PrivilegeReport:
    return check_privileges(
        perms,
        tier=tier,  # type: ignore[arg-type]
        token_id=TOKEN,
        backup_tools=backup_tools,
        allowed_storages=("backups",) if backup_tools else None,
    )


def _kinds(report: PrivilegeReport) -> list[FindingKind]:
    return [f.kind for f in report.findings]


@pytest.mark.parametrize("tier", ["lifecycle", "destructive"])
def test_a_backup_token_without_node_audit_gets_one_warning_and_still_starts(tier: str) -> None:
    """Mutants: the kind missing; raised as a refusal; the tier test dropped."""
    perms = {**NO_NODE_AUDIT, "/vms/100": {"VM.Audit": 1}}
    report = _check(perms, tier=tier)
    assert FindingKind.BACKUP_NODE_AUDIT_MISSING in _kinds(report)
    (finding,) = [f for f in report.findings if f.kind is FindingKind.BACKUP_NODE_AUDIT_MISSING]
    assert finding.severity is Severity.WARN
    assert finding.describe() == TEXT
    assert finding in report.warning_findings
    assert not report.refuse
    report.enforce()  # does not raise


def test_the_one_warning_alone_at_the_lifecycle_tier() -> None:
    report = _check(NO_NODE_AUDIT)
    assert _kinds(report) == [FindingKind.BACKUP_NODE_AUDIT_MISSING]
    (line,) = report.log_lines()
    assert line.endswith(f"WARNING: {TEXT}")


def test_the_text_names_no_path_privilege_list_or_id() -> None:
    """The text is fixed: the log line holds nothing from the token's ACL."""
    report = _check({**NO_NODE_AUDIT, "/storage/secretish": {"Datastore.Audit": 1}})
    assert all("secretish" not in line for line in report.log_lines())
    finding = report.findings[0]
    assert (finding.privilege, finding.paths) == (None, ())


@pytest.mark.parametrize("path", ["/nodes/pve1", "/nodes/pve-2", "/nodes/n0"])
def test_sys_audit_on_any_node_path_is_no_finding(path: str) -> None:
    """Mutants: the node regex tightened to one name; the warning raised whatever is held."""
    report = _check({**NO_NODE_AUDIT, path: {"Sys.Audit": 1}})
    assert report.findings == ()


def test_sys_audit_not_propagated_on_a_node_path_still_counts() -> None:
    assert _check({**NO_NODE_AUDIT, "/nodes/pve1": {"Sys.Audit": 0}}).findings == ()


def test_tier_read_never_gets_it() -> None:
    """Mutant: the tier test dropped. The tool is not registered at the read tier."""
    perms = {"/storage/backups": {"Datastore.Audit": 1}, "/vms": {"VM.Audit": 1}}
    assert FindingKind.BACKUP_NODE_AUDIT_MISSING not in _kinds(_check(perms, tier="read"))


def test_the_switch_off_never_gets_it() -> None:
    """Mutant: the switch test dropped."""
    perms = {"/pool/mcp": {"VM.Audit": 1, "VM.PowerMgmt": 1, "VM.Snapshot": 1}}
    report = _check(perms, backup_tools=False)
    assert FindingKind.BACKUP_NODE_AUDIT_MISSING not in _kinds(report)
    assert report == check_privileges(perms, tier="lifecycle", token_id=TOKEN)


@pytest.mark.parametrize("path", ["/", "/vms", "/pool/mcp"])
def test_sys_audit_above_a_node_is_still_the_existing_refusal(path: str) -> None:
    """The refusal of the broad grant stays. Mutant: a broad path counted as a node path
    (the refusal would stay, the warning would go: both are pinned here)."""
    report = _check({**NO_NODE_AUDIT, path: {"Sys.Audit": 1}})
    assert report.refuse
    assert FindingKind.SYS_AUDIT_ON_GUEST_PATH in _kinds(report)
    assert FindingKind.BACKUP_NODE_AUDIT_MISSING in _kinds(report)


def test_sys_audit_on_the_parent_of_all_nodes_is_not_a_node_path() -> None:
    report = _check({**NO_NODE_AUDIT, "/nodes": {"Sys.Audit": 1}})
    assert FindingKind.BACKUP_NODE_AUDIT_MISSING in _kinds(report)
    assert not report.refuse


def test_the_severity_table_says_warn_and_the_override_does_not_matter() -> None:
    """Mutant: the severity raised to refuse."""
    assert SEVERITY[FindingKind.BACKUP_NODE_AUDIT_MISSING] is Severity.WARN
    assert SEVERITY[FindingKind.BACKUP_NODE_AUDIT_MISSING] is SEVERITY[FindingKind.OPTIONAL_MISSING]
