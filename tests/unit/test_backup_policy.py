"""The optional backup privilege pair and ``allowed_storages`` (T-170a; SR-35, SR-37, T-165).

Policy half only: no backup tool exists. These tests pin the start-up privilege tables and
the configuration rules, each with the mutation it kills.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from proxmox_mcp.config import Settings, load_settings
from proxmox_mcp.errors import ConfigError, TokenRefused
from proxmox_mcp.privcheck import (
    BACKUP_PRIVILEGES,
    SEVERITY,
    Finding,
    FindingKind,
    PrivilegeReport,
    Severity,
    check_privileges,
)

TOKEN = "mcp@pve!backup"  # noqa: S105 - token ID, not a secret
ENV = {
    "PROXMOX_MCP_BASE_URL": "https://pve.example.com:8006",
    "PROXMOX_MCP_TOKEN_ID": TOKEN,
}
TOML = 'base_url = "https://pve.example.com:8006"\ntoken_id = "mcp@pve!backup"\n'

READ = {
    "/nodes/pve1": {"Sys.Audit": 1},
    "/storage/backups": {"Datastore.Audit": 1},
    "/pool/mcp": {"VM.Audit": 1},
}
# The token of a backup deployment: the read ACLs plus the pair on its own paths.
WITH_PAIR = {
    **READ,
    "/storage/backups": {"Datastore.Audit": 1, "Datastore.AllocateSpace": 1},
    "/pool/mcp": {"VM.Audit": 1, "VM.Backup": 1},
}


def _check(
    perms: object,
    *,
    backup_tools: bool = True,
    storages: tuple[str, ...] | None = ("backups",),
    override: bool = False,
) -> PrivilegeReport:
    return check_privileges(
        perms,
        tier="read",
        token_id=TOKEN,
        allow_overprivileged_token=override,
        backup_tools=backup_tools,
        allowed_storages=storages,
    )


def _with(path: str, **privs: int) -> dict[str, dict[str, int]]:
    out = {k: dict(v) for k, v in WITH_PAIR.items()}
    out.setdefault(path, {}).update(privs)
    return out


def _kinds(report: PrivilegeReport) -> set[tuple[FindingKind, str | None]]:
    return {(f.kind, f.privilege) for f in report.findings}


# ======== The switch off: exactly today's behaviour


def test_the_pair_is_refused_with_the_switch_off() -> None:
    """Mutation: accept the pair whatever the switch says -> survives only if this fails."""
    report = _check(WITH_PAIR, backup_tools=False, storages=None)
    assert report.refuse
    assert _kinds(report) == {
        (FindingKind.NEVER_PRIVILEGE, "VM.Backup"),
        (FindingKind.NOT_NEEDED, "Datastore.AllocateSpace"),
    }
    with pytest.raises(TokenRefused):
        report.enforce()


def test_the_switch_off_ignores_a_storage_list() -> None:
    """``allowed_storages`` alone never makes the pair acceptable."""
    report = _check(WITH_PAIR, backup_tools=False, storages=("backups",))
    assert report.refuse
    assert {f.kind for f in report.findings} == {
        FindingKind.NEVER_PRIVILEGE,
        FindingKind.NOT_NEEDED,
    }


def test_the_switch_off_report_equals_one_made_without_the_arguments() -> None:
    plain = check_privileges(WITH_PAIR, tier="read", token_id=TOKEN)
    assert _check(WITH_PAIR, backup_tools=False, storages=None) == plain
    assert _check(READ, backup_tools=False, storages=None).findings == ()


# ======== The switch on


def test_the_pair_on_its_own_paths_starts_clean() -> None:
    report = _check(WITH_PAIR)
    assert report.findings == ()
    report.enforce()


def test_the_pair_on_a_vms_path_is_accepted() -> None:
    perms = {**WITH_PAIR, "/vms/100": {"VM.Audit": 1, "VM.Backup": 1}}
    assert _check(perms).findings == ()


def test_the_switch_does_not_widen_anything_else() -> None:
    """Mutation: accept every optional-looking privilege when the switch is on."""
    perms = _with("/pool/mcp", **{"VM.Clone": 1, "Datastore.Allocate": 1})
    kinds = _kinds(_check(perms))
    assert (FindingKind.NEVER_PRIVILEGE, "VM.Clone") in kinds
    assert (FindingKind.NEVER_PRIVILEGE, "Datastore.Allocate") in kinds
    assert {p for _, p in kinds} <= {"VM.Clone", "Datastore.Allocate"}


@pytest.mark.parametrize("path", ["/", "/storage", "/vms", "/pool", "/nodes/pve1"])
def test_allocate_space_off_a_listed_storage_path_is_refused(path: str) -> None:
    report = _check(_with(path, **{"Datastore.AllocateSpace": 1}))
    assert report.refuse
    (finding,) = [f for f in report.findings if f.kind is FindingKind.OPTIONAL_PATH]
    assert finding.privilege == "Datastore.AllocateSpace"
    assert finding.paths == (path,)


def test_allocate_space_on_a_storage_not_in_the_list_is_refused() -> None:
    """Mutation: path check by regex only, ignoring ``allowed_storages``."""
    report = _check(_with("/storage/other", **{"Datastore.AllocateSpace": 1}))
    (finding,) = [f for f in report.findings if f.kind is FindingKind.OPTIONAL_PATH]
    assert finding.paths == ("/storage/other",)
    assert report.refuse


def test_the_storage_id_is_matched_exactly() -> None:
    """``backups2`` is not ``backups``; neither is a prefix or a different case."""
    for other in ("backups2", "Backups", "backup"):
        report = _check(_with(f"/storage/{other}", **{"Datastore.AllocateSpace": 1}))
        assert any(f.kind is FindingKind.OPTIONAL_PATH for f in report.findings), other


@pytest.mark.parametrize("path", ["/", "/vms", "/pool", "/storage/backups", "/nodes/pve1"])
def test_vm_backup_off_a_guest_path_is_refused(path: str) -> None:
    """Mutation: allow ``VM.Backup`` on ``/`` or ``/vms`` (the whole cluster)."""
    report = _check(_with(path, **{"VM.Backup": 1}))
    (finding,) = [f for f in report.findings if f.kind is FindingKind.OPTIONAL_PATH]
    assert finding.privilege == "VM.Backup"
    assert finding.paths == (path,)
    assert report.refuse


def test_the_path_finding_is_downgraded_only_by_the_override() -> None:
    perms = _with("/", **{"VM.Backup": 1})
    assert SEVERITY[FindingKind.OPTIONAL_PATH] is Severity.REFUSE
    assert _check(perms).refuse
    overridden = _check(perms, override=True)
    assert not overridden.refuse
    assert any("[allowed by allow_overprivileged_token]" in line for line in overridden.log_lines())


def test_a_listed_storage_without_the_privilege_is_a_warning() -> None:
    perms = {**WITH_PAIR, "/storage/backups": {"Datastore.Audit": 1}}
    report = _check(perms)
    assert not report.refuse
    (finding,) = report.findings
    assert (finding.kind, finding.privilege) == (
        FindingKind.OPTIONAL_MISSING,
        "Datastore.AllocateSpace",
    )
    assert finding.paths == ("/storage/backups",)
    assert finding.severity is Severity.WARN
    assert "list and start nothing" in finding.describe()
    assert any("WARNING" in line for line in report.log_lines())


def test_no_vm_backup_anywhere_is_a_warning() -> None:
    perms = {**WITH_PAIR, "/pool/mcp": {"VM.Audit": 1}}
    report = _check(perms)
    assert not report.refuse
    assert _kinds(report) == {(FindingKind.OPTIONAL_MISSING, "VM.Backup")}


def test_a_missing_pair_with_the_switch_on_still_starts() -> None:
    report = _check(READ)
    assert not report.refuse
    assert {f.privilege for f in report.findings} == {"Datastore.AllocateSpace", "VM.Backup"}
    assert all(f.kind is FindingKind.OPTIONAL_MISSING for f in report.findings)


def test_only_the_listed_storages_are_named_as_missing() -> None:
    report = _check(WITH_PAIR, storages=("backups", "b-2", "a-1"))
    (finding,) = report.findings
    assert finding.paths == ("/storage/a-1", "/storage/b-2")  # sorted, only the bare ones


def test_the_switch_on_needs_a_storage_list() -> None:
    """The configuration refuses first; the check refuses too (fail closed)."""
    for storages in (None, ()):
        with pytest.raises(ValueError, match="allowed_storages"):
            _check(WITH_PAIR, storages=storages)


def test_the_pair_is_the_two_privileges_of_the_roles() -> None:
    assert {"Datastore.AllocateSpace", "VM.Backup"} == BACKUP_PRIVILEGES
    assert isinstance(Finding(FindingKind.OPTIONAL_PATH, "VM.Backup").describe(), str)


def test_a_clone_token_with_the_backup_switch_is_still_refused() -> None:
    """``VM.Clone`` has no switch yet (next sprint); the backup switch does not accept it."""
    perms = _with("/pool/mcp", **{"VM.Clone": 1})
    assert _check(perms).refuse
    assert _check(perms, backup_tools=False, storages=None).refuse


# ======== Settings


def _file(tmp_path: Path, extra: str) -> Path:
    path = tmp_path / "config.toml"
    path.write_text(TOML + extra, encoding="utf-8")
    path.chmod(0o600)
    return path


def test_the_defaults_change_nothing() -> None:
    s = load_settings(environ=ENV)
    assert s.backup_tools is False
    assert s.allowed_storages is None
    assert s.storage_allowed("anything")
    assert not any("storage" in line or "backup" in line for line in s.startup_summary())
    assert not any("backup" in w for w in s.security_warnings())


def test_the_switch_needs_a_non_empty_storage_list(tmp_path: Path) -> None:
    """Mutation: drop the cross check -> the server starts with no storage boundary."""
    with pytest.raises(ConfigError, match=r"backup_tools.*allowed_storages"):
        load_settings(_file(tmp_path, "backup_tools = true\n"), environ={})
    with pytest.raises(ConfigError, match="allowed_storages"):
        load_settings(_file(tmp_path, "backup_tools = true\nallowed_storages = []\n"), environ={})
    s = load_settings(_file(tmp_path, 'backup_tools = true\nallowed_storages = ["backups"]\n'))
    assert s.backup_tools is True
    assert s.allowed_storages == frozenset({"backups"})


def test_the_switch_is_file_only(tmp_path: Path) -> None:
    """An environment variable must not switch a privileged role on (SR-27 style)."""
    path = _file(tmp_path, 'allowed_storages = ["backups"]\n')
    for value in ("true", "1", "false"):
        with pytest.raises(ConfigError, match="config file"):
            load_settings(path, environ={"PROXMOX_MCP_BACKUP_TOOLS": value})


def test_the_switch_must_be_a_real_boolean(tmp_path: Path) -> None:
    for text in ('"true"', "1", '"yes"'):
        with pytest.raises(ConfigError, match="backup_tools"):
            load_settings(
                _file(tmp_path, f'backup_tools = {text}\nallowed_storages = ["backups"]\n')
            )


def test_allowed_storages_from_file_and_env_and_the_rules(tmp_path: Path) -> None:
    path = _file(tmp_path, 'allowed_storages = ["a1", "b-2"]\n')
    assert load_settings(path, environ={}).allowed_storages == frozenset({"a1", "b-2"})
    s = load_settings(path, environ={"PROXMOX_MCP_ALLOWED_STORAGES": " x1 , y.2,x1 "})
    assert s.allowed_storages == frozenset({"x1", "y.2"})  # trimmed, duplicates collapse
    assert "allowed_storages = 2" in " ".join(s.startup_summary())
    assert "x1" not in " ".join(s.startup_summary())  # the count, not the names


@pytest.mark.parametrize(
    "value",
    ["[]", '["a"]', '["../ZQXJ7"]', '["ZQXJ7 b"]', '[""]', "[1]", '"ZQXJ7"', '["ZQXJ7/y"]'],
)
def test_bad_storage_lists_stop_start_up_without_echoing_the_value(
    tmp_path: Path, value: str
) -> None:
    with pytest.raises(ConfigError, match="allowed_storages") as exc:
        load_settings(_file(tmp_path, f"allowed_storages = {value}\n"), environ={})
    assert "ZQXJ7" not in str(exc.value)


def test_at_most_1024_storages() -> None:
    ok = ",".join(f"s{i:04d}" for i in range(1024))
    assert (
        len(
            load_settings(environ={**ENV, "PROXMOX_MCP_ALLOWED_STORAGES": ok}).allowed_storages
            or ()
        )
        == 1024
    )
    with pytest.raises(ConfigError, match="allowed_storages"):
        load_settings(environ={**ENV, "PROXMOX_MCP_ALLOWED_STORAGES": ok + ",s9999"})


def test_storage_allowed_is_exact_and_needs_a_valid_string() -> None:
    s = load_settings(environ={**ENV, "PROXMOX_MCP_ALLOWED_STORAGES": "backups"})
    assert s.storage_allowed("backups")
    for other in ("Backups", "backups2", "backup", "", None, 7, "a/b"):
        assert not s.storage_allowed(other), other


def test_the_switch_on_is_reported_and_warned(tmp_path: Path) -> None:
    s = load_settings(_file(tmp_path, 'backup_tools = true\nallowed_storages = ["backups"]\n'))
    assert "backup_tools = true" in " ".join(s.startup_summary())
    (warning,) = [w for w in s.security_warnings() if "backup_tools" in w]
    for word in ("deletes", "restores", "VM.Backup", "Datastore.AllocateSpace"):
        assert word in warning


def test_a_storage_list_alone_warns_nothing(tmp_path: Path) -> None:
    s = load_settings(_file(tmp_path, 'allowed_storages = ["backups"]\n'))
    assert s.backup_tools is False
    assert s.security_warnings() == ()


def test_the_settings_are_frozen() -> None:
    s = load_settings(environ={**ENV, "PROXMOX_MCP_ALLOWED_STORAGES": "backups"})
    with pytest.raises(Exception, match=r"frozen|immutable"):
        s.backup_tools = True  # type: ignore[misc]
    assert isinstance(s, Settings)


def test_the_storage_list_must_come_from_the_file_while_the_switch_is_on(tmp_path: Path) -> None:
    """Mutation: let the environment supply or widen the list (T-170a F3)."""
    on = _file(tmp_path, 'backup_tools = true\nallowed_storages = ["backups"]\n')
    for value in ("backups", "backups,other", "other"):
        with pytest.raises(ConfigError, match=r"ALLOWED_STORAGES.*config file"):
            load_settings(on, environ={"PROXMOX_MCP_ALLOWED_STORAGES": value})
    # no list in the file: still refused, the variable cannot supply the mandatory list
    bare = _file(tmp_path, "backup_tools = true\n")
    with pytest.raises(ConfigError, match=r"ALLOWED_STORAGES.*config file"):
        load_settings(bare, environ={"PROXMOX_MCP_ALLOWED_STORAGES": "backups"})


def test_the_environment_may_still_set_the_list_with_the_switch_off(tmp_path: Path) -> None:
    off = _file(tmp_path, 'allowed_storages = ["backups"]\n')
    s = load_settings(off, environ={"PROXMOX_MCP_ALLOWED_STORAGES": "other1"})
    assert s.allowed_storages == frozenset({"other1"})
    s = load_settings(environ={**ENV, "PROXMOX_MCP_ALLOWED_STORAGES": "other1"})
    assert s.backup_tools is False
