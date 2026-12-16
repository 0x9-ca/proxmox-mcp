"""The clone switch in the start-up privilege check (T-257, CL-06; SR-35, SR-37; ruling 1).

``check_privileges(..., clone_tools=True)`` accepts ``VM.Clone`` on pool and per-guest paths
only, ``Datastore.AllocateSpace`` on listed storages only, and ``SDN.Use`` on a bridge-level
path below a zone only (a whole zone with a warning). With the switch off every one of them
is refused as before. Each test names the mutation it kills.
"""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any

import pytest
from tests.fakes.canary import SecretCanary
from tests.fakes.pve import FakePVE

from proxmox_mcp.errors import UpstreamDataError
from proxmox_mcp.privcheck import (
    SEVERITY,
    FindingKind,
    PrivilegeReport,
    Severity,
    check_privileges,
)
from proxmox_mcp.server import ExitCode, StartupError, startup

TOKEN = "mcp@pve!clone"  # noqa: S105 - token ID, not a secret
INFO_TEXT = (
    "clone_tools is on and the token holds no SDN.Use. Proxmox will refuse to clone any guest "
    "that has a network device. To allow it, grant the role MCPCloneNetwork (SDN.Use only) on "
    "the bridge path of each bridge those guests use (PROXMOX_SETUP.md, clone section). Guests "
    "without a network device are not affected."
)
ZONE_TEXT = (
    "SDN.Use is granted on a whole zone. A cloned guest can then use every bridge in that zone. "
    "Grant it on the bridge path instead."
)
REFUSED_TEXT = "SDN.Use on this path is not accepted with clone_tools. Grant it on a bridge path."
DESTRUCTIVE = (
    "VM.Audit", "VM.PowerMgmt", "VM.Snapshot", "VM.Snapshot.Rollback", "VM.Allocate",
    "VM.Config.Options", "VM.Config.CPU", "VM.Config.Memory",
)  # fmt: skip
BRIDGE = "/sdn/zones/localnetwork/vmbr0"

# The token of a clone deployment: the destructive tier on a pool, VM.Clone beside it,
# AllocateSpace on the listed storage, SDN.Use on one bridge.
BASE: dict[str, dict[str, int]] = {
    "/nodes/pve1": {"Sys.Audit": 1},
    "/storage/vmdisks": {"Datastore.Audit": 1, "Datastore.AllocateSpace": 1},
    "/pool/mcp": {**dict.fromkeys(DESTRUCTIVE, 1), "VM.Clone": 1},
    BRIDGE: {"SDN.Use": 1},
}


def check(
    perms: object,
    *,
    clone: bool = True,
    backup: bool = False,
    storages: tuple[str, ...] | None = ("vmdisks",),
    tier: Any = "destructive",
    override: bool = False,
) -> PrivilegeReport:
    return check_privileges(
        perms,
        tier=tier,
        token_id=TOKEN,
        allow_overprivileged_token=override,
        clone_tools=clone,
        backup_tools=backup,
        allowed_storages=storages,
    )


def kinds(report: PrivilegeReport) -> set[tuple[FindingKind, str | None]]:
    return {(f.kind, f.privilege) for f in report.findings}


def with_acl(path: str, **privs: int) -> dict[str, dict[str, int]]:
    out = {k: dict(v) for k, v in BASE.items()}
    out.setdefault(path, {}).update(privs)
    return out


def without(path: str) -> dict[str, dict[str, int]]:
    return {k: dict(v) for k, v in BASE.items() if k != path}


# ---------------------------------------------------------------- the whole token


def test_the_clone_token_has_no_finding() -> None:
    """The control for every row below. Mutant: the switch not passed or ignored."""
    report = check(BASE)
    assert report.findings == ()
    assert not report.refuse


def test_everything_is_refused_with_the_switch_off() -> None:
    """Mutant: the clone privileges accepted whatever the switch says."""
    report = check(BASE, clone=False, storages=None)
    assert report.refuse
    assert {
        (FindingKind.NEVER_PRIVILEGE, "VM.Clone"),
        (FindingKind.NOT_NEEDED, "Datastore.AllocateSpace"),
        (FindingKind.NOT_NEEDED, "SDN.Use"),
    } <= kinds(report)


def test_the_backup_switch_alone_does_not_accept_vm_clone_or_sdn_use() -> None:
    """The two switches are separate. Mutant: either switch accepts the clone privileges."""
    report = check(BASE, clone=False, backup=True)
    assert (FindingKind.NEVER_PRIVILEGE, "VM.Clone") in kinds(report)
    assert (FindingKind.NOT_NEEDED, "SDN.Use") in kinds(report)
    assert report.refuse


def test_the_clone_switch_alone_does_not_accept_vm_backup() -> None:
    """Mutant: the clone switch accepts the backup pair."""
    report = check(with_acl("/pool/mcp", **{"VM.Backup": 1}))
    assert (FindingKind.NEVER_PRIVILEGE, "VM.Backup") in kinds(report)


def test_with_both_switches_both_roles_are_accepted() -> None:
    perms = with_acl("/pool/mcp", **{"VM.Backup": 1})
    assert check(perms, backup=True).findings == ()


def test_the_switch_needs_a_storage_list() -> None:
    with pytest.raises(ValueError, match="allowed_storages"):
        check(BASE, storages=None)


# ---------------------------------------------------------------- VM.Clone paths


@pytest.mark.parametrize("path", ["/pool/mcp", "/vms/101", "/pool/a/b", "/vms/999999999"])
def test_vm_clone_is_accepted_on_a_pool_or_a_guest(path: str) -> None:
    """Mutant: the path rule too narrow."""
    perms = without("/pool/mcp")
    perms[path] = {**dict.fromkeys(DESTRUCTIVE, 1), "VM.Clone": 1}
    assert check(perms).findings == ()


@pytest.mark.parametrize("path", ["/", "/vms", "/pool", "/nodes/pve1", "/storage/vmdisks"])
def test_vm_clone_is_refused_on_the_root_the_guest_root_the_pool_root_and_other_paths(
    path: str,
) -> None:
    """Mutants: any path accepted; the root accepted; `/vms` accepted."""
    report = check(with_acl(path, **{"VM.Clone": 1}))
    assert (FindingKind.OPTIONAL_PATH, "VM.Clone") in kinds(report)
    assert report.refuse


def test_vm_allocate_stays_a_destructive_tier_privilege() -> None:
    """CL-06: the clone switch does not lower the tier of VM.Allocate."""
    report = check(BASE, tier="lifecycle")
    assert (FindingKind.ABOVE_TIER, "VM.Allocate") in kinds(report)
    assert report.refuse


def test_vm_clone_missing_is_a_warning_that_names_the_clone_tools() -> None:
    """Mutant: a missing VM.Clone ignored; a missing VM.Clone that refuses."""
    perms = {k: dict(v) for k, v in BASE.items()}
    perms["/pool/mcp"].pop("VM.Clone")
    report = check(perms)
    assert (FindingKind.CLONE_MISSING, "VM.Clone") in kinds(report)
    assert not report.refuse
    assert [f.severity for f in report.findings] == [Severity.WARN]


# ---------------------------------------------------------------- Datastore.AllocateSpace


@pytest.mark.parametrize("path", ["/storage/other", "/", "/nodes/pve1", "/storage", "/pool/mcp"])
def test_allocate_space_is_refused_off_the_listed_storages(path: str) -> None:
    """Mutants: any storage path accepted; the list not used."""
    report = check(with_acl(path, **{"Datastore.AllocateSpace": 1}))
    assert (FindingKind.OPTIONAL_PATH, "Datastore.AllocateSpace") in kinds(report)
    assert report.refuse


def test_a_listed_storage_without_allocate_space_is_a_warning() -> None:
    perms = {k: dict(v) for k, v in BASE.items()}
    perms["/storage/vmdisks"].pop("Datastore.AllocateSpace")
    report = check(perms)
    assert (FindingKind.CLONE_MISSING, "Datastore.AllocateSpace") in kinds(report)
    assert not report.refuse


def test_the_backup_switch_alone_still_accepts_allocate_space_on_its_storage() -> None:
    """The clone change must not move the backup behaviour."""
    perms = {"/storage/vmdisks": {"Datastore.Audit": 1, "Datastore.AllocateSpace": 1}}
    perms["/pool/mcp"] = {"VM.Audit": 1, "VM.Backup": 1}
    perms["/nodes/pve1"] = {"Sys.Audit": 1}
    assert check(perms, clone=False, backup=True, tier="read").findings == ()


# ---------------------------------------------------------------- SDN.Use (ruling 1)


@pytest.mark.parametrize(
    "path",
    [BRIDGE, "/sdn/zones/z1/vnet1", "/sdn/zones/z1/vnet1/10", "/sdn/zones/localnetwork/vmbr0"],
)
def test_sdn_use_is_accepted_on_a_bridge_or_a_vnet(path: str) -> None:
    """Mutant: the bridge path refused or warned."""
    perms = without(BRIDGE)
    perms[path] = {"SDN.Use": 1}
    report = check(perms)
    assert report.findings == ()


@pytest.mark.parametrize("path", ["/sdn/zones/localnetwork", "/sdn/zones/z1"])
def test_sdn_use_on_a_whole_zone_is_a_warning_with_the_fixed_text(path: str) -> None:
    """Mutants: a zone accepted silently; a zone refused; another text."""
    perms = without(BRIDGE)
    perms[path] = {"SDN.Use": 1}
    report = check(perms)
    assert [(f.kind, f.severity) for f in report.findings] == [
        (FindingKind.CLONE_NETWORK_ZONE, Severity.WARN)
    ]
    assert not report.refuse
    assert [f.describe() for f in report.findings] == [ZONE_TEXT]
    assert any(line.endswith("WARNING: " + ZONE_TEXT) for line in report.log_lines())


@pytest.mark.parametrize(
    "path",
    ["/", "/sdn", "/sdn/zones", "/vms/101", "/pool/mcp", "/storage/vmdisks", "/nodes/pve1",
     "/sdn/vnets/v1", "/sdn/controllers/c1"],
)  # fmt: skip
def test_sdn_use_is_refused_on_the_root_the_sdn_root_the_zones_root_and_other_paths(
    path: str,
) -> None:
    """Mutant: the root path accepted (the one the ruling names)."""
    perms = without(BRIDGE)
    perms[path] = {"SDN.Use": 1}
    report = check(perms)
    assert [(f.kind, f.severity) for f in report.findings if f.privilege == "SDN.Use"] == [
        (FindingKind.CLONE_NETWORK_PATH, Severity.REFUSE)
    ]
    assert report.refuse
    assert REFUSED_TEXT in [f.describe() for f in report.refused_findings]
    assert any(line.endswith("REFUSED: " + REFUSED_TEXT) for line in report.log_lines())


def test_a_refused_path_hides_the_zone_line_it_duplicates() -> None:
    """T-268: the zone warning is the same grant the refused path line already names.
    Mutants: the filter removed (the zone line stays); the filter applied always (see below)."""
    perms = without(BRIDGE)
    perms["/sdn/zones/z1"] = {"SDN.Use": 1}
    perms["/"] = {"SDN.Use": 1}
    report = check(perms)
    lines = report.log_lines()
    assert report.refuse
    assert [f.describe() for f in report.refused_findings] == [REFUSED_TEXT]
    assert not any(ZONE_TEXT in line for line in lines)
    assert sum(REFUSED_TEXT in line for line in lines) == 1


@pytest.mark.parametrize("wide", ["/", "/sdn", "/sdn/zones"])
def test_a_refused_grant_that_covers_every_zone_hides_the_zone_line(wide: str) -> None:
    """T-268: a refused grant on /, /sdn or /sdn/zones covers every zone, so the zone line
    goes. Mutants: the path condition removed; this path missing from _WIDE_SDN_PATHS."""
    perms = without(BRIDGE)
    perms["/sdn/zones/z1"] = {"SDN.Use": 1}
    perms[wide] = {"SDN.Use": 1}
    report = check(perms)
    assert report.refuse
    assert [f.describe() for f in report.refused_findings] == [REFUSED_TEXT]
    assert not any(ZONE_TEXT in line for line in report.log_lines())


def test_a_refused_grant_on_one_guest_path_keeps_the_zone_line() -> None:
    """T-268: a refusal on /vms/100 does not cover every zone, so the zone warning stays.
    Mutant: the path condition removed (any refused path hides the zone line)."""
    perms = without(BRIDGE)
    perms["/sdn/zones/z1"] = {"SDN.Use": 1}
    perms["/vms/100"] = {"SDN.Use": 1}
    report = check(perms)
    assert report.refuse
    assert [f.describe() for f in report.refused_findings] == [REFUSED_TEXT]
    assert any(line.endswith("WARNING: " + ZONE_TEXT) for line in report.log_lines())


def test_a_refused_finding_of_another_kind_on_a_wide_path_keeps_the_zone_line() -> None:
    """T-268: only a refused SDN.Use grant on a wide path covers the zones. A refused Sys.Console
    on / is another refusal and does not. Mutant: any refused finding on a wide path hides the
    zone line (the kind condition removed)."""
    perms = without(BRIDGE)
    perms["/sdn/zones/z1"] = {"SDN.Use": 1}
    perms["/"] = {"Sys.Console": 1}
    report = check(perms)
    assert report.refuse
    assert [(f.kind, f.privilege) for f in report.refused_findings] == [
        (FindingKind.CRITICAL_PRIVILEGE, "Sys.Console")
    ]
    assert any(line.endswith("WARNING: " + ZONE_TEXT) for line in report.log_lines())


def test_a_refused_grant_on_a_path_below_a_wide_one_keeps_the_zone_line() -> None:
    """T-268: /sdn/vnets starts with /sdn but is not /sdn; it does not cover every zone.
    Mutant: the wide paths matched by prefix, so this path hides the zone line."""
    perms = without(BRIDGE)
    perms["/sdn/zones/z1"] = {"SDN.Use": 1}
    perms["/sdn/vnets"] = {"SDN.Use": 1}
    report = check(perms)
    assert report.refuse
    assert [(f.kind, f.privilege) for f in report.refused_findings] == [
        (FindingKind.CLONE_NETWORK_PATH, "SDN.Use")
    ]
    assert any(line.endswith("WARNING: " + ZONE_TEXT) for line in report.log_lines())


def test_the_zone_line_still_appears_without_a_path_finding() -> None:
    """T-268: the filter only drops a duplicate. Mutant: the filter applied always."""
    perms = without(BRIDGE)
    perms["/sdn/zones/z1"] = {"SDN.Use": 1}
    report = check(perms)
    assert not report.refuse
    assert any(line.endswith("WARNING: " + ZONE_TEXT) for line in report.log_lines())


def test_with_the_override_the_refused_path_is_a_warning_so_both_lines_stay() -> None:
    """T-268: with allow_overprivileged_token the path finding refuses nothing, so the zone
    warning is not a duplicate of a refusal and stays. Mutant: the filter ignores the switch."""
    perms = without(BRIDGE)
    perms["/sdn/zones/z1"] = {"SDN.Use": 1}
    perms["/"] = {"SDN.Use": 1}
    report = check(perms, override=True)
    lines = report.log_lines()
    assert not report.refuse
    assert any(line.endswith("WARNING: " + ZONE_TEXT) for line in lines)
    assert any(REFUSED_TEXT in line and "allowed by" in line for line in lines)


def test_a_path_that_climbs_is_a_malformed_answer() -> None:
    """Mutant: a `..` path classified instead of refused (the parser's own rule)."""
    perms = without(BRIDGE)
    perms["/sdn/zones/z1/../../x"] = {"SDN.Use": 1}
    with pytest.raises(UpstreamDataError):
        check(perms)


def test_a_refused_sdn_use_path_is_a_warning_with_the_override() -> None:
    perms = without(BRIDGE)
    perms["/"] = {"SDN.Use": 1}
    report = check(perms, override=True)
    assert not report.refuse
    assert any("allow_overprivileged_token" in line for line in report.log_lines())


def test_sdn_use_with_the_switch_off_is_refused_on_every_path() -> None:
    """Mutant: a bridge path accepted without the switch."""
    for path in (BRIDGE, "/sdn/zones/z1", "/"):
        perms = {"/nodes/pve1": {"Sys.Audit": 1}, path: {"SDN.Use": 1}}
        report = check(perms, clone=False, storages=None, tier="read")
        assert (FindingKind.NOT_NEEDED, "SDN.Use") in kinds(report)
        assert report.refuse


def test_without_sdn_use_the_one_info_line_is_given_and_nothing_is_refused() -> None:
    """Mutants: the line missing; the line a warning; the line refuses."""
    report = check(without(BRIDGE))
    assert [(f.kind, f.severity) for f in report.findings] == [
        (FindingKind.CLONE_NETWORK_MISSING, Severity.INFO)
    ]
    assert not report.refuse
    assert [f.describe() for f in report.info_findings] == [INFO_TEXT]
    assert report.warning_findings == ()
    assert report.log_lines()[-1].endswith("INFO: " + INFO_TEXT)


def test_a_held_sdn_use_silences_the_info_line() -> None:
    """Mutant: the line always given."""
    assert check(BASE).info_findings == ()
    perms = without(BRIDGE)
    perms["/sdn/zones/z1"] = {"SDN.Use": 1}  # a zone: a warning, no info
    assert check(perms).info_findings == ()


def test_the_info_line_is_not_given_with_the_switch_off() -> None:
    report = check(without(BRIDGE), clone=False, storages=None, tier="destructive")
    assert report.info_findings == ()
    assert all(f.kind is not FindingKind.CLONE_NETWORK_MISSING for f in report.findings)


def test_the_texts_name_no_path_and_no_identifier() -> None:
    """Ruling 1.2: fixed ASCII text. Mutant: the path or the privilege appended."""
    perms = without(BRIDGE)
    perms["/sdn/zones/secretzone"] = {"SDN.Use": 1}
    perms["/vms/987"] = {"SDN.Use": 1}
    text = "\n".join(check(perms).log_lines())
    assert "secretzone" not in text
    assert "987" not in text


def test_the_severity_table_has_the_three_new_kinds() -> None:
    assert SEVERITY[FindingKind.CLONE_NETWORK_ZONE] is Severity.WARN
    assert SEVERITY[FindingKind.CLONE_NETWORK_PATH] is Severity.REFUSE
    assert SEVERITY[FindingKind.CLONE_NETWORK_MISSING] is Severity.INFO
    assert SEVERITY[FindingKind.CLONE_MISSING] is Severity.WARN


def test_the_order_of_the_lines_is_refused_then_warnings_then_info() -> None:
    perms = without(BRIDGE)
    perms["/"] = {"SDN.Use": 1}  # refused
    perms["/pool/mcp"].pop("VM.Clone")  # warning (VM.Clone missing)
    lines = check(perms).log_lines()
    marks = [line.split(": ", 1)[1].split(":", 1)[0] for line in lines]
    assert marks == sorted(marks, key={"REFUSED": 0, "WARNING": 1, "INFO": 2}.__getitem__)


# ---------------------------------------------------------------- through start-up (the wiring)


def _env(tmp_path: Path, canary: SecretCanary, extra: str) -> dict[str, str]:
    path = tmp_path / "config.toml"
    path.write_text(
        'base_url = "https://pve.test:8006"\ntoken_id = "mcp@pve!read"\ntier = "destructive"\n'
        + 'allowed_storages = ["vmdisks"]\nallowed_vmids = [100]\n'
        + extra,
        encoding="utf-8",
    )
    path.chmod(0o600)
    return {"PROXMOX_MCP_CONFIG": str(path), "PROXMOX_MCP_TOKEN_SECRET": canary.secret}


async def _start(fake: FakePVE, env: dict[str, str], err: io.StringIO) -> None:
    started = await startup(environ=env, transport=fake.transport, stderr=err)
    await started.aclose()


async def test_the_server_passes_the_switch_to_the_check(
    fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path
) -> None:
    """Mutant: `startup` does not pass `clone_tools`: the clone token is refused."""
    fake_pve.state.permissions = {k: dict(v) for k, v in BASE.items()}
    err = io.StringIO()
    await _start(fake_pve, _env(tmp_path, secret_canary, "clone_tools = true\n"), err)
    assert "REFUSED" not in err.getvalue()
    assert "clone_tools = true" in err.getvalue()  # the one configuration warning


async def test_the_clone_token_is_refused_with_the_switch_off(
    fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path
) -> None:
    fake_pve.state.permissions = {k: dict(v) for k, v in BASE.items()}
    with pytest.raises(StartupError) as ei:
        await _start(fake_pve, _env(tmp_path, secret_canary, ""), io.StringIO())
    assert ei.value.exit_code is ExitCode.TOKEN_REFUSED


async def test_sdn_use_on_the_root_stops_the_start_up(
    fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path
) -> None:
    fake_pve.state.permissions = {**{k: dict(v) for k, v in BASE.items()}, "/": {"SDN.Use": 1}}
    err = io.StringIO()
    with pytest.raises(StartupError) as ei:
        await _start(fake_pve, _env(tmp_path, secret_canary, "clone_tools = true\n"), err)
    assert ei.value.exit_code is ExitCode.TOKEN_REFUSED
    assert REFUSED_TEXT in err.getvalue()


async def test_a_refused_path_still_stops_the_start_up_when_a_zone_is_also_granted(
    fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path
) -> None:
    """T-268: the duplicate zone line goes, the refusal does not (mutant: the refusal lost)."""
    fake_pve.state.permissions = {
        **{k: dict(v) for k, v in BASE.items()},
        "/": {"SDN.Use": 1},
        "/sdn/zones/z1": {"SDN.Use": 1},
    }
    err = io.StringIO()
    with pytest.raises(StartupError) as ei:
        await _start(fake_pve, _env(tmp_path, secret_canary, "clone_tools = true\n"), err)
    assert ei.value.exit_code is ExitCode.TOKEN_REFUSED
    assert REFUSED_TEXT in err.getvalue()
    assert ZONE_TEXT not in err.getvalue()


async def test_the_start_up_shows_the_info_line_and_starts(
    fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path
) -> None:
    fake_pve.state.permissions = without(BRIDGE)
    err = io.StringIO()
    await _start(fake_pve, _env(tmp_path, secret_canary, "clone_tools = true\n"), err)
    assert INFO_TEXT in err.getvalue()
    assert "REFUSED" not in err.getvalue()


# ---------------------------------------------------- the mixed-content warning (F-6)

BACKUP_ONLY_TEXT = "The backup privilege (Datastore.AllocateSpace) also lets"
BOTH_TEXT = "whichever of backup_tools and clone_tools is on"
MIXED = "1 listed storage(s) hold both backup and guest-disk content."


def _vmdisks_content(fake: FakePVE, content: str) -> None:
    """The fake has no ``vmdisks`` storage: add a copy of ``local`` with this content."""
    for rows in fake.state.storage.values():
        local = next(r for r in rows if r["storage"] == "local")
        rows.append({**local, "storage": "vmdisks", "content": content})


async def _storage_lines(
    fake: FakePVE, canary: SecretCanary, tmp_path: Path, extra: str, content: str
) -> list[str]:
    perms = {k: dict(v) for k, v in BASE.items()}
    if "backup_tools" in extra:
        perms["/vms/100"] = {"VM.Backup": 1}
    if "clone_tools" not in extra:  # the clone privileges are refused with their switch off
        perms["/pool/mcp"].pop("VM.Clone")
        perms.pop(BRIDGE)
    fake.state.permissions = perms
    _vmdisks_content(fake, content)
    err = io.StringIO()
    await _start(fake, _env(tmp_path, canary, extra), err)
    return [ln for ln in err.getvalue().splitlines() if "storage(s)" in ln]


async def test_the_clone_switch_alone_gets_the_mixed_content_warning_naming_both_switches(
    fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path
) -> None:
    """Mutants: the switch does not start the storage read; the old text names the backup
    privilege only; the storage name is written."""
    lines = await _storage_lines(
        fake_pve, secret_canary, tmp_path, "clone_tools = true\n", "backup,images"
    )
    assert len(lines) == 1
    assert MIXED in lines[0]
    assert BOTH_TEXT in lines[0]
    assert BACKUP_ONLY_TEXT not in lines[0]
    assert "vmdisks" not in lines[0]


async def test_both_switches_get_the_warning_once_with_the_text_for_both(
    fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path
) -> None:
    lines = await _storage_lines(
        fake_pve, secret_canary, tmp_path, "clone_tools = true\nbackup_tools = true\n",
        "backup,rootdir",
    )  # fmt: skip
    assert len(lines) == 1
    assert BOTH_TEXT in lines[0]


async def test_the_backup_switch_alone_keeps_its_own_text(
    fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path
) -> None:
    lines = await _storage_lines(
        fake_pve, secret_canary, tmp_path, "backup_tools = true\n", "backup,images"
    )
    assert len(lines) == 1
    assert BACKUP_ONLY_TEXT in lines[0]
    assert BOTH_TEXT not in lines[0]


async def test_a_clone_storage_that_holds_one_kind_is_silent(
    fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path
) -> None:
    assert not await _storage_lines(
        fake_pve, secret_canary, tmp_path, "clone_tools = true\n", "images,rootdir"
    )
