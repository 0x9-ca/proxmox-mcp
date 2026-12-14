"""scripts/lab/pve-lab.sh against stub qm/pct/pveum/pvesh/pveam executables (T-140).

The stubs (``fake_pve_cli.py``) keep their state in a JSON file and log every call, so the
tests assert the exact commands issued, the refusals, and that teardown only ever touches
guests that are in the lab range, on this node, in the lab pool and tagged ``mcp-lab``.
Nothing here talks to a real Proxmox; what that leaves unverified is listed in
``scripts/lab/README.md``.

Set ``PVE_LAB_SCRIPT`` to run a different copy of the script (used for mutation proofs).
"""

# ruff: noqa: S603
from __future__ import annotations

import json
import os
import platform
import py_compile
import re
import shutil
import stat
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = Path(os.environ.get("PVE_LAB_SCRIPT", str(REPO / "scripts" / "lab" / "pve-lab.sh")))
FAKE = Path(__file__).resolve().parent / "fake_pve_cli.py"
SECRET = "deadbeef-1234-5678-9abc-0123456789ab"  # noqa: S105  (a stub secret)
MARK = "proxmox-mcp test lab (pve-lab.sh) disposable"
TOOLS = ("qm", "pct", "pveum", "pvesh", "pveam", "dpkg")
TIERS = ("read", "lifecycle", "destructive")
LONG_SNAP = "longsnap-0123456789abcdefghijklmnopqrstu"
TEMPLATE = "local:vztmpl/alpine-3.20-default_20240908_amd64.tar.xz"
# A newer template for another architecture: sorting by version alone would pick it.
TEMPLATE_ARM = "local:vztmpl/alpine-3.24-default_20261105_arm64.tar.xz"

Call = tuple[str, ...]


@dataclass
class Result:
    code: int
    out: str
    err: str


@dataclass
class Lab:
    root: Path
    env: dict[str, str] = field(default_factory=dict)

    @property
    def state_file(self) -> Path:
        return self.root / "state.json"

    @property
    def log_file(self) -> Path:
        return self.root / "calls.log"

    @property
    def secrets(self) -> Path:
        return self.root / "secrets"

    def state(self) -> dict[str, Any]:
        return json.loads(self.state_file.read_text())  # type: ignore[no-any-return]

    def update(self, **kw: Any) -> None:
        s = self.state()
        s.update(kw)
        self.state_file.write_text(json.dumps(s))

    def add_guest(
        self,
        vmid: int,
        name: str,
        *,
        kind: str = "qemu",
        tags: str = "",
        pool: str = "",
        node: str = "pve1",
        status: str = "stopped",
        protection: str = "",
    ) -> None:
        s = self.state()
        conf: dict[str, str] = {}
        if tags:
            conf["tags"] = tags
        if protection:
            conf["protection"] = protection
        s["guests"][str(vmid)] = {
            "type": kind,
            "node": node,
            "name": name,
            "status": status,
            "pool": pool,
            "config": conf,
            "snapshots": [],
        }
        self.state_file.write_text(json.dumps(s))

    def run(
        self, *args: str, stdin: str = "", env: dict[str, str] | None = None, secrets: bool = True
    ) -> Result:
        full = [str(SCRIPT), *args]
        if secrets and "--secrets-dir" not in args:
            full += ["--secrets-dir", str(self.secrets)]
        e = {**self.env, **(env or {})}
        p = subprocess.run(
            ["/bin/bash", *full], input=stdin, capture_output=True, text=True, env=e, timeout=60
        )
        return Result(p.returncode, p.stdout, p.stderr)

    def calls(self) -> list[Call]:
        if not self.log_file.exists():
            return []
        return [tuple(line.split("\t")) for line in self.log_file.read_text().splitlines()]

    def mutating(self) -> list[Call]:
        return [c for c in self.calls() if is_mutating(c)]

    def reset_log(self) -> None:
        self.log_file.write_text("")


def is_mutating(c: Call) -> bool:
    tool, rest = c[0], c[1:]
    if tool in {"pvesh", "dpkg"}:
        return False
    if tool == "pveam":
        return rest[0] in {"update", "download"}
    if tool == "pveum":
        return not (
            rest[-1:] == ("list",)
            or "list" in rest[:3]
            or rest[:3] == ("user", "token", "permissions")
        )
    return rest[0] not in {"config", "status", "listsnapshot"}


@pytest.fixture(scope="session")
def fake_cli(tmp_path_factory: pytest.TempPathFactory) -> str:
    """The stub, compiled once: it starts over a hundred times in one teardown, and a
    script run from source is compiled again on every start (T-204)."""
    target = tmp_path_factory.mktemp("fake-pve") / "fake_pve_cli.pyc"
    py_compile.compile(str(FAKE), cfile=str(target), doraise=True)
    return str(target)


@pytest.fixture
def lab(tmp_path: Path, fake_cli: str) -> Lab:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for t in TOOLS:
        w = bindir / t
        w.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I -S "{fake_cli}" {t} "$@"\n')
        w.chmod(0o755)
    root = tmp_path / "lab"
    root.mkdir()
    state: dict[str, Any] = {
        "node": "pve1",
        "nodes": ["pve1"],
        "clustered": False,
        "guests": {},
        "pools": {},
        "users": {},
        "roles": {},
        "acls": [],
        "templates": [TEMPLATE, TEMPLATE_ARM],
        "available": [
            "alpine-3.19-default_20240207_amd64.tar.xz",
            "alpine-3.20-default_20240908_amd64.tar.xz",
            "alpine-3.24-default_20261105_arm64.tar.xz",
            "alpine-3.20-default_20240908_arm64.tar.xz",
        ],
        "storages": {"local-lvm": "images,rootdir", "local": "iso,vztmpl,backup"},
        "isos": ["local:iso/alpine-virt-3.20.iso"],
    }
    (root / "state.json").write_text(json.dumps(state))
    env = {
        "PATH": f"{bindir}:/usr/bin:/bin",
        "HOME": str(tmp_path),
        "FAKE_STATE": str(root / "state.json"),
        "FAKE_LOG": str(root / "calls.log"),
        "FAKE_SECRET": SECRET,
        "PVE_LAB_SKIP_ROOT_CHECK": "1",
        "PVE_LAB_NODE": "pve1",
    }
    return Lab(root, env)


_BUILT: dict[tuple[str, ...], tuple[Result, str, str, Path]] = {}


def setup_ok(lab: Lab, *extra: str) -> Result:
    """Run ``setup --yes``. A second lab in the same pristine state replays the first run's
    outcome (state, call log, secret files) instead of re-running ~100 stub processes; the
    stubs and the script are deterministic, so this is the same result at a fraction of the
    time. Anything not pristine (a test that pre-seeded state or ran something) runs for real.
    """
    pristine = not lab.log_file.exists() and not lab.secrets.exists()
    key = (str(SCRIPT), lab.state_file.read_text(), *extra)
    if pristine and key in _BUILT:
        r0, state, log, snap = _BUILT[key]
        old_root, new_root = str(snap.parent.parent / "lab"), str(lab.root)
        lab.state_file.write_text(state.replace(old_root, new_root))
        lab.log_file.write_text(log.replace(old_root, new_root))
        shutil.copytree(snap, lab.secrets)
        return Result(
            r0.code, r0.out.replace(old_root, new_root), r0.err.replace(old_root, new_root)
        )
    r = lab.run("setup", "--yes", *extra)
    assert r.code == 0, r.err + r.out
    if pristine and lab.secrets.exists():
        snap = lab.root.parent / f"snap{len(_BUILT)}" / "secrets"
        snap.parent.mkdir()
        shutil.copytree(lab.secrets, snap)
        _BUILT[key] = (
            r,
            lab.state_file.read_text(),
            lab.log_file.read_text() if lab.log_file.exists() else "",
            snap,
        )
    return r


VMIDS = {
    "lab-vm-stopped": 9100,
    "lab-vm-running": 9101,
    "lab-vm-protected": 9102,
    "lab-vm-snap-ram": 9103,
    "lab-vm-snap-noram": 9104,
    "lab-vm-longsnap": 9105,
    "lab-ct-stopped": 9110,
    "lab-ct-running": 9111,
    "lab-ct-protected": 9112,
    "lab-ct-snap-stopped": 9113,
    "lab-ct-snap-running": 9114,
}


def lab_guard_ok(lab: Lab) -> set[str]:
    return {str(i) for i in VMIDS.values()} & set(lab.state()["guests"])


# ------------------------------------------------------------------------------ static
def test_script_is_plain_bash_with_strict_mode_and_no_dangerous_constructs() -> None:
    text = SCRIPT.read_text()
    assert text.startswith("#!/usr/bin/env bash\n")
    assert "\nset -euo pipefail\n" in text
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    for banned in (
        "rm -rf",
        "rm -fr",
        "rm -r ",
        "curl",
        "wget",
        "eval ",
        "nc -l",
        "set -x",
    ):
        assert banned not in code, banned
    assert re.search(r"\|\s*(ba|da)?sh\b", code) is None, "nothing is piped to a shell"
    assert subprocess.run(["/bin/bash", "-n", str(SCRIPT)], check=False).returncode == 0


def test_shellcheck_clean() -> None:
    sc = shutil.which("shellcheck")
    if sc is None:
        # The dev group's shellcheck-py marker (pyproject.toml) leaves out Linux
        # on other machines: there only a system shellcheck can run this. Where
        # the package is expected, a missing binary is a failure, not a skip.
        if sys.platform == "linux" and platform.machine() != "x86_64":
            pytest.skip(f"no pinned shellcheck for {platform.machine()}; install shellcheck")
        pytest.fail("shellcheck is not on PATH; run `uv sync --locked`")
    others = sorted((REPO / "scripts").glob("*.sh"))
    p = subprocess.run(
        [sc, "-x", str(SCRIPT), *map(str, others)], capture_output=True, text=True, check=False
    )
    assert p.returncode == 0, p.stdout


def test_help_and_bad_usage(lab: Lab) -> None:
    assert lab.run("--help", secrets=False).code == 0
    assert lab.run(secrets=False).code != 0
    assert lab.run("explode", secrets=False).code != 0
    assert lab.run("setup", "teardown").code != 0
    assert lab.calls() == []


def test_refuses_without_root_when_check_not_skipped(lab: Lab) -> None:
    r = lab.run("status", env={"PVE_LAB_SKIP_ROOT_CHECK": "0"})
    if os.geteuid() != 0:
        assert r.code != 0
        assert "run as root" in r.err
        assert lab.calls() == []


@pytest.mark.parametrize(
    "args",
    [
        ("--range", "9100-9110"),  # too small
        ("--range", "50-300"),  # below 100
        ("--range", "9100"),  # not LO-HI
        ("--range", "9199-9100"),
        ("--pool", "bad pool"),
        ("--pool", "../x"),
        ("--user", "root@pam"),
        ("--user", "mcp-lab"),
        ("--secrets-dir", "/root"),
        ("--secrets-dir", "/root/"),
        ("--secrets-dir", "//root"),
        ("--secrets-dir", "/root/."),
        ("--secrets-dir", "/root/.ssh"),
        ("--secrets-dir", "/root/x/../y"),
        ("--secrets-dir", "/etc/pve/priv"),
        ("--secrets-dir", "relative/dir"),
        ("--secrets-dir", "/"),
        ("--token-days", "0"),
        ("--template", "local:vztmpl/debian-12.tar.zst"),
        ("--iso", "local:iso/../../etc/passwd"),
    ],
)
def test_invalid_settings_are_refused_before_any_command(lab: Lab, args: tuple[str, ...]) -> None:
    r = lab.run("setup", "--yes", *args)
    assert r.code != 0
    assert lab.calls() == []


# ----------------------------------------------------------------------------- dry run
def test_dry_run_changes_nothing_and_shows_the_plan(lab: Lab) -> None:
    before = lab.state_file.read_text()
    r = lab.run("setup", "--dry-run")
    assert r.code == 0, r.err
    assert lab.state_file.read_text() == before
    assert lab.mutating() == []
    assert not lab.secrets.exists()
    assert "[dry-run] qm create 9100 --name lab-vm-stopped" in r.out
    assert "[dry-run] pveum pool add mcp-lab" in r.out
    assert "[dry-run] pveum user token add mcp-lab@pve read" in r.out
    assert SECRET not in r.out + r.err


def test_dry_run_with_missing_template_does_not_download(lab: Lab) -> None:
    lab.update(templates=[])
    r = lab.run("setup", "--dry-run")
    assert r.code == 0, r.err
    assert not [c for c in lab.calls() if c[0] == "pveam" and c[1] in {"update", "download"}]


def test_teardown_dry_run_changes_nothing(lab: Lab) -> None:
    setup_ok(lab)
    before = lab.state_file.read_text()
    lab.reset_log()
    r = lab.run("teardown", "--dry-run")
    assert r.code == 0, r.err
    assert lab.state_file.read_text() == before
    assert lab.mutating() == []
    assert "[dry-run] qm destroy 9100" in r.out


# ------------------------------------------------------------------------------ setup
def test_setup_issues_the_documented_access_control_commands(lab: Lab) -> None:
    setup_ok(lab)
    calls = lab.mutating()
    roles = {
        "MCPPoolAudit": "Pool.Audit",
        "MCPLabNodeAudit": "Sys.Audit",
        "MCPLabStorageAudit": "Datastore.Audit",
        "MCPLabGuestRead": "VM.Audit",
        "MCPLabGuestLifecycle": "VM.Audit,VM.PowerMgmt,VM.Snapshot",
        "MCPLabGuestDestructive": (
            "VM.Audit,VM.PowerMgmt,VM.Snapshot,VM.Snapshot.Rollback,VM.Allocate,"
            "VM.Config.Options,VM.Config.CPU,VM.Config.Memory"
        ),
    }
    for role, privs in roles.items():
        assert ("pveum", "role", "add", role, "--privs", privs) in calls
    assert ("pveum", "user", "add", "mcp-lab@pve", "--comment", MARK) in calls
    assert ("pveum", "pool", "add", "mcp-lab", "--comment", MARK) in calls
    # no password, no privsep 0 tokens
    assert not [c for c in calls if "--password" in c]
    adds = [c for c in calls if c[:4] == ("pveum", "user", "token", "add")]
    assert [c[5] for c in adds] == list(TIERS)
    for c in adds:
        assert c[4] == "mcp-lab@pve"
        assert c[6:8] == ("--privsep", "1")
        exp = int(c[c.index("--expire") + 1])
        assert abs(exp - (time.time() + 30 * 86400)) < 3600

    acls = {c[3:] for c in calls if c[:3] == ("pveum", "acl", "modify")}
    user = "mcp-lab@pve"
    want: set[tuple[str, ...]] = {
        ("/pool/mcp-lab", "--users", user, "--roles", "MCPLabGuestDestructive"),
        ("/pool/mcp-lab", "--users", user, "--roles", "MCPPoolAudit"),
        ("/nodes/pve1", "--users", user, "--roles", "MCPLabNodeAudit"),
        ("/storage/local-lvm", "--users", user, "--roles", "MCPLabStorageAudit"),
    }
    for tier, role in zip(
        TIERS, ("MCPLabGuestRead", "MCPLabGuestLifecycle", "MCPLabGuestDestructive"), strict=True
    ):
        tid = f"{user}!{tier}"
        want |= {
            ("/pool/mcp-lab", "--tokens", tid, "--roles", role),
            ("/pool/mcp-lab", "--tokens", tid, "--roles", "MCPPoolAudit"),
            ("/nodes/pve1", "--tokens", tid, "--roles", "MCPLabNodeAudit"),
            ("/storage/local-lvm", "--tokens", tid, "--roles", "MCPLabStorageAudit"),
        }
    assert acls == want
    # Sys.Audit never on a guest path; no ACL on / or /vms.
    assert not [a for a in acls if a[0] in {"/", "/vms", "/pool", "/access", "/storage"}]
    assert not [c for c in calls if c[0] == "pveum" and "root@pam" in " ".join(c)]


def test_setup_creates_exact_vm_and_ct_commands(lab: Lab) -> None:
    setup_ok(lab)
    calls = lab.mutating()
    assert (
        "qm",
        "create",
        "9100",
        "--name",
        "lab-vm-stopped",
        "--memory",
        "64",
        "--cores",
        "1",
        "--ostype",
        "l26",
        "--scsihw",
        "virtio-scsi-single",
        "--scsi0",
        "local-lvm:1",
        "--boot",
        "order=scsi0",
        "--tags",
        "mcp-lab",
        "--pool",
        "mcp-lab",
        "--description",
        MARK,
        "--onboot",
        "0",
    ) in calls
    assert (
        "pct",
        "create",
        "9110",
        TEMPLATE,
        "--hostname",
        "lab-ct-stopped",
        "--memory",
        "64",
        "--swap",
        "0",
        "--cores",
        "1",
        "--rootfs",
        "local-lvm:1",
        "--unprivileged",
        "1",
        "--tags",
        "mcp-lab",
        "--pool",
        "mcp-lab",
        "--description",
        MARK,
        "--onboot",
        "0",
    ) in calls
    creates = [c for c in calls if c[0] in {"qm", "pct"} and c[1] == "create"]
    assert len(creates) == 11
    for c in creates:
        assert not any(a.startswith("--net") for a in c), "guests must have no NIC"
        assert not any(a.startswith(("--hostpci", "--usb", "--serial", "--parallel")) for a in c)
        mem = int(c[c.index("--memory") + 1])
        assert 64 <= mem <= 256
        assert 9100 <= int(c[2]) <= 9199
        assert c[c.index("--tags") + 1] == "mcp-lab"
        assert c[c.index("--pool") + 1] == "mcp-lab"
    # every guest-affecting command stays in the range
    for c in calls:
        if c[0] in {"qm", "pct"}:
            assert 9100 <= int(c[2]) <= 9199, c


def test_setup_builds_the_guest_set(lab: Lab) -> None:
    setup_ok(lab)
    s = lab.state()
    guests = s["guests"]
    assert set(guests) == {str(v) for v in VMIDS.values()}
    for g in guests.values():
        assert g["pool"] == "mcp-lab"
        assert g["config"]["tags"] == "mcp-lab"
    status = {n: guests[str(v)]["status"] for n, v in VMIDS.items()}
    assert status["lab-vm-running"] == "running"
    assert status["lab-ct-running"] == "running"
    assert status["lab-ct-snap-running"] == "running"
    assert (
        status["lab-vm-stopped"]
        == status["lab-vm-snap-ram"]
        == status["lab-ct-stopped"]
        == "stopped"
    )
    for n in ("lab-vm-protected", "lab-ct-protected"):
        assert guests[str(VMIDS[n])]["config"]["protection"] == "1"
        assert guests[str(VMIDS[n])]["status"] == "stopped"
    ram = guests["9103"]
    assert ram["snapshots"] == ["ram"]
    assert ram["ram_snapshots"] == ["ram"]
    assert ram["status"] == "stopped", "left stopped so rollback visibly starts it"
    assert guests["9104"]["snapshots"] == ["plain"]
    assert not guests["9104"].get("ram_snapshots")
    assert guests["9105"]["snapshots"] == [LONG_SNAP]
    assert len(LONG_SNAP) == 40
    assert guests["9113"]["snapshots"] == ["plain"]
    assert guests["9114"]["snapshots"] == ["plain"]
    # a running container is started before its snapshot is taken
    ct = [c[:2] for c in lab.mutating() if c[0] == "pct" and c[2] == "9114"]
    assert ct.index(("pct", "start")) < ct.index(("pct", "snapshot"))
    # the RAM snapshot is taken on a running VM, and the VM is stopped afterwards
    seq = [c[:3] for c in lab.mutating() if c[0] == "qm" and c[2] == "9103"]
    assert (
        seq.index(("qm", "start", "9103"))
        < seq.index(("qm", "snapshot", "9103"))
        < seq.index(("qm", "stop", "9103"))
    )


def test_setup_is_ordered_pool_before_guests_and_acls_after_tokens(lab: Lab) -> None:
    setup_ok(lab)
    calls = lab.mutating()
    idx = {c: i for i, c in enumerate(calls)}

    def first(pred: Any) -> int:
        return next(i for i, c in enumerate(calls) if pred(c))

    assert first(lambda c: c[:3] == ("pveum", "pool", "add")) < first(
        lambda c: c[:2] == ("qm", "create")
    )
    assert first(lambda c: c[:3] == ("pveum", "role", "add")) < first(
        lambda c: c[:3] == ("pveum", "acl", "modify")
    )
    assert first(lambda c: c[:4] == ("pveum", "user", "token", "add")) < first(
        lambda c: c[:3] == ("pveum", "acl", "modify")
    )
    assert idx


def test_token_secrets_go_to_0600_files_and_are_never_shown(lab: Lab) -> None:
    r = setup_ok(lab)
    assert stat.S_IMODE(lab.secrets.stat().st_mode) == 0o700
    for tier in TIERS:
        f = lab.secrets / f"token-{tier}.secret"
        assert stat.S_IMODE(f.stat().st_mode) == 0o600
        assert f.read_text() == SECRET
        assert str(f) in r.out
        assert f"export --tier {tier}" in r.out
    assert SECRET not in r.out + r.err
    assert not [c for c in lab.calls() if SECRET in " ".join(c)]
    assert not list(lab.secrets.glob("*.tmp*"))


def test_secrets_dir_with_loose_mode_or_symlink_is_refused(lab: Lab, tmp_path: Path) -> None:
    lab.secrets.mkdir(mode=0o755)
    lab.secrets.chmod(0o755)
    r = lab.run("setup", "--yes")
    assert r.code != 0
    assert "0700" in r.err
    assert lab.mutating() == []
    lab.secrets.rmdir()
    target = tmp_path / "elsewhere"
    target.mkdir()
    lab.secrets.symlink_to(target)
    r = lab.run("setup", "--yes")
    assert r.code != 0
    assert "symlink" in r.err
    assert lab.mutating() == []
    assert list(target.iterdir()) == []


def test_unexpected_token_output_is_not_echoed(lab: Lab) -> None:
    r = lab.run("setup", "--yes", env={"FAKE_SECRET": "not-a-uuid-but-secret-looking-ZZZ"})
    assert r.code != 0
    assert "ZZZ" not in r.out + r.err
    assert not list(lab.secrets.glob("*.secret"))


def test_setup_is_idempotent(lab: Lab) -> None:
    setup_ok(lab)
    state_before = lab.state_file.read_text()
    secrets_before = {t: (lab.secrets / f"token-{t}.secret").read_text() for t in TIERS}
    lab.reset_log()
    r = lab.run("setup", "--yes")
    assert r.code == 0, r.err
    kinds = {c[:3] for c in lab.mutating()}
    assert not [
        c
        for c in lab.mutating()
        if c[1] in {"create", "snapshot", "destroy"} or c[2:4] == ("token", "add")
    ]
    assert not [
        c for c in lab.mutating() if c[:3] in {("pveum", "role", "add"), ("pveum", "user", "add")}
    ]
    assert lab.state_file.read_text() == state_before
    assert secrets_before == {t: (lab.secrets / f"token-{t}.secret").read_text() for t in TIERS}
    assert kinds <= {("pveum", "acl", "modify")}


def test_setup_completes_a_half_made_lab(lab: Lab) -> None:
    setup_ok(lab)
    s = lab.state()
    del s["guests"]["9104"]
    s["guests"]["9103"]["snapshots"] = []
    s["guests"]["9101"]["status"] = "stopped"
    lab.state_file.write_text(json.dumps(s))
    lab.reset_log()
    setup_ok(lab)
    s = lab.state()
    assert s["guests"]["9104"]["snapshots"] == ["plain"]
    assert s["guests"]["9103"]["snapshots"] == ["ram"]
    assert s["guests"]["9103"]["status"] == "stopped"
    assert s["guests"]["9101"]["status"] == "running"
    assert not [c for c in lab.mutating() if c[:2] == ("pct", "create")]


def test_lost_secret_file_recreates_only_that_token(lab: Lab) -> None:
    setup_ok(lab)
    (lab.secrets / "token-lifecycle.secret").unlink()
    lab.reset_log()
    r = lab.run("setup", "--yes")
    assert r.code == 0, r.err
    cmds = [c for c in lab.mutating() if c[:3] == ("pveum", "user", "token")]
    assert [(c[3], c[5]) for c in cmds] == [("delete", "lifecycle"), ("add", "lifecycle")]
    assert (lab.secrets / "token-lifecycle.secret").read_text() == SECRET


def test_verification_failure_is_reported_and_exits_nonzero(lab: Lab) -> None:
    r = lab.run("setup", "--yes", env={"FAKE_BAD": "sysaudit-pool"})
    assert r.code != 0
    assert "Sys.Audit on /pool/mcp-lab" in r.err
    assert "Lab ready" not in r.out


def test_verification_checks_each_token_with_pveum(lab: Lab) -> None:
    setup_ok(lab)
    perms = [
        c for c in lab.calls() if c[:3] == ("pveum", "user", "token") and c[3] == "permissions"
    ]
    assert [c[5] for c in perms] == list(TIERS)


def test_effective_permissions_are_exactly_the_tier(lab: Lab) -> None:
    """The stub computes token ∩ user per path from the ACLs the script set."""
    setup_ok(lab)
    out = subprocess.run(
        [
            str(Path(lab.env["PATH"].split(":")[0]) / "pveum"),
            "user",
            "token",
            "permissions",
            "mcp-lab@pve",
            "read",
            "--output-format",
            "json",
        ],
        capture_output=True,
        text=True,
        env=lab.env,
        check=True,
    ).stdout
    perms = json.loads(out)
    assert perms["/nodes/pve1"] == {"Sys.Audit": 1}
    assert perms["/storage/local-lvm"] == {"Datastore.Audit": 1}
    assert perms["/pool/mcp-lab"] == {"VM.Audit": 1, "Pool.Audit": 1}
    assert "/" not in perms
    assert "/vms" not in perms


# ----------------------------------------------------------------------------- refusals
def assert_refused_untouched(lab: Lab, r: Result, *mentions: str) -> None:
    assert r.code != 0
    assert lab.mutating() == [], lab.mutating()
    for m in mentions:
        assert m in r.err, r.err


def test_setup_refuses_when_range_holds_an_untagged_guest(lab: Lab) -> None:
    lab.add_guest(9150, "someones-vm")
    r = lab.run("setup", "--yes")
    assert_refused_untouched(lab, r, "9150", "someones-vm", "not in pool mcp-lab")


def test_setup_refuses_guest_with_tag_but_other_pool(lab: Lab) -> None:
    lab.update(pools={"other": ""})
    lab.add_guest(9120, "x", tags="mcp-lab", pool="other")
    assert_refused_untouched(lab, lab.run("setup", "--yes"), "9120", "not in pool mcp-lab")


def test_setup_refuses_guest_in_pool_without_tag(lab: Lab) -> None:
    lab.update(pools={"mcp-lab": MARK})
    lab.add_guest(9130, "x", pool="mcp-lab")
    assert_refused_untouched(lab, lab.run("setup", "--yes"), "9130", "lacks the tag")


def test_setup_refuses_lab_guest_on_another_node_and_says_cluster(lab: Lab) -> None:
    lab.update(nodes=["pve1", "pve2"], clustered=True, pools={"mcp-lab": MARK})
    lab.add_guest(9140, "x", tags="mcp-lab", pool="mcp-lab", node="pve2")
    assert_refused_untouched(lab, lab.run("setup", "--yes"), "9140", "pve2", "cluster")


def test_setup_refuses_every_overlap_not_just_the_first(lab: Lab) -> None:
    lab.add_guest(9100, "a")
    lab.add_guest(9199, "b", kind="lxc")
    assert_refused_untouched(lab, lab.run("setup", "--yes"), "9100", "9199")


def test_guests_outside_the_range_do_not_block_setup(lab: Lab) -> None:
    lab.add_guest(9200, "neighbour")
    lab.add_guest(9099, "neighbour2")
    setup_ok(lab)
    assert "9200" in lab.state()["guests"]
    assert "9099" in lab.state()["guests"]


def test_clustered_node_without_overlap_warns_but_proceeds(lab: Lab) -> None:
    lab.update(nodes=["pve1", "pve2"], clustered=True)
    r = setup_ok(lab)
    assert "cluster-wide" in r.err


def test_setup_refuses_foreign_user_and_pool(lab: Lab) -> None:
    lab.update(users={"mcp-lab@pve": {"comment": "mine", "tokens": {}}})
    assert_refused_untouched(
        lab, lab.run("setup", "--yes"), "mcp-lab@pve", "not created by this script"
    )
    lab.update(users={}, pools={"mcp-lab": "someone else's pool"})
    assert_refused_untouched(
        lab, lab.run("setup", "--yes"), "pool mcp-lab", "not created by this script"
    )


def test_setup_does_not_touch_real_roles(lab: Lab) -> None:
    lab.update(roles={"MCPGuestRead": "VM.Audit", "MyRole": "Sys.Modify"})
    setup_ok(lab)
    assert [
        c
        for c in lab.mutating()
        if c[:2] == ("pveum", "role") and c[3] in {"MCPGuestRead", "MyRole"}
    ] == []


def test_lab_role_with_wrong_privileges_is_reset_not_trusted(lab: Lab) -> None:
    lab.update(roles={"MCPLabGuestRead": "VM.Audit,Sys.Modify"})
    setup_ok(lab)
    assert lab.state()["roles"]["MCPLabGuestRead"] == "VM.Audit"


# ------------------------------------------------------- MCPPoolAudit (T-206, SR-41 item 7)
def test_verification_needs_pool_audit_on_the_pool_itself(lab: Lab) -> None:
    r = lab.run("setup", "--yes", env={"FAKE_BAD": "no-pool-audit"})
    assert r.code != 0
    assert "Pool.Audit is missing on /pool/mcp-lab" in r.err
    assert "Lab ready" not in r.out


def test_setup_refuses_a_pool_audit_role_that_differs(lab: Lab) -> None:
    """The name is the setup guide's, not the lab's: never reset somebody's role."""
    lab.update(roles={"MCPPoolAudit": "Pool.Audit,VM.Audit"})
    assert_refused_untouched(lab, lab.run("setup", "--yes"), "role MCPPoolAudit exists")


def test_teardown_removes_the_pool_audit_acls_and_role(lab: Lab) -> None:
    setup_ok(lab)
    lab.reset_log()
    r = lab.run("teardown", "--yes")
    assert r.code == 0, r.err + r.out
    deleted = {
        c[3:6]
        for c in lab.mutating()
        if c[:3] == ("pveum", "acl", "delete") and c[-1] == "MCPPoolAudit"
    }
    assert deleted == {
        ("/pool/mcp-lab", "--users", "mcp-lab@pve"),
        *{("/pool/mcp-lab", "--tokens", f"mcp-lab@pve!{t}") for t in TIERS},
    }
    assert "MCPPoolAudit" not in lab.state()["roles"]


def test_a_pool_audit_role_from_the_setup_guide_is_kept(lab: Lab) -> None:
    lab.update(
        roles={"MCPPoolAudit": "Pool.Audit"},
        acls=[
            {
                "path": "/pool/mcp",
                "type": "user",
                "ugid": "mcp@pve",
                "roleid": "MCPPoolAudit",
                "propagate": 1,
            }
        ],
    )
    setup_ok(lab)
    assert not [c for c in lab.mutating() if c[:2] == ("pveum", "role") and c[3] == "MCPPoolAudit"]
    r = lab.run("teardown", "--yes")
    assert r.code == 0, r.err + r.out
    assert lab.state()["roles"] == {"MCPPoolAudit": "Pool.Audit"}
    assert [a["ugid"] for a in lab.state()["acls"]] == ["mcp@pve"]
    assert "KEPT role MCPPoolAudit" in r.out


def test_teardown_finds_a_lab_role_in_a_long_role_list(lab: Lab) -> None:
    """T229-1: `printf rows | grep -q` under pipefail fails when grep stops at the match.

    With the role near the top of a list far larger than a pipe holds, the writer is
    always still writing when grep exits, so the old line lost the role every time
    (with a short list it did so only now and then).
    """
    padding = {f"padding-role-{n:05d}": "VM.Audit" for n in range(40_000)}
    lab.update(roles={"MCPLabNodeAudit": "Sys.Audit", **padding})
    r = lab.run("teardown", "--yes")
    assert r.code == 0, r.err + r.out
    assert "MCPLabNodeAudit" not in lab.state()["roles"]
    assert len(lab.state()["roles"]) == len(padding)
    assert [c for c in lab.mutating() if c[:3] == ("pveum", "role", "delete")] == [
        ("pveum", "role", "delete", "MCPLabNodeAudit")
    ]


def test_no_pipeline_ends_in_an_early_exiting_grep() -> None:
    """`x | grep -q` under `set -o pipefail` fails when grep quits before x has finished (T229-1).

    Read the variable with a here-string instead (`grep -q ... <<<"$x"`, or `has_line`).
    """
    code = [ln for ln in SCRIPT.read_text().splitlines() if not ln.lstrip().startswith("#")]
    assert "set -euo pipefail" in code
    bad = [ln for ln in code if re.search(r"\|\s*grep\s+-[A-Za-z]*q", ln)]
    assert bad == []


def test_teardown_keeps_a_pool_audit_role_that_differs(lab: Lab) -> None:
    lab.update(roles={"MCPPoolAudit": "Pool.Audit,VM.Audit"})
    r = lab.run("teardown", "--yes")
    assert r.code == 0, r.err + r.out
    assert lab.state()["roles"] == {"MCPPoolAudit": "Pool.Audit,VM.Audit"}
    assert lab.mutating() == []


def test_setup_declined_confirmation_changes_nothing(lab: Lab) -> None:
    r = lab.run("setup", stdin="no\n")
    assert r.code != 0
    assert lab.mutating() == []
    r = lab.run("setup", stdin="")
    assert r.code != 0
    assert lab.mutating() == []


def test_unknown_storage_node_or_template_storage_is_refused(lab: Lab) -> None:
    assert_refused_untouched(lab, lab.run("setup", "--yes", "--storage", "nonesuch"), "nonesuch")
    assert_refused_untouched(lab, lab.run("setup", "--yes", env={"PVE_LAB_NODE": "ghost"}), "ghost")
    lab.update(storages={"local-lvm": "iso"})
    assert_refused_untouched(lab, lab.run("setup", "--yes"), "VM disks")


def _storage(lab: Lab, kind: str) -> None:
    lab.update(
        storages={"tank": "images,rootdir", "local": "iso,vztmpl,backup"},
        storage_types={"tank": kind},
    )


@pytest.mark.parametrize("dry_run", [False, True], ids=["run", "dry run"])
@pytest.mark.parametrize(
    ("kind", "args", "needle"),
    [
        ("dir", (), "cannot snapshot containers"),
        ("dir", ("--disk-format", "qcow2"), "cannot snapshot containers"),
        ("nfs", (), "cannot snapshot containers"),
        ("cifs", ("--no-lxc",), "add --disk-format qcow2"),
        ("dir", ("--no-lxc", "--disk-format", "raw"), "add --disk-format qcow2"),
        ("lvm", (), "cannot take the lab's snapshots"),
        ("lvm", ("--no-lxc", "--disk-format", "qcow2"), "cannot take the lab's snapshots"),
    ],
)
def test_a_storage_that_cannot_snapshot_is_refused_before_anything_is_made(
    lab: Lab, kind: str, args: tuple[str, ...], needle: str, dry_run: bool
) -> None:
    """F1: found on a fresh install, where setup stopped half-way."""
    _storage(lab, kind)
    mode = "--dry-run" if dry_run else "--yes"
    r = lab.run("setup", mode, "--storage", "tank", *args)
    assert_refused_untouched(lab, r, needle, "--storage ID")
    assert not lab.secrets.exists()


@pytest.mark.parametrize(
    ("kind", "args"),
    [
        ("lvmthin", ()),
        ("zfspool", ()),
        ("rbd", ()),
        ("btrfs", ()),
        ("dir", ("--no-lxc", "--disk-format", "qcow2")),
    ],
)
def test_a_storage_that_can_snapshot_is_accepted_without_warning(
    lab: Lab, kind: str, args: tuple[str, ...]
) -> None:
    _storage(lab, kind)
    r = lab.run("setup", "--dry-run", "--storage", "tank", *args)
    assert r.code == 0, r.err
    assert "snapshot" not in r.err


def test_a_storage_of_an_unknown_type_is_warned_about(lab: Lab) -> None:
    _storage(lab, "somethingnew")
    r = lab.run("setup", "--dry-run", "--storage", "tank")
    assert r.code == 0, r.err
    assert "cannot tell whether storage tank (type somethingnew)" in r.err


def test_a_missing_default_storage_says_how_to_choose_one(lab: Lab) -> None:
    """F1: Proxmox installed on Debian has no local-lvm."""
    lab.update(storages={"local": "iso,vztmpl,backup,images,rootdir"})
    r = lab.run("setup", "--yes")
    assert_refused_untouched(
        lab, r, "local-lvm not found", "--storage ID", "PVE_LAB_STORAGE", "Debian", "here: local"
    )


def test_a_dry_run_does_not_claim_that_a_lab_is_ready(lab: Lab) -> None:
    """F2."""
    r = lab.run("setup", "--dry-run")
    assert r.code == 0, r.err
    assert "Lab ready" not in r.out
    assert "token import" not in r.out
    assert r.out.rstrip().splitlines()[-1].startswith("Dry run: nothing was changed")
    assert "Lab ready" in lab.run("setup", "--yes").out


# ------------------------------------------------------------------------------ template
def test_no_template_and_no_consent_refuses_and_downloads_nothing(lab: Lab) -> None:
    lab.update(templates=[])
    r = lab.run("setup", "--yes")
    assert_refused_untouched(lab, r, "--download-template")


def test_download_template_flag_downloads_the_latest_alpine_only(lab: Lab) -> None:
    lab.update(templates=[])
    setup_ok(lab, "--download-template")
    calls = lab.mutating()
    assert ("pveam", "update") in calls
    assert ("pveam", "download", "local", "alpine-3.20-default_20240908_amd64.tar.xz") in calls
    assert len([c for c in calls if c[0] == "pveam"]) == 2
    assert len(lab.state()["guests"]) == 11


def test_no_lxc_creates_no_containers_and_needs_no_template(lab: Lab) -> None:
    lab.update(templates=[])
    setup_ok(lab, "--no-lxc")
    assert [c for c in lab.calls() if c[0] == "pct"] == []
    assert not [c for c in lab.calls() if c[0] == "pveam"]
    assert {g["type"] for g in lab.state()["guests"].values()} == {"qemu"}


def test_explicit_template_is_checked_and_used(lab: Lab) -> None:
    bad = "local:vztmpl/alpine-9.9-default_x_amd64.tar.xz"
    assert_refused_untouched(lab, lab.run("setup", "--yes", "--template", bad), "not found")
    setup_ok(lab, "--template", TEMPLATE)


def test_iso_is_attached_only_to_the_running_vm(lab: Lab) -> None:
    iso = "local:iso/alpine-virt-3.20.iso"
    setup_ok(lab, "--iso", iso, "--no-lxc")
    creates = {c[c.index("--name") + 1]: c for c in lab.mutating() if c[:2] == ("qm", "create")}
    assert len(creates) == 6
    running = creates["lab-vm-running"]
    assert running[running.index("--ide2") + 1] == f"{iso},media=cdrom"
    assert running[running.index("--memory") + 1] == "256"
    assert [n for n, c in creates.items() if "--ide2" in c] == ["lab-vm-running"]


def test_unknown_iso_is_refused(lab: Lab) -> None:
    assert_refused_untouched(
        lab, lab.run("setup", "--yes", "--iso", "local:iso/missing.iso"), "not found"
    )


# ------------------------------------------------------------------------------- teardown
def foreign_neighbours(lab: Lab) -> None:
    """Guests the lab must never touch, including look-alikes."""
    lab.update(pools={**lab.state()["pools"], "other": ""})
    lab.add_guest(9500, "unrelated-vm", tags="prod", pool="other", status="running")
    lab.add_guest(9099, "just-below", tags="mcp-lab", status="running")  # tagged, outside range
    lab.add_guest(
        9200, "just-above", tags="mcp-lab", pool="mcp-lab", status="running"
    )  # tag + pool, outside range
    lab.add_guest(9150, "untagged-in-range", pool="mcp-lab", status="running", protection="1")
    lab.add_guest(9151, "other-pool-in-range", tags="mcp-lab", pool="other", status="running")
    lab.add_guest(
        9152, "other-node-in-range", tags="mcp-lab", pool="mcp-lab", node="pve2", status="running"
    )
    lab.add_guest(9153, "tag-substring", tags="mcp-lab2;x-mcp-lab", pool="mcp-lab", kind="lxc")


FOREIGN = ("9500", "9099", "9200", "9150", "9151", "9152", "9153")


def guest_calls(calls: list[Call], vmids: tuple[str, ...]) -> list[Call]:
    return [c for c in calls if c[0] in {"qm", "pct"} and len(c) > 2 and c[2] in vmids]


def test_teardown_removes_only_in_range_tagged_pool_guests(lab: Lab) -> None:
    setup_ok(lab)
    foreign_neighbours(lab)
    lab.update(nodes=["pve1", "pve2"], clustered=True)
    lab.reset_log()
    r = lab.run("teardown", "--yes")
    assert r.code == 0, r.err + r.out
    s = lab.state()
    assert set(s["guests"]) == set(FOREIGN)
    assert guest_calls(lab.mutating(), FOREIGN) == []
    assert all(
        s["guests"][f]["status"] == "running"
        for f in ("9500", "9099", "9200", "9150", "9151", "9152")
    )
    assert s["guests"]["9150"]["config"]["protection"] == "1"
    # the foreign pool member keeps the pool alive
    assert "mcp-lab" in s["pools"]
    assert "still has members" in r.err
    assert "LEFT ALONE guest 9150" in r.out
    assert "lacks the tag" in r.out
    assert "LEFT ALONE guest 9200" in r.out
    assert "outside the lab range" in r.out
    assert "LEFT ALONE guest 9152" in r.out
    assert "pve2" in r.out


def test_teardown_everything_it_created_and_nothing_else(lab: Lab) -> None:
    lab.update(roles={"MyOwnRole": "VM.Audit"}, users={"other@pve": {"comment": "x", "tokens": {}}})
    lab.add_guest(9500, "unrelated", tags="prod")
    setup_ok(lab)
    other_acl = {
        "path": "/pool/foo",
        "type": "user",
        "ugid": "other@pve",
        "roleid": "MyOwnRole",
        "propagate": 1,
    }
    s = lab.state()
    s["acls"].append(other_acl)
    lab.state_file.write_text(json.dumps(s))
    lab.reset_log()
    r = lab.run("teardown", "--yes")
    assert r.code == 0, r.err + r.out
    s = lab.state()
    assert set(s["guests"]) == {"9500"}
    assert "mcp-lab" not in s["pools"]
    assert set(s["users"]) == {"other@pve"}
    assert set(s["roles"]) == {"MyOwnRole"}
    assert s["acls"] == [other_acl]
    assert not lab.secrets.exists()
    assert "Teardown complete" in r.out
    # every lab-specific object mentioned by a mutating command is lab-owned
    for c in lab.mutating():
        if c[:2] == ("pveum", "role"):
            assert c[3].startswith("MCPLab") or c[3] == "MCPPoolAudit"
        if c[:3] == ("pveum", "user", "delete"):
            assert c[3] == "mcp-lab@pve"


def test_teardown_stops_and_unprotects_before_destroying(lab: Lab) -> None:
    setup_ok(lab)
    lab.reset_log()
    lab.run("teardown", "--yes")
    calls = lab.mutating()

    def idx(c: Call) -> int:
        return calls.index(c)

    assert idx(("qm", "stop", "9101")) < idx(("qm", "destroy", "9101"))
    assert idx(("qm", "set", "9102", "--protection", "0")) < idx(("qm", "destroy", "9102"))
    assert idx(("pct", "set", "9112", "--protection", "0")) < idx(("pct", "destroy", "9112"))
    assert not [c for c in calls if "--force" in c or "--skiplock" in c]
    # unprotect only the protected ones
    assert sorted(c[2] for c in calls if c[1] == "set") == ["9102", "9112"]
    # pool is deleted after the last guest, roles last-ish
    assert idx(("pveum", "pool", "delete", "mcp-lab")) > idx(("pct", "destroy", "9114"))


def test_teardown_prints_plan_and_asks_before_acting(lab: Lab) -> None:
    setup_ok(lab)
    before = lab.state_file.read_text()
    lab.reset_log()
    r = lab.run("teardown", stdin="no\n")
    assert r.code != 0
    assert lab.state_file.read_text() == before
    assert lab.mutating() == []
    for needle in (
        "guest 9100",
        "guest 9114",
        "token mcp-lab@pve!read",
        "user mcp-lab@pve",
        "pool mcp-lab",
        "role MCPLabGuestDestructive",
        "token-read.secret",
    ):
        assert needle in r.out, needle
    assert 'Type "yes"' in r.err
    r = lab.run("teardown", stdin="y\n")
    assert r.code != 0
    assert lab.mutating() == []
    r = lab.run("teardown", stdin="yes\n")
    assert r.code == 0
    assert lab.state()["guests"] == {}


def test_teardown_with_nothing_to_remove_is_a_noop(lab: Lab) -> None:
    r = lab.run("teardown", "--yes")
    assert r.code == 0
    assert "Nothing to remove" in r.out
    assert lab.mutating() == []


def test_teardown_refuses_a_pool_it_did_not_create(lab: Lab) -> None:
    lab.update(pools={"mcp-lab": "somebody's pool"})
    lab.add_guest(9100, "theirs", tags="mcp-lab", pool="mcp-lab")
    assert_refused_untouched(lab, lab.run("teardown", "--yes"), "not created by this script")
    assert "9100" in lab.state()["guests"]


def test_teardown_leaves_a_user_it_did_not_create(lab: Lab) -> None:
    lab.update(users={"mcp-lab@pve": {"comment": "mine", "tokens": {"read": {}}}})
    r = lab.run("teardown", "--yes")
    assert r.code == 0
    assert "mcp-lab@pve" in lab.state()["users"]
    assert [c for c in lab.mutating() if c[:2] == ("pveum", "user")] == []
    assert "LEFT ALONE user" in r.out


def test_teardown_keeps_a_lab_role_that_someone_else_uses(lab: Lab) -> None:
    setup_ok(lab)
    s = lab.state()
    s["acls"].append(
        {
            "path": "/pool/zzz",
            "type": "user",
            "ugid": "other@pve",
            "roleid": "MCPLabGuestRead",
            "propagate": 1,
        }
    )
    lab.state_file.write_text(json.dumps(s))
    r = lab.run("teardown", "--yes")
    assert r.code == 0, r.err
    assert "MCPLabGuestRead" in lab.state()["roles"]
    assert "KEPT role MCPLabGuestRead" in r.out
    assert "MCPLabGuestDestructive" not in lab.state()["roles"]


def test_teardown_keeps_unknown_files_in_the_secrets_dir(lab: Lab) -> None:
    setup_ok(lab)
    (lab.secrets / "notes.txt").write_text("mine")
    r = lab.run("teardown", "--yes")
    assert r.code == 0
    assert (lab.secrets / "notes.txt").read_text() == "mine"
    assert not list(lab.secrets.glob("token-*"))


def test_teardown_rechecks_each_guest_right_before_touching_it(lab: Lab) -> None:
    """A guest retagged after the plan was shown (and confirmed) must not be destroyed."""
    setup_ok(lab)
    lab.reset_log()
    hook = json.dumps({"on": "pveum\tuser\ttoken\tdelete", "set_tags": {"9100": "prod"}})
    r = lab.run("teardown", "--yes", env={"FAKE_HOOK": hook})
    assert r.code != 0
    assert "refusing to touch 9100: lacks the tag" in r.err
    assert set(lab.state()["guests"]) == {"9100"}
    assert guest_calls(lab.mutating(), ("9100",)) == []


def test_teardown_continues_and_reports_when_a_command_fails(lab: Lab) -> None:
    setup_ok(lab)
    r = lab.run("teardown", "--yes", env={"FAKE_FAIL_ON": "qm\tdestroy\t9101"})
    assert r.code != 0
    assert "problem" in r.err
    assert "9101" in r.err
    left = set(lab.state()["guests"])
    assert left == {"9101"}, "every other guest was still removed"
    assert "mcp-lab" in lab.state()["pools"], "a pool with a member is not deleted"
    assert "mcp-lab@pve" not in lab.state()["users"]


# --------------------------------------------------------------------------------- status
def test_status_is_read_only_and_shows_guard_results(lab: Lab) -> None:
    setup_ok(lab)
    lab.add_guest(9150, "intruder")
    lab.reset_log()
    r = lab.run("status")
    assert r.code == 0, r.err
    assert lab.mutating() == []
    assert "lab-vm-running" in r.out
    assert "running" in r.out
    assert "NO: " in r.out
    assert "intruder" in r.out
    for tier in TIERS:
        assert f"token-{tier}.secret: present, mode 600" in r.out
    assert SECRET not in r.out + r.err


def test_status_on_an_empty_node(lab: Lab) -> None:
    r = lab.run("status")
    assert r.code == 0
    assert "no guests" in r.out
    assert "absent" in r.out


# ------------------------------------------------------------- T-140 security review
def test_tracing_cannot_leak_the_token_secret(lab: Lab) -> None:
    r = lab.run("setup", "--yes", env={"SHELLOPTS": "xtrace"})
    assert r.code == 0, r.err
    assert SECRET not in r.out + r.err


def test_parse_errors_of_token_output_do_not_quote_the_secret(lab: Lab) -> None:
    bindir = Path(lab.env["PATH"].split(":")[0])
    real = bindir.parent / "real" / "pveum"
    real.parent.mkdir()
    (bindir / "pveum").rename(real)
    (bindir / "pveum").write_text(
        '#!/bin/bash\nif [ "$1 $2 $3" = "user token add" ]; then\n'
        f'  echo "{SECRET} not json"; else exec "{real}" "$@"; fi\n'
    )
    (bindir / "pveum").chmod(0o755)
    r = lab.run("setup", "--yes")
    assert r.code != 0
    assert SECRET not in r.out + r.err
    assert "deadbeef" not in r.out + r.err


def test_secrets_dir_under_a_world_writable_parent_is_refused(lab: Lab, tmp_path: Path) -> None:
    parent = tmp_path / "shared"
    parent.mkdir()
    parent.chmod(0o777)
    r = lab.run("setup", "--yes", "--secrets-dir", str(parent / "s"), secrets=False)
    assert r.code != 0
    assert "world-writable" in r.err
    assert lab.mutating() == []


def test_secrets_dir_through_a_symlinked_parent_is_refused(lab: Lab, tmp_path: Path) -> None:
    real = tmp_path / "realdir"
    real.mkdir()
    (tmp_path / "link").symlink_to(real)
    r = lab.run("setup", "--yes", "--secrets-dir", str(tmp_path / "link" / "s"), secrets=False)
    assert r.code != 0
    assert "symlink" in r.err
    assert lab.mutating() == []


def test_teardown_rechecks_the_guest_again_right_before_destroy(lab: Lab) -> None:
    """Retagged while it is being stopped: stop happens, destroy must not."""
    setup_ok(lab)
    lab.reset_log()
    hook = json.dumps({"on": "qm\tstop\t9101", "set_tags": {"9101": "prod"}})
    r = lab.run("teardown", "--yes", env={"FAKE_HOOK": hook})
    assert r.code != 0
    assert "refusing to touch 9101: lacks the tag" in r.err
    assert "9101" in lab.state()["guests"]
    assert not [c for c in lab.mutating() if c[:3] == ("qm", "destroy", "9101")]


def test_destroy_never_purges_or_removes_unreferenced_disks(lab: Lab) -> None:
    setup_ok(lab)
    lab.reset_log()
    assert lab.run("teardown", "--yes").code == 0
    destroys = [c for c in lab.mutating() if c[1] == "destroy"]
    assert len(destroys) == 11
    for c in destroys:
        assert len(c) == 3, c


# ------------------------------------------------------------------ template architecture (T-141)
def ct_creates(lab: Lab) -> list[Call]:
    return [c for c in lab.mutating() if c[:2] == ("pct", "create")]


def test_cached_templates_of_several_architectures_pick_the_host_one(lab: Lab) -> None:
    setup_ok(lab)
    creates = ct_creates(lab)
    assert len(creates) == 5
    assert {c[3] for c in creates} == {TEMPLATE}
    assert {g["config"]["arch"] for g in lab.state()["guests"].values() if g["type"] == "lxc"} == {
        "amd64"
    }
    assert [c for c in lab.calls() if c[:2] == ("pveam", "download")] == []


def test_host_arch_arm64_picks_the_arm64_template(lab: Lab) -> None:
    setup_ok_env = lab.run("setup", "--yes", env={"FAKE_DPKG_ARCH": "arm64"})
    assert setup_ok_env.code == 0, setup_ok_env.err
    assert {c[3] for c in ct_creates(lab)} == {TEMPLATE_ARM}


def test_only_foreign_arch_cached_does_not_use_it(lab: Lab) -> None:
    lab.update(templates=[TEMPLATE_ARM])
    r = lab.run("setup", "--yes")
    assert_refused_untouched(lab, r, "--download-template")
    assert "for amd64" in r.out


def test_download_selects_the_host_arch_not_the_newest_name(lab: Lab) -> None:
    lab.update(templates=[TEMPLATE_ARM])
    setup_ok(lab, "--download-template")
    downloads = [c for c in lab.mutating() if c[:2] == ("pveam", "download")]
    assert downloads == [
        ("pveam", "download", "local", "alpine-3.20-default_20240908_amd64.tar.xz")
    ]
    assert {c[3] for c in ct_creates(lab)} == {TEMPLATE}


def test_download_refuses_when_no_template_for_the_host_arch_exists(lab: Lab) -> None:
    lab.update(templates=[], available=["alpine-3.24-default_20261105_arm64.tar.xz"])
    r = lab.run("setup", "--yes", "--download-template")
    assert r.code != 0
    assert "no Alpine template for amd64" in r.err
    assert [
        c for c in lab.mutating() if c[0] in {"qm", "pct", "pveam"} and c[1] == "download"
    ] == []
    assert [c for c in lab.mutating() if c[0] in {"qm", "pct"}] == []


def test_explicit_template_of_another_arch_is_refused(lab: Lab) -> None:
    r = lab.run("setup", "--yes", "--template", TEMPLATE_ARM)
    assert_refused_untouched(lab, r, "arm64", "amd64", "cannot start")


def test_explicit_template_without_an_arch_suffix_is_refused(lab: Lab) -> None:
    odd = "local:vztmpl/alpine-3.20-default.tar.xz"
    lab.update(templates=[odd])
    assert_refused_untouched(
        lab, lab.run("setup", "--yes", "--template", odd), "cannot tell the architecture"
    )


def test_unknown_host_arch_is_refused_with_a_clear_message(lab: Lab) -> None:
    r = lab.run("setup", "--yes", env={"FAKE_DPKG_ARCH": "mips64el"})
    assert_refused_untouched(lab, r, "unsupported host architecture", "mips64el")
    # without containers the architecture does not matter
    r = lab.run("setup", "--yes", "--no-lxc", env={"FAKE_DPKG_ARCH": "mips64el"})
    assert r.code == 0, r.err


def test_hostile_dpkg_output_is_not_echoed_raw(lab: Lab) -> None:
    r = lab.run("setup", "--yes", env={"FAKE_DPKG_ARCH": "x$(touch pwned)`id`"})
    assert r.code != 0
    assert "$(" not in r.err
    assert "`" not in r.err
    assert not (lab.root / "pwned").exists()


def test_wrong_arch_container_stops_setup_before_anything_is_started(lab: Lab) -> None:
    """Defence in depth: even if a template slipped through, pct config tells the truth."""
    r = lab.run("setup", "--yes", env={"FAKE_CT_ARCH": "arm64"})
    assert r.code != 0
    assert "has architecture 'arm64' but this host is amd64" in r.err
    assert "Nothing was started" in r.err
    assert [c for c in lab.mutating() if c[1] == "start"] == []
    assert [c for c in lab.mutating() if c[:2] == ("pct", "create")] != []
    assert [c for c in lab.mutating() if c[:2] == ("qm", "create")] == []
    assert not lab.secrets.exists() or not list(lab.secrets.glob("*.secret"))


def test_existing_wrong_arch_container_is_caught_on_rerun(lab: Lab) -> None:
    setup_ok(lab)
    s = lab.state()
    s["guests"]["9111"]["config"]["arch"] = "arm64"
    lab.state_file.write_text(json.dumps(s))
    lab.reset_log()
    r = lab.run("setup", "--yes")
    assert r.code != 0
    assert "container 9111 has architecture 'arm64'" in r.err
    assert [c for c in lab.mutating() if c[1] == "start"] == []


# --------------------------------------------------------- T-141 security review
def test_unreadable_container_config_is_not_taken_for_amd64(lab: Lab) -> None:
    r = lab.run("setup", "--yes", env={"FAKE_FAIL_ON": "pct\tconfig\t9110"})
    assert r.code != 0
    assert "cannot read the configuration of container 9110" in r.err
    assert [c for c in lab.mutating() if c[1] == "start"] == []
    assert [c for c in lab.mutating() if c[:2] == ("qm", "create")] == []


def leave_wrong_arch_cts(lab: Lab) -> None:
    """The owner's real failure: CTs 9110 and 9111 made from an arm64 template, 9111 'running'."""
    r = lab.run("setup", "--yes", env={"FAKE_CT_ARCH": "arm64"})
    assert r.code != 0
    s = lab.state()
    assert set(s["guests"]) == {"9110"}
    s["guests"]["9111"] = {**s["guests"]["9110"], "name": "lab-ct-running", "status": "running"}
    lab.state_file.write_text(json.dumps(s))


def test_setup_refuses_leftover_wrong_arch_containers_and_creates_nothing_more(lab: Lab) -> None:
    leave_wrong_arch_cts(lab)
    before = set(lab.state()["guests"])
    lab.reset_log()
    r = lab.run("setup", "--yes")
    assert r.code != 0
    assert "has architecture 'arm64' but this host is amd64" in r.err
    assert "teardown" in r.err
    assert set(lab.state()["guests"]) == before
    assert [c for c in lab.mutating() if c[1] in {"create", "start", "snapshot", "destroy"}] == []
    assert lab.state()["guests"]["9111"]["status"] == "running"  # not touched either


def test_teardown_removes_leftover_wrong_arch_containers_and_a_later_setup_works(lab: Lab) -> None:
    leave_wrong_arch_cts(lab)
    assert lab.run("teardown", "--yes").code == 0
    assert lab.state()["guests"] == {}
    assert lab.state()["pools"] == {}
    setup_ok(lab)
    cts = [g for g in lab.state()["guests"].values() if g["type"] == "lxc"]
    assert len(cts) == 5
    assert {g["config"]["arch"] for g in cts} == {"amd64"}
