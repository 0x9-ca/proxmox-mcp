"""pve-lab.sh ``export``, intent files, fingerprints and the printed commands (T-199; SR-50).

The real script runs against the stub Proxmox CLIs of ``test_pve_lab``. Nothing
talks to a Proxmox or starts ``ssh``. The secret under test is a fresh random
value written over the lab's secret file, so that a match anywhere means a leak.
"""

# ruff: noqa: S603 - the script runs on purpose
from __future__ import annotations

import datetime
import hashlib
import json
import os
import pwd
import re
import shlex
import stat
import subprocess
import threading
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

from proxmox_mcp import cli
from proxmox_mcp import server as server_mod
from proxmox_mcp.__main__ import main
from proxmox_mcp.auth import ApiToken, TokenId, read_secret_file, secret_fingerprint
from proxmox_mcp.cli.intent import read_intent
from proxmox_mcp.config import Tier, VmidRange
from proxmox_mcp.server import ExitCode
from tests.fakes.waiting import readable
from tests.scripts.test_pve_lab import SCRIPT, TIERS, Lab, fake_cli, lab, setup_ok
from tests.unit.test_cli_token_import_dev import piped
from tests.unit.test_tls import make_ca

__all__ = ["fake_cli", "lab"]  # fixtures

HEADER = "PROXMOX-MCP-BUNDLE 1\n"
CA_BODY = "-----BEGIN CERTIFICATE-----\nTUlJQmZha2U=\n-----END CERTIFICATE-----\n"
WEAKENED = ("StrictHostKeyChecking", "UserKnownHostsFile", "BatchMode", "sshpass", " -t ", "-tt")


def plant_secret(lab: Lab, tier: str = "lifecycle") -> str:
    """Replace the tier's secret with a random one and return it."""
    secret = str(uuid.uuid4())
    (lab.secrets / f"token-{tier}.secret").write_text(secret)
    return secret


def fragments(secret: str) -> tuple[str, ...]:
    return (secret, secret.replace("-", ""), *(g for g in secret.split("-") if len(g) >= 8))


def with_ca(lab: Lab, text: str = CA_BODY) -> Path:
    ca = lab.root / "pve-root-ca.pem"
    ca.write_text(text)
    lab.env["PVE_LAB_CA_FILE"] = str(ca)
    return ca


def export(
    lab: Lab, tier: str = "lifecycle", args: tuple[str, ...] = (), **kwargs: object
) -> tuple[int, str, str]:
    r = lab.run("export", "--tier", tier, *args, **kwargs)  # type: ignore[arg-type]
    return r.code, r.out, r.err


def ready(lab: Lab, tier: str = "lifecycle") -> str:
    setup_ok(lab)
    with_ca(lab)
    lab.reset_log()
    return plant_secret(lab, tier)


def wrap(lab: Lab, name: str, body: str) -> None:
    path = Path(lab.env["PATH"].split(":")[0]) / name
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(0o755)


def tree(root: Path) -> set[Path]:
    return set(root.rglob("*"))


def expiry_of(lab: Lab, tier: str) -> str:
    epoch = int(lab.state()["users"]["mcp-lab@pve"]["tokens"][tier]["expire"])
    return datetime.datetime.fromtimestamp(epoch, datetime.UTC).date().isoformat()


# ------------------------------------------------------------------------------ export


def test_export_writes_exactly_the_bundle(lab: Lab) -> None:
    secret = ready(lab)
    code, out, err = export(lab)
    assert (code, err) == (0, "")
    body = (
        f"{HEADER}token_id=mcp-lab@pve!lifecycle\ntier=lifecycle\n"
        f"expires={expiry_of(lab, 'lifecycle')}\nallowed_vmids=9100-9199\n"
        f"allowed_pools=mcp-lab\nallowed_nodes=pve1\nsecret={secret}\n{CA_BODY}"
    )
    assert out == f"{body}sha256={hashlib.sha256(body.encode()).hexdigest()}\n"
    assert lab.mutating() == []
    assert lab.calls() == [], "export needs no Proxmox command"


def test_export_puts_the_secret_nowhere_but_its_output(lab: Lab, tmp_path: Path) -> None:
    """Every program the script starts is logged with its arguments and environment."""
    secret = ready(lab)
    log = lab.root / "argv.log"
    names = "cat chmod cut date echo env grep head id install mv printf readlink sed"
    for name in [*names.split(), "sha256sum", "stat", "tee", "tr"]:
        record = f'echo "{name} $*" >>"{log}"; /usr/bin/env >>"{log}"'
        wrap(lab, name, f'{record}; exec /usr/bin/{name} "$@"')
    scratch = lab.root / "tmp"
    scratch.mkdir()
    before = tree(tmp_path)
    code, out, err = export(lab, env={"TMPDIR": str(scratch)})
    assert code == 0, err
    assert f"secret={secret}\n" in out
    seen = log.read_text()
    assert "sha256sum " in seen, "the wrappers are in use"
    for needle in fragments(secret):
        assert needle not in seen
        assert needle not in err
    assert tree(tmp_path) - before == {log}, "export makes no file"


def test_export_refuses_a_terminal_and_writes_nothing_to_it(lab: Lab) -> None:
    secret = ready(lab)
    master, slave = os.openpty()
    try:
        argv = ["/bin/bash", str(SCRIPT), "export", "--tier", "lifecycle"]
        p = subprocess.run(
            [*argv, "--secrets-dir", str(lab.secrets)],
            stdin=subprocess.DEVNULL,
            stdout=slave,
            stderr=subprocess.PIPE,
            text=True,
            env=lab.env,
            check=False,
            timeout=60,
        )
        shown = b""
        while readable(master, 0.2):
            shown += os.read(master, 4096)
    finally:
        os.close(slave)
        os.close(master)
    assert p.returncode != 0
    assert "standard output is a terminal" in p.stderr
    assert shown == b""
    assert secret not in p.stderr


@pytest.mark.parametrize("how", ["wb", "ab"], ids=["redirect", "append"])
def test_export_refuses_a_file_and_writes_nothing_to_it(lab: Lab, how: str) -> None:
    secret = ready(lab)
    target = lab.root / "bundle.txt"
    argv = ["/bin/bash", str(SCRIPT), "export", "--tier", "lifecycle"]
    with target.open(how) as out:
        p = subprocess.run(
            [*argv, "--secrets-dir", str(lab.secrets)],
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=subprocess.PIPE,
            text=True,
            env=lab.env,
            check=False,
            timeout=60,
        )
    assert p.returncode != 0
    assert "standard output is a file" in p.stderr
    assert target.read_bytes() == b""
    assert secret not in p.stderr


def test_export_refuses_an_ssh_session_with_a_terminal(lab: Lab) -> None:
    secret = ready(lab)
    code, out, err = export(lab, env={"SSH_TTY": "/dev/pts/7"})
    assert code != 0
    assert out == ""
    assert "ssh -T" in err
    assert secret not in err


def test_export_does_not_trace(lab: Lab) -> None:
    secret = ready(lab)
    code, _, err = export(lab, env={"SHELLOPTS": "xtrace:verbose"})
    assert code == 0
    assert secret not in err


def _loose_file(lab: Lab) -> None:
    (lab.secrets / "token-lifecycle.secret").chmod(0o640)


def _linked_file(lab: Lab) -> None:
    real = lab.root / "elsewhere"
    (lab.secrets / "token-lifecycle.secret").rename(real)
    (lab.secrets / "token-lifecycle.secret").symlink_to(real)


def _linked_intent(lab: Lab) -> None:
    real = lab.root / "elsewhere"
    (lab.secrets / "lifecycle.intent").rename(real)
    (lab.secrets / "lifecycle.intent").symlink_to(real)


def _loose_intent(lab: Lab) -> None:
    (lab.secrets / "lifecycle.intent").chmod(0o666)


def _rewrite_intent(lab: Lab, old: str, new: str) -> None:
    path = lab.secrets / "lifecycle.intent"
    path.write_text(path.read_text().replace(old, new))


@pytest.mark.parametrize(
    ("spoil", "needle"),
    [
        (lambda lab: (lab.secrets / "token-lifecycle.secret").unlink(), "run setup first"),
        (_loose_file, "must have mode 0600"),
        (_linked_file, "symlink"),
        (lambda lab: (lab.secrets / "lifecycle.intent").unlink(), "run setup again"),
        (_linked_intent, "symlink"),
        (_loose_intent, "must have mode 0600"),
        (lambda lab: _rewrite_intent(lab, "!lifecycle", "!destructive"), "does not describe"),
        (lambda lab: _rewrite_intent(lab, 'tier = "lifecycle"', 'tier = "read"'), "not describe"),
        (lambda lab: _rewrite_intent(lab, "pve-lab.sh", "someone"), "does not describe"),
        (lambda lab: _rewrite_intent(lab, "allowed_pools", "other"), "does not describe"),
        (lambda lab: _rewrite_intent(lab, '["pve1"]', '["pve1\\nsecret=x"]'), "not in the form"),
        (lambda lab: _rewrite_intent(lab, "tier =", "tier="), "not in the form"),
        (lambda lab: lab.secrets.chmod(0o750), "must have mode 0700"),
    ],
    ids=[
        "no secret",
        "loose secret",
        "linked secret",
        "no intent",
        "linked intent",
        "loose intent",
        "other token",
        "other tier",
        "other issuer",
        "missing key",
        "injected line",
        "other form",
        "loose directory",
    ],
)
def test_export_refuses_and_writes_nothing(lab: Lab, spoil: object, needle: str) -> None:
    secret = ready(lab)
    spoil(lab)  # type: ignore[operator]
    mode = stat.S_IMODE(lab.secrets.stat().st_mode)
    code, out, err = export(lab)
    assert code != 0
    assert out == ""
    assert needle in err, err
    assert secret not in err
    assert stat.S_IMODE(lab.secrets.stat().st_mode) == mode, "export changes nothing"


@pytest.mark.parametrize("how", ["symlinked path", "open parent", "foreign owner"])
def test_export_checks_the_directory_of_the_secrets(lab: Lab, how: str) -> None:
    """Each file is in order here: only the directory or its parent is not."""
    secret = ready(lab)
    directory = lab.secrets
    if how == "symlinked path":
        link = lab.root / "link"
        link.symlink_to(lab.secrets.parent)
        directory = link / lab.secrets.name
    elif how == "open parent":
        lab.secrets.parent.chmod(0o777)
    else:
        wrap(
            lab,
            "stat",
            f'if [ "$2" = "%u" ] && [ "$4" = "{directory}" ]; then echo 4242; exit 0; fi\n'
            'exec /usr/bin/stat "$@"',
        )
    needle = {"symlinked path": "symlink", "open parent": "world-writable"}
    code, out, err = export(lab, args=("--secrets-dir", str(directory)))
    assert code != 0
    assert out == ""
    assert needle.get(how, "must be owned by") in err, err
    assert secret not in err


def test_export_does_not_repeat_a_file_that_is_not_a_secret(lab: Lab) -> None:
    ready(lab)
    (lab.secrets / "token-lifecycle.secret").write_text("hunter2-not-a-token")
    code, out, err = export(lab)
    assert code != 0
    assert out == ""
    assert "hunter2" not in err


@pytest.mark.parametrize(
    ("args", "needle"),
    [
        (("export",), "export needs --tier"),
        (("export", "--tier", "admin"), "export needs --tier"),
        (("export", "--tier", "../read"), "export needs --tier"),
        (("export", "--tier", "read", "--dry-run"), "no --dry-run"),
        (("status", "--tier", "read"), "only for export"),
        (("setup", "--yes", "--tier", "read"), "only for export"),
    ],
)
def test_the_tier_option_belongs_to_export(lab: Lab, args: tuple[str, ...], needle: str) -> None:
    r = lab.run(*args)
    assert r.code != 0
    assert needle in r.err
    assert r.out == ""
    assert lab.calls() == []


def test_export_needs_root(lab: Lab) -> None:
    ready(lab)
    code, out, err = export(lab, env={"PVE_LAB_SKIP_ROOT_CHECK": "0"})
    if os.geteuid() != 0:
        assert code != 0
        assert out == ""
        assert "run as root" in err


# ------------------------------------------------------------------------------ the CA


def test_only_certificate_blocks_leave_with_the_bundle(lab: Lab) -> None:
    ready(lab)
    key = "-----BEGIN PRIVATE KEY-----\nTk9UQUtFWQ==\n-----END PRIVATE KEY-----\n"
    with_ca(lab, f"Subject: a text preamble\r\n{CA_BODY}{key}{CA_BODY}".rstrip("\n"))
    code, out, err = export(lab)
    assert code == 0, err
    assert out.count(CA_BODY) == 2
    assert "PRIVATE" not in out
    assert "preamble" not in out


@pytest.mark.parametrize(
    "text",
    [
        "no certificate here\n",
        "-----BEGIN CERTIFICATE-----\nTUlJQg==\n",
        "-----BEGIN CERTIFICATE-----\nsha256=00 secret\n-----END CERTIFICATE-----\n",
        "-----BEGIN CERTIFICATE-----\n" + "A" * 20000 + "\n-----END CERTIFICATE-----\n",
    ],
    ids=["none", "unterminated", "junk inside", "too large"],
)
def test_a_bad_ca_file_stops_the_export(lab: Lab, text: str) -> None:
    secret = ready(lab)
    with_ca(lab, text)
    code, out, err = export(lab)
    assert code != 0
    assert out == ""
    assert secret not in err


def test_without_a_ca_file_the_bundle_says_nothing_about_one(lab: Lab) -> None:
    secret = ready(lab)
    lab.env["PVE_LAB_CA_FILE"] = str(lab.root / "absent.pem")
    code, out, err = export(lab)
    assert code == 0
    assert "no CA" in err
    assert "BEGIN" not in out
    assert re.search(rf"\nsecret={secret}\nsha256=[0-9a-f]{{64}}\n\Z", out)


# ------------------------------------------------------------------------------ intent files


def test_setup_writes_an_intent_file_that_doctor_reads(lab: Lab) -> None:
    setup_ok(lab)
    for tier in TIERS:
        path = lab.secrets / f"{tier}.intent"
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        intent = read_intent(path)
        assert intent is not None
        assert intent.token_id == f"mcp-lab@pve!{tier}"
        assert intent.tier is Tier(tier)
        assert intent.allowed_nodes == frozenset({"pve1"})
        assert intent.allowed_vmids == (VmidRange.parse("9100-9199"),)
        assert intent.allowed_pools == frozenset({"mcp-lab"})
        assert intent.expires is not None
        assert intent.expires.isoformat() == expiry_of(lab, tier)
        assert intent.issued_by == "pve-lab.sh"
    assert not list(lab.secrets.glob("*.tmp*"))


def test_a_rerun_keeps_the_expiry_of_a_kept_token(lab: Lab) -> None:
    setup_ok(lab, "--token-days", "5")
    first = (lab.secrets / "read.intent").read_text()
    (lab.secrets / "read.intent").unlink()
    r = lab.run("setup", "--yes", "--token-days", "200")
    assert r.code == 0, r.err
    assert (lab.secrets / "read.intent").read_text() == first


def test_a_token_without_an_expiry_gets_none_in_the_intent(lab: Lab) -> None:
    setup_ok(lab)
    state = lab.state()
    state["users"]["mcp-lab@pve"]["tokens"]["read"]["expire"] = 0
    lab.state_file.write_text(json.dumps(state))
    assert lab.run("setup", "--yes").code == 0
    assert "expires" not in (lab.secrets / "read.intent").read_text()


def test_dry_run_writes_no_intent_file(lab: Lab) -> None:
    setup_ok(lab)
    (lab.secrets / "read.intent").unlink()
    assert lab.run("setup", "--dry-run").code == 0
    assert not (lab.secrets / "read.intent").exists()


@pytest.mark.parametrize("target", ["file", "directory"])
def test_setup_writes_no_intent_through_a_symlink(lab: Lab, target: str) -> None:
    setup_ok(lab)
    victim = lab.root / "victim"
    if target == "file":
        victim.write_text("mine")
    else:
        victim.mkdir()
    (lab.secrets / "read.intent").unlink()
    (lab.secrets / "read.intent").symlink_to(victim)
    assert lab.run("setup", "--yes").code == 0
    path = lab.secrets / "read.intent"
    assert not path.is_symlink()
    assert path.is_file()
    assert victim.read_text() == "mine" if target == "file" else not list(victim.iterdir())


def test_setup_does_not_keep_a_secret_file_that_others_can_read(lab: Lab) -> None:
    setup_ok(lab)
    (lab.secrets / "token-read.secret").chmod(0o644)
    r = lab.run("setup", "--yes")
    assert r.code != 0
    assert "must have mode 0600" in r.err


def test_teardown_removes_its_own_intent_files_only(lab: Lab) -> None:
    setup_ok(lab)
    (lab.secrets / "read.intent").write_text('tier = "read"\n')  # not the script's
    (lab.secrets / "notes.intent").write_text('issued_by = "pve-lab.sh"\n')  # not its name
    r = lab.run("teardown", "--yes")
    assert r.code == 0, r.err
    assert sorted(p.name for p in lab.secrets.iterdir()) == ["notes.intent", "read.intent"]


# ------------------------------------------------------------------------------ status


def test_status_shows_the_fingerprint_the_server_side_computes(lab: Lab) -> None:
    """G-8: the shell and `auth.secret_fingerprint` on one input."""
    setup_ok(lab)
    secrets = {tier: plant_secret(lab, tier) for tier in TIERS}
    r = lab.run("status")
    assert r.code == 0, r.err
    for tier, secret in secrets.items():
        path = lab.secrets / f"token-{tier}.secret"
        token = ApiToken(token_id=TokenId(f"mcp-lab@pve!{tier}"), secret=read_secret_file(path))
        line = next(ln for ln in r.out.splitlines() if f"token-{tier}.secret" in ln)
        assert line.endswith(
            f"present, mode 600, fp={secret_fingerprint(token)}, expires={expiry_of(lab, tier)}"
        )
        for needle in fragments(secret):
            assert needle not in r.out + r.err


@pytest.mark.parametrize("tail", ["\n", "\r\n"])
def test_status_fingerprint_ignores_the_newline_as_the_server_does(lab: Lab, tail: str) -> None:
    setup_ok(lab)
    path = lab.secrets / "token-read.secret"
    secret = str(uuid.uuid4())
    path.write_bytes(f"{secret}{tail}".encode())
    token = ApiToken(token_id=TokenId("mcp-lab@pve!read"), secret=read_secret_file(path))
    assert f"fp={secret_fingerprint(token)}," in lab.run("status").out


def test_status_hashes_nothing_that_is_not_a_secret_and_follows_no_link(lab: Lab) -> None:
    setup_ok(lab)
    (lab.secrets / "token-read.secret").write_text("a-password-put-here-by-mistake")
    other = lab.root / "other"
    other.write_text(str(uuid.uuid4()))
    (lab.secrets / "token-lifecycle.secret").unlink()
    (lab.secrets / "token-lifecycle.secret").symlink_to(other)
    (lab.secrets / "destructive.intent").write_text("not = the script's form\n")
    r = lab.run("status")
    assert r.code == 0, r.err
    assert "token-read.secret: present, mode 600, fp=-," in r.out
    assert "token-lifecycle.secret: a symlink, not read" in r.out
    assert re.search(r"token-destructive\.secret: .*, expires=unknown", r.out)
    assert "password" not in r.out + r.err


# ------------------------------------------------------------------ the secrets directory


@pytest.fixture
def dedicated(lab: Lab) -> Path:
    path = lab.root / "mcp-lab-secrets"
    path.mkdir()
    return path


@pytest.mark.parametrize("mode", [0o775, 0o2775, 0o755, 0o500, 0o1777])
def test_setup_tightens_its_own_directory(lab: Lab, dedicated: Path, mode: int) -> None:
    dedicated.chmod(mode)
    r = lab.run("setup", "--yes", "--secrets-dir", str(dedicated))
    assert r.code == 0, r.err
    assert stat.S_IMODE(dedicated.stat().st_mode) == 0o700
    assert f"tightened {dedicated} from mode {mode:o} to 700" in r.out


def test_a_directory_of_another_owner_is_not_tightened(lab: Lab, dedicated: Path) -> None:
    dedicated.chmod(0o775)
    wrap(
        lab,
        "stat",
        f'if [ "$2" = "%u" ] && [ "$4" = "{dedicated}" ]; then echo 4242; exit 0; fi\n'
        'exec /usr/bin/stat "$@"',
    )
    r = lab.run("setup", "--yes", "--secrets-dir", str(dedicated))
    assert r.code != 0
    assert "must be owned by" in r.err
    assert stat.S_IMODE(dedicated.stat().st_mode) == 0o775
    assert lab.mutating() == []


def test_a_symlink_with_the_dedicated_name_is_not_tightened(lab: Lab) -> None:
    target = lab.root / "elsewhere"
    target.mkdir()
    target.chmod(0o775)
    (lab.root / "mcp-lab-secrets").symlink_to(target)
    r = lab.run("setup", "--yes", "--secrets-dir", str(lab.root / "mcp-lab-secrets"))
    assert r.code != 0
    assert "symlink" in r.err
    assert stat.S_IMODE(target.stat().st_mode) == 0o775


# ------------------------------------------------------------------- script to workstation


@pytest.mark.parametrize("tier", TIERS)
def test_the_bundle_of_the_script_imports_and_passes_doctor(
    lab: Lab,
    tmp_path: Path,
    tier: str,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
) -> None:
    """The producer and the parser on one bundle (G-5); both fingerprints agree."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(pwd, "getpwuid", lambda _uid: SimpleNamespace(pw_dir=str(home)))
    for key in [k for k in os.environ if k.startswith("PROXMOX_MCP_")]:
        monkeypatch.delenv(key)
    monkeypatch.setattr(cli, "disable_core_dumps", lambda: None)
    # A server test in the same worker leaves stdout reserved for MCP (SR-34).
    monkeypatch.setattr(server_mod, "_SERVER_PATH", threading.Event())
    secret = ready(lab, tier)
    with_ca(lab, make_ca("lab cluster CA").pem.decode("ascii"))
    code, bundle, err = export(lab, tier)
    assert code == 0, err
    status = lab.run("status").out
    keys, name = tmp_path / "keys", f"lab-{tier}"
    argv = ["token", "import", "--from", "bundle", "--name", name, "--dir", str(keys)]
    with piped(bundle.encode()):
        assert main([*argv, "--base-url", "https://PVEHOST:8006"]) == ExitCode.OK
    imported = capfd.readouterr().out
    fp = next(ln for ln in imported.splitlines() if ln.startswith("fingerprint: ")).split()[1]
    assert re.search(rf"token-{tier}\.secret: present, mode 600, fp={fp},", status)
    assert main(["doctor", "--config", str(keys / f"{name}.toml")]) == ExitCode.OK
    checked = capfd.readouterr()
    assert secret not in imported + checked.out + checked.err
    for check in ("[OK]   D-13", "[OK]   D-14", "[OK]   D-15 the secret is the one"):
        assert check in checked.out, checked.out


# ------------------------------------------------------------------- the printed commands


def remote_commands(out: str) -> list[str]:
    return re.findall(r"^ssh -T root@PVEHOST '([^']*)' \\$", out, re.MULTILINE)


@pytest.mark.parametrize("extra", [False, True], ids=["default range", "other settings"])
def test_setup_prints_one_command_per_tier(lab: Lab, extra: bool) -> None:
    secret = str(uuid.uuid4())
    args = ("--range", "9100-9130") if extra else ()
    r = lab.run("setup", "--yes", *args, env={"FAKE_SECRET": secret})
    assert r.code == 0, r.err
    lines = r.out.splitlines()
    for tier in TIERS:
        start = next(i for i, ln in enumerate(lines) if ln == f"# {tier}")
        config = f"~/.config/proxmox-mcp/lab-{tier}.toml"
        assert lines[start + 1 : start + 4] == [
            f"ssh -T root@PVEHOST 'bash {SCRIPT.resolve()} export --tier {tier} "
            f"--secrets-dir {lab.secrets}' \\",
            f"  | proxmox-mcp token import --from bundle --name lab-{tier} "
            "--base-url https://PVEHOST:8006 \\",
            f"  && proxmox-mcp doctor --online --config {config}",
        ]
    for option in WEAKENED:
        assert option not in r.out
    for needle in fragments(secret):
        assert needle not in r.out + r.err


def test_the_printed_remote_command_is_the_export(lab: Lab) -> None:
    r = setup_ok(lab)
    with_ca(lab)
    commands = remote_commands(r.out)
    assert len(commands) == 3
    for tier, command in zip(TIERS, commands, strict=True):
        p = subprocess.run(
            ["/bin/bash", *shlex.split(command)[1:]],
            capture_output=True,
            text=True,
            env=lab.env,
            check=False,
            timeout=60,
        )
        assert p.returncode == 0, p.stderr
        assert p.stdout.startswith(HEADER)
        assert f"\ntier={tier}\n" in p.stdout


def test_the_default_directory_is_left_out_of_the_command() -> None:
    """The default is /root/mcp-lab-secrets, which no test may create."""
    text = SCRIPT.read_text()
    assert 'readonly DEFAULT_SECRETS_DIR="/root/mcp-lab-secrets"' in text
    assert '[[ $SECRETS_DIR == "$DEFAULT_SECRETS_DIR" ]] || extra=" --secrets-dir ' in text


def test_the_export_code_uses_no_heredoc_and_no_external_writer() -> None:
    """A here-string makes a temporary file; only the builtin printf writes."""
    text = SCRIPT.read_text()
    body = text[text.index("\ncmd_export() {") : text.index("\ncmd_teardown() {")]
    code = "\n".join(ln for ln in body.splitlines() if not ln.lstrip().startswith("#"))
    assert "<<" not in code
    for banned in ("echo ", "cat ", "tee ", "mktemp", "/usr/bin/printf", "command printf"):
        assert banned not in code
