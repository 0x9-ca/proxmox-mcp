"""``proxmox-mcp doctor``, offline (T-193; design T-191 4.1, SR-46, SR-47).

Checks D-01 to D-15. The exit-status comparison with the server is in
``test_cli_doctor_parity_dev.py``.
"""

from __future__ import annotations

import datetime as dt
import io
import json
import logging
import os
import shlex
import socket
import ssl
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from tests.fakes.canary import LeakChecker, SecretCanary
from tests.unit import test_tls as tls_tests

from proxmox_mcp import cli, logsetup
from proxmox_mcp import server as server_mod
from proxmox_mcp.__main__ import main
from proxmox_mcp.auth import load_api_token, secret_fingerprint
from proxmox_mcp.cli import doctor
from proxmox_mcp.client import ProxmoxClient
from proxmox_mcp.server import ExitCode
from proxmox_mcp.tls import build_ssl_context

SECRET_VAR = "PROXMOX_MCP_TOKEN_SECRET"  # noqa: S105 - variable name
TODAY = dt.datetime.now(dt.UTC).date()


@pytest.fixture(autouse=True)
def _cli_process(monkeypatch: pytest.MonkeyPatch) -> None:
    """A process that has only run the command line: clean env, no server start-up."""
    for key in [k for k in os.environ if k.startswith("PROXMOX_MCP_")]:
        monkeypatch.delenv(key)
    monkeypatch.setattr(cli, "disable_core_dumps", lambda: None)
    monkeypatch.setattr(server_mod, "_SERVER_PATH", threading.Event())


@dataclass
class Lab:
    """A config directory with a good secret file, and ``doctor`` to run on it."""

    root: Path
    capfd: pytest.CaptureFixture[str]
    canary: SecretCanary

    @property
    def directory(self) -> Path:
        return self.root / "cfg"

    @property
    def secret(self) -> Path:
        return self.directory / "token.secret"

    @property
    def config(self) -> Path:
        return self.directory / "lab.toml"

    def write(
        self,
        extra: str = "",
        *,
        token_id: str = "mcp@pve!qa",  # noqa: S107
        secret: bool = True,
    ) -> Path:
        lines = ['base_url = "https://pve.test:8006"', f"token_id = {json.dumps(token_id)}"]
        if secret:
            lines.append(f"token_secret_file = {json.dumps(str(self.secret))}")
        self.config.write_text("\n".join([*lines, extra]) + "\n")
        self.config.chmod(0o600)
        return self.config

    def intent(self, text: str) -> None:
        path = self.directory / "lab.intent"
        path.write_text(text)
        path.chmod(0o600)

    def run(self, *args: str) -> tuple[int, list[dict[str, Any]]]:
        """``doctor --json`` on the config; (exit status, checks)."""
        self.capfd.readouterr()
        code = main(["doctor", "--config", str(self.config), "--json", *args])
        out = self.capfd.readouterr().out
        document = json.loads(out)
        assert document["format"] == 1
        return code, document["checks"]


@pytest.fixture
def lab(tmp_path: Path, capfd: pytest.CaptureFixture[str], secret_canary: SecretCanary) -> Lab:
    made = Lab(tmp_path, capfd, secret_canary)
    made.directory.mkdir()
    made.directory.chmod(0o700)
    secret_canary.write_secret_file(made.directory)
    made.write()
    return made


def found(checks: list[dict[str, Any]], check_id: str, severity: str | None = None) -> list[str]:
    return [
        c["message"]
        for c in checks
        if c["id"] == check_id and (severity is None or c["severity"] == severity)
    ]


def severities(checks: list[dict[str, Any]], check_id: str) -> list[str]:
    return [c["severity"] for c in checks if c["id"] == check_id]


def only(checks: list[dict[str, Any]], check_id: str, severity: str) -> dict[str, Any]:
    matches = [c for c in checks if c["id"] == check_id and c["severity"] == severity]
    assert len(matches) == 1, checks
    return matches[0]


def warnings_of(checks: list[dict[str, Any]]) -> list[str]:
    return [c["id"] for c in checks if c["severity"] in ("warn", "fail")]


# ---------------------------------------------------------------- a good configuration


def test_a_good_configuration_has_no_warning(lab: Lab) -> None:
    code, checks = lab.run("--strict")
    assert code == ExitCode.OK
    assert warnings_of(checks) == []
    present = {c["id"] for c in checks}
    assert present == {f"D-{n:02d}" for n in range(1, 16)}
    assert all(set(c) == {"id", "severity", "message", "fix"} for c in checks)


def test_human_output(lab: Lab) -> None:
    lab.directory.chmod(0o755)
    lab.capfd.readouterr()
    assert main(["doctor", "--config", str(lab.config)]) == ExitCode.OK
    out, _err = lab.capfd.readouterr()
    lines = out.splitlines()
    assert any(line.startswith("[OK]   D-01 ") for line in lines)
    assert any(line.startswith("[WARN] D-03 ") for line in lines)
    assert f"       fix: chmod 700 {shlex.quote(str(lab.directory))}" in lines
    assert lines[-1] == ("doctor: 0 failure(s), 1 warning(s), exit status 0. Offline, a snapshot.")
    assert "offline: Proxmox was not contacted" in out
    assert "not the MCP client's env block" in out


def test_config_from_the_environment_variable(lab: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROXMOX_MCP_CONFIG", str(lab.config))
    lab.intent('tier = "destructive"\n')
    lab.capfd.readouterr()
    assert main(["doctor", "--strict"]) == ExitCode.DOCTOR_WARN
    out = lab.capfd.readouterr().out
    assert str(lab.config) in out
    assert "D-13 tier is read" in out  # the intent file is found from that path too


# ---------------------------------------------------------------- D-01, D-07


def test_d01_a_config_others_can_write(lab: Lab) -> None:
    lab.config.chmod(0o622)
    code, checks = lab.run()
    assert code == ExitCode.CONFIG
    assert "group- or world-writable" in only(checks, "D-01", "fail")["message"]
    assert found(checks, "D-02") == []  # nothing that needs settings is guessed at
    assert only(checks, "D-06", "ok")


def test_d01_settings_from_the_environment(
    lab: Lab, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("PROXMOX_MCP_BASE_URL", "https://pve.test:8006")
    monkeypatch.setenv("PROXMOX_MCP_TOKEN_ID", "mcp@pve!qa")
    monkeypatch.setenv("PROXMOX_MCP_TOKEN_SECRET_FILE", str(lab.secret))
    capfd.readouterr()
    assert main(["doctor", "--json"]) == ExitCode.OK
    checks = json.loads(capfd.readouterr().out)["checks"]
    assert "no config file" in found(checks, "D-01", "info")[0]
    assert found(checks, "D-01", "info")[1] == (
        "settings taken from this shell's environment: PROXMOX_MCP_BASE_URL, "
        "PROXMOX_MCP_TOKEN_ID, PROXMOX_MCP_TOKEN_SECRET_FILE"
    )
    assert found(checks, "D-13") == []  # no file, so no intent file


@pytest.mark.parametrize(
    ("token_id", "code"),
    [
        ("root@pam!mcp", ExitCode.TOKEN_REFUSED),
        ("mcp@pve", ExitCode.CONFIG),
    ],
)
def test_d07_token_id(lab: Lab, token_id: str, code: ExitCode) -> None:
    lab.write(token_id=token_id)
    status, checks = lab.run()
    assert status == code
    assert only(checks, "D-07", "fail")
    assert found(checks, "D-01") == []


# ---------------------------------------------------------------- D-02, D-05, D-06


def test_d02_secret_file_mode(lab: Lab) -> None:
    lab.secret.chmod(0o640)
    code, checks = lab.run()
    assert code == ExitCode.SECRET
    message = only(checks, "D-02", "fail")["message"]
    assert "mode 0600 or 0400" in message
    assert str(lab.secret) in message
    assert found(checks, "D-05") == []
    assert found(checks, "D-15") == []


def test_d05_both_sources(lab: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(SECRET_VAR, lab.canary.secret)
    code, checks = lab.run()
    assert code == ExitCode.SECRET
    assert "not both" in only(checks, "D-05", "fail")["message"]
    assert found(checks, "D-02") == []
    assert only(checks, "D-06", "warn")


def test_d05_neither_source(lab: Lab) -> None:
    lab.write(secret=False)
    code, checks = lab.run()
    assert code == ExitCode.SECRET
    assert "No token secret" in only(checks, "D-05", "fail")["message"]


@pytest.mark.parametrize(("value", "code"), [("", ExitCode.SECRET), ("short", ExitCode.SECRET)])
def test_d05_a_bad_variable_is_judged_as_the_server_would(
    lab: Lab, monkeypatch: pytest.MonkeyPatch, value: str, code: ExitCode
) -> None:
    """Unset and empty differ, as they do for the server."""
    lab.write(secret=False)
    monkeypatch.setenv(SECRET_VAR, value)
    status, checks = lab.run()
    assert status == code
    assert "must be 8-512" in only(checks, "D-05", "fail")["message"]


def test_d06_the_variable_alone(lab: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    lab.write(secret=False)
    monkeypatch.setenv(SECRET_VAR, lab.canary.secret)
    code, checks = lab.run()
    assert code == ExitCode.OK
    assert "weaker source" in only(checks, "D-06", "warn")["message"]
    assert only(checks, "D-05", "ok")["message"].endswith(SECRET_VAR)
    assert found(checks, "D-03") == []  # no file, so no directory
    assert SECRET_VAR not in os.environ


def test_the_variable_is_handed_to_the_loader_once_and_nowhere_else(
    lab: Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    lab.write(secret=False)
    monkeypatch.setenv(SECRET_VAR, lab.canary.secret)
    seen: list[tuple[str | None, bool, bool]] = []
    real = server_mod.load_start_token
    real_parser = cli._parser
    parsed: list[Any] = []

    def spy(settings: Any, environ: Any, env_secret: str | None) -> Any:
        seen.append((env_secret, SECRET_VAR in environ, SECRET_VAR in os.environ))
        return real(settings, environ, env_secret)

    def parser() -> server_mod.StderrArgumentParser:
        made = real_parser()
        parse = made.parse_args

        def keep(argv: Any) -> Any:
            parsed.append(parse(argv))
            return parsed[-1]

        monkeypatch.setattr(made, "parse_args", keep)
        return made

    monkeypatch.setattr(doctor, "load_start_token", spy)
    monkeypatch.setattr(cli, "_parser", parser)
    assert lab.run()[0] == ExitCode.OK
    assert seen == [(lab.canary.secret, False, False)]
    assert lab.canary.secret not in repr(parsed[0])


def test_other_commands_do_not_keep_the_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    handed: list[str | None] = []

    def run(_argv: object, secret: str | None) -> int:
        handed.append(secret)
        return 0

    monkeypatch.setattr(cli, "_run", run)
    for argv in (["doctor"], ["init"], ["token", "import"], ["print-client-config"]):
        monkeypatch.setenv(SECRET_VAR, "canary-value-123")
        cli.main(argv)
    assert handed == ["canary-value-123", None, None, None]


# ---------------------------------------------------------------- D-08


@pytest.mark.parametrize(
    ("token_id", "tier", "warns"),
    [
        ("mcp@pve!destructive", "read", True),
        ("mcp@pve!lab-lifecycle", "read", True),
        ("mcp@pve!lab_READ", "destructive", True),
        ("mcp@pve!lab.read", "read", False),
        ("mcp@pve!lifecycle", "lifecycle", False),
        ("mcp@pve!readonly", "destructive", False),
        ("mcp@pve!read-laptop", "destructive", False),
    ],
)
def test_d08_token_name_of_another_tier(lab: Lab, token_id: str, tier: str, warns: bool) -> None:
    lab.write(f'tier = "{tier}"\nallowed_vmids = [100]', token_id=token_id)
    code, checks = lab.run()
    assert code == ExitCode.OK
    assert severities(checks, "D-08") == (["warn"] if warns else ["ok"])


# ---------------------------------------------------------------- D-03, D-04


@pytest.mark.parametrize(
    ("mode", "warns", "open_to_all"),
    [
        (0o700, False, False),
        (0o500, False, False),
        (0o750, True, False),
        (0o775, True, False),
        (0o701, True, False),
        (0o777, True, True),
        (0o1777, True, False),
    ],
)
def test_d03_directory_mode(lab: Lab, mode: int, warns: bool, open_to_all: bool) -> None:
    lab.directory.chmod(mode)
    try:
        code, checks = lab.run()
    finally:
        lab.directory.chmod(0o700)
    assert code == ExitCode.OK
    if not warns:
        assert severities(checks, "D-03") == ["ok"]
        return
    check = only(checks, "D-03", "warn")
    assert f"mode {mode:04o}" in check["message"]
    shared = mode & 0o1002  # sticky or world-writable: others use it (T193-2)
    assert check["fix"] == (MOVE if shared else f"chmod 700 {shlex.quote(str(lab.directory))}")
    assert ("any user can rename or replace" in check["message"]) is open_to_all
    assert "still protected by its own mode and owner checks" in check["message"]


MOVE = "move the secret file into its own directory with mode 0700"


def _fix_for(directory: Path) -> str | None:
    report = doctor.Report()
    doctor._secret_directory(report, directory, loaded=True)
    (check,) = report.checks
    assert check.severity is doctor.Severity.WARN, check.message
    return check.fix


@pytest.mark.parametrize("directory", ["/", "/etc", "/tmp"])  # noqa: S108 - only examined
def test_d03_never_advises_chmod_on_a_system_directory_as_root(
    monkeypatch: pytest.MonkeyPatch, directory: str
) -> None:
    """T193-2: run as root, these pass the owner check, and chmod 700 would break the host."""
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert _fix_for(Path(directory)) == MOVE


def test_d03_does_not_claim_protection_for_a_refused_file(lab: Lab) -> None:
    lab.directory.chmod(0o755)
    lab.secret.chmod(0o644)
    _, checks = lab.run()
    assert "protected" not in only(checks, "D-03", "warn")["message"]


@pytest.mark.skipif(os.geteuid() == 0, reason="root owns /")
def test_d03_directory_of_another_user() -> None:
    report = doctor.Report()
    doctor._secret_directory(report, Path("/"), loaded=False)
    assert [(c.severity, "not owned" in c.message) for c in report.checks] == [
        (doctor.Severity.WARN, True)
    ]


def test_d03_directory_that_cannot_be_examined(tmp_path: Path) -> None:
    report = doctor.Report()
    doctor._secret_directory(report, tmp_path / "gone", loaded=False)
    assert [c.severity for c in report.checks] == [doctor.Severity.INFO]


@pytest.mark.parametrize(
    ("marker", "what"),
    [
        (".git/", "a git working tree"),
        (".git", "a git working tree"),  # a linked worktree has a file
        (".stfolder/", "a synced folder"),
    ],
)
def test_d04_marker_above_the_secret(lab: Lab, marker: str, what: str) -> None:
    path = lab.root / marker.rstrip("/")
    if marker.endswith("/"):
        path.mkdir()
    else:
        path.write_text("gitdir: elsewhere\n")
    code, checks = lab.run()
    assert code == ExitCode.OK
    message = only(checks, "D-04", "warn")["message"]
    assert what in message
    assert f"({lab.root})" in message


@pytest.mark.parametrize(
    "name", ["Dropbox", "Nextcloud", "OneDrive - Example", "iCloudDrive", "Mobile Documents"]
)
def test_d04_sync_folder_by_name(tmp_path: Path, name: str) -> None:
    assert doctor._shared_locations(tmp_path / name / "x" / "token.secret") == [
        ("a synced folder", tmp_path / name)
    ]


def test_d04_sees_through_a_link_into_a_working_tree(lab: Lab) -> None:
    repo = lab.root / "repo"
    (repo / ".git").mkdir(parents=True)
    lab.directory.rename(repo / "cfg")
    lab.directory.symlink_to(repo / "cfg")
    code, checks = lab.run()
    assert code == ExitCode.OK
    assert f"({repo})" in only(checks, "D-04", "warn")["message"]


# ---------------------------------------------------------------- D-09


def make_cert(
    path: Path,
    name: str,
    *,
    days: float = 400,
    ca: bool = True,
    append: bool = False,
    starts: dt.datetime | None = None,
    ends: dt.datetime | None = None,
) -> Path:
    """A self-signed certificate that ends *days* after today's midnight (UTC), or at *ends*."""
    midnight = dt.datetime.combine(TODAY, dt.time(), dt.UTC)
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(starts or midnight - dt.timedelta(days=400))
        .not_valid_after(ends or midnight + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    path.write_bytes((path.read_bytes() if append else b"") + pem)
    path.chmod(0o644)  # any umask: a CA others can write is reported (T198-1)
    return path


def windowed_ca(name: str, starts: dt.datetime, ends: dt.datetime) -> tls_tests.Cert:
    """A CA valid from *starts* to *ends*, with its key, so it can sign a server certificate."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(starts)
        .not_valid_after(ends)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return tls_tests.Cert(cert, key)


def with_ca(lab: Lab, path: Path) -> None:
    lab.write(f"ca_bundle = {json.dumps(str(path))}")


@pytest.mark.parametrize(
    ("days", "severity", "text"),
    [
        (400, "ok", "is valid until"),
        (30, "ok", "is valid until"),
        (29, "warn", "in under 30 days"),
        (1, "warn", "in under 30 days"),
    ],
)
def test_d09_ca_dates(lab: Lab, days: int, severity: str, text: str) -> None:
    with_ca(lab, make_cert(lab.root / "ca.pem", "Lab CA", days=days))
    code, checks = lab.run()
    assert code == ExitCode.OK
    message = only(checks, "D-09", severity)["message"]
    assert "'Lab CA'" in message
    assert text in message
    assert str(TODAY + dt.timedelta(days=days)) in message


def test_d09_every_ca_expired(lab: Lab) -> None:
    with_ca(lab, make_cert(lab.root / "ca.pem", "Old CA", days=-1))
    code, checks = lab.run()
    assert code == ExitCode.TLS
    assert "expired on" in only(checks, "D-09", "warn")["message"]
    assert "no CA certificate in ca_bundle is valid" in only(checks, "D-09", "fail")["message"]


@pytest.mark.parametrize(
    ("window", "text"),
    [
        ((dt.timedelta(days=-400), dt.timedelta(seconds=-2)), "expired on"),
        ((dt.timedelta(minutes=5), dt.timedelta(days=400)), "is not valid before"),
    ],
    ids=["expired-just-now", "not-yet-valid"],
)
def test_d09_validity_is_judged_now_as_the_handshake_does(
    lab: Lab, tmp_path: Path, window: tuple[dt.timedelta, dt.timedelta], text: str
) -> None:
    """T193-1: a CA that expired earlier today, or starts later, is what the server refuses."""
    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    ca = windowed_ca("Edge CA", now + window[0], now + window[1])
    leaf = tls_tests.make_leaf(ca)
    bundle = tls_tests.write(tmp_path / "ca.pem", ca.pem)
    bundle.chmod(0o644)  # any umask (T198-1)
    with pytest.raises(ssl.SSLCertVerificationError):
        tls_tests.handshake(
            build_ssl_context(bundle, insecure=False), tls_tests.server_context(tmp_path, leaf)
        )
    with_ca(lab, bundle)
    code, checks = lab.run()
    assert code == ExitCode.TLS
    assert text in only(checks, "D-09", "warn")["message"]
    assert "is valid now" in only(checks, "D-09", "fail")["message"]


def test_d09_one_of_two_expired(lab: Lab) -> None:
    path = make_cert(lab.root / "ca.pem", "Old CA", days=-1)
    make_cert(path, "New CA", days=900, append=True)
    with_ca(lab, path)
    code, checks = lab.run()
    assert code == ExitCode.OK
    assert severities(checks, "D-09") == ["warn", "ok"]


def test_d09_leaf_certificate(lab: Lab) -> None:
    with_ca(lab, make_cert(lab.root / "leaf.pem", "pve.test", days=400, ca=False))
    code, checks = lab.run()
    assert code == ExitCode.TLS
    assert "no CA certificate" in only(checks, "D-09", "fail")["message"]


def test_d09_is_checked_when_the_secret_fails_first(lab: Lab) -> None:
    with_ca(lab, make_cert(lab.root / "leaf.pem", "pve.test", days=400, ca=False))
    lab.secret.chmod(0o644)
    code, checks = lab.run()
    assert code == ExitCode.SECRET  # the server stops there
    assert only(checks, "D-09", "fail")


def test_d09_certificate_name_is_reduced_to_safe_characters(lab: Lab) -> None:
    with_ca(lab, make_cert(lab.root / "ca.pem", "a'b\n<ignore>" + "x" * 50, days=400))
    _, checks = lab.run()
    message = only(checks, "D-09", "ok")["message"]
    assert "'a?b??ignore?" + "x" * 50 + "'" in message


@pytest.mark.parametrize(
    ("extra", "text"),
    [("", "operating system's CA store"), ("tls_insecure_skip_verify = true", "disabled")],
)
def test_d09_without_a_bundle(lab: Lab, extra: str, text: str) -> None:
    lab.write(extra)
    code, checks = lab.run()
    assert code == ExitCode.OK
    assert text in only(checks, "D-09", "info")["message"]


# ---------------------------------------------------------------- D-10, D-11, D-12


def test_d10_the_server_warnings_word_for_word(lab: Lab) -> None:
    extra = 'include_untrusted_text = true\nconfirm_destructive = "client"'
    lab.write(extra)
    code, checks = lab.run("--strict")
    assert code == ExitCode.DOCTOR_WARN
    settings = server_mod.load_start_settings(lab.config, {})
    assert len(settings.security_warnings()) == 2
    assert found(checks, "D-10", "warn") == list(settings.security_warnings())


@pytest.mark.parametrize(
    ("extra", "warns"),
    [
        ("allowed_vmids = ['100-1099']", False),
        ("allowed_vmids = ['100-1100']", True),
        ("allowed_vmids = ['100-600', '601-1100']", True),  # adjacent ranges are one
        ("allowed_vmids = ['100-600', '602-1100']", False),
        ("allowed_vmids = ['100-999999999']", True),
        ("", False),  # read tier without an allowlist
        ("tier = 'lifecycle'", True),
        ("tier = 'destructive'", True),
        ("tier = 'destructive'\nallowed_pools = ['mcp-lab']", False),
        ("tier = 'lifecycle'\nallowed_nodes = ['pve1']", False),
        ("tier = 'lifecycle'\nallowed_vmids = [100]", False),
    ],
)
def test_d11_width(lab: Lab, extra: str, warns: bool) -> None:
    lab.write(extra)
    code, checks = lab.run()
    assert code == ExitCode.OK
    assert severities(checks, "D-11") == (["warn"] if warns else ["ok"])


def test_d11_both_findings(lab: Lab) -> None:
    lab.write("tier = 'lifecycle'")
    assert severities(lab.run()[1], "D-11") == ["warn"]
    lab.write("allowed_vmids = ['100-5000']")
    assert "100-5000" in only(lab.run()[1], "D-11", "warn")["message"]


def test_d11_vmids_below_100_are_refused_by_the_loader(lab: Lab) -> None:
    lab.write("allowed_vmids = ['99-200']")
    assert lab.run()[0] == ExitCode.CONFIG


def test_d12_summary_counts_pools_and_nodes_without_naming_them(lab: Lab) -> None:
    vmids = ", ".join(str(100 + 2 * n) for n in range(25))
    lab.write(
        f"tier = 'lifecycle'\nallowed_pools = ['{lab.canary.secret}', 'b']\n"
        f"allowed_nodes = ['secretnode']\nallowed_vmids = [{vmids}]"
    )
    _, checks = lab.run()
    text = json.dumps(checks)
    assert "nodes 1, pools 2, VMIDs 100, 102, " in found(checks, "D-12", "info")[1]
    assert "(+5 more)" in text
    assert "secretnode" not in text
    assert lab.canary.secret not in text  # a pool name can look like a secret
    assert "Proxmox pve.test port 8006, TLS trust system" in text


def test_d12_storages_and_backup_switch_are_counted_and_warned(lab: Lab) -> None:
    """T-170a: off and unset adds no line; on adds a count line and the D-10 warning."""
    lab.write("")
    plain = found(lab.run()[1], "D-12", "info")
    assert not any("storages" in line for line in plain)
    lab.write("backup_tools = true\nallowed_storages = ['secretstore', 'b2']")
    code, checks = lab.run()
    assert code == ExitCode.OK
    assert "storages 2, backup_tools True" in found(checks, "D-12", "info")[2]
    assert "secretstore" not in json.dumps(checks)
    assert any("backup_tools = true" in w for w in found(checks, "D-10", "warn"))
    lab.write("backup_tools = true")
    assert lab.run()[0] == ExitCode.CONFIG


@pytest.mark.parametrize("make", ["absent", "good", "shared", "directory-of-another"])
def test_d12_audit_log(lab: Lab, make: str) -> None:
    logs = lab.root / "logs"
    logs.mkdir()
    path = logs / "audit.log"
    if make in ("good", "shared"):
        path.write_text("")
        path.chmod(0o600 if make == "good" else 0o644)
    if make == "directory-of-another":
        path.symlink_to(logs / "elsewhere")
    lab.write(f"audit_log_path = {json.dumps(str(path))}")
    before = sorted(logs.iterdir())
    code, checks = lab.run()
    assert sorted(logs.iterdir()) == before
    if make in ("absent", "good"):
        assert code == ExitCode.OK
        assert "does not open or create it" in found(checks, "D-12", "info")[2]
    else:
        assert code == ExitCode.CONFIG
        assert str(path) in only(checks, "D-12", "fail")["message"]


# ---------------------------------------------------------------- D-13, D-14, D-15


MATCHING = (
    'token_id = "mcp@pve!qa"\ntier = "lifecycle"\nallowed_vmids = ["100-199"]\n'
    'allowed_nodes = ["pve1", "pve2"]\nallowed_pools = ["mcp-lab"]\n'
)
CONFIG = (
    "tier = 'lifecycle'\nallowed_vmids = [100, '150-199']\nallowed_nodes = ['pve1']\n"
    "allowed_pools = ['mcp-lab']"
)


def test_d13_a_narrower_config_matches(lab: Lab) -> None:
    lab.write(CONFIG)
    lab.intent(MATCHING)
    code, checks = lab.run("--strict")
    assert code == ExitCode.OK
    assert "advisory" in only(checks, "D-13", "ok")["message"]


@pytest.mark.parametrize(
    ("config", "token_id", "message"),
    [
        (CONFIG, "mcp@pve!other", "token_id is mcp@pve!other; the intent file records"),
        (CONFIG.replace("lifecycle", "destructive"), None, "tier is destructive"),
        (CONFIG.replace("lifecycle", "read"), None, "tier is read"),
        (CONFIG.replace("'150-199'", "'150-250'"), None, "wider than intended: 200-250 "),
        (CONFIG.replace("100, ", "'300-301', "), None, "wider than intended: 300-301 "),
        (
            CONFIG.replace("allowed_vmids = [100, '150-199']\n", ""),
            None,
            "allowed_vmids is not set; the intent file limits it to 100-199",
        ),
        (
            CONFIG.replace("['pve1']", "['pve1', 'pve3']"),
            None,
            "allowed_nodes is wider than intended: 1 not in",
        ),
        (
            CONFIG.replace("allowed_nodes = ['pve1']\n", ""),
            None,
            "allowed_nodes is not set; the intent file limits it to 2",
        ),
        (
            CONFIG.replace("['mcp-lab']", "['mcp-lab', 'prod']"),
            None,
            "allowed_pools is wider than intended: 1 not in",
        ),
        (
            CONFIG.replace("\nallowed_pools = ['mcp-lab']", ""),
            None,
            "allowed_pools is not set; the intent file limits it to 1",
        ),
    ],
)
def test_d13_differences(lab: Lab, config: str, token_id: str | None, message: str) -> None:
    lab.write(config, token_id=token_id or "mcp@pve!qa")
    lab.intent(MATCHING)
    code, checks = lab.run()
    assert code == ExitCode.OK  # the server would start
    warnings = found(checks, "D-13", "warn")
    assert len(warnings) == 1, warnings
    assert message in warnings[0]
    assert lab.run("--strict")[0] == ExitCode.DOCTOR_WARN


@pytest.mark.parametrize(
    ("have", "allowed", "outside"),
    [
        ([(100, 199)], [(100, 199)], []),
        ([(100, 300)], [(150, 160), (200, 250)], [(100, 149), (161, 199), (251, 300)]),
        ([(100, 120), (500, 510)], [(110, 505)], [(100, 109), (506, 510)]),
        ([(100, 100)], [(101, 200)], [(100, 100)]),
    ],
)
def test_range_difference(
    have: list[tuple[int, int]],
    allowed: list[tuple[int, int]],
    outside: list[tuple[int, int]],
) -> None:
    assert doctor._outside(have, allowed) == outside


def test_d13_an_unusable_intent_file_is_reported_and_ignored(lab: Lab) -> None:
    lab.intent(f'token_secret = "{lab.canary.secret}"\n')
    code, checks = lab.run()
    assert code == ExitCode.OK
    message = only(checks, "D-13", "warn")["message"]
    assert message.startswith("the intent file is ignored because it has an unknown key")
    assert len(severities(checks, "D-13")) == 1


@pytest.mark.parametrize(
    ("days", "severity", "text"),
    [
        (-1, "warn", "expired on"),
        (0, "warn", "in 0 day(s)"),
        (14, "warn", "in 14 day(s)"),
        (15, "ok", "expires on"),
    ],
)
def test_d14_expiry(lab: Lab, days: int, severity: str, text: str) -> None:
    lab.intent(f'expires = "{TODAY + dt.timedelta(days=days)}"\n')
    code, checks = lab.run()
    assert code == ExitCode.OK
    assert text in only(checks, "D-14", severity)["message"]


@pytest.mark.parametrize(
    ("intent", "why"),
    [
        (None, "there is no usable intent file"),
        ('colour = "red"\n', "there is no usable intent file"),
        ('tier = "read"\n', "the intent file records no expiry"),
    ],
    ids=["no file", "ignored file", "file without expires"],
)
def test_d14_unknown_expiry(lab: Lab, intent: str | None, why: str) -> None:
    if intent is not None:
        lab.intent(intent)
    message = only(lab.run()[1], "D-14", "info")["message"]
    assert message == f"token expiry unknown: {why}"


def _fingerprint(lab: Lab) -> str:
    return secret_fingerprint(load_api_token("mcp@pve!qa", lab.secret, environ={}))


def test_d15_fingerprint(lab: Lab) -> None:
    expected = _fingerprint(lab)
    _, checks = lab.run()
    assert found(checks, "D-15") == [f"secret fp: {expected}"]
    lab.intent(f'secret_fp = "{expected}"\n')
    code, checks = lab.run("--strict")
    assert code == ExitCode.OK
    assert severities(checks, "D-15") == ["info", "ok"]
    lab.intent('secret_fp = "00000000"\n')
    code, checks = lab.run("--strict")
    assert code == ExitCode.DOCTOR_WARN
    assert "not the one that was issued" in only(checks, "D-15", "warn")["message"]


# ---------------------------------------------------------------- exit status and usage


def test_strict_keeps_the_status_of_a_failure(lab: Lab) -> None:
    lab.directory.chmod(0o755)
    lab.secret.chmod(0o644)
    assert lab.run("--strict")[0] == ExitCode.SECRET


def test_nothing_configured(capfd: pytest.CaptureFixture[str]) -> None:
    assert main(["doctor", "--json"]) == ExitCode.USAGE
    out, err = capfd.readouterr()
    assert out == ""
    assert "not configured" in err


@pytest.mark.parametrize("argv", [["--onlin"], ["--base-url=x"], ["--insecure"], ["--stri"]])
def test_no_option_changes_what_the_server_would_use(
    capfd: pytest.CaptureFixture[str], argv: list[str]
) -> None:
    assert main(["doctor", *argv]) == ExitCode.USAGE
    assert capfd.readouterr().out == ""


# ---------------------------------------------------------------- read-only and offline


def _snapshot(root: Path) -> list[tuple[str, int, int, int]]:
    return sorted(
        (str(p), s.st_mode, s.st_size, s.st_mtime_ns)
        for p in [root, *root.rglob("*")]
        for s in [p.lstat()]
    )


def test_nothing_is_written_and_nothing_is_sent(lab: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    lab.write(f"audit_log_path = {json.dumps(str(lab.directory / 'audit.log'))}")
    lab.intent('tier = "read"\n')

    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(ProxmoxClient, "_send", refuse)
    before = _snapshot(lab.root)
    assert lab.run()[0] == ExitCode.OK
    assert _snapshot(lab.root) == before


def test_the_client_is_closed(lab: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    closed: list[ProxmoxClient] = []
    real = ProxmoxClient.aclose

    async def aclose(self: ProxmoxClient) -> None:
        closed.append(self)
        await real(self)

    monkeypatch.setattr(ProxmoxClient, "aclose", aclose)
    lab.run()
    assert len(closed) == 1


# ---------------------------------------------------------------- SR-46: what is printed


Case = tuple[str, Mapping[str, str], int]

# (extra config, environment, secret file mode). ``{s}`` is the canary.
SWEEP: list[Case] = [
    ("", {}, 0o600),
    ("", {}, 0o644),
    ("", {SECRET_VAR: "{s}"}, 0o600),
    ("", {SECRET_VAR: "{s} x"}, 0o600),
    ("tier = '{s}'", {}, 0o600),
    ("'{s}' = 1", {}, 0o600),
    ("token_secret = '{s}'", {}, 0o600),
    ("x = {s}", {}, 0o600),
    ("", {"PROXMOX_MCP_BASE_URL": "https://{s}@pve.test"}, 0o600),
    ("", {"PROXMOX_MCP_TOKEN_ID": "{s}"}, 0o600),
    ("", {"PROXMOX_MCP_MAX_LIST_ITEMS": "{s}"}, 0o600),
    ("ca_bundle = '/etc/hostname'", {}, 0o600),
    ("tier = 'destructive'\ninclude_untrusted_text = true", {}, 0o600),
    ("allowed_pools = ['{s}']\nallowed_nodes = ['{s}']", {}, 0o600),
]


SWEEP_INTENTS = [
    'issued_by = "{s}"\nallowed_pools = ["{s}"]\n',  # used
    'token_secret = "{s}"\n',  # ignored: unknown key
]


@pytest.mark.parametrize("intent", SWEEP_INTENTS, ids=["used", "ignored"])
@pytest.mark.parametrize("mode", [["--json"], ["--strict"]], ids=["json", "human"])
@pytest.mark.parametrize("case", SWEEP, ids=range(len(SWEEP)))
def test_canary_in_no_sink(
    lab: Lab,
    monkeypatch: pytest.MonkeyPatch,
    leak_check: LeakChecker,
    case: Case,
    mode: list[str],
    intent: str,
) -> None:
    extra, env, secret_mode = case
    secret = lab.canary.secret
    lab.write(extra.replace("{s}", secret))
    for name, value in env.items():
        monkeypatch.setenv(name, value.replace("{s}", secret))
    lab.secret.chmod(secret_mode)
    lab.intent(intent.replace("{s}", secret))
    main(["doctor", "--config", str(lab.config), *mode])
    planted = {lab.secret, lab.config, lab.directory / "lab.intent"}
    leak_check.check(files=[p for p in lab.root.rglob("*") if p.is_file() and p not in planted])
    # The redactor is the second line of defence. If it had to act, something
    # put the secret into the report.
    assert logsetup.REDACTED not in leak_check.stdout + leak_check.stderr


def test_every_line_is_redacted_and_cannot_be_forged() -> None:
    value = "0f0f0f0f-aaaa-bbbb-cccc-121212121212"
    logsetup.register_redaction_literal(value)
    report = doctor.Report()
    report.warn("D-99", f"a {value}\n[OK]   D-02 fine\x1b[2J", f"fix {value}")
    mark = logsetup.REDACTED
    assert report.checks[0].message == f"a {mark}?[OK]   D-02 fine?[2J"
    assert report.checks[0].fix == f"fix {mark}"


def test_a_path_with_control_characters_makes_no_new_line(
    lab: Lab, capfd: pytest.CaptureFixture[str]
) -> None:
    odd = lab.root / "a\n[OK] forged\x1b[2J"
    odd.mkdir(mode=0o700)
    lab.secret.rename(odd / "token.secret")
    lab.write(f"token_secret_file = {json.dumps(str(odd / 'token.secret'))}", secret=False)
    capfd.readouterr()
    assert main(["doctor", "--config", str(lab.config)]) == ExitCode.OK
    out = capfd.readouterr().out
    assert "\x1b" not in out
    assert not any(line.startswith("[OK] forged") for line in out.splitlines())


def test_json_is_ascii(lab: Lab, capfd: pytest.CaptureFixture[str]) -> None:
    lab.write("tier = 'read'")
    capfd.readouterr()
    main(["doctor", "--config", str(lab.directory / "nöne.toml"), "--json"])
    out = capfd.readouterr().out
    assert out.isascii()
    assert "n?ne.toml" in out


# ---------------------------------------------------------------- the boundary


@pytest.mark.parametrize(
    ("error", "code"),
    [(RuntimeError, ExitCode.INTERNAL), (KeyboardInterrupt, ExitCode.INTERRUPTED)],
)
def test_no_failure_prints_a_traceback(
    lab: Lab,
    monkeypatch: pytest.MonkeyPatch,
    leak_check: LeakChecker,
    error: type[BaseException],
    code: ExitCode,
) -> None:
    def fail(*_a: object, **_k: object) -> None:
        raise error(lab.canary.secret)

    monkeypatch.setattr(doctor, "diagnose", fail)
    assert main(["doctor", "--config", str(lab.config)]) == code
    leak_check.check()
    assert "Traceback" not in leak_check.stderr
    assert leak_check.stdout == ""
    assert ("internal error" in leak_check.stderr) is (error is RuntimeError)


def test_logging_is_redacted_before_the_secret_is_loaded(
    lab: Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    order: list[str] = []
    real_configure = logsetup.configure_logging
    real_load = server_mod.load_start_token

    def configure(level: int | str = logging.INFO) -> logging.Handler:
        order.append(f"logging {level}")
        return real_configure(level)

    def load(*args: Any) -> Any:
        order.append("secret")
        return real_load(*args)

    monkeypatch.setattr(logsetup, "configure_logging", configure)
    monkeypatch.setattr(doctor, "load_start_token", load)
    lab.run()
    assert order == ["logging WARNING", "secret"]


def test_emit_stays_closed_after_a_server_start(lab: Lab) -> None:
    """``doctor`` must not run in a process that has entered the server path."""
    server_mod._SERVER_PATH.set()
    lab.capfd.readouterr()
    assert main(["doctor", "--config", str(lab.config)]) == ExitCode.INTERNAL
    assert lab.capfd.readouterr().out == ""


async def test_startup_marks_the_server_path_but_the_helpers_do_not(lab: Lab) -> None:
    settings = server_mod.load_start_settings(lab.config, {})
    token = server_mod.load_start_token(settings, {}, None)
    await server_mod.build_start_client(settings, token).aclose()
    assert not server_mod.server_path_entered()
    with pytest.raises(server_mod.StartupError):
        await server_mod.startup(config_path=lab.root / "none", environ={}, stderr=io.StringIO())
    assert server_mod.server_path_entered()
