"""``token import --ca-bundle``: a private CA for the new config (T-228; SR-44, SR-45, SR-48).

The flag names the cluster's CA certificate; it goes into the new ``<name>.toml`` as
``ca_bundle``. Every check on it happens before the secret is read, nothing turns TLS
verification off, and ``--replace`` never touches the config.
"""

from __future__ import annotations

import os
import pwd
import stat
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest
from tests.fakes.canary import LeakChecker
from tests.unit.test_cli_doctor_dev import make_cert
from tests.unit.test_cli_token_import_dev import (
    FILES,
    NAME,
    TOKEN_ID,
    URL,
    fingerprint,
    names,
    open_files,
    run,
)

from proxmox_mcp import cli
from proxmox_mcp.__main__ import main
from proxmox_mcp.cli import token_import
from proxmox_mcp.server import ExitCode

SECRET = "00000000-1111-2222-3333-444444444444"  # noqa: S105 - test data


@pytest.fixture(autouse=True)
def fake_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir(mode=0o755)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(pwd, "getpwuid", lambda _uid: SimpleNamespace(pw_dir=str(home)))
    for key in [k for k in os.environ if k.startswith("PROXMOX_MCP_")]:
        monkeypatch.delenv(key)
    monkeypatch.setattr(cli, "disable_core_dumps", lambda: None)
    return home


@pytest.fixture
def keys(tmp_path: Path) -> Path:
    """A ``--dir`` that does not exist yet."""
    return tmp_path / "keys"


@pytest.fixture
def ca(tmp_path: Path) -> Path:
    return make_cert(tmp_path / "ca.pem", "lab CA")


def config(directory: Path) -> dict[str, object]:
    return tomllib.loads((directory / f"{NAME}.toml").read_text())


def test_the_flag_writes_ca_bundle_and_doctor_accepts_it(
    keys: Path, tmp_path: Path, ca: Path, leak_check: LeakChecker
) -> None:
    assert run(f"{leak_check.canary.secret}\n", keys, "--ca-bundle", str(ca)) == ExitCode.OK
    assert names(keys) == sorted([*FILES, "lab.ca.pem"])
    stored = keys / "lab.ca.pem"  # a copy in the secret directory (L2), not the named file
    assert stored.read_bytes() == ca.read_bytes()
    assert stat.S_IMODE(stored.stat().st_mode) == 0o600
    assert config(keys) == {
        "base_url": URL,
        "token_id": TOKEN_ID,
        "token_secret_file": str(keys / "token-lab.secret"),
        "tier": "read",
        "ca_bundle": str(stored),
    }
    leak_check.check(files=open_files(tmp_path))
    out = leak_check.stdout.splitlines()
    assert f"ca_bundle: {stored} (a copy of the CA certificate you named)" in out
    assert f"wrote {stored}" in out
    assert f"fingerprint: {fingerprint(leak_check.canary.secret)}" in out
    assert main(["doctor", "--strict", "--config", str(keys / "lab.toml")]) == ExitCode.OK


def test_without_the_flag_there_is_no_ca_bundle_and_no_report_line(
    keys: Path, leak_check: LeakChecker
) -> None:
    assert run(SECRET, keys) == ExitCode.OK
    leak_check.check()
    assert "ca_bundle" not in config(keys)
    assert not [line for line in leak_check.stdout.splitlines() if line.startswith("ca_bundle")]


def test_replace_leaves_the_config_with_its_ca_bundle(keys: Path, ca: Path) -> None:
    assert run(SECRET, keys, "--ca-bundle", str(ca)) == ExitCode.OK
    before = (keys / "lab.toml").read_bytes()
    assert run("11111111-1111-2222-3333-444444444444", keys, "--replace", url=False) == ExitCode.OK
    assert (keys / "lab.toml").read_bytes() == before
    assert config(keys)["ca_bundle"] == str(keys / "lab.ca.pem")
    assert (keys / "lab.ca.pem").read_bytes() == ca.read_bytes()


def test_replace_with_the_flag_cannot_rewrite_the_config(
    keys: Path, ca: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert run(SECRET, keys, "--ca-bundle", str(ca)) == ExitCode.OK
    before = (keys / "lab.toml").read_bytes()
    monkeypatch.setattr(token_import, "read_stdin", _never)
    assert run(SECRET, keys, "--replace", "--ca-bundle", str(ca)) == ExitCode.CONFIG
    assert (keys / "lab.toml").read_bytes() == before


def _never(*_a: object, **_k: object) -> None:
    raise AssertionError  # the secret must not be read


def _fifo(tmp_path: Path) -> Path:
    path = tmp_path / "ca.fifo"
    os.mkfifo(path, 0o600)
    return path


def _text(tmp_path: Path) -> Path:
    path = tmp_path / "x.pem"
    path.write_text("hi")
    path.chmod(0o644)
    return path


def _expired_and_valid(tmp_path: Path) -> Path:
    path = make_cert(tmp_path / "mixed.pem", "old", days=-1)
    return make_cert(path, "new", append=True)


def _leaf_and_ca(tmp_path: Path) -> Path:
    path = make_cert(tmp_path / "mixed2.pem", "node", ca=False)
    return make_cert(path, "ca", append=True)


def _large(tmp_path: Path) -> Path:
    path = make_cert(tmp_path / "big.pem", "x")
    path.write_bytes(path.read_bytes() + b"#" * 70_000)
    return path


def _trusted_block(tmp_path: Path) -> Path:
    path = make_cert(tmp_path / "trusted.pem", "x")
    path.write_text(
        path.read_text()
        .replace("BEGIN CERTIFICATE", "BEGIN TRUSTED CERTIFICATE")
        .replace("END CERTIFICATE", "END TRUSTED CERTIFICATE")
    )
    return path


def _with_a_key_block(tmp_path: Path) -> Path:
    path = make_cert(tmp_path / "withkey.pem", "x")
    path.write_text(
        path.read_text() + "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
    )
    return path


def _writable(tmp_path: Path) -> Path:
    path = make_cert(tmp_path / "ca-writable.pem", "x")
    path.chmod(0o666)
    return path


REFUSED = {
    "missing": (lambda tmp: tmp / "nope.pem", "not found"),
    "relative": (lambda _tmp: Path("ca.pem"), "must be absolute"),
    "directory": (lambda tmp: tmp, "not a regular file"),
    "fifo": (_fifo, "not a regular file"),
    "not a certificate": (_text, "could not be loaded"),
    "leaf": (lambda tmp: make_cert(tmp / "leaf.pem", "x", ca=False), "only CA certificates"),
    "expired": (
        lambda tmp: make_cert(tmp / "old.pem", "x", days=-1),
        "not valid now",
    ),
    "expired CA hidden by a valid one": (_expired_and_valid, "not valid now"),
    "a node certificate beside a CA": (_leaf_and_ca, "only CA certificates"),
    "too large": (_large, "larger than 64 KiB"),
    "a trusted-certificate block": (_trusted_block, "only CERTIFICATE blocks"),
    "a key block beside the CA": (_with_a_key_block, "only CERTIFICATE blocks"),
    "writable by others": (_writable, "could change that CA file"),
}


@pytest.mark.parametrize(("make", "message"), REFUSED.values(), ids=REFUSED.keys())
def test_a_bad_ca_file_is_refused_before_the_secret_is_read(
    keys: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    leak_check: LeakChecker,
    make: object,
    message: str,
) -> None:
    path = make(tmp_path)  # type: ignore[operator]
    monkeypatch.setattr(token_import, "prompt_secret", _never)
    monkeypatch.setattr(token_import, "read_stdin", _never)
    assert run(SECRET, keys, "--ca-bundle", str(path)) == ExitCode.USAGE
    assert not keys.exists()
    leak_check.check()
    assert message in leak_check.stderr


@pytest.mark.parametrize("source", ["stdin", "prompt", "pveum-json"])
def test_the_flag_needs_a_base_url(
    keys: Path, ca: Path, monkeypatch: pytest.MonkeyPatch, leak_check: LeakChecker, source: str
) -> None:
    monkeypatch.setattr(token_import, "prompt_secret", _never)
    monkeypatch.setattr(token_import, "read_stdin", _never)
    assert run(SECRET, keys, "--ca-bundle", str(ca), url=False, source=source) == ExitCode.USAGE
    assert not keys.exists()
    leak_check.check()
    assert "needs --base-url" in leak_check.stderr


def test_a_bundle_carries_its_own_ca_so_the_flag_is_refused(
    keys: Path, ca: Path, monkeypatch: pytest.MonkeyPatch, leak_check: LeakChecker
) -> None:
    monkeypatch.setattr(token_import, "read_stdin", _never)
    assert run("{}", keys, "--ca-bundle", str(ca), source="bundle") == ExitCode.USAGE
    assert not keys.exists()
    leak_check.check()
    assert "not used with bundle" in leak_check.stderr


def test_the_refusal_does_not_name_the_path_or_the_file_content(
    keys: Path, tmp_path: Path, leak_check: LeakChecker
) -> None:
    path = tmp_path / "secret-looking-dir" / "ca.pem"
    path.parent.mkdir()
    path.write_text(f"{SECRET}\n")
    assert run(SECRET, keys, "--ca-bundle", str(path)) == ExitCode.USAGE
    leak_check.check()
    assert str(path) not in leak_check.stderr
    assert SECRET not in leak_check.stderr


@pytest.mark.parametrize(
    "flag", ["--insecure", "--no-verify", "--verify-tls", "--ca-bundle-insecure"]
)
def test_no_flag_turns_verification_off(keys: Path, flag: str, ca: Path) -> None:
    assert run(SECRET, keys, flag) == ExitCode.USAGE
    assert not keys.exists()


def test_a_ca_that_is_already_stored_with_other_content_is_refused_before_the_read(
    keys: Path, ca: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, leak_check: LeakChecker
) -> None:
    keys.mkdir(mode=0o700)
    other = make_cert(tmp_path / "other.pem", "other CA")
    (keys / "lab.ca.pem").write_bytes(other.read_bytes())
    (keys / "lab.ca.pem").chmod(0o600)
    monkeypatch.setattr(token_import, "read_stdin", _never)
    assert run(SECRET, keys, "--ca-bundle", str(ca)) == ExitCode.CONFIG
    assert names(keys) == ["lab.ca.pem"]
    assert (keys / "lab.ca.pem").read_bytes() == other.read_bytes()
    leak_check.check()
    assert "never replaces a trust anchor" in leak_check.stderr
    assert "was not read" in leak_check.stderr


def test_a_ca_that_is_already_stored_with_the_same_content_is_kept(
    keys: Path, ca: Path, leak_check: LeakChecker
) -> None:
    keys.mkdir(mode=0o700)
    (keys / "lab.ca.pem").write_bytes(ca.read_bytes())
    (keys / "lab.ca.pem").chmod(0o600)
    assert run(SECRET, keys, "--ca-bundle", str(ca)) == ExitCode.OK
    leak_check.check()
    assert f"kept {keys / 'lab.ca.pem'}: it already holds this CA certificate" in (
        leak_check.stdout.splitlines()
    )
    assert config(keys)["ca_bundle"] == str(keys / "lab.ca.pem")


def test_the_stored_copy_is_what_was_checked(keys: Path, ca: Path, tmp_path: Path) -> None:
    """The file is read once: a later change to it does not reach the stored copy."""
    assert run(SECRET, keys, "--ca-bundle", str(ca)) == ExitCode.OK
    before = (keys / "lab.ca.pem").read_bytes()
    ca.write_text("replaced afterwards")
    assert (keys / "lab.ca.pem").read_bytes() == before
    assert main(["doctor", "--strict", "--config", str(keys / "lab.toml")]) == ExitCode.OK


def test_text_around_the_certificate_blocks_is_not_stored(keys: Path, tmp_path: Path) -> None:
    path = make_cert(tmp_path / "annotated.pem", "x")
    plain = path.read_bytes()
    path.write_bytes(b"Certificate:\n  Data: a description\n" + plain + b"# trailing note\n")
    path.chmod(0o644)
    assert run(SECRET, keys, "--ca-bundle", str(path)) == ExitCode.OK
    assert (keys / "lab.ca.pem").read_bytes() == plain


def test_the_file_that_was_read_is_judged_not_its_name(
    keys: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, leak_check: LeakChecker
) -> None:
    """The name check passes (as after a swap); the opened file is group-writable."""
    path = _writable(tmp_path)
    monkeypatch.setattr(token_import, "ca_exposure", lambda _path: None)
    monkeypatch.setattr(token_import, "read_stdin", _never)
    assert run(SECRET, keys, "--ca-bundle", str(path)) == ExitCode.USAGE
    leak_check.check()
    assert "could change that CA file" in leak_check.stderr
    assert str(path) not in leak_check.stderr


def test_a_stored_copy_that_others_can_read_is_not_kept(
    keys: Path, ca: Path, monkeypatch: pytest.MonkeyPatch, leak_check: LeakChecker
) -> None:
    keys.mkdir(mode=0o700)
    (keys / "lab.ca.pem").write_bytes(ca.read_bytes())
    (keys / "lab.ca.pem").chmod(0o644)
    monkeypatch.setattr(token_import, "read_stdin", _never)
    assert run(SECRET, keys, "--ca-bundle", str(ca)) == ExitCode.CONFIG
    leak_check.check()
    assert "chmod 600" in leak_check.stderr
    assert "bundle's" not in leak_check.stderr  # the file route does not talk of a bundle
    assert "was not read" in leak_check.stderr


def test_the_ca_file_is_opened_without_a_controlling_terminal(
    keys: Path, ca: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    flags: list[int] = []
    real_open = os.open

    def spy(path: object, flag: int, *rest: int, **kw: object) -> int:
        if path == str(ca) or path == ca:
            flags.append(flag)
        return real_open(path, flag, *rest, **kw)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "open", spy)
    assert run(SECRET, keys, "--ca-bundle", str(ca)) == ExitCode.OK
    assert flags
    assert all(flag & os.O_NOCTTY and flag & os.O_NONBLOCK for flag in flags)
