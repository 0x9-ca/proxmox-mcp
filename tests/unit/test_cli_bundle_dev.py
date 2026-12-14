"""``token import --from bundle`` (T-199; SR-44, SR-45, SR-46, SR-50).

The fixtures of the ``token import`` tests keep every write under pytest's
temporary directories. The producer side, ``pve-lab.sh export``, is in
``tests/scripts/test_pve_lab_export.py``.
"""

# ruff: noqa: S105, S106, TRY003 - test token IDs and rejected stand-ins, not secrets
from __future__ import annotations

import datetime
import hashlib
import json
import threading
import tomllib
from pathlib import Path
from typing import Any

import pytest
from tests.fakes.canary import LeakChecker
from tests.unit.test_cli_token_import_dev import (
    URL,
    fake_home,
    fingerprint,
    keys,
    mode,
    names,
    open_files,
    piped,
)
from tests.unit.test_tls import Cert, make_ca, make_leaf

from proxmox_mcp import server as server_mod
from proxmox_mcp.__main__ import main
from proxmox_mcp.cli import bundle, intake
from proxmox_mcp.cli.intent import read_intent
from proxmox_mcp.config import Tier, VmidRange
from proxmox_mcp.server import ExitCode

__all__ = ["fake_home", "keys"]  # fixtures

TOKEN_ID = "mcp-lab@pve!lifecycle"
FILES = ["lab.ca.pem", "lab.intent", "lab.toml", "token-lab.secret"]
HEADER = "PROXMOX-MCP-BUNDLE 1\n"


@pytest.fixture(autouse=True)
def _not_a_server(monkeypatch: pytest.MonkeyPatch) -> None:
    """A server test in the same worker leaves stdout reserved for MCP (SR-34)."""
    monkeypatch.setattr(server_mod, "_SERVER_PATH", threading.Event())


@pytest.fixture(scope="module")
def ca() -> Cert:
    return make_ca("lab cluster CA")


def pem(cert: Cert) -> str:
    return cert.pem.decode("ascii")


def fields(token_secret: str, **changes: str | None) -> list[str]:
    """The key lines of a bundle; a change of None drops the key."""
    values: dict[str, str | None] = {
        "token_id": TOKEN_ID,
        "tier": "lifecycle",
        "expires": "2030-01-02",
        "allowed_vmids": "9100-9199",
        "allowed_pools": "mcp-lab",
        "allowed_nodes": "pve1",
        "secret": token_secret,
    }
    values |= changes
    return [f"{key}={value}" for key, value in values.items() if value is not None]


def framed(body: str) -> str:
    return f"{body}sha256={hashlib.sha256(body.encode()).hexdigest()}\n"


def make(lines: list[str], certificates: str = "", header: str = HEADER) -> str:
    return framed(header + "".join(f"{line}\n" for line in lines) + certificates)


def run(data: str | bytes, directory: Path | None, *extra: str, url: bool = True) -> int:
    argv = ["token", "import", "--name", "lab", "--from", "bundle"]
    if directory is not None:
        argv += ["--dir", str(directory)]
    if url:
        argv += ["--base-url", URL]
    with piped(data.encode() if isinstance(data, str) else data):
        return main([*argv, *extra])


def config(directory: Path) -> dict[str, Any]:
    return tomllib.loads((directory / "lab.toml").read_text())


def expected_config(directory: Path) -> dict[str, Any]:
    return {
        "base_url": URL,
        "tier": "lifecycle",
        "token_id": TOKEN_ID,
        "token_secret_file": str(directory / "token-lab.secret"),
        "allowed_vmids": ["9100-9199"],
        "allowed_pools": ["mcp-lab"],
        "allowed_nodes": ["pve1"],
        "ca_bundle": str(directory / "lab.ca.pem"),
    }


# ---------------------------------------------------------------- what is written


def test_a_bundle_writes_secret_intent_ca_and_config(
    keys: Path, tmp_path: Path, ca: Cert, leak_check: LeakChecker, capfd: pytest.CaptureFixture[str]
) -> None:
    secret = leak_check.canary.secret
    assert run(make(fields(secret), pem(ca)), keys) == ExitCode.OK
    assert names(keys) == FILES
    assert [mode(keys / name) for name in FILES] == [0o600] * 4
    assert (keys / "token-lab.secret").read_bytes() == secret.encode()
    assert (keys / "lab.ca.pem").read_text() == pem(ca)
    assert config(keys) == expected_config(keys)
    intent = read_intent(keys / "lab.intent")
    assert intent is not None
    assert intent.token_id == TOKEN_ID
    assert intent.tier is Tier.LIFECYCLE
    assert intent.expires == datetime.date(2030, 1, 2)
    assert intent.allowed_vmids == (VmidRange.parse("9100-9199"),)
    assert intent.allowed_pools == frozenset({"mcp-lab"})
    assert intent.allowed_nodes == frozenset({"pve1"})
    assert intent.secret_fp == fingerprint(secret)
    out = capfd.readouterr().out
    leak_check.stdout += out
    for line in (
        f"imported the secret of {TOKEN_ID}",
        f"wrote {keys / 'lab.toml'} (tier lifecycle, allowlists as the bundle gives them)",
        "tier: lifecycle",
        "allowed_vmids: 9100-9199",
        f"fingerprint: {fingerprint(secret)}",
        "expires: 2030-01-02",
        f"check it with: proxmox-mcp doctor --config {keys / 'lab.toml'}",
    ):
        assert line in out.splitlines(), line
    leak_check.check(files=open_files(tmp_path))


def test_a_read_bundle_with_only_what_is_required(
    keys: Path, leak_check: LeakChecker, capfd: pytest.CaptureFixture[str]
) -> None:
    lines = [f"token_id={TOKEN_ID}", "tier=read", f"secret={leak_check.canary.secret}"]
    assert run(make(lines), keys) == ExitCode.OK
    assert names(keys) == ["lab.intent", "lab.toml", "token-lab.secret"]
    assert config(keys) == {
        "base_url": URL,
        "tier": "read",
        "token_id": TOKEN_ID,
        "token_secret_file": str(keys / "token-lab.secret"),
    }
    out, err = capfd.readouterr()
    assert "the bundle gives no expiry" in err
    assert "the system CA store is trusted" in out
    assert "expires: not given" in out


def test_without_base_url_the_lines_to_add_are_printed(
    keys: Path, ca: Cert, leak_check: LeakChecker, capfd: pytest.CaptureFixture[str]
) -> None:
    assert run(make(fields(leak_check.canary.secret), pem(ca)), keys, url=False) == ExitCode.OK
    assert names(keys) == ["lab.ca.pem", "lab.intent", "token-lab.secret"]
    out = capfd.readouterr().out
    lines = [line for line in out.splitlines() if " = " in line]
    want = expected_config(keys)
    del want["base_url"]
    assert tomllib.loads("\n".join(lines)) == want


def test_no_terminal_is_opened_in_bundle_mode(
    keys: Path, ca: Cert, monkeypatch: pytest.MonkeyPatch, leak_check: LeakChecker
) -> None:
    """``ssh`` asks for its password on the terminal while the pipe runs (V-4)."""
    monkeypatch.setattr(intake, "TTY_PATH", "/dev/null/nope")
    assert run(make(fields(leak_check.canary.secret), pem(ca)), keys) == ExitCode.OK


# ---------------------------------------------------------------- all or nothing


def _good(secret: str, ca: Cert) -> str:
    return make(fields(secret), pem(ca))


def _cut(marker: str, keep: int = 0) -> Any:
    def cut(secret: str, ca: Cert) -> str:
        text = _good(secret, ca)
        return text[: text.index(marker) + keep]

    return cut


def _with(**changes: str | None) -> Any:
    return lambda secret, ca: make(fields(secret, **changes), pem(ca))


def _certificates(text: str) -> Any:
    return lambda secret, _ca: make(fields(secret), text)


_KEY_BLOCK = "-----BEGIN PRIVATE KEY-----\nTk9UQUtFWQ==\n-----END PRIVATE KEY-----\n"
_ONE = "-----BEGIN CERTIFICATE-----\n{}-----END CERTIFICATE-----\n"

BAD: dict[str, tuple[Any, str]] = {
    "empty": (lambda _s, _c: "\n", "does not start"),
    "other input": (lambda s, _c: f"{s}\n", "does not start"),
    "motd first": (lambda s, c: "Welcome\n" + _good(s, c), "does not start"),
    "other version": (lambda s, _c: make(fields(s), header="PROXMOX-MCP-BUNDLE 2\n"), "start"),
    "cut in a key": (_cut("secret=", 20), "cut short or changed"),
    "cut after the secret": (_cut("-----BEGIN"), "cut short or changed"),
    "cut before the digest": (_cut("sha256="), "cut short or changed"),
    "cut in the digest": (_cut("sha256=", 40), "cut short or changed"),
    "last newline lost": (lambda s, c: _good(s, c)[:-1], "cut short or changed"),
    "changed after hashing": (lambda s, c: _good(s, c).replace("9199", "9999"), "changed"),
    "digest of another": (lambda s, c: _good(s, c)[:-2] + "x\n", "changed"),
    "byte for the last newline": (lambda s, c: _good(s, c)[:-1] + "x", "cut short or changed"),
    "text after the digest": (lambda s, c: _good(s, c) + "x\n", "changed"),
    "too large": (lambda s, c: make(fields(s), pem(c) * 40), "larger than 16384 bytes"),
    "carriage returns": (lambda s, _c: make([f"{x}\r" for x in fields(s)]), "printable"),
    "control byte": (_with(allowed_pools="a\x1bb"), "printable"),
    "non-ascii": (_with(allowed_pools="poolé"), "printable"),
    "duplicate key": (lambda s, _c: make(["token_id=a@pve!b", *fields(s)]), "each once"),
    "later duplicate": (lambda s, _c: make([*fields(s), "tier=destructive"]), "each once"),
    "out of order": (lambda s, _c: make(list(reversed(fields(s)))), "each once and in order"),
    "unknown key": (lambda s, _c: make(["proxy=http://x", *fields(s)]), "not one of the keys"),
    "no separator": (lambda s, _c: make(["token_id", *fields(s)[1:]]), "not one of the keys"),
    "blank line": (lambda s, _c: make(["", *fields(s)]), "not one of the keys"),
    "no token_id": (_with(token_id=None), "are required"),
    "no tier": (_with(tier=None), "are required"),
    "no secret": (lambda s, _c: make(fields(s, secret=None)), "are required"),
    "bad token_id": (_with(token_id="mcp@pve"), "'token_id' is not valid"),
    "bad tier": (_with(tier="admin"), "'tier' is not valid"),
    "bad date": (_with(expires="2030-13-01"), "'expires' is not valid"),
    "other date form": (_with(expires="20300101"), "'expires' is not valid"),
    "bad vmids": (_with(allowed_vmids="1-"), "'allowed_vmids' is not valid"),
    "vmid below 100": (_with(allowed_vmids="50"), "'allowed_vmids' is not valid"),
    "empty item": (_with(allowed_pools="a,,b"), "'allowed_pools' is not valid"),
    "empty list": (_with(allowed_pools=""), "'allowed_pools' is not valid"),
    "bad node": (_with(allowed_nodes="pve_1"), "'allowed_nodes' is not valid"),
    "higher tier, no list": (
        _with(allowed_vmids=None, allowed_pools=None, allowed_nodes=None),
        "tier lifecycle needs at least one allowlist",
    ),
    "wide": (_with(allowed_vmids="100-1100"), "more than 1000 IDs"),
    "wide at read": (_with(tier="read", allowed_vmids="100-600,601-1101"), "more than 1000"),
    "short secret": (_with(secret="abc"), "token secret is"),
    "other secret form": (_with(secret="z" * 36), "36-character"),
    "leaf certificate": (
        lambda s, c: make(fields(s), make_leaf(c).pem.decode()),
        "CA certificate",
    ),
    "leaf beside the CA": (
        lambda s, c: make(fields(s), pem(c) + make_leaf(c).pem.decode()),
        "only CA certificates",
    ),
    "expired CA": (lambda s, _c: make(fields(s), _expired_ca()), "valid now"),
    "not a certificate": (_certificates(_ONE.format("bm90IGEgY2VydA==\n")), "CA certificate"),
    "empty block": (_certificates(_ONE.format("")), "whole certificate blocks"),
    "junk in a block": (_certificates(_ONE.format("a b\n")), "whole certificate blocks"),
    "block not ended": (_certificates("-----BEGIN CERTIFICATE-----\nMIIB\n"), "has no end"),
    "private key": (lambda s, c: make(fields(s), pem(c) + _KEY_BLOCK), "whole certificate blocks"),
    "text after the CA": (lambda s, c: make(fields(s), pem(c) + "tier=read\n"), "whole"),
}


def _expired_ca() -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "old")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=10))
        .not_valid_after(now - datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


@pytest.mark.parametrize("case", list(BAD))
def test_a_bad_bundle_writes_nothing_and_echoes_nothing(
    keys: Path, ca: Cert, case: str, leak_check: LeakChecker, capfd: pytest.CaptureFixture[str]
) -> None:
    spoil, needle = BAD[case]
    assert run(spoil(leak_check.canary.secret, ca), keys) == ExitCode.SECRET
    assert not keys.exists()
    out, err = capfd.readouterr()
    leak_check.stderr += err
    assert out == ""
    assert needle in err, err
    for value in ("9100-9199", "pve_1", "destructive", "http://x", "BEGIN"):
        assert value not in err
    leak_check.check()


def test_a_root_token_in_a_bundle_has_its_own_status(keys: Path, leak_check: LeakChecker) -> None:
    lines = fields(leak_check.canary.secret, token_id="root@pam!lab")
    assert run(make(lines), keys) == ExitCode.TOKEN_REFUSED
    assert not keys.exists()


def test_a_secret_in_a_value_that_is_stored_openly_is_refused(
    keys: Path, leak_check: LeakChecker, capfd: pytest.CaptureFixture[str]
) -> None:
    secret = leak_check.canary.secret
    assert run(make(fields(secret, allowed_pools=secret)), keys) == ExitCode.SECRET
    assert not keys.exists()
    leak_check.stderr += capfd.readouterr().err
    leak_check.check()


def test_a_nonstandard_secret_needs_the_option(keys: Path) -> None:
    data = make(fields("Another-Form-0123456789"))
    assert run(data, keys) == ExitCode.SECRET
    assert run(data, keys, "--allow-nonstandard-secret") == ExitCode.OK


def test_the_exact_limit_of_width_is_accepted(keys: Path, leak_check: LeakChecker) -> None:
    lines = fields(leak_check.canary.secret, allowed_vmids="100-1099,200", tier="destructive")
    assert run(make(lines), keys) == ExitCode.OK
    assert config(keys)["allowed_vmids"] == ["100-1099", "200"]


def test_a_refused_bundle_says_to_export_again(
    keys: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    assert run("\n", keys) == ExitCode.SECRET
    err = capfd.readouterr().err
    assert "run the export pipeline again" in err
    assert "regenerate" not in err


@pytest.mark.parametrize(
    "extra", [["--token-id", TOKEN_ID], ["--dir", "relative"]], ids=["token id", "bad dir"]
)
def test_bad_arguments_are_refused_before_the_bundle_is_read(
    keys: Path, extra: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def never(*_args: object) -> None:
        raise AssertionError("standard input was read")

    monkeypatch.setattr("proxmox_mcp.cli.token_import.read_stdin", never)
    assert run("x", keys, *extra) == ExitCode.USAGE


def test_init_does_not_take_a_bundle(keys: Path, ca: Cert, leak_check: LeakChecker) -> None:
    argv = ["init", "--from", "bundle", "--dir", str(keys), "--base-url", URL]
    with piped(_good(leak_check.canary.secret, ca).encode()):
        assert main(argv) == ExitCode.USAGE
    assert not keys.exists()


def test_the_secret_copies_are_wiped(
    keys: Path, ca: Cert, leak_check: LeakChecker, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[bytearray] = []
    real_parse, real_secret = bundle.parse_bundle, intake.secret_from_input

    def parse(raw: bytearray, **kwargs: Any) -> bundle.Bundle:
        seen.append(raw)
        return real_parse(raw, **kwargs)

    def take(raw: bytearray, **kwargs: Any) -> intake.Secret:
        seen.append(raw)
        secret = real_secret(raw, **kwargs)
        seen.append(secret._buf)
        return secret

    monkeypatch.setattr("proxmox_mcp.cli.token_import.parse_bundle", parse)
    monkeypatch.setattr(bundle, "secret_from_input", take)
    assert run(_good(leak_check.canary.secret, ca), keys) == ExitCode.OK
    assert len(seen) == 3
    assert [bytes(buf).strip(b"\x00") for buf in seen] == [b"", b"", b""]


def test_the_split_lines_of_a_bundle_are_wiped(
    keys: Path, ca: Cert, leak_check: LeakChecker, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The line and the value that hold the secret are copies of their own."""
    copies: list[bytearray] = []
    real = bundle._fields

    def fields_of(lines: list[bytearray], found: dict[str, bytearray]) -> list[bytearray]:
        rest = real(lines, found)
        copies.extend((*lines, *found.values()))
        assert any(leak_check.canary.secret.encode() in copy for copy in copies)
        return rest

    monkeypatch.setattr(bundle, "_fields", fields_of)
    assert run(_good(leak_check.canary.secret, ca), keys) == ExitCode.OK
    assert copies
    assert [copy for copy in copies if copy.strip(b"\x00")] == []


# ---------------------------------------------------------------- files that exist


def test_rotating_keeps_the_same_ca_and_takes_the_new_scope(
    keys: Path, ca: Cert, leak_check: LeakChecker, capfd: pytest.CaptureFixture[str]
) -> None:
    assert run(_good("11111111-1111-1111-1111-111111111111", ca), keys) == ExitCode.OK
    before = (keys / "lab.toml").read_bytes(), (keys / "lab.ca.pem").stat().st_ino
    capfd.readouterr()
    secret = leak_check.canary.secret
    data = make(fields(secret, allowed_vmids="9100-9120", allowed_nodes=None), pem(ca))
    assert run(data, keys, "--replace", url=False) == ExitCode.OK
    assert (keys / "token-lab.secret").read_text() == secret
    assert ((keys / "lab.toml").read_bytes(), (keys / "lab.ca.pem").stat().st_ino) == before
    assert f"kept {keys / 'lab.ca.pem'}" in capfd.readouterr().out
    intent = read_intent(keys / "lab.intent")
    assert intent is not None
    assert intent.allowed_vmids == (VmidRange.parse("9100-9120"),)
    assert intent.allowed_nodes is None, "nothing of the old intent file is carried over"


@pytest.mark.parametrize(
    "how",
    ["other content", "longer", "writable by all", "writable by group", "symlink", "directory"],
)
@pytest.mark.parametrize("replace", [[], ["--replace"]], ids=["new", "replace"])
def test_a_trust_anchor_is_never_replaced(
    keys: Path,
    tmp_path: Path,
    ca: Cert,
    how: str,
    replace: list[str],
    leak_check: LeakChecker,
    capfd: pytest.CaptureFixture[str],
) -> None:
    keys.mkdir(mode=0o700)
    anchor = keys / "lab.ca.pem"
    if how == "other content":
        anchor.write_text("the operator's")
        anchor.chmod(0o600)  # only the content differs
    elif how == "longer":  # a second certificate after the expected one
        anchor.write_text(pem(ca) * 2)
        anchor.chmod(0o600)
    elif how.startswith("writable"):
        anchor.write_text(pem(ca))
        anchor.chmod(0o666 if how == "writable by all" else 0o620)
    elif how == "symlink":
        (tmp_path / "real.pem").write_text(pem(ca))
        (tmp_path / "real.pem").chmod(0o600)  # only the link is wrong
        anchor.symlink_to(tmp_path / "real.pem")
    else:
        anchor.mkdir()
    before = anchor.lstat().st_ino
    data = _good(leak_check.canary.secret, ca)
    assert run(data, keys, *replace) == ExitCode.CONFIG
    assert names(keys) == ["lab.ca.pem"]
    assert anchor.lstat().st_ino == before
    err = capfd.readouterr().err
    assert "never replaces a trust anchor" in err
    assert "only you can write" in err  # also true when the content is the same
    assert "something else" not in err


def test_the_ca_is_written_before_the_config_that_names_it(
    keys: Path, ca: Cert, leak_check: LeakChecker, capfd: pytest.CaptureFixture[str]
) -> None:
    assert run(_good(leak_check.canary.secret, ca), keys) == ExitCode.OK
    wrote = [
        Path(line.split()[1]).name
        for line in capfd.readouterr().out.splitlines()
        if line.startswith("wrote ")
    ]
    assert wrote == ["token-lab.secret", "lab.intent", "lab.ca.pem", "lab.toml"]


def test_an_existing_secret_stops_a_bundle_too(keys: Path, ca: Cert) -> None:
    keys.mkdir(mode=0o700)
    (keys / "token-lab.secret").write_text("old")
    assert run(_good("11111111-1111-1111-1111-111111111111", ca), keys) == ExitCode.CONFIG
    assert names(keys) == ["token-lab.secret"]
    assert (keys / "token-lab.secret").read_text() == "old"


def test_the_fixture_bundle_is_what_the_cases_spoil(keys: Path, ca: Cert) -> None:
    """Guards the table above: unspoilt, it imports."""
    assert run(_good("11111111-1111-1111-1111-111111111111", ca), keys) == ExitCode.OK
    assert json.dumps(config(keys), sort_keys=True) == json.dumps(
        expected_config(keys), sort_keys=True
    )
