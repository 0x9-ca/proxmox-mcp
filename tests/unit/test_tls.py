"""Adversarial tests for `proxmox_mcp.tls` (T-023; SR-26, SR-27, D-03 F-07, T-031 T-1).

QA-owned. The developer's own tests live in ``test_tls_dev.py``.

Every certificate is generated at test time with ``cryptography`` into
``tmp_path``; nothing is committed (D-03 F-07). Handshakes run entirely in
memory (`ssl.MemoryBIO`), so no socket is opened and the network block stays on.
"""

# Tests raise exceptions carrying hostile text on purpose.
# ruff: noqa: TRY003

from __future__ import annotations

import contextlib
import datetime as dt
import logging
import os
import ssl
import sys
import warnings
from dataclasses import dataclass
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from proxmox_mcp import tls
from proxmox_mcp.errors import ConfigError, TLSError
from proxmox_mcp.tls import INSECURE_WARNING, MINIMUM_TLS_VERSION, build_ssl_context

HOST = "pve.test"


# ---------------------------------------------------------------- PKI helpers


@dataclass(frozen=True)
class Cert:
    cert: x509.Certificate
    key: ec.EllipticCurvePrivateKey

    @property
    def pem(self) -> bytes:
        return self.cert.public_bytes(serialization.Encoding.PEM)

    @property
    def key_pem(self) -> bytes:
        return self.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def make_ca(cn: str, issuer: Cert | None = None, *, path_length: int | None = None) -> Cert:
    key = ec.generate_private_key(ec.SECP256R1())
    signer = issuer.key if issuer else key
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(issuer.cert.subject if issuer else _name(cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now() - dt.timedelta(minutes=5))
        .not_valid_after(_now() + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    )
    if issuer:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.key.public_key()),
            critical=False,
        )
    return Cert(builder.sign(signer, hashes.SHA256()), key)


def make_leaf(
    issuer: Cert | None,
    *,
    sans: tuple[str, ...] = (HOST,),
    cn: str = HOST,
    days: float = 1,
    start_days_ago: float = 0.01,
) -> Cert:
    """A server certificate signed by *issuer* (self-signed, non-CA when *issuer* is None)."""
    key = ec.generate_private_key(ec.SECP256R1())
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(issuer.cert.subject if issuer else _name(cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now() - dt.timedelta(days=start_days_ago))
        .not_valid_after(_now() + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    )
    if sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False
        )
    if issuer:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.key.public_key()),
            critical=False,
        )
    return Cert(builder.sign(issuer.key if issuer else key, hashes.SHA256()), key)


def write(path: Path, *parts: bytes) -> Path:
    path.write_bytes(b"".join(parts))
    return path


def server_context(
    tmp_path: Path, leaf: Cert, *chain: Cert, max_version: ssl.TLSVersion | None = None
) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if max_version is not None:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)  # TLS 1.1 is deprecated
            ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
            ctx.maximum_version = max_version
    cert_file = write(tmp_path / f"srv-{id(leaf)}.pem", leaf.pem, *(c.pem for c in chain))
    key_file = write(tmp_path / f"srv-{id(leaf)}.key", leaf.key_pem)
    ctx.load_cert_chain(cert_file, key_file)
    return ctx


def handshake(client_ctx: ssl.SSLContext, server_ctx: ssl.SSLContext, hostname: str = HOST) -> None:
    """Complete a TLS handshake in memory; raises what the client raises."""
    c_in, c_out, s_in, s_out = (ssl.MemoryBIO() for _ in range(4))
    client = client_ctx.wrap_bio(c_in, c_out, server_hostname=hostname)
    server = server_ctx.wrap_bio(s_in, s_out, server_side=True)
    client_done = server_done = False
    for _ in range(20):
        if not client_done:
            try:
                client.do_handshake()
                client_done = True
            except ssl.SSLWantReadError:
                pass
        if data := c_out.read():
            s_in.write(data)
        if not server_done:
            try:
                server.do_handshake()
                server_done = True
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLError:
                if not client_done:
                    raise
        if data := s_out.read():
            c_in.write(data)
        if client_done:
            return
    raise AssertionError("handshake did not finish")


@dataclass(frozen=True)
class Pki:
    root: Cert
    leaf: Cert
    root_pem: Path


@pytest.fixture
def pki(tmp_path: Path) -> Pki:
    root = make_ca("QA test root")
    leaf = make_leaf(root)
    return Pki(root, leaf, write(tmp_path / "ca.pem", root.pem))


@pytest.fixture
def evil_pki(tmp_path: Path) -> Pki:
    root = make_ca("QA evil root")
    leaf = make_leaf(root)
    return Pki(root, leaf, write(tmp_path / "evil-ca.pem", root.pem))


# ---------------------------------------------------------------- context properties


def test_verifying_context_properties(pki: Pki) -> None:
    for ctx in (build_ssl_context(pki.root_pem, insecure=False), build_ssl_context(None, False)):
        assert ctx.verify_mode is ssl.CERT_REQUIRED
        assert ctx.check_hostname is True
        assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
        assert ssl.TLSVersion.TLSv1_2 <= MINIMUM_TLS_VERSION
        assert ctx.protocol is ssl.PROTOCOL_TLS_CLIENT
        assert not ctx.verify_flags & ssl.VERIFY_X509_PARTIAL_CHAIN, "T-1"
        assert ctx.options & ssl.OP_NO_COMPRESSION
        assert ctx.options & ssl.OP_NO_RENEGOTIATION
        assert ctx.post_handshake_auth is not True


def test_insecure_context_properties(capfd: pytest.CaptureFixture[str]) -> None:
    ctx = build_ssl_context(None, insecure=True)
    assert ctx.verify_mode is ssl.CERT_NONE
    assert ctx.check_hostname is False
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert ctx.options & ssl.OP_NO_COMPRESSION
    capfd.readouterr()


def test_bundle_is_the_only_trust_anchor(pki: Pki) -> None:
    ctx = build_ssl_context(pki.root_pem, insecure=False)
    certs = ctx.get_ca_certs()
    assert len(certs) == 1
    assert ctx.cert_store_stats()["x509_ca"] == 1


# ---------------------------------------------------------------- real handshakes


def test_good_chain_verifies(tmp_path: Path, pki: Pki) -> None:
    handshake(build_ssl_context(pki.root_pem, False), server_context(tmp_path, pki.leaf))


def test_wrong_ca_fails(tmp_path: Path, pki: Pki, evil_pki: Pki) -> None:
    ctx = build_ssl_context(pki.root_pem, False)
    with pytest.raises(ssl.SSLCertVerificationError):
        handshake(ctx, server_context(tmp_path, evil_pki.leaf))


@pytest.mark.parametrize("hostname", ["evil.test", "pve.test.evil", "PVE.TEST.", "10.0.0.1", "pve"])
def test_wrong_hostname_fails(tmp_path: Path, pki: Pki, hostname: str) -> None:
    ctx = build_ssl_context(pki.root_pem, False)
    with pytest.raises(ssl.SSLCertVerificationError):
        handshake(ctx, server_context(tmp_path, pki.leaf), hostname=hostname)


def test_common_name_without_san_is_not_enough(tmp_path: Path, pki: Pki) -> None:
    leaf = make_leaf(pki.root, sans=())
    with pytest.raises(ssl.SSLCertVerificationError):
        handshake(build_ssl_context(pki.root_pem, False), server_context(tmp_path, leaf))


def test_expired_leaf_fails(tmp_path: Path, pki: Pki) -> None:
    leaf = make_leaf(pki.root, days=-1, start_days_ago=10)
    with pytest.raises(ssl.SSLCertVerificationError):
        handshake(build_ssl_context(pki.root_pem, False), server_context(tmp_path, leaf))


def test_not_yet_valid_leaf_fails(tmp_path: Path, pki: Pki) -> None:
    leaf = make_leaf(pki.root, days=10, start_days_ago=-5)
    with pytest.raises(ssl.SSLCertVerificationError):
        handshake(build_ssl_context(pki.root_pem, False), server_context(tmp_path, leaf))


def test_leaf_signed_by_leaf_fails(tmp_path: Path, pki: Pki) -> None:
    """A non-CA certificate cannot issue certificates (basicConstraints honoured)."""
    fake = make_leaf(pki.root, sans=("issuer.test",), cn="issuer.test")
    forged = make_leaf(fake)
    with pytest.raises(ssl.SSLCertVerificationError):
        handshake(build_ssl_context(pki.root_pem, False), server_context(tmp_path, forged, fake))


def test_intermediate_alone_is_not_a_trust_anchor(tmp_path: Path, pki: Pki) -> None:
    """T-1: with partial-chain trust off, an intermediate in the bundle does not anchor."""
    inter = make_ca("QA intermediate", pki.root)
    leaf = make_leaf(inter)
    bundle = write(tmp_path / "inter.pem", inter.pem)
    ctx = build_ssl_context(bundle, False)
    with pytest.raises(ssl.SSLCertVerificationError):
        handshake(ctx, server_context(tmp_path, leaf, inter))
    # The full chain to the root works.
    handshake(build_ssl_context(pki.root_pem, False), server_context(tmp_path, leaf, inter))


def test_tls_below_1_2_refused(tmp_path: Path, pki: Pki) -> None:
    try:
        srv = server_context(tmp_path, pki.leaf, max_version=ssl.TLSVersion.TLSv1_1)
    except (ssl.SSLError, ValueError):
        pytest.skip("this OpenSSL cannot even configure TLS 1.1")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        with pytest.raises(ssl.SSLError):
            handshake(build_ssl_context(pki.root_pem, False), srv)


def test_insecure_accepts_anything_but_still_needs_tls_1_2(
    tmp_path: Path, evil_pki: Pki, capfd: pytest.CaptureFixture[str]
) -> None:
    ctx = build_ssl_context(None, insecure=True)
    handshake(ctx, server_context(tmp_path, evil_pki.leaf), hostname="whatever.test")
    try:
        srv = server_context(tmp_path, evil_pki.leaf, max_version=ssl.TLSVersion.TLSv1_1)
    except (ssl.SSLError, ValueError):
        capfd.readouterr()
        return
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        with pytest.raises(ssl.SSLError):
            handshake(ctx, srv, hostname="whatever.test")
    capfd.readouterr()


# ---------------------------------------------------------------- T-1 leaf as CA


def test_leaf_as_ca_bundle_rejected_with_guidance(tmp_path: Path, pki: Pki) -> None:
    bundle = write(tmp_path / "leaf.pem", pki.leaf.pem)
    with pytest.raises(TLSError, match=r"pve-root-ca\.pem"):
        build_ssl_context(bundle, False)


def test_self_signed_leaf_as_ca_bundle_rejected(tmp_path: Path) -> None:
    leaf = make_leaf(None)
    bundle = write(tmp_path / "selfsigned.pem", leaf.pem)
    with pytest.raises(TLSError):
        build_ssl_context(bundle, False)


def test_bundle_with_leaf_and_ca_trusts_the_ca_only(
    tmp_path: Path, pki: Pki, evil_pki: Pki
) -> None:
    bundle = write(tmp_path / "mixed.pem", pki.leaf.pem, pki.root.pem)
    ctx = build_ssl_context(bundle, False)
    handshake(ctx, server_context(tmp_path, pki.leaf))
    with pytest.raises(ssl.SSLCertVerificationError):
        handshake(ctx, server_context(tmp_path, evil_pki.leaf))


# ---------------------------------------------------------------- environment is ignored


def test_ssl_cert_env_ignored_with_bundle(
    tmp_path: Path, pki: Pki, evil_pki: Pki, monkeypatch: pytest.MonkeyPatch
) -> None:
    evil_dir = tmp_path / "evil-dir"
    evil_dir.mkdir()
    monkeypatch.setenv("SSL_CERT_FILE", str(evil_pki.root_pem))
    monkeypatch.setenv("SSL_CERT_DIR", str(evil_dir))
    ctx = build_ssl_context(pki.root_pem, False)
    assert len(ctx.get_ca_certs()) == 1
    with pytest.raises(ssl.SSLCertVerificationError):
        handshake(ctx, server_context(tmp_path, evil_pki.leaf))


def test_ssl_cert_env_ignored_with_system_store(
    tmp_path: Path, evil_pki: Pki, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no ca_bundle, an attacker-set SSL_CERT_FILE must not become trusted."""
    monkeypatch.setenv("SSL_CERT_FILE", str(evil_pki.root_pem))
    monkeypatch.setenv("SSL_CERT_DIR", str(tmp_path))
    try:
        ctx = build_ssl_context(None, False)
    except TLSError:
        pytest.skip("no system CA store on this machine")
    with pytest.raises(ssl.SSLCertVerificationError):
        handshake(ctx, server_context(tmp_path, evil_pki.leaf))


@pytest.mark.parametrize("insecure", [False, True])
def test_env_reading_ssl_apis_never_called(
    pki: Pki, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str], insecure: bool
) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("an SSL API that reads SSL_CERT_FILE/SSL_CERT_DIR was called")

    monkeypatch.setattr(ssl, "create_default_context", forbidden)
    monkeypatch.setattr(ssl.SSLContext, "load_default_certs", forbidden)
    monkeypatch.setattr(ssl.SSLContext, "set_default_verify_paths", forbidden)
    build_ssl_context(None if insecure else pki.root_pem, insecure)
    with contextlib.suppress(TLSError):
        build_ssl_context(None, False)
    capfd.readouterr()


def test_missing_system_store_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = ssl.DefaultVerifyPaths(
        cafile="",
        capath="",
        openssl_cafile_env="SSL_CERT_FILE",
        openssl_cafile=str(tmp_path / "missing.pem"),
        openssl_capath_env="SSL_CERT_DIR",
        openssl_capath=str(tmp_path / "missing-dir"),
    )
    monkeypatch.setattr(ssl, "get_default_verify_paths", lambda: fake)
    with pytest.raises(TLSError, match="ca_bundle"):
        build_ssl_context(None, False)


# ---------------------------------------------------------------- bad bundles


@pytest.mark.parametrize(
    ("label", "content"),
    [
        ("empty", b""),
        ("garbage", b"not a certificate\n"),
        ("truncated pem", b"-----BEGIN CERTIFICATE-----\nMIIB\n"),
        ("der bytes", b"\x30\x82\x01\x0a" + b"\x00" * 64),
        ("nul", b"\x00" * 100),
        (
            "well-formed pem block, invalid body",
            b"-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----\n",
        ),
    ],
)
def test_bad_bundle_content(tmp_path: Path, label: str, content: bytes) -> None:
    del label
    with pytest.raises(TLSError) as info:
        build_ssl_context(write(tmp_path / "bad.pem", content), False)
    assert info.value.__suppress_context__ is True


def test_private_key_only_bundle_rejected(tmp_path: Path, pki: Pki) -> None:
    with pytest.raises(TLSError):
        build_ssl_context(write(tmp_path / "key.pem", pki.leaf.key_pem), False)


def test_bundle_error_never_echoes_key_material(tmp_path: Path, pki: Pki) -> None:
    key = pki.leaf.key_pem
    with pytest.raises(TLSError) as info:
        build_ssl_context(write(tmp_path / "key.pem", key), False)
    text = f"{info.value!s} {info.value!r}"
    assert "PRIVATE KEY" not in text
    assert key.decode().splitlines()[1] not in text


def test_missing_bundle(tmp_path: Path) -> None:
    with pytest.raises(TLSError, match="not found"):
        build_ssl_context(tmp_path / "missing.pem", False)


def test_directory_bundle(tmp_path: Path) -> None:
    with pytest.raises(TLSError, match="regular file"):
        build_ssl_context(tmp_path, False)


def test_fifo_bundle_not_opened(tmp_path: Path) -> None:
    fifo = tmp_path / "ca.pem"
    os.mkfifo(fifo, 0o600)
    with pytest.raises(TLSError, match="regular file"):
        build_ssl_context(fifo, False)


def test_device_bundle(tmp_path: Path) -> None:
    del tmp_path
    with pytest.raises(TLSError, match="regular file"):
        build_ssl_context(Path("/dev/null"), False)


# ---------------------------------------------------------------- insecure banner - SR-27


def test_insecure_and_bundle_contradict(pki: Pki, capfd: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(ConfigError, match="mutually exclusive"):
        build_ssl_context(pki.root_pem, insecure=True)
    out, err = capfd.readouterr()
    assert INSECURE_WARNING not in out + err  # refused before anything is built


def test_insecure_banner_every_time_on_stderr_only(capfd: pytest.CaptureFixture[str]) -> None:
    for _ in range(3):
        build_ssl_context(None, insecure=True)
    out, err = capfd.readouterr()
    assert out == ""
    assert err.count(INSECURE_WARNING) == 3
    assert "DISABLED" in INSECURE_WARNING


def test_insecure_banner_ignores_logging_config(capfd: pytest.CaptureFixture[str]) -> None:
    logging.disable(logging.CRITICAL)
    root = logging.getLogger()
    level = root.level
    root.setLevel(logging.CRITICAL + 10)
    try:
        build_ssl_context(None, insecure=True)
    finally:
        logging.disable(logging.NOTSET)
        root.setLevel(level)
    _, err = capfd.readouterr()
    assert INSECURE_WARNING in err


def test_insecure_banner_survives_missing_stderr(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stderr", None)
    ctx = build_ssl_context(None, insecure=True)
    assert ctx.verify_mode is ssl.CERT_NONE


def test_verifying_context_prints_nothing(pki: Pki, capfd: pytest.CaptureFixture[str]) -> None:
    build_ssl_context(pki.root_pem, False)
    # The system-store path too. Without a system CA store it raises, and the
    # output must still be empty.
    with contextlib.suppress(TLSError):
        build_ssl_context(None, False)
    assert capfd.readouterr() == ("", "")


def test_single_ssl_context_builder_in_src() -> None:
    """SR-26: tls.py is the only place an SSLContext is built; nothing disables verification."""
    src = Path(tls.__file__).resolve().parent
    offenders = []
    for path in sorted(src.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        for needle in (
            "ssl.SSLContext(",
            "create_default_context",
            "_create_unverified_context",
            "CERT_NONE",
            "check_hostname = False",
            "verify=False",
            "load_default_certs",
            "set_default_verify_paths",
        ):
            if needle in text and path.name != "tls.py":
                offenders.append(f"{path.name}: {needle}")
    assert offenders == []
