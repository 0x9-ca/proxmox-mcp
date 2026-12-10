"""Developer unit tests for proxmox_mcp.tls (T-014; SR-26, SR-27).

Certificates are generated at test time with ``cryptography`` (F-07). Real TLS
handshakes go over a Unix socket so the autouse network block is respected.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import shutil
import ssl
import sys
import tempfile
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx2
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from proxmox_mcp.errors import ConfigError, TLSError
from proxmox_mcp.tls import INSECURE_WARNING, build_ssl_context

HOST = "pve.test"

# ---------------------------------------------------------------- cert helpers


@dataclass(frozen=True)
class Pki:
    ca_pem: Path
    leaf_cert: Path
    leaf_key: Path
    ca_subject_cn: str


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_pki(directory: Path, label: str, host: str = HOST) -> Pki:
    now = dt.datetime.now(dt.UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_cn = f"{label} test CA"
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(_name(ca_cn))
        .issuer_name(_name(ca_cn))
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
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
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(_name(host))
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    ca_pem = directory / f"{label}-ca.pem"
    ca_pem.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_path = directory / f"{label}-leaf.pem"
    cert_path.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
    key_path = directory / f"{label}-leaf.key"
    key_path.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return Pki(ca_pem=ca_pem, leaf_cert=cert_path, leaf_key=key_path, ca_subject_cn=ca_cn)


@pytest.fixture
def pki(tmp_path: Path) -> Pki:
    return make_pki(tmp_path, "good")


@pytest.fixture
def other_pki(tmp_path: Path) -> Pki:
    return make_pki(tmp_path, "rogue")


def _ca_cns(ctx: ssl.SSLContext) -> set[str]:
    cns: set[str] = set()
    for cert in ctx.get_ca_certs():
        subject: Any = cert.get("subject", ())
        for rdn in subject:
            for key, value in rdn:
                if key == "commonName":
                    cns.add(str(value))
    return cns


# ---------------------------------------------------------------- local TLS server


@pytest.fixture
def sock_dir() -> Iterator[Path]:
    # AF_UNIX paths are limited to ~107 bytes; pytest's tmp_path can be longer.
    path = Path(tempfile.mkdtemp(prefix="pmcp-"))
    yield path
    shutil.rmtree(path, ignore_errors=True)


@asynccontextmanager
async def tls_server(sock_dir: Path, server_pki: Pki) -> AsyncIterator[Path]:
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(server_pki.leaf_cert, server_pki.leaf_key)
    sock = sock_dir / "s.sock"

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                b'Content-Length: 11\r\nConnection: close\r\n\r\n{"data":1}\n'
            )
            await writer.drain()
        except (OSError, asyncio.IncompleteReadError, ssl.SSLError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_unix_server(handle, path=str(sock), ssl=server_ctx)
    try:
        yield sock
    finally:
        server.close()
        await server.wait_closed()


async def _get(ctx: ssl.SSLContext, sock: Path, host: str = HOST) -> httpx2.Response:
    transport = httpx2.AsyncHTTPTransport(verify=ctx, uds=str(sock))
    async with httpx2.AsyncClient(transport=transport, trust_env=False, timeout=5) as client:
        return await client.get(f"https://{host}:8006/api2/json/version")


# ---------------------------------------------------------------- verifying context


def test_verifying_context_settings(pki: Pki) -> None:
    ctx = build_ssl_context(pki.ca_pem, insecure=False)
    assert type(ctx) is ssl.SSLContext  # not truststore.SSLContext
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    assert ctx.options & ssl.OP_NO_COMPRESSION
    assert ctx.options & ssl.OP_NO_RENEGOTIATION


def test_ca_bundle_is_the_only_trust(pki: Pki) -> None:
    ctx = build_ssl_context(pki.ca_pem, insecure=False)
    assert _ca_cns(ctx) == {pki.ca_subject_cn}


def test_no_stderr_output_when_verifying(pki: Pki, capfd: pytest.CaptureFixture[str]) -> None:
    build_ssl_context(pki.ca_pem, insecure=False)
    build_ssl_context(None, insecure=False)
    out, err = capfd.readouterr()
    assert out == ""
    assert err == ""


def test_never_uses_env_reading_stdlib_helpers(pki: Pki, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: object, **_k: object) -> None:
        raise AssertionError("must not be called")  # noqa: TRY003

    monkeypatch.setattr(ssl, "create_default_context", boom)
    monkeypatch.setattr(ssl.SSLContext, "load_default_certs", boom)
    monkeypatch.setattr(ssl.SSLContext, "set_default_verify_paths", boom)
    build_ssl_context(pki.ca_pem, insecure=False)
    build_ssl_context(None, insecure=False)


def test_system_store_ignores_ssl_cert_env(
    pki: Pki, other_pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The compiled-in OpenSSL path is used; SSL_CERT_FILE / SSL_CERT_DIR are not."""
    env_dir = tmp_path / "envdir"
    env_dir.mkdir()
    monkeypatch.setenv("SSL_CERT_FILE", str(other_pki.ca_pem))
    monkeypatch.setenv("SSL_CERT_DIR", str(env_dir))
    fake = ssl.DefaultVerifyPaths(
        cafile=str(other_pki.ca_pem),  # what the env says (must be ignored)
        capath=str(env_dir),
        openssl_cafile_env="SSL_CERT_FILE",
        openssl_cafile=str(pki.ca_pem),  # the compiled-in "system" store
        openssl_capath_env="SSL_CERT_DIR",
        openssl_capath=str(tmp_path / "missing-dir"),
    )
    monkeypatch.setattr(ssl, "get_default_verify_paths", lambda: fake)
    ctx = build_ssl_context(None, insecure=False)
    assert _ca_cns(ctx) == {pki.ca_subject_cn}


def test_real_system_store_does_not_load_env_ca(
    other_pki: Pki, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = ssl.get_default_verify_paths()
    if not (paths.openssl_cafile and Path(paths.openssl_cafile).is_file()) and not (
        paths.openssl_capath and Path(paths.openssl_capath).is_dir()
    ):
        pytest.skip("no system CA store on this host")
    monkeypatch.setenv("SSL_CERT_FILE", str(other_pki.ca_pem))
    ctx = build_ssl_context(None, insecure=False)
    assert other_pki.ca_subject_cn not in _ca_cns(ctx)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True


def test_no_system_store_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = ssl.DefaultVerifyPaths(
        cafile="",
        capath="",
        openssl_cafile_env="SSL_CERT_FILE",
        openssl_cafile=str(tmp_path / "nope.pem"),
        openssl_capath_env="SSL_CERT_DIR",
        openssl_capath="",
    )
    monkeypatch.setattr(ssl, "get_default_verify_paths", lambda: fake)
    with pytest.raises(TLSError) as info:
        build_ssl_context(None, insecure=False)
    assert "ca_bundle" in info.value.safe_message()


def test_system_store_capath_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    capath = tmp_path / "certs"
    capath.mkdir()
    fake = ssl.DefaultVerifyPaths(
        cafile="",
        capath="",
        openssl_cafile_env="SSL_CERT_FILE",
        openssl_cafile=str(tmp_path / "nope.pem"),
        openssl_capath_env="SSL_CERT_DIR",
        openssl_capath=str(capath),
    )
    monkeypatch.setattr(ssl, "get_default_verify_paths", lambda: fake)
    ctx = build_ssl_context(None, insecure=False)
    assert ctx.verify_mode == ssl.CERT_REQUIRED


def test_unloadable_system_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bad = tmp_path / "bad.pem"
    bad.write_text("not a certificate\n")
    fake = ssl.DefaultVerifyPaths(
        cafile="",
        capath="",
        openssl_cafile_env="SSL_CERT_FILE",
        openssl_cafile=str(bad),
        openssl_capath_env="SSL_CERT_DIR",
        openssl_capath="",
    )
    monkeypatch.setattr(ssl, "get_default_verify_paths", lambda: fake)
    with pytest.raises(TLSError):
        build_ssl_context(None, insecure=False)


# ---------------------------------------------------------------- CA bundle errors


def test_missing_ca_bundle(tmp_path: Path) -> None:
    with pytest.raises(TLSError) as info:
        build_ssl_context(tmp_path / "missing.pem", insecure=False)
    assert str(tmp_path) not in str(info.value)


def test_ca_bundle_directory(tmp_path: Path) -> None:
    with pytest.raises(TLSError):
        build_ssl_context(tmp_path, insecure=False)


@pytest.mark.parametrize(
    "content",
    [b"", b"garbage\n", b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"],
)
def test_ca_bundle_without_certificates(tmp_path: Path, content: bytes) -> None:
    path = tmp_path / "bundle.pem"
    path.write_bytes(content)
    with pytest.raises(TLSError) as info:
        build_ssl_context(path, insecure=False)
    assert info.value.__cause__ is None  # no library message chained along


def test_ca_bundle_with_only_crl_like_content(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pki: Pki
) -> None:
    # load_verify_locations succeeds but nothing landed in the store.
    monkeypatch.setattr(ssl.SSLContext, "load_verify_locations", lambda *_a, **_k: None)
    with pytest.raises(TLSError, match="no CA certificate"):
        build_ssl_context(pki.ca_pem, insecure=False)


# ---------------------------------------------------------------- insecure


def test_insecure_context(capfd: pytest.CaptureFixture[str]) -> None:
    ctx = build_ssl_context(None, insecure=True)
    assert ctx.verify_mode == ssl.CERT_NONE
    assert ctx.check_hostname is False
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    out, err = capfd.readouterr()
    assert out == ""
    assert "WARNING" in err
    assert "DISABLED" in err


def test_insecure_warns_every_time(capfd: pytest.CaptureFixture[str]) -> None:
    build_ssl_context(None, insecure=True)
    build_ssl_context(None, insecure=True)
    out, err = capfd.readouterr()
    assert out == ""
    assert err.count(INSECURE_WARNING) == 2


def test_insecure_warning_not_hidden_by_log_level(
    capfd: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("CRITICAL")
    build_ssl_context(None, insecure=True)
    assert INSECURE_WARNING in capfd.readouterr().err


def test_insecure_survives_missing_stderr(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stderr", None)
    assert build_ssl_context(None, insecure=True).verify_mode == ssl.CERT_NONE


def test_insecure_with_ca_bundle_is_rejected(pki: Pki, capfd: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(ConfigError):
        build_ssl_context(pki.ca_pem, insecure=True)
    assert capfd.readouterr().out == ""


def test_no_pinning_option() -> None:
    """D-01.2: v1 offers no fingerprint parameter."""
    import inspect

    params = set(inspect.signature(build_ssl_context).parameters)
    assert params == {"ca_bundle", "insecure"}


# ---------------------------------------------------------------- httpx2 integration


def test_context_passed_unchanged_to_httpx2(pki: Pki) -> None:
    ctx = build_ssl_context(pki.ca_pem, insecure=False)
    client = httpx2.AsyncClient(verify=ctx, trust_env=False)
    pool = getattr(client._transport, "_pool")  # noqa: B009
    assert getattr(pool, "_ssl_context") is ctx  # noqa: B009
    assert client.trust_env is False


async def test_handshake_succeeds_with_ca_bundle(sock_dir: Path, pki: Pki) -> None:
    ctx = build_ssl_context(pki.ca_pem, insecure=False)
    async with tls_server(sock_dir, pki) as sock:
        response = await _get(ctx, sock)
    assert response.status_code == 200
    assert response.json() == {"data": 1}


async def test_handshake_rejects_untrusted_ca(sock_dir: Path, pki: Pki, other_pki: Pki) -> None:
    ctx = build_ssl_context(other_pki.ca_pem, insecure=False)
    async with tls_server(sock_dir, pki) as sock:
        with pytest.raises(httpx2.ConnectError) as info:
            await _get(ctx, sock)
    assert "CERTIFICATE_VERIFY_FAILED" in str(info.value)


async def test_handshake_rejects_wrong_hostname(sock_dir: Path, pki: Pki) -> None:
    ctx = build_ssl_context(pki.ca_pem, insecure=False)
    async with tls_server(sock_dir, pki) as sock:
        with pytest.raises(httpx2.ConnectError) as info:
            await _get(ctx, sock, host="other.test")
    assert "CERTIFICATE_VERIFY_FAILED" in str(info.value)


async def test_handshake_env_ca_not_trusted(
    sock_dir: Path, pki: Pki, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SSL_CERT_FILE pointing at the server's CA must not make it trusted."""
    monkeypatch.setenv("SSL_CERT_FILE", str(pki.ca_pem))
    monkeypatch.setenv("SSL_CERT_DIR", str(pki.ca_pem.parent))
    ctx = build_ssl_context(None, insecure=False)
    async with tls_server(sock_dir, pki) as sock:
        with pytest.raises(httpx2.ConnectError):
            await _get(ctx, sock)


async def test_handshake_insecure_accepts_untrusted(
    sock_dir: Path, pki: Pki, capfd: pytest.CaptureFixture[str]
) -> None:
    ctx = build_ssl_context(None, insecure=True)
    async with tls_server(sock_dir, pki) as sock:
        response = await _get(ctx, sock, host="other.test")
    assert response.status_code == 200
    assert INSECURE_WARNING in capfd.readouterr().err


# ---------------------------------------------------------------- T-1 (D-09)


def test_partial_chain_cleared(pki: Pki) -> None:
    for ctx in (build_ssl_context(pki.ca_pem, insecure=False), build_ssl_context(None, False)):
        assert not ctx.verify_flags & ssl.VERIFY_X509_PARTIAL_CHAIN


def test_leaf_only_bundle_refused(pki: Pki) -> None:
    with pytest.raises(TLSError) as info:
        build_ssl_context(pki.leaf_cert, insecure=False)
    message = info.value.safe_message()
    assert "pve-root-ca.pem" in message
    assert "leaf" in message


async def test_leaf_as_anchor_does_not_verify(sock_dir: Path, pki: Pki) -> None:
    """Even if a leaf got into the store, partial-chain trust is off."""
    ctx = build_ssl_context(None, insecure=False)
    ctx.load_verify_locations(cafile=str(pki.leaf_cert))
    async with tls_server(sock_dir, pki) as sock:
        with pytest.raises(httpx2.ConnectError):
            await _get(ctx, sock)
