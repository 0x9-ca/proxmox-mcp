"""Developer unit tests for proxmox_mcp.tls (T-014; SR-26, SR-27).

Certificates are generated at test time with ``cryptography`` (F-07). Real TLS
handshakes go over a Unix socket so the autouse network block is respected.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import inspect
import re
import shutil
import ssl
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

from proxmox_mcp.errors import TLSError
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


# OpenSSL X509_V_ERR_HOSTNAME_MISMATCH: a stable number, unlike the message text.
X509_V_ERR_HOSTNAME_MISMATCH = 62


def _verify_error(exc: BaseException | None) -> ssl.SSLCertVerificationError | None:
    """The certificate-verification error in an httpx2 exception's cause chain."""
    seen: set[int] = set()
    while exc is not None and id(exc) not in seen:
        if isinstance(exc, ssl.SSLCertVerificationError):
            return exc
        seen.add(id(exc))
        exc = exc.__cause__ or exc.__context__
    return None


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


def test_ca_bundle_with_only_crl_like_content(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pki: Pki
) -> None:
    # load_verify_locations succeeds but nothing landed in the store.
    monkeypatch.setattr(ssl.SSLContext, "load_verify_locations", lambda *_a, **_k: None)
    with pytest.raises(TLSError, match="no CA certificate"):
        build_ssl_context(pki.ca_pem, insecure=False)


# ---------------------------------------------------------------- insecure


def test_no_pinning_option() -> None:
    """D-01.2: v1 offers no fingerprint or pin parameter, whatever its name."""
    params = inspect.signature(build_ssl_context).parameters
    assert not [p for p in params if re.search(r"pin|fingerprint|thumbprint", p, re.IGNORECASE)]


# ---------------------------------------------------------------- httpx2 integration


async def test_httpx2_enforces_our_context_on_handshake(
    sock_dir: Path, pki: Pki, other_pki: Pki
) -> None:
    """Behaviour, not httpx2 internals: a client carrying our context trusts the
    cluster CA and refuses a foreign one, with the same flags as client.py."""
    good = build_ssl_context(pki.ca_pem, insecure=False)
    rogue = build_ssl_context(other_pki.ca_pem, insecure=False)
    async with tls_server(sock_dir, pki) as sock:
        transport = httpx2.AsyncHTTPTransport(verify=good, uds=str(sock), http2=False)
        async with httpx2.AsyncClient(
            transport=transport, verify=good, trust_env=False, follow_redirects=False
        ) as client:
            response = await client.get(f"https://{HOST}:8006/api2/json/version")
        assert response.status_code == 200
        with pytest.raises(httpx2.ConnectError) as info:
            await _get(rogue, sock)
    assert _verify_error(info.value) is not None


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
    verify = _verify_error(info.value)
    assert verify is not None
    assert verify.verify_code != X509_V_ERR_HOSTNAME_MISMATCH  # the chain itself failed


async def test_handshake_rejects_wrong_hostname(sock_dir: Path, pki: Pki) -> None:
    ctx = build_ssl_context(pki.ca_pem, insecure=False)
    async with tls_server(sock_dir, pki) as sock:
        with pytest.raises(httpx2.ConnectError) as info:
            await _get(ctx, sock, host="other.test")
    verify = _verify_error(info.value)
    assert verify is not None
    assert verify.verify_code == X509_V_ERR_HOSTNAME_MISMATCH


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


async def test_leaf_as_anchor_does_not_verify(sock_dir: Path, pki: Pki) -> None:
    """Even if a leaf got into the store, partial-chain trust is off."""
    ctx = build_ssl_context(None, insecure=False)
    ctx.load_verify_locations(cafile=str(pki.leaf_cert))
    async with tls_server(sock_dir, pki) as sock:
        with pytest.raises(httpx2.ConnectError):
            await _get(ctx, sock)
