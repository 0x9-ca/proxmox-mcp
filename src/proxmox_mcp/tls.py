"""TLS context for the Proxmox API client (T-014; SR-26, SR-27).

`build_ssl_context` is the only place the server builds an `ssl.SSLContext`.
`client.py` passes the result to ``httpx2.AsyncClient(verify=ctx,
trust_env=False)``; httpx2 uses a context passed this way unchanged.

Verifying mode (the default)
----------------------------
* ``ssl.PROTOCOL_TLS_CLIENT``: ``verify_mode=CERT_REQUIRED``,
  ``check_hostname=True`` and ``hostname_checks_common_name=False`` (the
  name must be in the subjectAltName). Minimum version TLS 1.2; renegotiation is off.
* Trust anchors come from exactly one place:

  - ``ca_bundle`` if configured (recommended: the cluster CA,
    ``/etc/pve/pve-root-ca.pem``). It must be a regular file holding at least
    one **CA** certificate (basicConstraints ``CA:TRUE``). The node's leaf
    certificate (``pve-ssl.pem``) is refused: partial-chain trust
    (``VERIFY_X509_PARTIAL_CHAIN``) is explicitly cleared (T-1, D-07, D-09).
    Only that bundle is trusted; the system store is not added.
  - Otherwise the **operating system's CA store, at the paths compiled into
    OpenSSL** (`ssl.get_default_verify_paths` ``openssl_cafile`` and
    ``openssl_capath``).

Why the OS store and not certifi: the OS store is patched by the OS's security
updates (including distrust of a compromised CA), and it holds any private or
enterprise CA the operator installed with ``update-ca-certificates``, which
is a common way to trust a PVE host behind an internal CA. certifi only
changes when we bump the lock file. It ignores locally installed CAs, and it
reaches us only through ``httpx``, which D-03 removes. A direct dependency on it
would need an SR-38 review.

What is never consulted: the ``SSL_CERT_FILE`` and ``SSL_CERT_DIR``
environment variables, and ``truststore``. The code never calls
`ssl.create_default_context`, `ssl.SSLContext.load_default_certs` or
`ssl.SSLContext.set_default_verify_paths`. All three let OpenSSL read those
environment variables. The fixed paths are passed to
`ssl.SSLContext.load_verify_locations` instead. If no CA file or directory
exists at those paths, the function raises `TLSError` and tells the operator
to set ``ca_bundle``. It never falls back to an unverified connection.

Insecure mode
-------------
``insecure=True`` (config ``tls_insecure_skip_verify``, SR-27) turns off
certificate and hostname verification. TLS 1.2 is still the minimum. A
WARNING banner is written straight to stderr, not through logging, so a high
log level cannot hide it. The server builds the context once per start, so
the banner appears on every start. ``insecure`` together with ``ca_bundle``
is a contradiction and raises `ConfigError`.

Certificate fingerprint pinning is not offered in v1 (team decision D-01.2; SR-28).
"""

from __future__ import annotations

import os
import ssl
import stat
import sys
from pathlib import Path
from typing import Final

from proxmox_mcp.capath import ca_exposure
from proxmox_mcp.errors import ConfigError, TLSError

__all__ = [
    "INSECURE_WARNING",
    "MINIMUM_TLS_VERSION",
    "build_ssl_context",
    "ca_certificates",
    "ca_certificates_from_pem",
]

MINIMUM_TLS_VERSION: Final = ssl.TLSVersion.TLSv1_2

INSECURE_WARNING: Final = (
    "WARNING: proxmox-mcp: TLS certificate verification is DISABLED "
    "(tls_insecure_skip_verify=true). The connection to Proxmox is open to "
    "interception, and the API token can be stolen by anyone on the network path. "
    "Set ca_bundle (for example /etc/pve/pve-root-ca.pem) and remove this option.\n"
)
"""The banner written to stderr every time an insecure context is built (SR-27)."""


def build_ssl_context(ca_bundle: Path | None, insecure: bool) -> ssl.SSLContext:
    """Build the client `ssl.SSLContext` for the Proxmox API.

    Args:
        ca_bundle: PEM file of trusted CA certificates. If it is ``None``, the
            OS CA store at OpenSSL's compiled-in paths is used.
        insecure: disable certificate and hostname verification. This needs
            the explicit config flag and prints a warning to stderr.

    Raises:
        ConfigError: ``insecure`` was set together with ``ca_bundle``.
        TLSError: the CA bundle is missing, unreadable, not a regular file or
            holds no certificate, is one another local user could change, or no
            system CA store was found.
    """
    if insecure and ca_bundle is not None:
        raise ConfigError("ca_bundle and tls_insecure_skip_verify are mutually exclusive.")  # noqa: TRY003

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = MINIMUM_TLS_VERSION
    ctx.options |= ssl.OP_NO_COMPRESSION | ssl.OP_NO_RENEGOTIATION

    if insecure:
        # Order matters: check_hostname must be off before CERT_NONE is allowed.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        _warn_insecure()
        return ctx

    # PROTOCOL_TLS_CLIENT already sets these; state them so a change is visible.
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    # A certificate without a subjectAltName must not match on its CN.
    ctx.hostname_checks_common_name = False
    # T-1 (D-07, D-09): only real CA certificates are trust anchors. Python 3.13's
    # default context sets partial-chain trust; ours never does.
    ctx.verify_flags &= ~ssl.VERIFY_X509_PARTIAL_CHAIN

    if ca_bundle is not None:
        _load_ca_bundle(ctx, ca_bundle)
    else:
        _load_system_store(ctx)
    return ctx


def ca_certificates(ca_bundle: Path) -> tuple[tuple[str, float, float], ...]:
    """``(common name, notBefore, notAfter)`` (epoch seconds) of each CA certificate in *ca_bundle*.

    For ``doctor``'s report; the context built here is never used for a
    connection. The common name is certificate content, so treat it as untrusted.
    Raises `TLSError` like `build_ssl_context`.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    _load_ca_bundle(ctx, ca_bundle)
    return _listed(ctx)


def ca_certificates_from_pem(pem: str) -> tuple[tuple[str, float, float], ...]:
    """`ca_certificates` of PEM text, for a CA that is not in a file yet (T-199).

    Stricter than a ``ca_bundle`` file: every certificate in *pem* must be a CA.
    The context is never used for a connection. Raises `TLSError`.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        ctx.load_verify_locations(cadata=pem)
    except (ssl.SSLError, ValueError):
        raise TLSError("the CA certificates could not be loaded (expected PEM).") from None  # noqa: TRY003
    stats = ctx.cert_store_stats()
    if stats.get("x509_ca", 0) < 1 or stats.get("x509", 0) != stats.get("x509_ca", 0):
        raise TLSError("only CA certificates may be trusted, not a node certificate.")  # noqa: TRY003
    return _listed(ctx)


def _listed(ctx: ssl.SSLContext) -> tuple[tuple[str, float, float], ...]:
    out: list[tuple[str, float, float]] = []
    for cert in ctx.get_ca_certs():
        subject = dict(pair for rdn in cert["subject"] for pair in rdn)  # type: ignore[misc]
        name = str(subject.get("commonName", ""))
        starts = ssl.cert_time_to_seconds(str(cert["notBefore"]))
        out.append((name, starts, ssl.cert_time_to_seconds(str(cert["notAfter"]))))
    return tuple(out)


def _warn_insecure() -> None:
    stream = sys.stderr
    if stream is None:  # no stderr (pythonw / closed fd): nothing to write to
        return
    stream.write(INSECURE_WARNING)
    stream.flush()


def _load_ca_bundle(ctx: ssl.SSLContext, ca_bundle: Path) -> None:
    try:
        st = ca_bundle.stat()
    except OSError:
        raise TLSError("CA bundle file not found or not accessible.") from None  # noqa: TRY003
    if not stat.S_ISREG(st.st_mode):
        raise TLSError("CA bundle path is not a regular file.")  # noqa: TRY003
    if (exposed := ca_exposure(ca_bundle)) is not None:
        # T-245: the same rule as doctor's D-09; the reason names no path or content.
        raise TLSError(f"CA bundle refused: {exposed}; keep a copy only you can write.")  # noqa: TRY003
    try:
        ctx.load_verify_locations(cafile=os.fspath(ca_bundle))
    except (OSError, ssl.SSLError, ValueError):
        raise TLSError("CA bundle could not be loaded (expected PEM certificates).") from None  # noqa: TRY003
    if ctx.cert_store_stats().get("x509_ca", 0) < 1:
        # T-1: a leaf certificate as trust anchor would need partial-chain
        # trust, which is off; say what to use instead.
        raise TLSError(  # noqa: TRY003
            "CA bundle holds no CA certificate; use the cluster CA "
            "/etc/pve/pve-root-ca.pem, not the node's leaf certificate."
        )


def _load_system_store(ctx: ssl.SSLContext) -> None:
    # The openssl_* attributes are the compiled-in defaults. The plain
    # ``cafile``/``capath`` attributes are resolved through SSL_CERT_FILE /
    # SSL_CERT_DIR and are deliberately not used.
    paths = ssl.get_default_verify_paths()
    cafile = paths.openssl_cafile if _is_file(paths.openssl_cafile) else None
    capath = paths.openssl_capath if _is_dir(paths.openssl_capath) else None
    if cafile is None and capath is None:
        raise TLSError("No system CA store found; set ca_bundle to the Proxmox CA certificate.")  # noqa: TRY003
    try:
        ctx.load_verify_locations(cafile=cafile, capath=capath)
    except (OSError, ssl.SSLError):
        raise TLSError("System CA store could not be loaded; set ca_bundle.") from None  # noqa: TRY003


def _is_file(path: str | None) -> bool:
    return path is not None and path != "" and Path(path).is_file()


def _is_dir(path: str | None) -> bool:
    return path is not None and path != "" and Path(path).is_dir()
