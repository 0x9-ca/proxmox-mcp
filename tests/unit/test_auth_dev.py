"""Developer tests for auth.py (T-012): token ID, secret loading, header (SR-02/03/20/37)."""

from __future__ import annotations

import hashlib
import io
import logging
import os
from pathlib import Path

import pytest
from pydantic import SecretStr
from tests.fakes.canary import LeakChecker, SecretCanary

from proxmox_mcp import logsetup
from proxmox_mcp.auth import (
    ApiToken,
    TokenId,
    load_api_token,
    read_secret_file,
    secret_fingerprint,
)
from proxmox_mcp.errors import ConfigError, TokenRefused
from proxmox_mcp.logsetup import RedactingFilter

TOKEN_ID = "mcp@pve!read"  # noqa: S105 - token ID, not a secret


def _write(path: Path, data: bytes, mode: int = 0o600) -> Path:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    path.chmod(mode)
    return path


# ---------------------------------------------------------------- token ID


@pytest.mark.parametrize(
    "value",
    ["mcp@pve!read", "svc.mcp@pam!t1", "a@ldap-corp!tok_en.1", "user+x@pve!AbC-9"],
)
def test_token_id_valid(value: str) -> None:
    tid = TokenId(value)
    assert tid == value
    assert tid.userid == value.partition("!")[0]
    assert tid.tokenid == value.partition("!")[2]
    assert f"{tid.user}@{tid.realm}" == tid.userid


@pytest.mark.parametrize(
    "value",
    [
        "",
        "mcp@pve",
        "mcp!read",
        "@pve!read",
        "mcp@pve!",
        "mcp@pve!r",  # tokenid too short
        "mcp@pve!1read",  # tokenid must start with a letter
        "mcp@1pve!read",
        "m cp@pve!read",
        "mcp@pve!read=x",
        "mcp@pve!read\n",
        "mcp@pve!rëad",
        "mcp@pve@x!read",
        "mcp@pve!read!x",
        "x" * 200 + "@pve!read",
    ],
)
def test_token_id_invalid(value: str) -> None:
    with pytest.raises(ConfigError) as ei:
        TokenId(value)
    assert "token_id" in str(ei.value)


@pytest.mark.parametrize("value", ["root@pam!mcp", "ROOT@pam!mcp", "root@PAM!x1", "Root@Pam!tok"])
def test_root_pam_refused(value: str) -> None:
    with pytest.raises(TokenRefused, match="root@pam"):
        TokenId(value)


def test_root_in_other_realm_allowed() -> None:
    assert TokenId("root@pve!mcp") == "root@pve!mcp"


# ---------------------------------------------------------------- secret file


def test_secret_file_errors_never_contain_content(
    tmp_path: Path, secret_canary: SecretCanary, leak_check: LeakChecker
) -> None:
    errors: list[ConfigError] = []
    # Valid content, bad mode / bad content variants all carrying the canary.
    for name, data, mode in [
        ("mode", (secret_canary.secret + "\n").encode(), 0o644),
        ("double-nl", (secret_canary.secret + "\n\n").encode(), 0o600),
        ("space", (secret_canary.secret + " x").encode(), 0o600),
        ("nonascii", (secret_canary.secret + "é").encode(), 0o600),
        ("big", (secret_canary.secret * 20).encode(), 0o600),
    ]:
        path = _write(tmp_path / name, data, mode)
        with pytest.raises(ConfigError) as ei:
            read_secret_file(path)
        logging.getLogger("test").error("load failed", exc_info=ei.value)
        errors.append(ei.value)
    leak_check.check(*errors, [e.to_client() for e in errors], [e.log_fields() for e in errors])


# ---------------------------------------------------------------- load_api_token


def test_load_from_file_redacts_secret_in_later_logs(
    tmp_path: Path, secret_canary: SecretCanary
) -> None:
    """Behaviour, not the registration call: a log line written after the load has no secret."""
    path = secret_canary.write_secret_file(tmp_path)
    env = {"OTHER": "x"}
    token = load_api_token(TOKEN_ID, path, environ=env)
    assert token.token_id == TOKEN_ID
    assert token.secret.get_secret_value() == secret_canary.secret
    assert env == {"OTHER": "x"}

    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    handler.addFilter(RedactingFilter())
    log = logging.getLogger("proxmox_mcp.tests.auth_dev")
    log.addHandler(handler)
    log.setLevel(logging.INFO)
    try:
        log.error("secret is %s and header is %s", secret_canary.secret, secret_canary.header_value)
    finally:
        log.removeHandler(handler)
    written = buf.getvalue()
    assert written, "the record must reach the handler"
    assert secret_canary.find(written) == []


# ---------------------------------------------------------------- secret hygiene (SR-20)


# ---------------------------------------------------------------- secret_fingerprint, SR-46


def test_secret_fingerprint_is_the_documented_32_bits() -> None:
    """The value a lab script computes with
    ``printf 'proxmox-mcp fp v1\\n%s' "$secret" | sha256sum | cut -c1-8``."""
    env = {"PROXMOX_MCP_TOKEN_SECRET": "00000000-1111-2222-3333-444444444444"}
    token = load_api_token(TOKEN_ID, None, environ=env)
    expected = hashlib.sha256(
        b"proxmox-mcp fp v1\n00000000-1111-2222-3333-444444444444"
    ).hexdigest()[:8]
    assert secret_fingerprint(token) == expected == "dc3b71de"
    assert len(expected) == 8


def test_unwrapping_registers_the_secret_with_the_redactor() -> None:
    """T193-3: a token built from intake never went through `load_api_token`."""
    secret = "55555555-6666-7777-8888-999999999999"  # noqa: S105 - test value
    token = ApiToken(token_id=TokenId(TOKEN_ID), secret=SecretStr(secret))
    assert logsetup.redact_text(secret) == secret
    secret_fingerprint(token)
    assert logsetup.redact_text(f"leak {secret}") == f"leak {logsetup.REDACTED}"
