"""Developer tests for auth.py (T-012): token ID, secret loading, header (SR-02/03/20/37)."""

from __future__ import annotations

import logging
import os
from pathlib import Path

import pytest
from pydantic import SecretStr
from tests.fakes.canary import LeakChecker, SecretCanary, assert_no_leak

from proxmox_mcp import auth, logsetup
from proxmox_mcp.auth import (
    SECRET_ENV_VAR,
    ApiToken,
    TokenId,
    authorization_header_value,
    load_api_token,
    read_secret_file,
)
from proxmox_mcp.errors import ConfigError, TokenRefused

TOKEN_ID = "mcp@pve!read"  # noqa: S105 - token ID, not a secret


@pytest.fixture(autouse=True)
def registered(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Record what auth registers with the log redactor (D-05) instead of touching global state."""
    seen: list[str] = []
    monkeypatch.setattr(logsetup, "register_redaction_literal", seen.append, raising=False)
    return seen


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


@pytest.mark.parametrize("value", [123, None, b"mcp@pve!read"])
def test_token_id_rejects_non_str(value: object) -> None:
    with pytest.raises(ConfigError):
        TokenId(value)


@pytest.mark.parametrize("value", ["root@pam!mcp", "ROOT@pam!mcp", "root@PAM!x1", "Root@Pam!tok"])
def test_root_pam_refused(value: str) -> None:
    with pytest.raises(TokenRefused, match="root@pam"):
        TokenId(value)


def test_root_in_other_realm_allowed() -> None:
    assert TokenId("root@pve!mcp") == "root@pve!mcp"


# ---------------------------------------------------------------- secret file


@pytest.mark.parametrize(
    ("mode", "ok"),
    [
        (0o600, True),
        (0o400, True),
        (0o644, False),
        (0o640, False),
        (0o604, False),
        (0o660, False),
        (0o700, False),
        (0o620, False),
        (0o602, False),
    ],
)
def test_secret_file_modes(
    tmp_path: Path, secret_canary: SecretCanary, mode: int, ok: bool
) -> None:
    path = secret_canary.write_secret_file(tmp_path, mode=mode)
    if ok:
        assert read_secret_file(path) == SecretStr(secret_canary.secret)
        return
    with pytest.raises(ConfigError) as ei:
        read_secret_file(path)
    assert str(path) in str(ei.value)
    assert "0600 or 0400" in str(ei.value)
    assert_no_leak(secret_canary, ei.value)


def test_secret_file_symlink_refused(tmp_path: Path, secret_canary: SecretCanary) -> None:
    target = secret_canary.write_secret_file(tmp_path)
    link = tmp_path / "link"
    link.symlink_to(target)
    with pytest.raises(ConfigError, match="symlink") as ei:
        read_secret_file(link)
    assert_no_leak(secret_canary, ei.value)


def test_secret_file_fifo_refused(tmp_path: Path) -> None:
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo, 0o600)
    with pytest.raises(ConfigError, match="regular file"):
        read_secret_file(fifo)  # must not block


def test_secret_file_directory_refused(tmp_path: Path) -> None:
    d = tmp_path / "dir"
    d.mkdir(mode=0o700)
    with pytest.raises(ConfigError, match="regular file"):
        read_secret_file(d)


def test_secret_file_missing(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cannot be accessed"):
        read_secret_file(tmp_path / "nope")


def test_secret_file_relative_path_refused() -> None:
    with pytest.raises(ConfigError, match="absolute"):
        read_secret_file(Path("token.secret"))


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root to create a file owned by another uid")
def test_secret_file_other_owner_refused(tmp_path: Path, secret_canary: SecretCanary) -> None:
    path = secret_canary.write_secret_file(tmp_path)
    os.chown(path, 65534, 65534)
    with pytest.raises(ConfigError, match="owned"):
        read_secret_file(path)


@pytest.mark.parametrize(
    ("suffix", "ok"),
    [(b"", True), (b"\n", True), (b"\r\n", True), (b"\n\n", False), (b" ", False)],
)
def test_secret_file_one_trailing_newline(tmp_path: Path, suffix: bytes, ok: bool) -> None:
    secret = "0a1b2c3d-1111-2222-3333-444455556666"  # noqa: S105 - test value
    path = _write(tmp_path / "s", secret.encode() + suffix)
    if ok:
        assert read_secret_file(path) == SecretStr(secret)
    else:
        with pytest.raises(ConfigError, match="printable ASCII"):
            read_secret_file(path)


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"\n",
        b"short\n",
        b"has space inside-123\n",
        b"caf\xc3\xa9-secret-value\n",
        b"\xff\xfe-not-utf8-at-all\n",
        b"tab\there-secret\n",
        b"x" * 513,
    ],
)
def test_secret_file_content_rules(tmp_path: Path, content: bytes) -> None:
    path = _write(tmp_path / "s", content)
    with pytest.raises(ConfigError) as ei:
        read_secret_file(path)
    msg = str(ei.value)
    assert str(path) in msg
    assert ei.value.__cause__ is None
    assert ei.value.__context__ is None  # nothing holding the content is chained


def test_secret_file_too_large(tmp_path: Path) -> None:
    path = _write(tmp_path / "s", b"a" * 4096)
    with pytest.raises(ConfigError, match="too large"):
        read_secret_file(path)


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


def test_load_from_file(tmp_path: Path, secret_canary: SecretCanary, registered: list[str]) -> None:
    env = {"OTHER": "x"}
    path = secret_canary.write_secret_file(tmp_path)
    token = load_api_token(TOKEN_ID, path, environ=env)
    assert token.token_id == TOKEN_ID
    assert isinstance(token.secret, SecretStr)
    assert registered == [secret_canary.secret]  # redactor knows it before any request
    assert env == {"OTHER": "x"}


def test_load_from_env_scrubs_variable(
    secret_canary: SecretCanary, registered: list[str], caplog: pytest.LogCaptureFixture
) -> None:
    env = {SECRET_ENV_VAR: secret_canary.secret, "KEEP": "1"}
    with caplog.at_level(logging.WARNING):
        token = load_api_token(TOKEN_ID, None, environ=env)
    assert SECRET_ENV_VAR not in env
    assert env == {"KEEP": "1"}
    assert registered == [secret_canary.secret]
    assert authorization_header_value(token).endswith("=" + secret_canary.secret)
    assert any("secret file" in r.getMessage() for r in caplog.records)
    assert_no_leak(secret_canary, [r.getMessage() for r in caplog.records])


def test_load_from_real_os_environ(
    monkeypatch: pytest.MonkeyPatch, secret_canary: SecretCanary
) -> None:
    monkeypatch.setenv(SECRET_ENV_VAR, secret_canary.secret)
    load_api_token(TOKEN_ID, None)
    assert SECRET_ENV_VAR not in os.environ
    assert os.getenv(SECRET_ENV_VAR) is None


def test_env_scrubbed_even_on_failure(secret_canary: SecretCanary) -> None:
    env = {SECRET_ENV_VAR: secret_canary.secret}
    with pytest.raises(ConfigError, match="root@pam") as ei:
        load_api_token("root@pam!mcp", None, environ=env)
    assert SECRET_ENV_VAR not in env
    assert_no_leak(secret_canary, ei.value)


def test_env_invalid_secret_scrubbed_and_not_leaked() -> None:
    bad = "bad secret with spaces canary-7f3a9c1d"
    env = {SECRET_ENV_VAR: bad}
    with pytest.raises(ConfigError) as ei:
        load_api_token(TOKEN_ID, None, environ=env)
    assert SECRET_ENV_VAR not in env
    assert "canary-7f3a9c1d" not in str(ei.value)
    assert SECRET_ENV_VAR in str(ei.value)


def test_env_secret_one_trailing_newline() -> None:
    env = {SECRET_ENV_VAR: "0a1b2c3d-1111-2222-3333-444455556666\n"}
    token = load_api_token(TOKEN_ID, None, environ=env)
    assert token.secret == SecretStr("0a1b2c3d-1111-2222-3333-444455556666")


def test_both_sources_refused(tmp_path: Path, secret_canary: SecretCanary) -> None:
    env = {SECRET_ENV_VAR: secret_canary.secret}
    path = secret_canary.write_secret_file(tmp_path)
    with pytest.raises(ConfigError, match="not both") as ei:
        load_api_token(TOKEN_ID, path, environ=env)
    assert SECRET_ENV_VAR not in env
    assert_no_leak(secret_canary, ei.value)


def test_no_source_refused() -> None:
    with pytest.raises(ConfigError, match="No token secret"):
        load_api_token(TOKEN_ID, None, environ={})


def test_invalid_token_id_refused(tmp_path: Path, secret_canary: SecretCanary) -> None:
    path = secret_canary.write_secret_file(tmp_path)
    with pytest.raises(ConfigError, match="token_id"):
        load_api_token("not-a-token", path, environ={})


# ---------------------------------------------------------------- secret hygiene (SR-20)


def test_token_repr_str_dump_hide_secret(tmp_path: Path, secret_canary: SecretCanary) -> None:
    token = load_api_token(
        secret_canary.token_id, secret_canary.write_secret_file(tmp_path), environ={}
    )
    assert_no_leak(
        secret_canary,
        token,
        repr(token),
        str(token),
        f"{token}",
        token.model_dump(mode="json"),
        token.model_dump_json(),
        repr(token.secret),
        str(token.secret),
    )


def test_token_is_frozen(tmp_path: Path, secret_canary: SecretCanary) -> None:
    token = load_api_token(TOKEN_ID, secret_canary.write_secret_file(tmp_path), environ={})
    with pytest.raises(ValueError, match="frozen"):
        token.secret = SecretStr("x")  # type: ignore[misc]


def test_api_token_validation_error_hides_input() -> None:
    with pytest.raises(ValueError, match="extra") as ei:
        ApiToken(token_id=TokenId(TOKEN_ID), secret=SecretStr("s"), extra="canary-xyz-1234")  # type: ignore[call-arg]
    assert "canary-xyz-1234" not in str(ei.value)


def test_authorization_header_value(secret_canary: SecretCanary, registered: list[str]) -> None:
    token = ApiToken(
        token_id=TokenId(secret_canary.token_id), secret=SecretStr(secret_canary.secret)
    )
    assert authorization_header_value(token) == secret_canary.header_value
    assert registered == [secret_canary.secret]


def test_single_unwrap_in_src() -> None:
    """SR-20/D-05: auth.py holds the only unwrap call (repo-wide gate is QA's)."""
    src = Path(auth.__file__).read_text(encoding="utf-8")
    assert src.count("get_secret_value") == 1
    config_src = (Path(auth.__file__).parent / "config.py").read_text(encoding="utf-8")
    assert "get_secret_value" not in config_src
