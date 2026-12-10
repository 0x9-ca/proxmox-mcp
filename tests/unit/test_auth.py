"""Adversarial tests for `proxmox_mcp.auth` (T-021; SR-02, SR-03, SR-20, SR-37).

QA-owned. The developer's own tests live in ``test_auth_dev.py``. This file
attacks the secret-file checks (modes, symlinks, FIFOs, swaps, owners), the
env-var scrub, the token ID parser and secret hygiene, using the canary.
"""

from __future__ import annotations

import logging
import os
import threading
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from pydantic import SecretStr, ValidationError
from tests.fakes.canary import LeakChecker, SecretCanary, assert_no_leak
from tests.fixtures.hostile import control_strings, params

from proxmox_mcp import auth, logsetup
from proxmox_mcp.auth import (
    SECRET_ENV_VAR,
    SECRET_MAX_LEN,
    SECRET_MIN_LEN,
    ApiToken,
    TokenId,
    authorization_header_value,
    load_api_token,
    read_secret_file,
)
from proxmox_mcp.errors import ConfigError, ProxmoxMCPError, TokenRefused

TOKEN_ID = "mcp@pve!qa-canary"  # noqa: S105 - token ID, not a secret


@pytest.fixture(autouse=True)
def _forget_secrets() -> Iterator[None]:
    yield
    logsetup._clear_registered_secrets()


def write_raw(directory: Path, data: bytes, mode: int = 0o600, name: str = "secret") -> Path:
    path = directory / name
    path.write_bytes(data)
    path.chmod(mode)
    return path


def assert_names_path_not_content(err: ProxmoxMCPError, path: Path, canary: SecretCanary) -> None:
    assert str(path) in str(err)
    assert_no_leak(canary, err)
    assert err.__cause__ is None
    assert err.__context__ is None or not canary.find(repr(err.__context__))


# ---------------------------------------------------------------- happy path


def test_secret_file_round_trip(tmp_path: Path, secret_canary: SecretCanary) -> None:
    path = secret_canary.write_secret_file(tmp_path)
    token = load_api_token(TOKEN_ID, path, environ={})
    assert token.secret.get_secret_value() == secret_canary.secret
    assert authorization_header_value(token) == secret_canary.header_value
    assert_no_leak(secret_canary, token, token.model_dump(mode="json"))


def test_env_round_trip_and_scrub(secret_canary: SecretCanary) -> None:
    env = {SECRET_ENV_VAR: secret_canary.secret + "\n", "OTHER": "1"}
    token = load_api_token(TOKEN_ID, None, environ=env)
    assert token.secret.get_secret_value() == secret_canary.secret
    assert env == {"OTHER": "1"}


def test_real_os_environ_is_scrubbed(
    monkeypatch: pytest.MonkeyPatch, secret_canary: SecretCanary
) -> None:
    monkeypatch.setenv(SECRET_ENV_VAR, secret_canary.secret)
    load_api_token(TOKEN_ID, None)
    assert SECRET_ENV_VAR not in os.environ
    assert os.getenv(SECRET_ENV_VAR) is None
    assert all(secret_canary.secret not in v for v in os.environ.values())


def test_secret_registered_with_redactor_at_load(
    tmp_path: Path, secret_canary: SecretCanary
) -> None:
    """D-05: the redactor knows the secret before anything can log it."""
    load_api_token(TOKEN_ID, secret_canary.write_secret_file(tmp_path), environ={})
    text = f"x {secret_canary.secret} y {secret_canary.secret.upper()}"
    assert logsetup.redact_text(text) == "x *** y ***"


@pytest.mark.parametrize(
    "data",
    [
        b"%s",
        b"%s\n",
        b"%s\r\n",
    ],
)
def test_one_trailing_newline_stripped(
    tmp_path: Path, secret_canary: SecretCanary, data: bytes
) -> None:
    path = write_raw(tmp_path, data.replace(b"%s", secret_canary.secret.encode()))
    assert read_secret_file(path).get_secret_value() == secret_canary.secret


# ---------------------------------------------------------------- SR-02 file checks


@pytest.mark.parametrize("mode", [0o600, 0o400])
def test_allowed_modes(tmp_path: Path, secret_canary: SecretCanary, mode: int) -> None:
    path = secret_canary.write_secret_file(tmp_path, mode=mode)
    assert read_secret_file(path).get_secret_value() == secret_canary.secret


@pytest.mark.parametrize(
    "mode",
    [
        0o644,
        0o640,
        0o604,
        0o660,
        0o606,
        0o666,
        0o700,
        0o500,
        0o200,
        0o610,
        0o601,
        0o620,
        0o602,
        0o440,
        0o4600,
        0o2600,
        0o1600,
        0o4400,
        0o777,
    ],
)
def test_other_modes_rejected(tmp_path: Path, secret_canary: SecretCanary, mode: int) -> None:
    path = secret_canary.write_secret_file(tmp_path, mode=mode)
    if mode & 0o400 == 0 and os.geteuid() != 0:
        # Not readable at all: refused at open, still naming the path only.
        with pytest.raises(ConfigError) as info:
            read_secret_file(path)
    else:
        with pytest.raises(ConfigError, match="0600 or 0400") as info:
            read_secret_file(path)
    assert_names_path_not_content(info.value, path, secret_canary)


def test_mode_rejection_also_scrubs_env(tmp_path: Path, secret_canary: SecretCanary) -> None:
    path = secret_canary.write_secret_file(tmp_path, mode=0o644)
    env = {SECRET_ENV_VAR: "y" * 36}
    with pytest.raises(ConfigError):
        load_api_token(TOKEN_ID, path, environ=env)
    assert SECRET_ENV_VAR not in env


def test_symlink_to_good_file_rejected(tmp_path: Path, secret_canary: SecretCanary) -> None:
    real = secret_canary.write_secret_file(tmp_path)
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(ConfigError, match="symlink") as info:
        read_secret_file(link)
    assert_names_path_not_content(info.value, link, secret_canary)


def test_dangling_symlink_rejected(tmp_path: Path) -> None:
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "missing")
    with pytest.raises(ConfigError, match="symlink"):
        read_secret_file(link)


def test_hardlink_to_good_file_is_a_regular_file(
    tmp_path: Path, secret_canary: SecretCanary
) -> None:
    """A hard link is the same inode; owner and mode checks still apply to it."""
    real = secret_canary.write_secret_file(tmp_path)
    hard = tmp_path / "hard"
    os.link(real, hard)
    assert read_secret_file(hard).get_secret_value() == secret_canary.secret
    real.chmod(0o644)
    with pytest.raises(ConfigError, match="0600 or 0400"):
        read_secret_file(hard)


def test_fifo_rejected_without_blocking(tmp_path: Path) -> None:
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo, 0o600)
    result: list[BaseException | None] = []

    def run() -> None:
        try:
            read_secret_file(fifo)
        except BaseException as exc:  # noqa: BLE001 - recorded for the assertion
            result.append(exc)
        else:
            result.append(None)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(timeout=5)
    if worker.is_alive():  # unblock the reader before failing
        with open(fifo, "wb"):  # noqa: PTH123
            pass
        pytest.fail("read_secret_file blocked on a FIFO")
    assert isinstance(result[0], ConfigError)
    assert "regular file" in str(result[0])


@pytest.mark.parametrize("target", ["/dev/null", "/dev/zero", "/dev/urandom", "/dev/tty"])
def test_device_files_rejected(target: str) -> None:
    if not os.path.exists(target):  # noqa: PTH110
        pytest.skip(f"{target} not present")
    with pytest.raises(ConfigError, match=r"regular file|cannot be accessed"):
        read_secret_file(Path(target))


def test_proc_files_rejected() -> None:
    # /proc files are "regular" but report size 0 and are not owned/moded like a secret file.
    path = Path("/proc/self/environ")
    if not path.exists():
        pytest.skip("no /proc")
    with pytest.raises(ConfigError):
        read_secret_file(path)


def test_directory_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="regular file"):
        read_secret_file(tmp_path)


def test_missing_file_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cannot be accessed"):
        read_secret_file(tmp_path / "missing")


@pytest.mark.parametrize("raw", ["secret", "./secret", "../secret", "~/secret", ""])
def test_relative_path_rejected(raw: str) -> None:
    with pytest.raises(ConfigError, match="absolute"):
        read_secret_file(Path(raw))


def test_unreadable_file_rejected(tmp_path: Path, secret_canary: SecretCanary) -> None:
    if os.geteuid() == 0:
        pytest.skip("root bypasses read permission")
    path = secret_canary.write_secret_file(tmp_path, mode=0o000)
    with pytest.raises(ConfigError) as info:
        read_secret_file(path)
    assert_names_path_not_content(info.value, path, secret_canary)


def test_other_owner_rejected(tmp_path: Path, secret_canary: SecretCanary) -> None:
    if os.geteuid() != 0:
        pytest.skip("needs root to chown to another user")
    path = secret_canary.write_secret_file(tmp_path)
    os.chown(path, 65534, 65534)
    with pytest.raises(ConfigError, match="owned") as info:
        read_secret_file(path)
    assert_names_path_not_content(info.value, path, secret_canary)


def test_other_owner_rejected_via_fstat(
    tmp_path: Path, secret_canary: SecretCanary, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without root: pretend the euid differs, so the descriptor's owner no longer matches."""
    path = secret_canary.write_secret_file(tmp_path)
    real = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: real + 1)
    with pytest.raises(ConfigError, match="owned") as info:
        read_secret_file(path)
    assert_names_path_not_content(info.value, path, secret_canary)


# ---------------------------------------------------------------- TOCTOU swaps


def _swap_on_open(monkeypatch: pytest.MonkeyPatch, path: Path, swap: Callable[[], object]) -> None:
    real_open = os.open

    def swapping_open(p: object, flags: int, *args: int) -> int:
        if Path(str(p)) == path:
            swap()
        return real_open(p, flags, *args)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "open", swapping_open)


def test_swap_to_other_file_between_lstat_and_open(
    tmp_path: Path, secret_canary: SecretCanary, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = write_raw(tmp_path, b"a" * 36)
    other = secret_canary.write_secret_file(tmp_path, name="other")
    _swap_on_open(monkeypatch, path, lambda: other.replace(path))
    with pytest.raises(ConfigError, match="changed") as info:
        read_secret_file(path)
    assert_names_path_not_content(info.value, path, secret_canary)


def test_swap_to_symlink_between_lstat_and_open(
    tmp_path: Path, secret_canary: SecretCanary, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = write_raw(tmp_path, b"a" * 36)
    target = secret_canary.write_secret_file(tmp_path, name="target")

    def swap() -> None:
        path.unlink()
        path.symlink_to(target)

    _swap_on_open(monkeypatch, path, swap)
    with pytest.raises(ConfigError, match=r"symlink|changed") as info:
        read_secret_file(path)
    assert_names_path_not_content(info.value, path, secret_canary)


def test_swap_to_fifo_between_lstat_and_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = write_raw(tmp_path, b"a" * 36)

    def swap() -> None:
        path.unlink()
        os.mkfifo(path, 0o600)

    _swap_on_open(monkeypatch, path, swap)
    with pytest.raises(ConfigError, match="changed"):
        read_secret_file(path)


def test_chmod_after_open_is_seen_by_fstat(
    tmp_path: Path, secret_canary: SecretCanary, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The mode is checked on the open descriptor, not on the earlier lstat."""
    path = secret_canary.write_secret_file(tmp_path)
    _swap_on_open(monkeypatch, path, lambda: path.chmod(0o644))
    with pytest.raises(ConfigError, match="0600 or 0400"):
        read_secret_file(path)


def test_growth_after_fstat_is_capped(
    tmp_path: Path, secret_canary: SecretCanary, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The file grows after fstat: the read is still bounded and the result refused."""
    path = secret_canary.write_secret_file(tmp_path)
    real_fstat = os.fstat

    def growing_fstat(fd: int) -> os.stat_result:
        st = real_fstat(fd)
        with path.open("ab") as fh:
            fh.write(b"x" * 10_000)
        return st

    monkeypatch.setattr(os, "fstat", growing_fstat)
    with pytest.raises(ConfigError, match="too large") as info:
        read_secret_file(path)
    assert_names_path_not_content(info.value, path, secret_canary)


# ---------------------------------------------------------------- content rules


@pytest.mark.parametrize(
    ("label", "data"),
    [
        ("empty", b""),
        ("newline only", b"\n"),
        ("too short", b"a" * (SECRET_MIN_LEN - 1)),
        ("too long", b"a" * (SECRET_MAX_LEN + 1)),
        ("too long with crlf", b"a" * (SECRET_MAX_LEN + 1) + b"\r\n"),
        ("huge", b"a" * 1_000_000),
        ("two newlines", b"%s\n\n"),
        ("cr only", b"%s\r"),
        ("lf cr", b"%s\n\r"),
        ("leading space", b" %s"),
        ("inner space", b"%s %s"),
        ("tab", b"%s\t"),
        ("nul", b"%s\x00"),
        ("header injection", b"%s\r\nX-Evil: 1"),
        ("second line", b"%s\nsecond-line"),
        ("del", b"%s\x7f"),
        ("latin1", b"%s\xe9"),
        ("utf8", "%s\u00e9".encode()),
        ("invalid utf8", b"%s\xff\xfe"),
        ("bom", b"\xef\xbb\xbf%s"),
        ("zero width", "%s\u200b".encode()),
        ("ansi", b"%s\x1b[2J"),
    ],
)
def test_bad_secret_content_rejected(
    tmp_path: Path, secret_canary: SecretCanary, label: str, data: bytes
) -> None:
    del label
    path = write_raw(tmp_path, data.replace(b"%s", secret_canary.secret.encode()))
    with pytest.raises(ConfigError) as info:
        read_secret_file(path)
    assert_names_path_not_content(info.value, path, secret_canary)
    assert "\\x" not in str(info.value)  # no repr of the bytes


def test_bounds_inclusive(tmp_path: Path) -> None:
    assert (
        len(
            read_secret_file(
                write_raw(tmp_path, b"a" * SECRET_MIN_LEN, name="lo")
            ).get_secret_value()
        )
        == SECRET_MIN_LEN
    )
    hi = write_raw(tmp_path, b"b" * SECRET_MAX_LEN + b"\r\n", name="hi")
    assert len(read_secret_file(hi).get_secret_value()) == SECRET_MAX_LEN


@pytest.mark.parametrize(
    "value",
    [
        "",
        "short",
        "%s %s",
        "%s\r\nX-Evil: 1",
        "%s\n\n",
        "%s\x00",
        "%s\u00e9",
        "%s\ud800",
        "\t%s",
        "a" * (SECRET_MAX_LEN + 1),
    ],
)
def test_bad_env_secret_rejected_and_scrubbed(secret_canary: SecretCanary, value: str) -> None:
    env = {SECRET_ENV_VAR: value.replace("%s", secret_canary.secret)}
    with pytest.raises(ConfigError, match=SECRET_ENV_VAR) as info:
        load_api_token(TOKEN_ID, None, environ=env)
    assert SECRET_ENV_VAR not in env
    assert_no_leak(secret_canary, info.value)
    assert info.value.__cause__ is None


# ---------------------------------------------------------------- SR-03 scrub on every failure


@pytest.mark.parametrize(
    "case",
    ["bad token id", "root@pam", "both sources", "missing file", "bad mode", "bad env value"],
)
def test_env_var_removed_even_when_loading_fails(
    tmp_path: Path, secret_canary: SecretCanary, case: str
) -> None:
    token_id = {"bad token id": "not a token", "root@pam": "root@pam!mcp"}.get(case, TOKEN_ID)
    secret_file: Path | None = None
    env_value = secret_canary.secret
    if case == "both sources":
        secret_file = secret_canary.write_secret_file(tmp_path)
    elif case == "missing file":
        secret_file = tmp_path / "missing"
    elif case == "bad mode":
        secret_file = secret_canary.write_secret_file(tmp_path, mode=0o644)
    elif case == "bad env value":
        env_value = "x y"
    env = {SECRET_ENV_VAR: env_value, "KEEP": "1"}
    with pytest.raises(ConfigError) as info:
        load_api_token(token_id, secret_file, environ=env)
    assert env == {"KEEP": "1"}
    assert_no_leak(secret_canary, info.value)


def test_real_environ_scrubbed_when_token_id_invalid(
    monkeypatch: pytest.MonkeyPatch, secret_canary: SecretCanary
) -> None:
    monkeypatch.setenv(SECRET_ENV_VAR, secret_canary.secret)
    with pytest.raises(ConfigError):
        load_api_token("root@pam!x", None)
    assert SECRET_ENV_VAR not in os.environ


def test_empty_env_value_counts_as_set(tmp_path: Path, secret_canary: SecretCanary) -> None:
    """An empty variable is still a second source; it is scrubbed and the conflict reported."""
    env = {SECRET_ENV_VAR: ""}
    with pytest.raises(ConfigError, match="not both"):
        load_api_token(TOKEN_ID, secret_canary.write_secret_file(tmp_path), environ=env)
    assert env == {}


def test_no_source_is_an_error() -> None:
    with pytest.raises(ConfigError, match="No token secret"):
        load_api_token(TOKEN_ID, None, environ={})


def test_env_source_warns_without_leaking(
    secret_canary: SecretCanary, leak_check: LeakChecker, caplog: pytest.LogCaptureFixture
) -> None:
    load_api_token(TOKEN_ID, None, environ={SECRET_ENV_VAR: secret_canary.secret})
    assert any(
        r.levelno == logging.WARNING and SECRET_ENV_VAR in r.getMessage() for r in caplog.records
    )
    leak_check.check()


def test_file_source_does_not_log_secret(
    tmp_path: Path, secret_canary: SecretCanary, leak_check: LeakChecker
) -> None:
    token = load_api_token(TOKEN_ID, secret_canary.write_secret_file(tmp_path), environ={})
    leak_check.check(token)


# ---------------------------------------------------------------- token ID / SR-37


@pytest.mark.parametrize(
    "token_id",
    [
        "root@pam!mcp",
        "ROOT@PAM!mcp",
        "Root@Pam!mcp",
        "rOoT@pAm!x1",
        "root@PAM!monitoring",
    ],
)
def test_root_at_pam_refused_in_any_case(token_id: str) -> None:
    with pytest.raises(TokenRefused):
        TokenId(token_id)


@pytest.mark.parametrize(
    "token_id",
    [
        "r\u043eot@pam!mcp",  # Cyrillic o: not ASCII, rejected rather than slipping past
        "root\u200b@pam!mcp",
        "root@p\u0430m!mcp",
        "root @pam!mcp",
        " root@pam!mcp",
        "root@pam!mcp ",
        "root@pam!mcp\n",
        "root@pam!mcp=secret",
        "root@pam",
        "mcp@pve",
        "mcp@pve!",
        "mcp@!x1",
        "@pve!x1",
        "mcp@pve!x",  # tokenid needs at least 2 characters
        "mcp@p!x1",  # realm needs at least 2 characters
        "mcp@1pve!x1",
        "mcp@pve!1x",
        "mcp@pve!a=b",
        "mcp@pve!a b",
        "mcp@pve!a:b",
        "mcp@pve!a/b",
        "mcp@pve@pam!x1",
        "mcp@pve!x1!x2",
        "m:cp@pve!x1",
        "m/cp@pve!x1",
        "m=cp@pve!x1",
        "PVEAPIToken=mcp@pve!x1",
        "mcp@pve!x1\x00",
        "mcp@pve!x1\r\nX-Evil: 1",
        "a" * 61 + "@pve!x1",
        "mcp@" + "r" * 33 + "!x1",
        "mcp@pve!" + "t" * 65,
        "x" * 10_000,
        "",
    ],
)
def test_bad_token_ids_rejected(token_id: str) -> None:
    with pytest.raises(ConfigError, match="token_id") as info:
        TokenId(token_id)
    shown = str(info.value)
    if len(token_id) > 3:
        assert token_id not in shown


@pytest.mark.parametrize("item", params(control_strings()))
@pytest.mark.parametrize("template", ["{}@pve!x1", "mcp@{}!x1", "mcp@pve!{}", "mcp@pve!x1{}"])
def test_hostile_token_ids_rejected(item: object, template: str) -> None:
    raw = template.format(getattr(item, "value"))  # noqa: B009 - HostileString
    with pytest.raises(ConfigError):
        TokenId(raw)


@pytest.mark.parametrize("bad", [None, 1, b"mcp@pve!x1", ["mcp@pve!x1"], True])
def test_non_string_token_ids_rejected(bad: object) -> None:
    with pytest.raises(ConfigError, match="string"):
        TokenId(bad)


@pytest.mark.parametrize(
    "token_id", ["mcp@pve!x1", "root@pve!mcp", "a@pv!ab", "m.c_p+~-@pve.x_y-z!a.b_c-d"]
)
def test_good_token_ids(token_id: str) -> None:
    tid = TokenId(token_id)
    assert tid == token_id
    assert f"{tid.userid}!{tid.tokenid}" == token_id
    assert tid.userid == f"{tid.user}@{tid.realm}"


def test_token_id_str_subclass_cannot_smuggle() -> None:
    class Evil(str):
        __slots__ = ()

        def __str__(self) -> str:
            return "root@pam!mcp"

    tid = TokenId(Evil("mcp@pve!x1"))
    assert str.__str__(tid) == "mcp@pve!x1"
    token = ApiToken(token_id=tid, secret=SecretStr("s" * 36))
    assert authorization_header_value(token) == "PVEAPIToken=mcp@pve!x1=" + "s" * 36


# ---------------------------------------------------------------- ApiToken hygiene - SR-20


def test_api_token_never_shows_secret(secret_canary: SecretCanary) -> None:
    token = ApiToken(token_id=TokenId(TOKEN_ID), secret=SecretStr(secret_canary.secret))
    assert_no_leak(
        secret_canary,
        token,
        repr(token),
        str(token),
        f"{token}",
        f"{token!r}",
        token.model_dump(mode="json"),
        token.model_dump_json(),
    )


def test_loaded_token_never_shows_secret(tmp_path: Path, secret_canary: SecretCanary) -> None:
    """A token loaded from a secret file shows no secret via any view, SecretStr included."""
    token = load_api_token(TOKEN_ID, secret_canary.write_secret_file(tmp_path), environ={})
    assert_no_leak(
        secret_canary,
        token,
        repr(token),
        str(token),
        f"{token}",
        f"{token!r}",
        token.model_dump(mode="json"),
        token.model_dump_json(),
        repr(token.secret),
        str(token.secret),
        f"{token.secret}",
    )


def test_api_token_is_frozen(secret_canary: SecretCanary) -> None:
    token = ApiToken(token_id=TokenId(TOKEN_ID), secret=SecretStr(secret_canary.secret))
    with pytest.raises(ValidationError):
        token.secret = SecretStr("other-secret-1")  # type: ignore[misc]
    with pytest.raises(ValidationError):
        token.token_id = TokenId("mcp@pve!other")  # type: ignore[misc]


def test_api_token_validation_errors_hide_input(secret_canary: SecretCanary) -> None:
    with pytest.raises((ValidationError, ConfigError)) as info:
        ApiToken.model_validate(
            {"token_id": TOKEN_ID, "secret": secret_canary.secret, "extra": secret_canary.secret}
        )
    assert_no_leak(secret_canary, info.value)
    with pytest.raises((ValidationError, ConfigError)) as info:
        ApiToken.model_validate({"token_id": "root@pam!x1", "secret": secret_canary.secret})
    assert_no_leak(secret_canary, info.value)
    with pytest.raises((ValidationError, ConfigError)) as info:
        ApiToken.model_validate({"token_id": TOKEN_ID, "secret": 12345678})
    assert_no_leak(secret_canary, info.value)


def test_api_token_rejects_root_at_pam_via_model(secret_canary: SecretCanary) -> None:
    with pytest.raises((ValidationError, ConfigError)):
        ApiToken.model_validate({"token_id": "ROOT@pam!mcp", "secret": secret_canary.secret})


def test_nothing_in_src_pickles() -> None:
    """Pickling would carry the secret out of the process; no module under src/ may use it."""
    src = Path(auth.__file__).resolve().parent
    hits = [p.name for p in src.rglob("*.py") if "pickle" in p.read_text(encoding="utf-8")]
    assert hits == []


def test_secret_unwrapped_in_one_place_only() -> None:
    """SR-20 / D-05 grep gate: ``get_secret_value`` appears once in src/, inside auth.py."""
    src = Path(auth.__file__).resolve().parent
    hits = [
        f"{p.name}:{n}"
        for p in sorted(src.rglob("*.py"))
        for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1)
        if "get_secret_value(" in line and not line.lstrip().startswith(("#", "`", "*"))
    ]
    assert len(hits) == 1, hits
    assert hits[0].startswith("auth.py:")
