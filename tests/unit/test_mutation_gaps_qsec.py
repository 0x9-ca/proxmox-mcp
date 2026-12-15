"""QS-TEST-11: checks a mutated server still passed the whole suite without.

Each test here answers one surviving mutant of the v1.0.0 mutation run (see
docs/qa/QSEC-v100-test-audit.md): the rule was in the code, a wrong version of
it changed no test result. Nothing here needed a product change.
"""

from __future__ import annotations

import logging
import os
import stat
import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from pydantic import TypeAdapter, ValidationError

from proxmox_mcp.audit import AuditLogger
from proxmox_mcp.auth import authorization_header_value, load_api_token
from proxmox_mcp.cli.files import ca_exposure, open_secret_dir
from proxmox_mcp.config import Settings, load_settings
from proxmox_mcp.confirm import ElicitationConfirmer
from proxmox_mcp.errors import ConfigError
from proxmox_mcp.logsetup import configure_logging, ensure_redaction
from proxmox_mcp.policy import MutationRequest, _supports_elicitation
from proxmox_mcp.validation import (
    DESCRIPTION_MAX,
    DescriptionText,
    ListLimit,
    LogLimit,
    LogStart,
    PollIntervalSeconds,
    TimeoutSeconds,
)

TOKEN_ID = "mcp@pve!qa"  # noqa: S105 - a token ID, not a secret
BASE = f'base_url = "https://pve.example.com:8006"\ntoken_id = "{TOKEN_ID}"\n'
ENV = {"PROXMOX_MCP_BASE_URL": "https://pve.example.com:8006", "PROXMOX_MCP_TOKEN_ID": TOKEN_ID}


def _config(tmp_path: Path, body: str = "") -> Path:
    path = tmp_path / "config.toml"
    path.write_text(BASE + body, encoding="utf-8")
    path.chmod(0o600)
    return path


# ---------------------------------------------------------------- settings from the environment

_ENV_BOOLS = ["include_untrusted_text", "allow_overprivileged_token"]


@pytest.mark.parametrize("key", _ENV_BOOLS)
@pytest.mark.parametrize("word", ["false", "0", "False", "FALSE", " false "])
def test_false_in_the_environment_switches_a_weakening_setting_off(
    tmp_path: Path, key: str, word: str
) -> None:
    """The variable wins over the file, and "false" must never be read as true."""
    path = _config(tmp_path, f"{key} = true\n")
    assert getattr(load_settings(path, environ={}), key) is True
    settings = load_settings(path, environ={f"PROXMOX_MCP_{key.upper()}": word})
    assert getattr(settings, key) is False


@pytest.mark.parametrize("key", _ENV_BOOLS)
@pytest.mark.parametrize("word", ["true", "1", "True", "TRUE"])
def test_true_in_the_environment_switches_it_on(tmp_path: Path, key: str, word: str) -> None:
    path = _config(tmp_path, f"{key} = false\n")
    settings = load_settings(path, environ={f"PROXMOX_MCP_{key.upper()}": word})
    assert getattr(settings, key) is True


@pytest.mark.parametrize(
    ("per_minute", "per_session", "enabled"),
    [(1, 1, True), (1, 0, False), (0, 1, False), (0, 0, False), (10, 100, True)],
)
def test_only_a_limit_of_zero_disables_mutations(
    per_minute: int, per_session: int, enabled: bool
) -> None:
    settings = Settings.model_validate(
        {
            "base_url": "https://pve.example.com:8006",
            "token_id": TOKEN_ID,
            "mutations_per_minute": per_minute,
            "mutations_per_session": per_session,
        }
    )
    assert settings.mutations_enabled is enabled


@pytest.mark.parametrize("host", ["3com.7up", "1a.2b.c3", "0x.example", "10-0-0-1.internal"])
def test_a_host_name_that_only_starts_like_a_number_is_a_name(host: str) -> None:
    """SR-04 refuses what `inet_aton` would read as an address, not every label with a digit."""
    settings = load_settings(environ={**ENV, "PROXMOX_MCP_BASE_URL": f"https://{host}:8006"})
    assert settings.base_url == f"https://{host}:8006"


@pytest.mark.parametrize("host", ["127.1", "0x7f000001", "0x7f.1", "1.2.3.0x4", "017700000001"])
def test_a_host_that_inet_aton_reads_as_an_address_is_refused(host: str) -> None:
    with pytest.raises(ConfigError, match="base_url"):
        load_settings(environ={**ENV, "PROXMOX_MCP_BASE_URL": f"https://{host}:8006"})


# ---------------------------------------------------------------- who owns the config file


@pytest.mark.skipif(os.geteuid() == 0, reason="root may read any user's file")
def test_a_config_file_of_another_user_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without root: the server runs as somebody else, so the file is no longer its own."""
    path = _config(tmp_path)
    load_settings(path, environ={})
    real = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: real + 1)
    with pytest.raises(ConfigError, match="owned by the server user or root"):
        load_settings(path, environ={})


def test_a_config_file_of_root_passes_the_owner_check() -> None:
    """A root-owned file is read: it fails later, on its content, not on its owner."""
    path = Path("/etc/passwd")
    try:
        st = path.stat()
    except OSError:
        pytest.skip("no /etc/passwd here")
    if st.st_uid != 0 or st.st_mode & 0o022 or not os.access(path, os.R_OK):
        pytest.skip("/etc/passwd is not a root-owned file that only root can write")
    with pytest.raises(ConfigError, match="not valid TOML"):
        load_settings(path, environ={})


# ---------------------------------------------------------------- the secret from the environment


def _env_secret(value: str) -> str:
    token = load_api_token(TOKEN_ID, None, environ={"PROXMOX_MCP_TOKEN_SECRET": value})
    return authorization_header_value(token).removeprefix(f"PVEAPIToken={TOKEN_ID}=")


@pytest.mark.parametrize("end", ["", "\n", "\r\n"])
@pytest.mark.parametrize("length", [8, 9, 36, 511, 512])
def test_the_secret_is_the_value_less_one_line_end(length: int, end: str) -> None:
    secret = ("0123456789abcdef" * 32)[:length]
    assert _env_secret(secret + end) == secret


@pytest.mark.parametrize("end", ["", "\n", "\r\n"])
@pytest.mark.parametrize("length", [1, 7, 513])
def test_a_secret_outside_8_to_512_characters_is_refused(length: int, end: str) -> None:
    with pytest.raises(ConfigError) as info:
        _env_secret("x" * length + end)
    assert "xxxxxxx" not in str(info.value)


@pytest.mark.parametrize("tail", ["\r", "\n\n", "\r\n\r\n", "\n\r\n", " ", "\t\n"])
def test_only_one_line_end_is_taken_off_the_secret(tail: str) -> None:
    with pytest.raises(ConfigError):
        _env_secret("0123456789abcdef" + tail)


# ---------------------------------------------------------------- the confirmer's own guard


def _request(*, supports: bool, context: object) -> MutationRequest:
    return MutationRequest(
        spec=cast("Any", SimpleNamespace(name="pve_delete_vm")),
        args={},
        target="node=pve1 vmid=101",
        correlation_id="c",
        settings=cast("Any", None),
        client_supports_elicitation=supports,
        context=cast("Any", context),
        arguments={"node": "pve1", "vmid": 101},
    )


class _NeverAsked:
    """A request context that must not be used: every attribute access fails the test."""

    def __getattr__(self, name: str) -> object:
        pytest.fail(f"the context was used ({name})")


@pytest.mark.parametrize(
    ("supports", "context"),
    [(True, None), (False, None), (False, _NeverAsked())],
    ids=["no context", "neither", "client cannot be asked"],
)
async def test_the_confirmer_approves_nothing_it_cannot_ask_about(
    supports: bool, context: object
) -> None:
    """SR-16: the policy layer refuses first; the confirmer must not rely on that."""
    answer = await ElicitationConfirmer()(_request(supports=supports, context=context))
    assert answer is False


@pytest.mark.parametrize("timeout_s", [0, -1, -0.5])
def test_a_confirmer_needs_a_time_limit(timeout_s: float) -> None:
    with pytest.raises(ValueError, match="timeout_s"):
        ElicitationConfirmer(timeout_s=timeout_s)


class _Broken:
    def __init__(self, error: Exception) -> None:
        self._error = error

    @property
    def client_capabilities(self) -> object:
        raise self._error


@pytest.mark.parametrize(
    "error",
    [AttributeError("x"), ValueError("x"), RuntimeError("x")],
    ids=lambda e: type(e).__name__,
)
def test_a_client_whose_capabilities_cannot_be_read_cannot_be_asked(error: Exception) -> None:
    assert _supports_elicitation(cast("Any", _Broken(error))) is False
    assert _supports_elicitation(None) is False


# ---------------------------------------------------------------- stdout stays clean (SR-34)


def test_a_handler_on_another_stream_object_for_stdout_is_removed(
    capfd: pytest.CaptureFixture[str],
) -> None:
    """Not `sys.stdout` itself, but a second file object on descriptor 1."""
    root = logging.getLogger()
    with open(1, "w", closefd=False) as second, open(2, "w", closefd=False) as on_stderr:
        to_stdout = logging.StreamHandler(second)
        to_stderr = logging.StreamHandler(on_stderr)
        root.addHandler(to_stdout)
        root.addHandler(to_stderr)
        try:
            configure_logging(logging.DEBUG)
            assert to_stdout not in root.handlers
            assert to_stderr in root.handlers
            logging.getLogger("proxmox_mcp.qsec").critical("hello")
            to_stderr.flush()
        finally:
            root.removeHandler(to_stdout)
            root.removeHandler(to_stderr)
    out, err = capfd.readouterr()
    assert out == ""
    assert "hello" in err


# ---------------------------------------------------------------- group and others, each bit

_WRITABLE_BY_OTHERS = [0o620, 0o602, 0o622, 0o660, 0o606, 0o666]
_NOT_WRITABLE_BY_OTHERS = [0o600, 0o640, 0o644, 0o700, 0o750, 0o755, 0o711, 0o701]


@pytest.mark.parametrize("mode", _WRITABLE_BY_OTHERS, ids=oct)
def test_a_ca_file_that_group_or_others_can_write_is_exposed(tmp_path: Path, mode: int) -> None:
    path = tmp_path / "ca.pem"
    path.write_text("x")
    path.chmod(mode)
    assert ca_exposure(path) == "it is writable by group or others"


@pytest.mark.parametrize("mode", _NOT_WRITABLE_BY_OTHERS, ids=oct)
def test_read_and_execute_bits_do_not_expose_a_ca_file(tmp_path: Path, mode: int) -> None:
    path = tmp_path / "ca.pem"
    path.write_text("x")
    path.chmod(mode)
    assert ca_exposure(path) != "it is writable by group or others"


@pytest.mark.parametrize("mode", [*_WRITABLE_BY_OTHERS, *_NOT_WRITABLE_BY_OTHERS], ids=oct)
def test_a_written_file_is_held_only_while_group_and_others_have_no_access(
    tmp_path: Path, mode: int
) -> None:
    data = b"content-0000"
    with open_secret_dir(tmp_path / "secrets") as opened:
        path = opened.write("token.secret", data)
        assert opened.holds("token.secret", data)
        assert not opened.holds("token.secret", data + b"1")
        assert not opened.holds("token.secret", data[:-1])
        path.chmod(mode | stat.S_IRUSR)
        # A kept file is 0600 or tighter: a stored CA copy that others can read is not kept (S6c).
        assert opened.holds("token.secret", data) is (mode & 0o077 == 0)


@pytest.mark.parametrize(
    ("mode", "warned"),
    [(0o700, False), (0o711, False), (0o755, False), (0o701, False), (0o720, True), (0o702, True)],
    ids=lambda v: oct(v) if isinstance(v, int) and not isinstance(v, bool) else None,
)
def test_only_a_writable_audit_directory_is_warned_about(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, mode: int, warned: bool
) -> None:
    """AU-3, one permission bit at a time."""
    directory = tmp_path / "logs"
    directory.mkdir()
    directory.chmod(mode)
    caplog.set_level(logging.WARNING)
    AuditLogger(tls_verify=True, path=directory / "audit.log", to_stderr=False).close()
    events = [
        r for r in caplog.records if r.name == "proxmox_mcp.audit" and r.levelno >= logging.WARNING
    ]
    assert bool(events) is warned


# ---------------------------------------------------------------- numbers from the environment


@pytest.mark.parametrize(
    ("key", "word", "value"),
    [
        ("timeout_connect", "2.5", 2.5),
        ("timeout_read", "12.5", 12.5),
        ("timeout_write", "7", 7.0),
        ("timeout_pool", "3.25", 3.25),
        ("max_concurrent_requests", "3", 3),
        ("max_response_bytes", "2048", 2048),
        ("max_list_items", "50", 50),
        ("mutations_per_minute", "5", 5),
        ("mutations_per_session", "7", 7),
    ],
)
def test_every_number_can_be_set_from_the_environment(key: str, word: str, value: float) -> None:
    settings = load_settings(environ={**ENV, f"PROXMOX_MCP_{key.upper()}": word})
    got = getattr(settings, key)
    assert got == value
    assert type(got) is type(value)


# ---------------------------------------------------------------- bounded tool arguments (SR-29)

_BOUNDED: list[tuple[Any, int, int]] = [
    (ListLimit, 1, 500),
    (TimeoutSeconds, 1, 300),
    (PollIntervalSeconds, 1, 5),
    (LogStart, 0, 10_000_000),
    (LogLimit, 1, 200),
]
_BOUNDED_IDS = ["ListLimit", "TimeoutSeconds", "PollIntervalSeconds", "LogStart", "LogLimit"]


@pytest.mark.parametrize(("kind", "low", "high"), _BOUNDED, ids=_BOUNDED_IDS)
def test_a_bounded_argument_takes_its_limits_and_nothing_beyond(
    kind: Any, low: int, high: int
) -> None:
    adapter: TypeAdapter[int] = TypeAdapter(kind)
    assert adapter.validate_python(low) == low
    assert adapter.validate_python(high) == high
    for outside in (low - 1, high + 1, -1, 2**63):
        with pytest.raises(ValidationError):
            adapter.validate_python(outside)


@pytest.mark.parametrize(("kind", "low", "high"), _BOUNDED, ids=_BOUNDED_IDS)
def test_a_bounded_argument_is_an_integer_and_nothing_like_one(
    kind: Any, low: int, high: int
) -> None:
    adapter: TypeAdapter[int] = TypeAdapter(kind)
    for other in (str(high), float(high), True, None, [high]):
        with pytest.raises(ValidationError):
            adapter.validate_python(other)
    for text in (f'"{high}"', "true", "null", f"{high}.5"):
        with pytest.raises(ValidationError):
            adapter.validate_json(text)
    assert adapter.validate_json(str(high)) == high


def test_a_description_takes_its_limit_and_text_only() -> None:
    adapter: TypeAdapter[str] = TypeAdapter(DescriptionText)
    longest = "d" * 1024  # written out: the product's constant must not move the test
    assert DESCRIPTION_MAX == 1024
    assert adapter.validate_python(longest) == longest
    for other in (longest + "d", b"bytes", 5, None):
        with pytest.raises(ValidationError):
            adapter.validate_python(other)


# ---------------------------------------------------------------- uncaught exceptions (L-1, L-3)


def test_an_uncaught_exception_is_reported_through_logging(
    capfd: pytest.CaptureFixture[str],
) -> None:
    configure_logging(logging.DEBUG)
    try:
        raise RuntimeError("it broke")  # noqa: TRY003, TRY301
    except RuntimeError:
        sys.excepthook(*sys.exc_info())
    out, err = capfd.readouterr()
    assert out == ""
    assert "Uncaught exception" in err
    assert "CRITICAL" in err


def test_ensure_redaction_puts_the_exception_hooks_back() -> None:
    configure_logging(logging.DEBUG)
    sys.excepthook = sys.__excepthook__
    threading.excepthook = threading.__excepthook__
    assert ensure_redaction() is False
    assert sys.excepthook is not sys.__excepthook__
    assert threading.excepthook is not threading.__excepthook__


def test_ensure_redaction_warns_only_when_the_factory_was_replaced(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def warnings() -> list[str]:
        return [r.getMessage() for r in caplog.records if "record factory" in r.getMessage()]

    configure_logging(logging.DEBUG)
    caplog.set_level(logging.WARNING)
    assert ensure_redaction() is False
    assert warnings() == []
    logging.setLogRecordFactory(logging.LogRecord)
    assert ensure_redaction() is True
    assert len(warnings()) == 1
    assert ensure_redaction() is False
    assert len(warnings()) == 1
