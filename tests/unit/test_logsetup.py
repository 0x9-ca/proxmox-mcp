"""Adversarial tests for `proxmox_mcp.logsetup` (T-041; SR-21, SR-34, D-06, T-030 L-1..L-3, A-1).

QA-owned. The developer's own tests live in ``test_logsetup_dev.py``. This
file pushes the canary and ``PVEAPIToken=`` through every log path it can
find (message, args, extras, exceptions and their chains, stack info,
warnings, library loggers, foreign handlers, uncaught exceptions in a
subprocess) and checks the work stays bounded on hostile input.
"""

# Tests raise exceptions carrying hostile text on purpose.
# ruff: noqa: TRY003, TRY301

from __future__ import annotations

import contextlib
import io
import json
import logging
import os
import signal
import subprocess
import sys
import textwrap
import threading
import warnings
from collections.abc import Iterator
from io import StringIO
from pathlib import Path

import httpx2
import pytest
from pydantic import BaseModel, ValidationError
from tests.fakes.canary import AUTH_MARKER, LeakChecker, SecretCanary
from tests.fixtures.hostile import all_hostile_strings, params

from proxmox_mcp import logsetup
from proxmox_mcp.errors import UpstreamError
from proxmox_mcp.logsetup import (
    CAPPED_LOGGERS,
    MESSAGE_MAX,
    REDACTED,
    configure_logging,
    ensure_redaction,
    redact_text,
    register_redaction_literal,
)

ROOT = Path(__file__).resolve().parents[2]
MARKER = "ZQXJ7MARK"


@contextlib.contextmanager
def _hang_guard(seconds: int = 60) -> Iterator[None]:
    """Fail (not hang) if the block runs absurdly long; a hang guard, not a speed assertion."""

    def _fire(_signum: int, _frame: object) -> None:
        raise TimeoutError("hostile input did not finish: unbounded redaction work")

    previous = signal.signal(signal.SIGALRM, _fire)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


log = logging.getLogger("proxmox_mcp.qa_test")


@pytest.fixture
def configured(secret_canary: SecretCanary) -> SecretCanary:
    configure_logging(logging.DEBUG)
    register_redaction_literal(secret_canary.secret)
    return secret_canary


# ---------------------------------------------------------------- every log form


def test_secret_in_every_message_form(configured: SecretCanary, leak_check: LeakChecker) -> None:
    s = configured.secret
    hv = configured.header_value
    log.debug(s)
    log.info("arg %s", s)
    log.info("dict %(x)s", {"x": s})
    log.warning(f"f-string {s}")  # noqa: G004 - testing the f-string path on purpose
    log.error("upper %s", s.upper())
    log.error("no dashes %s", s.replace("-", ""))
    log.error("fragments %s / %s", s.split("-")[0], s.split("-")[-1])
    log.info("header %s", hv)
    log.info("Authorization: %s", hv)
    log.info('{"Authorization": "%s"}', hv)
    log.info("[(b'authorization', b'%s')]", hv)
    log.info("headers=%r", {"Authorization": hv, "host": "pve"})
    log.info("authorization=%s", hv)
    log.info("Proxy-Authorization: Basic %s", s)
    log.info("cookie PVEAuthCookie=PVE:mcp@pve:%s; path=/", s)
    log.info("extra", extra={"token": s, "headers": {"Authorization": hv}, "obj": [s]})
    log.info("stack", stack_info=True, extra={"s": s})
    log.info("bytes %r", hv.encode())
    leak_check.check()
    assert REDACTED in leak_check.stderr


def test_auth_header_redacted_without_registered_secret(
    secret_canary: SecretCanary, leak_check: LeakChecker
) -> None:
    """The ``PVEAPIToken=`` pattern alone catches an unregistered token (e.g. before load)."""
    configure_logging(logging.DEBUG)
    hv = secret_canary.header_value
    log.info("sending %s", hv)
    log.info("Authorization: %s", hv)
    log.info("%s", {"authorization": hv})
    log.info("pveapitoken = %s", f"{secret_canary.token_id}={secret_canary.secret}")
    leak_check.check()


def test_exception_messages_never_rendered(
    secret_canary: SecretCanary, leak_check: LeakChecker
) -> None:
    """A-1: an unregistered secret inside an exception chain never reaches the log."""
    configure_logging(logging.DEBUG)
    s = secret_canary.secret
    try:
        try:
            raise KeyError(s)
        except KeyError as inner:
            raise RuntimeError(f"wrapped {s}") from inner
    except RuntimeError:
        log.exception("failed")
    leak_check.check()
    assert "RuntimeError <- KeyError" in leak_check.stderr


def test_chained_upstream_text_not_rendered(capfd: pytest.CaptureFixture[str]) -> None:
    configure_logging(logging.DEBUG)
    try:
        try:
            raise ValueError(f"input_value='{MARKER}' https://pve/api2/json/{MARKER}")
        except ValueError as inner:
            raise UpstreamError("bad") from inner
    except UpstreamError:
        log.exception("upstream failed")
    try:
        try:
            raise OSError(MARKER)
        except OSError:
            raise TypeError(MARKER) from None
    except TypeError:
        log.exception("context suppressed")
    err = capfd.readouterr().err
    assert MARKER not in err
    assert "upstream_error" in err


def test_validation_error_with_secret_input_at_debug(
    secret_canary: SecretCanary, leak_check: LeakChecker
) -> None:
    """T-030: a chained pydantic error whose input holds the secret is not shown."""
    configure_logging(logging.DEBUG)

    class M(BaseModel):
        n: int

    try:
        try:
            M.model_validate({"n": secret_canary.secret})
        except ValidationError as exc:
            raise RuntimeError("config") from exc
    except RuntimeError:
        log.debug("validation", exc_info=True)
    leak_check.check()


def test_debug_tracebacks_still_redacted(configured: SecretCanary, leak_check: LeakChecker) -> None:
    configure_logging(logging.DEBUG, debug_tracebacks=True)
    try:
        raise RuntimeError(f"boom {configured.secret} {configured.header_value}")
    except RuntimeError:
        log.exception("x")
    leak_check.check()
    assert "Traceback" in leak_check.stderr


def test_bad_format_args_do_not_leak(secret_canary: SecretCanary, leak_check: LeakChecker) -> None:
    configure_logging(logging.DEBUG)
    log.info("two %s %s", secret_canary.secret)  # one arg short
    log.info("%d", secret_canary.secret)
    leak_check.check()
    assert "unformattable" in leak_check.stderr


def _foreign_record(secret: str) -> logging.LogRecord:
    """A record built outside the record factory, with exc_text set by someone else."""
    record = logging.LogRecord("x", logging.ERROR, "f", 1, "m", None, None)
    record.exc_text = f"Traceback: {secret}"
    return record


def test_foreign_exc_text_suppressed(secret_canary: SecretCanary, leak_check: LeakChecker) -> None:
    """Our handler never emits exc_text it did not render itself (D-06, A-1).

    The record goes straight to the handler `configure_logging` returns, not through the
    logger tree, so pytest's own capture handlers (on root) never see the raw record:
    this test asserts on what *our* handler writes, and the canary net stays fully on.
    """
    handler = configure_logging(logging.DEBUG)
    handler.handle(_foreign_record(secret_canary.secret))
    leak_check.check()
    assert "traceback suppressed" in leak_check.stderr
    assert "Traceback:" not in leak_check.stderr


def test_foreign_exc_text_suppressed_on_every_handler(
    secret_canary: SecretCanary, leak_check: LeakChecker
) -> None:
    """`ensure_redaction` (L-3) puts the filter on foreign handlers too, pytest's included."""
    configure_logging(logging.DEBUG)
    ensure_redaction()
    logging.getLogger("x").handle(_foreign_record(secret_canary.secret))
    leak_check.check()  # also scans the records pytest's caplog handler captured
    assert "traceback suppressed" in leak_check.stderr


def test_broken_repr_in_extra(capfd: pytest.CaptureFixture[str]) -> None:
    configure_logging(logging.DEBUG)

    class Broken:
        def __repr__(self) -> str:
            raise RuntimeError(MARKER)

    log.info("x", extra={"b": Broken()})
    assert MARKER not in capfd.readouterr().err


# ---------------------------------------------------------------- stdout / stderr - SR-34


def test_stdout_handlers_removed_and_nothing_on_stdout(
    configured: SecretCanary, capfd: pytest.CaptureFixture[str]
) -> None:
    root = logging.getLogger()
    root.addHandler(logging.StreamHandler(sys.stdout))
    root.addHandler(logging.StreamHandler(sys.__stdout__))
    configure_logging(logging.DEBUG)
    log.critical("hello")
    out, err = capfd.readouterr()
    assert out == ""
    assert "hello" in err


def test_non_stdout_handlers_survive_configure(configured: SecretCanary) -> None:
    root = logging.getLogger()
    keep = [logging.StreamHandler(io.StringIO()), logging.NullHandler()]
    for handler in keep:
        root.addHandler(handler)
    try:
        configure_logging(logging.DEBUG)
        assert all(handler in root.handlers for handler in keep)
    finally:
        for handler in keep:
            root.removeHandler(handler)


def test_configure_is_idempotent(capfd: pytest.CaptureFixture[str]) -> None:
    for _ in range(3):
        configure_logging(logging.INFO)
    log.info("once")
    assert capfd.readouterr().err.count("once") == 1


def test_warnings_go_to_stderr_redacted(configured: SecretCanary, leak_check: LeakChecker) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("always")
        warnings.warn(f"deprecated {configured.secret}", DeprecationWarning, stacklevel=1)
    leak_check.check()
    assert "DeprecationWarning" in leak_check.stderr
    assert leak_check.stdout == ""


# ---------------------------------------------------------------- library loggers - SR-21


@pytest.mark.parametrize(
    "name", [*CAPPED_LOGGERS, "httpx2._client", "httpcore2.connection", "mcp.server.lowlevel"]
)
def test_library_debug_silent(
    configured: SecretCanary, capfd: pytest.CaptureFixture[str], name: str
) -> None:
    lib = logging.getLogger(name)
    lib.setLevel(logging.DEBUG)  # a library (or user) lowering its own level
    lib.debug("request headers %s", {"Authorization": configured.header_value})
    lib.info("info %s", MARKER)
    lib.warning("warn ok")
    err = capfd.readouterr().err
    assert MARKER not in err
    assert AUTH_MARKER not in err
    assert "warn ok" in err


async def test_real_httpx2_request_at_debug(
    configured: SecretCanary, capfd: pytest.CaptureFixture[str]
) -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200, json={"data": None}, headers={"X-Echo": request.headers["Authorization"]}
        )

    async with httpx2.AsyncClient(
        transport=httpx2.MockTransport(handler),
        headers={"Authorization": configured.header_value},
    ) as client:
        resp = await client.get("https://pve.test:8006/api2/json/version")
        log.info("response headers %s", dict(resp.headers))
    err = capfd.readouterr().err
    assert not configured.find(err)
    assert AUTH_MARKER not in err


# ---------------------------------------------------------------- injection and size


@pytest.mark.parametrize("item", params(all_hostile_strings()))
def test_one_call_is_one_line(capfd: pytest.CaptureFixture[str], item: object) -> None:
    value: str = getattr(item, "value")  # noqa: B009 - HostileString
    configure_logging(logging.DEBUG)
    log.info("vm name %s end", value)
    err = capfd.readouterr().err
    assert err.endswith("\n")
    assert err.count("\n") == 1
    line = err[:-1]
    assert "\r" not in line
    assert "\u2028" not in line
    assert "\u2029" not in line
    assert "\x1b" not in line
    assert "\x85" not in line


def test_message_capped(capfd: pytest.CaptureFixture[str]) -> None:
    configure_logging(logging.DEBUG)
    log.info("x" * 1_000_000)
    err = capfd.readouterr().err
    assert len(err) < MESSAGE_MAX + 512


@pytest.mark.parametrize(
    "payload",
    [
        "authorization" + " " * 200_000,
        "authorization" + " " * 200_000 + ":",
        "Authorization:" + " " * 200_000 + "x",
        "authorization'" + " " * 200_000,
        'authorization"' + "\t" * 200_000,
        "Proxy-Authorization" + " \t" * 100_000,
        "PVEAPIToken" + " " * 200_000,
        "PVEAPIToken" + " " * 200_000 + "=",
        "authorization" * 20_000,
        "authorization: " * 20_000,
        "PVEAPIToken=" * 20_000,
        "a" * 200_000,
    ],
    ids=lambda p: f"{p[:24]!r}x{len(p)}",
)
def test_redaction_is_bounded(
    payload: str, capfd: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """L-2: hostile input completes, and no redaction pass sees more than the input cap.

    No wall-clock limit: the work counter is the length of every text handed to
    ``redact_text`` while logging, and a 60 s alarm only guards against a hang.
    """
    register_redaction_literal("0b9c8b6e-1111-4222-8333-444455556666")
    with _hang_guard():
        assert isinstance(redact_text(payload), str)
        configure_logging(logging.DEBUG)
        seen: list[int] = []
        real = logsetup.redact_text

        def spy(text: str) -> str:
            seen.append(len(text))
            return real(text)

        monkeypatch.setattr(logsetup, "redact_text", spy)
        log.info(payload)
        log.info("%s", payload, extra={"x": payload})
    capfd.readouterr()
    assert seen
    assert max(seen) <= logsetup.REDACT_INPUT_MAX + 64


# ---------------------------------------------------------------- L-3 bypasses


def test_make_log_record_via_foreign_handler(
    configured: SecretCanary, leak_check: LeakChecker
) -> None:
    stream = StringIO()
    foreign = logging.StreamHandler(stream)
    other = logging.getLogger("third.party")
    other.addHandler(foreign)
    other.propagate = False
    try:
        ensure_redaction()
        record = logging.makeLogRecord(
            {
                "name": "third.party",
                "msg": "tok %s",
                "args": (configured.header_value,),
                "levelno": logging.ERROR,
            }
        )
        other.handle(record)
        other.error("extra", extra={"k": configured.secret})
    finally:
        other.removeHandler(foreign)
        other.propagate = True
    leak_check.check(stream.getvalue())


def test_replaced_record_factory_is_reinstalled(
    configured: SecretCanary, leak_check: LeakChecker
) -> None:
    configure_logging(logging.DEBUG)
    logging.setLogRecordFactory(logging.LogRecord)  # another library replaces it
    assert ensure_redaction() is True
    assert ensure_redaction() is False
    log.info("after %s", configured.secret)
    leak_check.check()
    assert "re-installed" in leak_check.stderr


def test_wrapped_record_factory_still_redacts(
    configured: SecretCanary, leak_check: LeakChecker
) -> None:
    """A library wrapping our factory keeps redaction (ensure_redaction sees it as ours)."""
    inner = logging.getLogRecordFactory()

    def wrapper(*a: object, **k: object) -> logging.LogRecord:
        return inner(*a, **k)

    logging.setLogRecordFactory(wrapper)
    ensure_redaction()
    log.info("wrapped %s", configured.secret)
    leak_check.check()


def test_register_rejects_short_and_non_str() -> None:
    with pytest.raises(ValueError, match="short"):
        register_redaction_literal("1234567")
    with pytest.raises(TypeError):
        register_redaction_literal(b"12345678")  # type: ignore[arg-type]


def test_registered_literal_is_regex_safe(capfd: pytest.CaptureFixture[str]) -> None:
    configure_logging(logging.DEBUG)
    register_redaction_literal("a.b*c+d?(e)[f]")
    log.info("x a.b*c+d?(e)[f] y aXbbbcd")
    err = capfd.readouterr().err
    assert "a.b*c+d?(e)[f]" not in err
    assert "aXbbbcd" in err  # not treated as a pattern


# ---------------------------------------------------------------- L-1 uncaught exceptions

_SCRIPT = textwrap.dedent(
    """
    import logging, sys, threading
    from proxmox_mcp.logsetup import configure_logging, register_redaction_literal
    secret, mode = sys.argv[1], sys.argv[2]
    configure_logging(logging.INFO)
    if mode.endswith("registered"):
        register_redaction_literal(secret)
    def boom():
        try:
            raise KeyError("PVEAPIToken=mcp@pve!qa=" + secret)
        except KeyError as inner:
            raise RuntimeError("uncaught " + secret) from inner
    if mode.startswith("thread"):
        t = threading.Thread(target=boom)
        t.start(); t.join()
        print("main survived")
    else:
        boom()
    """
)


@pytest.mark.parametrize("mode", ["main", "main-registered", "thread", "thread-registered"])
def test_uncaught_exception_never_shows_secret(secret_canary: SecretCanary, mode: str) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PROXMOX_MCP_", "PYTHON"))}
    env["PYTHONPATH"] = str(ROOT / "src")
    proc = subprocess.run(  # noqa: S603 - fixed interpreter and script, no shell
        [sys.executable, "-c", _SCRIPT, secret_canary.secret, mode],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        cwd=ROOT,
        check=False,
    )
    both = proc.stdout + proc.stderr
    assert not secret_canary.find(both), both
    assert AUTH_MARKER not in both
    assert "Uncaught exception" in proc.stderr
    assert "RuntimeError <- KeyError" in proc.stderr
    if mode.startswith("thread"):
        assert proc.stdout.strip() == "main survived"
    else:
        assert proc.returncode != 0
        assert proc.stdout == ""


def test_excepthooks_installed(configured: SecretCanary) -> None:
    assert sys.excepthook is not sys.__excepthook__
    assert threading.excepthook is not threading.__excepthook__


def test_sys_excepthook_in_process(configured: SecretCanary, leak_check: LeakChecker) -> None:
    try:
        raise ValueError(f"in-process {configured.secret} {MARKER}")
    except ValueError:
        sys.excepthook(*sys.exc_info())
    leak_check.check()
    assert MARKER not in leak_check.stderr


def test_audit_style_json_is_not_altered_by_redactor() -> None:
    """Redaction never breaks JSON structure it is applied to."""
    text = json.dumps({"authorization": "PVEAPIToken=a@b!cc=secretvalue1", "ok": 1})
    out = redact_text(text)
    assert "secretvalue1" not in out
    assert json.loads(out)["ok"] == 1
