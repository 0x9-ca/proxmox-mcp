"""Developer unit tests for proxmox_mcp.logsetup (T-040; SR-21, SR-34)."""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import textwrap
import threading
import warnings
from pathlib import Path

import pytest
from pydantic import BaseModel, ValidationError
from tests.fakes.canary import LeakChecker, SecretCanary

from proxmox_mcp import logsetup
from proxmox_mcp.errors import InputValidationError, UpstreamError, to_client_error
from proxmox_mcp.logsetup import (
    CAPPED_LOGGERS,
    MESSAGE_MAX,
    REDACTED,
    RedactingFilter,
    configure_logging,
    redact_text,
    register_redaction_literal,
)

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def configured(secret_canary: SecretCanary) -> SecretCanary:
    configure_logging(logging.DEBUG)
    register_redaction_literal(secret_canary.secret)
    return secret_canary


# ---------------------------------------------------------------- redact_text


def test_redacts_pve_api_token_header_value() -> None:
    text = "header PVEAPIToken=root@pam!mcp=0b9c8b6e-1111-2222-3333-444455556666 sent"
    out = redact_text(text)
    assert "PVEAPIToken" not in out
    assert "0b9c8b6e" not in out
    assert out == f"header {REDACTED} sent"


@pytest.mark.parametrize(
    "text",
    [
        "Authorization: PVEAPIToken=a@b!c=SECRETVALUE",
        "authorization=Bearer SECRETVALUE",
        '{"Authorization": "SECRETVALUE"}',
        "{'authorization': 'SECRETVALUE'}",
        "[(b'authorization', b'SECRETVALUE'), (b'host', b'pve')]",
        "Proxy-Authorization: Basic SECRETVALUE",
        "cookie PVEAuthCookie=PVE:root@pam:SECRETVALUE; path=/",
        "pveapitoken = SECRETVALUE",
    ],
)
def test_redacts_authorization_forms(text: str) -> None:
    out = redact_text(text)
    assert "SECRETVALUE" not in out
    assert "pveapitoken" not in out.lower()


def test_plain_text_unchanged() -> None:
    text = "authorization failed for user mcp@pve (401)"
    assert redact_text(text) == text


def test_registered_secret_forms(secret_canary: SecretCanary) -> None:
    register_redaction_literal(secret_canary.secret)
    s = secret_canary.secret
    for text in (s, s.upper(), s.replace("-", ""), f"x{s.split('-')[0]}y"):
        out = redact_text(f"value={text}")
        assert secret_canary.find(out) == [], out
        assert REDACTED in out


def test_multiple_secrets(secret_canary: SecretCanary) -> None:
    other = SecretCanary.new()
    register_redaction_literal(secret_canary.secret)
    register_redaction_literal(other.secret)
    out = redact_text(f"{secret_canary.secret} {other.secret}")
    assert out == f"{REDACTED} {REDACTED}"


# ---------------------------------------------------------------- end to end


def test_canary_redacted_from_any_logger(configured: SecretCanary, leak_check: LeakChecker) -> None:
    s = configured.secret
    logging.getLogger("proxmox_mcp.client").info("token secret %s", s)
    logging.getLogger("some.thirdparty").warning("raw %s", configured.header_value)
    logging.getLogger("x").error("fmt %(v)s", {"v": s})
    logging.getLogger().debug(f"inline {s}")  # noqa: G004 - eager formatting on purpose
    leak_check.check()
    assert REDACTED in leak_check.stderr
    assert leak_check.stdout == ""


def test_exception_message_not_rendered_by_default(
    configured: SecretCanary, leak_check: LeakChecker
) -> None:
    try:
        raise RuntimeError(f"boom {configured.header_value}")  # noqa: TRY003, TRY301
    except RuntimeError:
        logging.getLogger("proxmox_mcp").exception("failure")
    leak_check.check()
    assert "Exception: RuntimeError" in leak_check.stderr
    assert "Traceback" not in leak_check.stderr
    assert "boom" not in leak_check.stderr


class _Model(BaseModel):
    vmid: int


def _validation_error(text: str) -> ValidationError:
    try:
        _Model.model_validate({"vmid": text})
    except ValidationError as exc:
        return exc
    raise AssertionError  # pragma: no cover


@pytest.mark.parametrize("debug_level", [logging.DEBUG, logging.INFO])
def test_chained_validation_error_canary_never_logged(
    secret_canary: SecretCanary, leak_check: LeakChecker, debug_level: int
) -> None:
    """A-1 / D-06: upstream text in a chained cause never reaches the log.

    The canary is NOT registered for redaction here: it stands for raw Proxmox
    data, which no pattern could recognise, so it must be suppressed.
    """
    configure_logging(debug_level)
    upstream = f"web01 {secret_canary.secret}"
    mapped = to_client_error(_validation_error(upstream))
    assert isinstance(mapped, InputValidationError)
    try:
        raise mapped
    except InputValidationError:
        logging.getLogger("proxmox_mcp.server").exception("tool failed")
    internal = to_client_error(RuntimeError(upstream))
    logging.getLogger("proxmox_mcp.server").error("boundary", exc_info=internal)
    leak_check.check()
    err = leak_check.stderr
    assert "error_code=invalid_input" in err
    assert "error_code=internal_error" in err
    assert "cause_type=ValidationError" in err
    assert "cause_type=RuntimeError" in err
    assert "web01" not in err
    assert "input_value" not in err


def test_plain_exception_chain_logs_type_names_only(
    secret_canary: SecretCanary, leak_check: LeakChecker
) -> None:
    configure_logging(logging.DEBUG)
    try:
        try:
            _Model.model_validate({"vmid": secret_canary.secret})
        except ValidationError as inner:
            raise RuntimeError(secret_canary.secret) from inner
    except RuntimeError:
        logging.getLogger("proxmox_mcp").exception("oops")
    leak_check.check()
    assert "RuntimeError <- ValidationError" in leak_check.stderr


def test_debug_tracebacks_are_redacted(configured: SecretCanary, leak_check: LeakChecker) -> None:
    configure_logging(logging.DEBUG, debug_tracebacks=True)
    try:
        raise RuntimeError(f"boom {configured.header_value}")  # noqa: TRY003, TRY301
    except RuntimeError:
        logging.getLogger("proxmox_mcp").exception("failure")
    leak_check.check()
    assert "Traceback" in leak_check.stderr
    assert "boom ***" in leak_check.stderr


def test_proxmox_error_never_renders_chain_even_in_debug(
    secret_canary: SecretCanary, leak_check: LeakChecker
) -> None:
    configure_logging(logging.DEBUG, debug_tracebacks=True)
    err = UpstreamError(status=500)
    err.__cause__ = RuntimeError(secret_canary.secret)
    logging.getLogger("proxmox_mcp").error("upstream", exc_info=err)
    leak_check.check()
    assert "error_code=upstream_error" in leak_check.stderr
    assert "Traceback" not in leak_check.stderr


def test_preexisting_exc_text_suppressed_without_debug(configured: SecretCanary) -> None:
    record = logging.LogRecord("x", logging.INFO, "f", 1, "m", None, None)
    record.exc_text = "Traceback ... raw upstream text"
    RedactingFilter().filter(record)
    assert "raw upstream" not in record.exc_text


def test_cyclic_and_long_exception_chains_are_safe(
    configured: SecretCanary, capfd: pytest.CaptureFixture[str]
) -> None:
    """A cyclic __context__ chain and a very long one both log, bounded, without the secret."""
    secret = configured.secret
    a = ValueError(secret)
    b = KeyError(secret)
    a.__context__ = b
    b.__context__ = a
    logging.getLogger("proxmox_mcp").error("cycle", exc_info=a)
    cyclic = capfd.readouterr().err

    head = tail = RuntimeError(secret)
    for _ in range(300):
        nxt = RuntimeError(secret)
        tail.__context__ = nxt
        tail = nxt
    logging.getLogger("proxmox_mcp").error("long", exc_info=head)
    long_chain = capfd.readouterr().err

    for out in (cyclic, long_chain):
        assert configured.find(out) == []
    assert "cycle" in cyclic
    assert "long" in long_chain
    # 300 chained exceptions must not produce 300 entries.
    assert len(long_chain) < 1500


def test_canary_redacted_in_stack_info(configured: SecretCanary, leak_check: LeakChecker) -> None:
    secret = configured.secret
    logging.getLogger("proxmox_mcp").warning("with stack %s", secret, stack_info=True)
    leak_check.check()
    assert "Stack (most recent call last)" in leak_check.stderr


def test_canary_redacted_in_extra(
    configured: SecretCanary, capfd: pytest.CaptureFixture[str]
) -> None:
    handler = configure_logging(logging.DEBUG)
    seen: list[logging.LogRecord] = []

    class Grab(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            seen.append(record)

    grab = Grab()
    grab.addFilter(RedactingFilter())
    logging.getLogger().addHandler(grab)
    try:
        logging.getLogger("proxmox_mcp").info(
            "extra", extra={"hdr": configured.header_value, "obj": {"k": configured.secret}}
        )
    finally:
        logging.getLogger().removeHandler(grab)
    assert handler in logging.getLogger().handlers
    rec = seen[0]
    assert configured.find(str(vars(rec))) == []
    assert getattr(rec, "hdr") == REDACTED  # noqa: B009
    capfd.readouterr()


def test_unformattable_message_does_not_crash(
    configured: SecretCanary, leak_check: LeakChecker
) -> None:
    logging.getLogger("proxmox_mcp").info("%s %s", configured.secret)
    leak_check.check()
    assert "unformattable" in leak_check.stderr


def test_broken_repr_in_extra(configured: SecretCanary, capfd: pytest.CaptureFixture[str]) -> None:
    """An extra whose repr() raises (with the secret in the error) neither crashes nor leaks."""

    class Bad:
        def __repr__(self) -> str:
            raise RuntimeError(configured.secret)

    record = logging.LogRecord("x", logging.INFO, "f", 1, "m", None, None)
    record.bad = Bad()
    assert RedactingFilter().filter(record) is True
    assert configured.find(str(vars(record))) == []
    assert not isinstance(vars(record)["bad"], Bad)  # replaced, not left as a live object
    capfd.readouterr()


def test_preexisting_exc_text_is_redacted_in_debug(configured: SecretCanary) -> None:
    configure_logging(logging.DEBUG, debug_tracebacks=True)
    record = logging.LogRecord("x", logging.INFO, "f", 1, "m", None, None)
    record.exc_text = f"Traceback ... {configured.secret}"
    RedactingFilter().filter(record)
    assert configured.find(record.exc_text) == []


# ---------------------------------------------------------------- library caps


def test_child_logger_with_lower_level_still_capped(
    configured: SecretCanary, capfd: pytest.CaptureFixture[str]
) -> None:
    child = logging.getLogger("httpx2.custom")
    child.setLevel(logging.DEBUG)
    try:
        child.debug("hidden")
        child.warning("visible")
    finally:
        child.setLevel(logging.NOTSET)
    _out, err = capfd.readouterr()
    assert "hidden" not in err
    assert "visible" in err


def test_capped_logger_levels(configured: SecretCanary) -> None:
    for name in CAPPED_LOGGERS:
        assert logging.getLogger(name).getEffectiveLevel() >= logging.WARNING


def test_higher_preset_level_kept() -> None:
    logging.getLogger("mcp").setLevel(logging.ERROR)
    configure_logging(logging.DEBUG)
    assert logging.getLogger("mcp").level == logging.ERROR


def test_our_debug_is_emitted(configured: SecretCanary, capfd: pytest.CaptureFixture[str]) -> None:
    logging.getLogger("proxmox_mcp.server").debug("debug line")
    assert "debug line" in capfd.readouterr().err


# ---------------------------------------------------------------- stdout reserved, SR-34


def test_nothing_written_to_stdout(
    configured: SecretCanary, capfd: pytest.CaptureFixture[str]
) -> None:
    for name in ("proxmox_mcp", "", "httpx2", "mcp", "py.warnings"):
        logger = logging.getLogger(name)
        for level in (logging.DEBUG, logging.INFO, logging.WARNING, logging.ERROR):
            logger.log(level, "message at %s", level)
    with warnings.catch_warnings():
        warnings.simplefilter("always")
        warnings.warn("a runtime warning", UserWarning, stacklevel=1)
    out, err = capfd.readouterr()
    assert out == ""
    assert "message at" in err


def test_configure_is_idempotent(capfd: pytest.CaptureFixture[str]) -> None:
    configure_logging(logging.INFO)
    factory = logging.getLogRecordFactory()
    configure_logging(logging.INFO)
    assert logging.getLogRecordFactory() is factory
    ours = [h for h in logging.getLogger().handlers if type(h).__name__ == "_StderrHandler"]
    assert len(ours) == 1
    logging.getLogger("proxmox_mcp").warning("once")
    assert capfd.readouterr().err.count("once") == 1


def test_handler_follows_sys_stderr_and_ignores_reassignment(
    capfd: pytest.CaptureFixture[str],
) -> None:
    import io
    import sys

    handler = configure_logging(logging.INFO)
    assert isinstance(handler, logging.StreamHandler)
    handler.setStream(io.StringIO())
    assert handler.stream is sys.stderr
    logging.getLogger("proxmox_mcp").warning("still stderr")
    assert "still stderr" in capfd.readouterr().err


# ---------------------------------------------------------------- log injection


def test_newlines_escaped(configured: SecretCanary, capfd: pytest.CaptureFixture[str]) -> None:
    logging.getLogger("proxmox_mcp").warning("vm name %s", "evil\nFAKE ERROR root: forged\x1b[31m")
    err = capfd.readouterr().err
    lines = [line for line in err.splitlines() if line]
    assert len(lines) == 1
    assert "\\x0a" in lines[0]
    assert "\x1b" not in err


def test_long_message_capped(configured: SecretCanary, capfd: pytest.CaptureFixture[str]) -> None:
    logging.getLogger("proxmox_mcp").warning("x" * (MESSAGE_MAX * 3))
    err = capfd.readouterr().err
    assert len(err) < MESSAGE_MAX + 200
    assert "[truncated]" in err


# ---------------------------------------------------------------- L-1 uncaught exceptions


_UNCAUGHT_SCRIPT = textwrap.dedent(
    """
    import logging, sys
    from proxmox_mcp.logsetup import configure_logging
    secret = sys.argv[1]
    configure_logging(logging.INFO)
    try:
        raise ValueError(secret)
    except ValueError as inner:
        raise RuntimeError("outer " + secret) from inner
    """
)


def test_uncaught_exception_in_subprocess_does_not_leak(secret_canary: SecretCanary) -> None:
    """An uncaught exception chain exits nonzero with the secret nowhere in the output."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PROXMOX_MCP_", "PYTHON"))}
    env["PYTHONPATH"] = str(ROOT / "src")
    proc = subprocess.run(  # noqa: S603 - fixed interpreter and script, no shell
        [sys.executable, "-c", _UNCAUGHT_SCRIPT, secret_canary.secret],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        cwd=ROOT,
        check=False,
    )
    assert proc.returncode != 0
    assert proc.stdout == ""
    assert proc.stderr.strip()  # the failure was reported, not swallowed
    assert secret_canary.find(proc.stdout + proc.stderr) == []
    assert "Traceback (most recent call last)" not in proc.stderr  # no raw default traceback


def test_thread_excepthook_routes_through_logging(
    secret_canary: SecretCanary, leak_check: LeakChecker
) -> None:
    configure_logging(logging.INFO)

    def boom() -> None:
        raise RuntimeError(secret_canary.secret)

    t = threading.Thread(target=boom, name="worker")
    t.start()
    t.join()
    leak_check.check()
    assert "Uncaught exception in a thread" in leak_check.stderr
    assert "Exception: RuntimeError" in leak_check.stderr


def test_thread_systemexit_ignored(leak_check: LeakChecker) -> None:
    configure_logging(logging.INFO)

    def leave() -> None:
        raise SystemExit(0)

    t = threading.Thread(target=leave)
    t.start()
    t.join()
    leak_check.check()
    assert "Uncaught" not in leak_check.stderr


# ---------------------------------------------------------------- L-2 linear time


def test_record_capped_before_redaction(
    secret_canary: SecretCanary,
    capfd: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """L-2: a 1M-character record reaches the redactor already cut; output is bounded."""
    configure_logging(logging.INFO)
    register_redaction_literal(secret_canary.secret)
    seen: list[int] = []
    real = logsetup.redact_text

    def spy(text: str) -> str:
        seen.append(len(text))
        return real(text)

    monkeypatch.setattr(logsetup, "redact_text", spy)
    logging.getLogger("proxmox_mcp").warning("authorization%s", " " * 1_000_000)
    err = capfd.readouterr().err
    assert seen
    assert max(seen) < 100_000  # work per pass is capped, not proportional to 1M
    assert len(err) < MESSAGE_MAX + 200


def test_secret_straddling_message_cut_is_redacted_first(
    secret_canary: SecretCanary, capfd: pytest.CaptureFixture[str]
) -> None:
    """A secret that starts before the output cap and ends after it never leaks a fragment."""
    configure_logging(logging.INFO)
    register_redaction_literal(secret_canary.secret)
    message = "a" * (MESSAGE_MAX - 12) + secret_canary.secret + "b" * 100
    logging.getLogger("proxmox_mcp").warning("%s", message)
    err = capfd.readouterr().err
    assert secret_canary.find(err) == []
    assert len(err) < MESSAGE_MAX + 200


# ---------------------------------------------------------------- L-3 re-check at start-up


def test_ensure_redaction_filters_foreign_handlers(secret_canary: SecretCanary) -> None:
    import io

    configure_logging(logging.INFO)
    register_redaction_literal(secret_canary.secret)
    buf = io.StringIO()
    foreign = logging.StreamHandler(buf)
    lib = logging.getLogger("some.library")
    lib.addHandler(foreign)
    lib.propagate = False
    try:
        logsetup.ensure_redaction()
        # makeLogRecord skips the factory; the handler filter must catch it.
        record = logging.makeLogRecord(
            {
                "name": "some.library",
                "msg": "%s",
                "args": (secret_canary.header_value,),
                "levelno": logging.WARNING,
                "levelname": "WARNING",
                "extra_field": secret_canary.secret,
            }
        )
        foreign.handle(record)
        assert sum(isinstance(f, RedactingFilter) for f in foreign.filters) == 1
        logsetup.ensure_redaction()  # idempotent: no second filter
        assert sum(isinstance(f, RedactingFilter) for f in foreign.filters) == 1
    finally:
        lib.removeHandler(foreign)
        lib.propagate = True
    assert secret_canary.find(buf.getvalue()) == []
    assert "PVEAPIToken" not in buf.getvalue()
    assert secret_canary.find(str(getattr(record, "extra_field"))) == []  # noqa: B009
