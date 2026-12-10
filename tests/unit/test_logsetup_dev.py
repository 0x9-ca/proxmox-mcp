"""Developer unit tests for proxmox_mcp.logsetup (T-040; SR-21, SR-34)."""

from __future__ import annotations

import logging
import subprocess
import sys
import textwrap
import threading
import time
import warnings
from collections.abc import Iterator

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


@pytest.fixture(autouse=True)
def _restore_logging() -> Iterator[None]:
    root = logging.getLogger()
    handlers = list(root.handlers)
    level = root.level
    factory = logging.getLogRecordFactory()
    lib_levels = {n: logging.getLogger(n).level for n in CAPPED_LOGGERS}
    excepthook = sys.excepthook
    thread_hook = threading.excepthook
    own_handlers: list[logging.Handler] = []
    yield
    for h in list(root.handlers):
        if h not in handlers:
            root.removeHandler(h)
    for h in handlers:
        if h not in root.handlers:
            root.addHandler(h)
    root.setLevel(level)
    logging.setLogRecordFactory(factory)
    for name, lvl in lib_levels.items():
        logging.getLogger(name).setLevel(lvl)
    logging.captureWarnings(False)
    sys.excepthook = excepthook
    threading.excepthook = thread_hook
    for h in logsetup._all_handlers():
        for f in list(h.filters):
            if isinstance(f, RedactingFilter) and h not in own_handlers:
                h.removeFilter(f)
    logsetup._clear_registered_secrets()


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


def test_register_requires_str() -> None:
    with pytest.raises(TypeError):
        register_redaction_literal(b"bytes-secret-value")  # type: ignore[arg-type]


def test_register_rejects_short() -> None:
    with pytest.raises(ValueError, match="too short"):
        register_redaction_literal("abc")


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


def test_type_chain_is_bounded_and_cycle_safe() -> None:
    a = ValueError("a")
    b = KeyError("b")
    a.__context__ = b
    b.__context__ = a
    assert logsetup._type_chain(a) == "ValueError <- KeyError"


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
    class Bad:
        def __repr__(self) -> str:
            raise RuntimeError(configured.secret)

    record = logging.LogRecord("x", logging.INFO, "f", 1, "m", None, None)
    record.bad = Bad()
    RedactingFilter().filter(record)
    assert getattr(record, "bad") == "<unrepresentable>"  # noqa: B009
    capfd.readouterr()


def test_preexisting_exc_text_is_redacted_in_debug(configured: SecretCanary) -> None:
    configure_logging(logging.DEBUG, debug_tracebacks=True)
    record = logging.LogRecord("x", logging.INFO, "f", 1, "m", None, None)
    record.exc_text = f"Traceback ... {configured.secret}"
    RedactingFilter().filter(record)
    assert configured.find(record.exc_text) == []


# ---------------------------------------------------------------- library caps


@pytest.mark.parametrize("name", [*CAPPED_LOGGERS, "httpcore2.http11", "mcp.server.lowlevel"])
def test_library_debug_is_silent(
    name: str, configured: SecretCanary, leak_check: LeakChecker
) -> None:
    lib = logging.getLogger(name)
    lib.debug("send_request_headers %s", configured.header_value)
    lib.info("info line")
    leak_check.check()
    assert leak_check.stderr == ""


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


def test_warnings_go_to_stderr(configured: SecretCanary, capfd: pytest.CaptureFixture[str]) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("always")
        warnings.warn(f"leaky {configured.secret}", UserWarning, stacklevel=1)
    out, err = capfd.readouterr()
    assert out == ""
    assert "UserWarning" in err
    assert configured.find(err) == []


def test_stdout_root_handler_removed(capfd: pytest.CaptureFixture[str]) -> None:
    import sys

    bad = logging.StreamHandler(sys.stdout)
    logging.getLogger().addHandler(bad)
    configure_logging(logging.INFO)
    assert bad not in logging.getLogger().handlers
    logging.getLogger("proxmox_mcp").warning("after")
    out, err = capfd.readouterr()
    assert out == ""
    assert "after" in err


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


def test_writes_to_stdout_detection() -> None:
    import io
    import sys

    assert logsetup._writes_to_stdout(logging.StreamHandler(sys.__stdout__))
    assert not logsetup._writes_to_stdout(logging.StreamHandler(io.StringIO()))
    assert not logsetup._writes_to_stdout(logging.NullHandler())


def test_logsetup_never_unwraps_secrets() -> None:
    """D-05 / SR-20: the only get_secret_value() call in src/ lives in auth.py."""
    import inspect

    source = inspect.getsource(logsetup)
    assert "get_secret_value" not in source
    assert "SecretStr" not in source


# ---------------------------------------------------------------- L-1 uncaught exceptions


def test_sys_excepthook_routes_through_logging(
    secret_canary: SecretCanary, leak_check: LeakChecker
) -> None:
    configure_logging(logging.INFO)
    assert sys.excepthook is logsetup._sys_excepthook
    try:
        try:
            raise ValueError(secret_canary.secret)  # noqa: TRY301
        except ValueError as inner:
            raise RuntimeError(f"outer {secret_canary.header_value}") from inner  # noqa: TRY003
    except RuntimeError as exc:
        sys.excepthook(type(exc), exc, exc.__traceback__)
    leak_check.check()
    assert "CRITICAL proxmox_mcp.uncaught: Uncaught exception" in leak_check.stderr
    assert "RuntimeError <- ValueError" in leak_check.stderr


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


def test_uncaught_exception_in_subprocess_does_not_leak(secret_canary: SecretCanary) -> None:
    code = textwrap.dedent(
        f"""
        import logging
        from proxmox_mcp.logsetup import configure_logging
        configure_logging(logging.INFO)
        try:
            raise KeyError({secret_canary.secret!r})
        except KeyError as inner:
            raise RuntimeError("boom " + {secret_canary.secret!r}) from inner
        """
    )
    proc = subprocess.run(  # noqa: S603 - fixed interpreter and code, no shell
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=60, check=False
    )
    assert proc.returncode != 0
    assert proc.stdout == ""
    assert secret_canary.find(proc.stderr) == []
    assert "RuntimeError <- KeyError" in proc.stderr
    assert "Traceback" not in proc.stderr


# ---------------------------------------------------------------- L-2 linear time


@pytest.mark.parametrize(
    "text",
    [
        "authorization" + " " * 200_000,
        "Authorization:" + "\t" * 200_000,
        "authorization'" + " " * 200_000 + "x",
        "PVEAPIToken" + " " * 200_000,
        ("authorization " * 20_000),
        "x" * 200_000,
    ],
)
def test_redaction_is_fast_on_hostile_input(text: str) -> None:
    start = time.perf_counter()
    redact_text(text)
    assert time.perf_counter() - start < 0.5


def test_record_capped_before_redaction(
    secret_canary: SecretCanary, capfd: pytest.CaptureFixture[str]
) -> None:
    configure_logging(logging.INFO)
    register_redaction_literal(secret_canary.secret)
    start = time.perf_counter()
    logging.getLogger("proxmox_mcp").warning("authorization%s", " " * 1_000_000)
    assert time.perf_counter() - start < 0.5
    err = capfd.readouterr().err
    assert len(err) < MESSAGE_MAX + 200


def test_cut_then_redact_keeps_marker() -> None:
    out = logsetup._cut_redact("a" * (logsetup.REDACT_INPUT_MAX + 10))
    assert out.endswith("...[truncated]")
    assert len(out) == logsetup.REDACT_INPUT_MAX + len("...[truncated]")


# ---------------------------------------------------------------- L-3 re-check at start-up


def test_ensure_redaction_reinstalls_replaced_factory(
    secret_canary: SecretCanary, capfd: pytest.CaptureFixture[str]
) -> None:
    configure_logging(logging.INFO)
    register_redaction_literal(secret_canary.secret)
    logging.setLogRecordFactory(logging.LogRecord)  # another library replaced it
    assert logsetup.ensure_redaction() is True
    assert logsetup.ensure_redaction() is False
    record = logging.getLogger("x").makeRecord(
        "x", logging.INFO, "f", 1, "%s", (secret_canary.secret,), None
    )
    assert secret_canary.find(record.getMessage()) == []
    err = capfd.readouterr().err
    assert "re-installed" in err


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
