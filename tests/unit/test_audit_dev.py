"""Developer unit tests for proxmox_mcp.audit (T-015; SR-27, SR-31, SR-34)."""

from __future__ import annotations

import json
import os
import stat
from collections.abc import Iterator, Mapping
from pathlib import Path

import pytest
from tests.fakes.canary import LeakChecker, SecretCanary

from proxmox_mcp import logsetup
from proxmox_mcp.audit import (
    ARGS_MAX_ITEMS,
    LIST_MAX_ITEMS,
    VALUE_MAX,
    AuditLogger,
    Outcome,
)
from proxmox_mcp.errors import ConfigError, InternalError, TargetNotAllowed, UpstreamError

FIELDS = {
    "ts",
    "event",
    "correlation_id",
    "tool",
    "tier",
    "target",
    "args",
    "token_id",
    "outcome",
    "error_code",
    "upid",
    "http_status",
    "duration_ms",
    "tls_verify",
}
CID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
TOKEN_ID = "mcp@pve!tok"  # noqa: S105 - a token ID, not a secret
UPID = "UPID:pve1:000A1B2C:0123ABCD:6578ABCD:qmstart:100:mcp@pve!tok:"


@pytest.fixture(autouse=True)
def _clear_secrets() -> Iterator[None]:
    yield
    logsetup._clear_registered_secrets()


@pytest.fixture
def audit_path(tmp_path: Path) -> Path:
    return tmp_path / "audit.jsonl"


def _lines(path: Path) -> list[dict[str, object]]:
    raw = path.read_bytes()
    assert raw.endswith(b"\n")
    return [json.loads(line) for line in raw.decode("ascii").splitlines()]


def _start(logger: AuditLogger, upid: str = UPID, **overrides: object) -> None:
    kwargs: dict[str, object] = {
        "tool": "pve_start_guest",
        "tier": "lifecycle",
        "args": {"node": "pve1", "vmid": 100},
        "target": "pve1/qemu/100",
        "correlation_id": CID,
    }
    kwargs.update(overrides)
    call = logger.begin(**kwargs)  # type: ignore[arg-type]
    call.finish(Outcome.SUCCESS, upid=upid, http_status=200)


# ---------------------------------------------------------------- records


def test_attempt_and_outcome_records(audit_path: Path, capfd: pytest.CaptureFixture[str]) -> None:
    logger = AuditLogger(tls_verify=True, token_id=TOKEN_ID, path=audit_path, to_stderr=False)
    _start(logger)
    logger.close()
    attempt, outcome = _lines(audit_path)
    assert set(attempt) == FIELDS
    assert set(outcome) == FIELDS
    assert attempt["event"] == "attempt"
    assert attempt["outcome"] is None
    assert attempt["duration_ms"] is None
    assert attempt["upid"] is None
    assert outcome["event"] == "outcome"
    assert outcome["outcome"] == "success"
    assert outcome["upid"] == UPID
    assert outcome["http_status"] == 200
    assert isinstance(outcome["duration_ms"], int)
    assert outcome["duration_ms"] >= 0
    for rec in (attempt, outcome):
        assert rec["correlation_id"] == CID
        assert rec["tool"] == "pve_start_guest"
        assert rec["tier"] == "lifecycle"
        assert rec["target"] == "pve1/qemu/100"
        assert rec["args"] == {"node": "pve1", "vmid": 100}
        assert rec["token_id"] == TOKEN_ID
        assert rec["tls_verify"] is True
        ts = rec["ts"]
        assert isinstance(ts, str)
        assert ts.endswith("Z")
        assert "T" in ts
    out, err = capfd.readouterr()
    assert out == ""
    assert err == ""


def test_tls_verify_false_in_every_record(audit_path: Path) -> None:
    logger = AuditLogger(tls_verify=False, path=audit_path, to_stderr=False)
    _start(logger)
    logger.refused(tool="pve_x", tier="destructive", args={}, correlation_id=CID)
    logger.close()
    assert [r["tls_verify"] for r in _lines(audit_path)] == [False, False, False]


@pytest.mark.parametrize("outcome", list(Outcome))
def test_all_outcomes(audit_path: Path, outcome: Outcome) -> None:
    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=False)
    call = logger.begin(tool="pve_t", tier="lifecycle", args={}, correlation_id=CID)
    call.finish(outcome)
    logger.close()
    assert _lines(audit_path)[-1]["outcome"] == outcome.value


def test_outcome_values_match_sr31() -> None:
    assert {o.value for o in Outcome} == {
        "success",
        "error",
        "denied",
        "declined",
        "rate_limited",
    }


def test_refused_call_writes_single_outcome(audit_path: Path) -> None:
    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=False)
    err = TargetNotAllowed(correlation_id=CID)
    logger.refused(
        tool="pve_stop_guest",
        tier="lifecycle",
        args={"node": "pve9", "vmid": 999},
        correlation_id=CID,
        error=err,
    )
    logger.close()
    (rec,) = _lines(audit_path)
    assert rec["event"] == "outcome"
    assert rec["outcome"] == "denied"
    assert rec["error_code"] == "target_not_allowed"
    assert rec["duration_ms"] is None


def test_error_outcome_takes_status_from_error(audit_path: Path) -> None:
    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=False)
    call = logger.begin(tool="pve_t", tier="lifecycle", args={}, correlation_id=CID)
    call.finish(Outcome.ERROR, error=UpstreamError(status=500))
    logger.close()
    rec = _lines(audit_path)[-1]
    assert rec["error_code"] == "upstream_error"
    assert rec["http_status"] == 500


@pytest.mark.parametrize("status", [True, 99, 600, -1])
def test_invalid_http_status_dropped(audit_path: Path, status: int) -> None:
    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=False)
    call = logger.begin(tool="pve_t", tier="lifecycle", args={}, correlation_id=CID)
    call.finish(Outcome.ERROR, http_status=status)
    logger.close()
    assert _lines(audit_path)[-1]["http_status"] is None


def test_finish_only_once(audit_path: Path) -> None:
    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=False)
    call = logger.begin(tool="pve_t", tier="lifecycle", args={}, correlation_id=CID)
    assert call.correlation_id == CID
    call.finish(Outcome.SUCCESS)
    call.finish(Outcome.ERROR)
    logger.close()
    assert len(_lines(audit_path)) == 2


# ---------------------------------------------------------------- injection and size


def test_forged_newline_yields_no_extra_line(audit_path: Path) -> None:
    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=False)
    evil = 'web\n{"forged":true}\r\n\u2028{"forged":2}\x1b[31m\u202e'
    _start(logger, args={"node": "pve1", "name": evil}, target=evil, tool=evil)
    logger.close()
    raw = audit_path.read_bytes()
    assert raw.count(b"\n") == 2
    assert all(b < 0x80 for b in raw)  # ensure_ascii
    for rec in _lines(audit_path):
        assert "forged" not in rec
        for value in (rec["target"], rec["tool"]):
            assert isinstance(value, str)
            assert "\n" not in value
            assert "\x1b" not in value
            assert "\u202e" not in value
            assert "\u2028" not in value


def test_values_capped(audit_path: Path) -> None:
    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=False)
    big = "A" * 100_000
    args: dict[str, object] = {f"k{i}": big for i in range(ARGS_MAX_ITEMS + 10)}
    args["k0"] = list(range(LIST_MAX_ITEMS * 4))
    args["k1"] = {"deep": {"deeper": {"deepest": 1}}}
    _start(logger, args=args, target=big, upid=big)
    logger.close()
    raw = audit_path.read_bytes()
    assert len(raw) < 2 * (ARGS_MAX_ITEMS + 8) * (VALUE_MAX + 16) + 4096
    rec = _lines(audit_path)[0]
    recorded = rec["args"]
    assert isinstance(recorded, dict)
    assert recorded["_truncated"] is True
    assert len(recorded) <= ARGS_MAX_ITEMS + 1
    k0 = recorded["k0"]
    assert isinstance(k0, list)
    assert len(k0) == LIST_MAX_ITEMS + 1
    assert recorded["k1"] == {"deep": {"deeper": "<omitted>"}}
    target = rec["target"]
    assert isinstance(target, str)
    assert len(target) == VALUE_MAX
    assert target.endswith("[truncated]")


def test_unknown_objects_recorded_by_type_only(audit_path: Path) -> None:
    class Leaky:
        def __repr__(self) -> str:
            return "LEAK"

    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=False)
    _start(logger, args={"o": Leaky(), "f": float("nan"), "g": 1.5, "b": b"bytes", "n": None})
    logger.close()
    rec = _lines(audit_path)[0]
    assert rec["args"] == {"o": "<Leaky>", "f": None, "g": 1.5, "b": "<bytes>", "n": None}


# ---------------------------------------------------------------- redaction


def test_default_redaction_masks_sensitive_keys(audit_path: Path) -> None:
    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=False)
    _start(logger, args={"node": "pve1", "cipassword": "hunter2", "nested": {"api_token": "x"}})
    logger.close()
    args = _lines(audit_path)[0]["args"]
    assert args == {
        "node": "pve1",
        "cipassword": "[redacted]",
        "nested": {"api_token": "[redacted]"},
    }


def test_custom_hook_cannot_disable_default_masking(audit_path: Path) -> None:
    def hook(args: Mapping[str, object]) -> Mapping[str, object]:
        return {**args, "extra": "added"}

    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=False, redaction_hook=hook)
    _start(logger, args={"password": "hunter2"})
    logger.close()
    assert _lines(audit_path)[0]["args"] == {"password": "[redacted]", "extra": "added"}


@pytest.mark.parametrize("bad", ["raise", "not-a-mapping"])
def test_failing_hook_drops_args(audit_path: Path, bad: str) -> None:
    def hook(args: Mapping[str, object]) -> Mapping[str, object]:
        if bad == "raise":
            raise RuntimeError("hook failed")  # noqa: TRY003
        return "nope"  # type: ignore[return-value]

    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=False, redaction_hook=hook)
    _start(logger, args={"node": "secret-ish"})
    logger.close()
    assert _lines(audit_path)[0]["args"] == {"_args": "[redacted]"}


def test_canary_absent(
    audit_path: Path, secret_canary: SecretCanary, leak_check: LeakChecker
) -> None:
    logsetup.register_redaction_literal(secret_canary.secret)
    logger = AuditLogger(tls_verify=True, token_id=secret_canary.token_id, path=audit_path)
    _start(
        logger,
        args={"node": f"pve1 {secret_canary.secret}", "header": secret_canary.header_value},
        target=secret_canary.header_value,
        upid=secret_canary.secret,
    )
    logger.close()
    leak_check.check(files=[audit_path])
    assert leak_check.stdout == ""
    assert leak_check.stderr.count("\n") == 2


# ---------------------------------------------------------------- destinations


def test_stderr_only_never_stdout(capfd: pytest.CaptureFixture[str]) -> None:
    logger = AuditLogger(tls_verify=True)
    _start(logger)
    logger.refused(tool="pve_t", tier="lifecycle", args={}, correlation_id=CID)
    logger.close()
    out, err = capfd.readouterr()
    assert out == ""
    lines = err.splitlines()
    assert len(lines) == 3
    assert all(set(json.loads(line)) == FIELDS for line in lines)


def test_both_destinations(audit_path: Path, capfd: pytest.CaptureFixture[str]) -> None:
    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=True)
    _start(logger)
    logger.close()
    out, err = capfd.readouterr()
    assert out == ""
    assert err.encode("ascii") == audit_path.read_bytes()


def test_no_destination_rejected() -> None:
    with pytest.raises(ConfigError):
        AuditLogger(tls_verify=True, to_stderr=False)


def test_file_created_0600_and_appended(audit_path: Path) -> None:
    old = os.umask(0)
    try:
        logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=False)
    finally:
        os.umask(old)
    _start(logger)
    logger.close()
    assert stat.S_IMODE(audit_path.stat().st_mode) == 0o600
    logger2 = AuditLogger(tls_verify=True, path=audit_path, to_stderr=False)
    _start(logger2)
    logger2.close()
    logger2.close()  # idempotent
    assert len(_lines(audit_path)) == 4
    assert stat.S_IMODE(audit_path.stat().st_mode) == 0o600


def test_symlink_refused(tmp_path: Path) -> None:
    real = tmp_path / "real.log"
    real.write_text("")
    real.chmod(0o600)
    link = tmp_path / "link.log"
    link.symlink_to(real)
    with pytest.raises(ConfigError):
        AuditLogger(tls_verify=True, path=link, to_stderr=False)


def test_group_readable_existing_file_refused(audit_path: Path) -> None:
    audit_path.write_text("")
    audit_path.chmod(0o640)
    with pytest.raises(ConfigError):
        AuditLogger(tls_verify=True, path=audit_path, to_stderr=False)
    assert stat.S_IMODE(audit_path.stat().st_mode) == 0o640  # never chmod'ed


def test_non_regular_file_refused(tmp_path: Path) -> None:
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo, 0o600)
    # O_WRONLY on a FIFO without a reader would block; O_NONBLOCK is not used,
    # so open a reader first.
    reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
    try:
        with pytest.raises(ConfigError):
            AuditLogger(tls_verify=True, path=fifo, to_stderr=False)
    finally:
        os.close(reader)


def test_directory_refused(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        AuditLogger(tls_verify=True, path=tmp_path, to_stderr=False)


def test_foreign_owner_refused(audit_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: os.getuid() + 1)
    with pytest.raises(ConfigError):
        AuditLogger(tls_verify=True, path=audit_path, to_stderr=False)


def test_write_failure_fails_closed(audit_path: Path) -> None:
    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=False)
    logger.close()
    logger._fd = os.open(os.devnull, os.O_RDONLY)  # writes will fail with EBADF
    try:
        with pytest.raises(InternalError):
            logger.begin(tool="pve_t", tier="lifecycle", args={}, correlation_id=CID)
    finally:
        logger.close()


def test_missing_stderr_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys

    logger = AuditLogger(tls_verify=True)
    monkeypatch.setattr(sys, "stderr", None)
    with pytest.raises(InternalError):
        logger.begin(tool="pve_t", tier="lifecycle", args={}, correlation_id=CID)


def _break_file(logger: AuditLogger) -> None:
    logger.close()
    logger._fd = os.open(os.devnull, os.O_RDONLY)  # writes now fail with EBADF


def test_outcome_write_failure_does_not_raise(
    audit_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """D-07: a completed mutation is never turned into an error by the audit log."""
    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=False)
    call = logger.begin(tool="pve_t", tier="lifecycle", args={}, correlation_id=CID)
    _break_file(logger)
    try:
        degraded = call.finish(Outcome.SUCCESS, upid=UPID)
    finally:
        logger.close()
    assert degraded is True
    assert call.audit_degraded is True
    assert call.finish(Outcome.ERROR) is True  # later calls return the same flag
    out, err = capfd.readouterr()
    assert out == ""
    assert err.count("CRITICAL") == 1
    assert "AUDIT LOG WRITE FAILED" in err
    assert CID in err


def test_outcome_ok_returns_not_degraded(audit_path: Path) -> None:
    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=False)
    call = logger.begin(tool="pve_t", tier="lifecycle", args={}, correlation_id=CID)
    assert call.finish(Outcome.SUCCESS) is False
    assert call.audit_degraded is False
    logger.close()


def test_degraded_banner_survives_missing_stderr(
    audit_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sys

    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=True)
    call = logger.begin(tool="pve_t", tier="lifecycle", args={}, correlation_id=CID)
    monkeypatch.setattr(sys, "stderr", None)
    monkeypatch.setattr(sys, "__stderr__", None)
    assert call.finish(Outcome.SUCCESS) is True
    logger.close()


def test_degraded_banner_stream_error_swallowed(
    audit_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import io
    import sys

    class Broken(io.StringIO):
        def write(self, s: str) -> int:
            raise OSError("closed")

    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=True)
    call = logger.begin(tool="pve_t", tier="lifecycle", args={}, correlation_id=CID)
    monkeypatch.setattr(sys, "stderr", Broken())
    monkeypatch.setattr(sys, "__stderr__", Broken())
    assert call.finish(Outcome.SUCCESS) is True
    logger.close()


def test_refused_write_failure_still_fails_closed(audit_path: Path) -> None:
    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=False)
    _break_file(logger)
    try:
        with pytest.raises(InternalError):
            logger.refused(tool="pve_t", tier="lifecycle", args={}, correlation_id=CID)
    finally:
        logger.close()


# ---------------------------------------------------------------- D-09 findings


@pytest.mark.parametrize("cause", ["bad-outcome", "runtime"])
def test_finish_never_raises_au1(
    audit_path: Path,
    capfd: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    cause: str,
) -> None:
    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=False)
    call = logger.begin(tool="pve_t", tier="lifecycle", args={}, correlation_id=CID)
    if cause == "bad-outcome":
        degraded = call.finish("ok")  # type: ignore[arg-type]
    else:

        def boom(*_a: object, **_k: object) -> None:
            raise RuntimeError("unexpected")

        monkeypatch.setattr(logger, "_write", boom)
        degraded = call.finish(Outcome.SUCCESS)
    logger.close()
    assert degraded is True
    assert "AUDIT LOG WRITE FAILED" in capfd.readouterr().err


def test_huge_int_arg_does_not_break_serialization(audit_path: Path) -> None:
    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=False)
    _start(logger, args={"n": 10**5000, "ok": 2**62})
    logger.close()
    assert _lines(audit_path)[0]["args"] == {"n": "<int out of range>", "ok": 2**62}


def test_stderr_failure_closes_attempt_in_file_au2(
    audit_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import io
    import sys

    class Broken(io.StringIO):
        def write(self, s: str) -> int:
            raise OSError("stderr closed")  # noqa: TRY003

    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=True)
    monkeypatch.setattr(sys, "stderr", Broken())
    with pytest.raises(InternalError):
        logger.begin(tool="pve_t", tier="lifecycle", args={"vmid": 100}, correlation_id=CID)
    logger.close()
    attempt, outcome = _lines(audit_path)
    assert attempt["event"] == "attempt"
    assert outcome["event"] == "outcome"
    assert outcome["outcome"] == "error"
    assert outcome["error_code"] == "internal_error"
    assert outcome["duration_ms"] is None
    assert outcome["correlation_id"] == CID


def test_file_failure_does_not_compensate(audit_path: Path) -> None:
    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=False)
    logger.close()
    logger._fd = os.open(os.devnull, os.O_RDONLY)
    try:
        with pytest.raises(InternalError):
            logger.begin(tool="pve_t", tier="lifecycle", args={}, correlation_id=CID)
    finally:
        logger.close()
    assert audit_path.read_bytes() == b""


@pytest.mark.parametrize(("mode", "warned"), [(0o700, False), (0o770, True), (0o1777, True)])
def test_shared_directory_warning_au3(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, mode: int, warned: bool
) -> None:
    directory = tmp_path / "logs"
    directory.mkdir()
    directory.chmod(mode)
    try:
        with caplog.at_level("WARNING", logger="proxmox_mcp.audit"):
            AuditLogger(tls_verify=True, path=directory / "a.jsonl", to_stderr=False).close()
    finally:
        directory.chmod(0o700)
    assert any("group- or world-writable" in r.getMessage() for r in caplog.records) is warned
