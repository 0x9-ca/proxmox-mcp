"""Adversarial tests for `proxmox_mcp.audit` (T-024; SR-27, SR-31, SR-34, D-07, T-032 AU-1..AU-3).

QA-owned. The developer's own tests live in ``test_audit_dev.py``. This file
attacks the record format (log injection, size), the file handling (modes,
symlinks, owners, FIFOs), secret masking and the D-07 failure policy.
"""

from __future__ import annotations

import json
import logging
import os
import stat
import sys
import threading
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest
from tests.fakes.canary import LeakChecker, SecretCanary
from tests.fixtures.hostile import all_hostile_strings, forbidden_chars, params

from proxmox_mcp import audit, logsetup
from proxmox_mcp.audit import (
    ARGS_MAX_ITEMS,
    LIST_MAX_ITEMS,
    VALUE_MAX,
    AuditLogger,
    Outcome,
)
from proxmox_mcp.errors import ConfigError, InternalError, PolicyDenied, UpstreamError

TOKEN_ID = "mcp@pve!qa-canary"  # noqa: S105 - token ID, not a secret
CID = "0123456789abcdef0123456789abcdef"
KEYS = {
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
    "confirmation",
    "tls_verify",
}

MakeLogger = Callable[..., tuple[AuditLogger, Path]]


@pytest.fixture(autouse=True)
def _forget_secrets() -> Iterator[None]:
    yield
    logsetup._clear_registered_secrets()


@pytest.fixture
def make_logger(tmp_path: Path) -> Iterator[MakeLogger]:
    made: list[AuditLogger] = []

    def make(**kwargs: Any) -> tuple[AuditLogger, Path]:
        path = kwargs.pop("path", tmp_path / "audit.log")
        kwargs.setdefault("tls_verify", True)
        kwargs.setdefault("token_id", TOKEN_ID)
        kwargs.setdefault("to_stderr", False)
        lg = AuditLogger(path=path, **kwargs)
        made.append(lg)
        return lg, path

    yield make
    for lg in made:
        lg.close()


def records(path: Path) -> list[dict[str, Any]]:
    raw = path.read_bytes()
    assert raw == b"" or raw.endswith(b"\n")
    raw.decode("ascii")  # ensure_ascii: nothing else reaches the file
    lines = raw.decode("ascii").split("\n")[:-1]
    out = []
    for line in lines:
        rec = json.loads(line)
        assert set(rec) == KEYS, sorted(set(rec) ^ KEYS)
        out.append(rec)
    return out


def all_strings(obj: object) -> Iterator[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, Mapping):
        for k, v in obj.items():
            yield str(k)
            yield from all_strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from all_strings(v)


def one_call(lg: AuditLogger, **overrides: Any) -> bool:
    kw: dict[str, Any] = {
        "tool": "vm_start",
        "tier": "lifecycle",
        "args": {"node": "pve1", "vmid": 100},
        "target": "pve1/qemu/100",
        "correlation_id": CID,
    }
    finish_kw = overrides.pop("finish", {})
    kw.update(overrides)
    call = lg.begin(**kw)
    return call.finish(finish_kw.pop("outcome", Outcome.SUCCESS), **finish_kw)


# ---------------------------------------------------------------- schema - SR-31


def test_outcome_values_are_exactly_sr31() -> None:
    assert {o.value for o in Outcome} == {"success", "error", "denied", "declined", "rate_limited"}


def test_attempt_and_outcome_records(
    make_logger: MakeLogger, capfd: pytest.CaptureFixture[str]
) -> None:
    lg, path = make_logger()
    call = lg.begin(
        tool="vm_start",
        tier="lifecycle",
        args={"node": "pve1", "vmid": 100},
        target="pve1/qemu/100",
        correlation_id=CID,
    )
    assert (
        call.finish(
            Outcome.SUCCESS,
            upid="UPID:pve1:0000ABCD:00012345:65A1B2C3:qmstart:100:mcp@pve!qa:",
            http_status=200,
        )
        is False
    )
    assert call.audit_degraded is False
    # A file-only logger (to_stderr=False) writes nothing to either stream.
    out, err = capfd.readouterr()
    assert out == ""
    assert err == ""
    attempt, outcome = records(path)
    assert attempt["event"] == "attempt"
    assert attempt["outcome"] is None
    assert attempt["duration_ms"] is None
    assert attempt["upid"] is None
    assert outcome["event"] == "outcome"
    assert outcome["outcome"] == "success"
    assert isinstance(outcome["duration_ms"], int)
    assert outcome["duration_ms"] >= 0
    for rec in (attempt, outcome):
        assert rec["correlation_id"] == CID
        assert rec["tool"] == "vm_start"
        assert rec["tier"] == "lifecycle"
        assert rec["target"] == "pve1/qemu/100"
        assert rec["token_id"] == TOKEN_ID
        assert rec["tls_verify"] is True
        assert rec["ts"].endswith("Z")
        assert rec["args"] == {"node": "pve1", "vmid": 100}
    assert outcome["upid"].startswith("UPID:pve1:")
    assert outcome["http_status"] == 200


@pytest.mark.parametrize("outcome", list(Outcome))
def test_refused_writes_outcome_only(make_logger: MakeLogger, outcome: Outcome) -> None:
    lg, path = make_logger()
    lg.refused(
        tool="vm_delete",
        tier="destructive",
        args={"vmid": 100},
        correlation_id=CID,
        outcome=outcome,
        error=PolicyDenied(),
    )
    (rec,) = records(path)
    assert rec["event"] == "outcome"
    assert rec["outcome"] == outcome.value
    assert rec["error_code"] == "policy_denied"


def test_tls_verify_false_in_every_record(make_logger: MakeLogger) -> None:
    lg, path = make_logger(tls_verify=False)
    one_call(lg)
    lg.refused(tool="t", tier="read", args={}, correlation_id=CID)
    assert [r["tls_verify"] for r in records(path)] == [False, False, False]


def test_finish_is_idempotent(make_logger: MakeLogger) -> None:
    lg, path = make_logger()
    call = lg.begin(tool="t", tier="lifecycle", args={}, correlation_id=CID)
    assert call.finish(Outcome.SUCCESS) is False
    assert call.finish(Outcome.ERROR) is False
    assert [r["event"] for r in records(path)] == ["attempt", "outcome"]


def test_error_code_from_error_and_http_status(make_logger: MakeLogger) -> None:
    lg, path = make_logger()
    one_call(lg, finish={"outcome": Outcome.ERROR, "error": UpstreamError(status=500)})
    rec = records(path)[-1]
    assert rec["error_code"] == "upstream_error"
    assert rec["http_status"] == 500


@pytest.mark.parametrize("status", [True, False, 0, 99, 600, -1, 10**30])
def test_bogus_http_status_dropped(make_logger: MakeLogger, status: int) -> None:
    lg, path = make_logger()
    assert one_call(lg, finish={"http_status": status}) is False
    assert records(path)[-1]["http_status"] is None


def test_bogus_error_code_normalized(make_logger: MakeLogger) -> None:
    class Weird(PolicyDenied):
        code = 'x"\n{"event":"forged"}'

    lg, path = make_logger()
    lg.refused(tool="t", tier="read", args={}, correlation_id=CID, error=Weird())
    assert records(path)[-1]["error_code"] == "unknown"


# ---------------------------------------------------------------- injection


@pytest.mark.parametrize("item", params(all_hostile_strings()))
def test_hostile_strings_cannot_forge_records(make_logger: MakeLogger, item: object) -> None:
    value: str = getattr(item, "value")  # noqa: B009 - HostileString
    lg, path = make_logger()
    one_call(
        lg,
        tool=f"vm_start{value}",
        tier=f"lifecycle{value}",
        target=f"pve1/qemu/100{value}",
        correlation_id=f"{CID}{value}",
        args={"name": value, f"k{value}": [value], "nested": {"d": value}},
        finish={"upid": f"UPID:{value}"},
    )
    recs = records(path)
    assert len(recs) == 2
    for rec in recs:
        for text in all_strings(rec):
            assert forbidden_chars(text) == [], (text, forbidden_chars(text))
            assert len(text) <= VALUE_MAX


def test_forged_newline_vm_name_adds_no_line(make_logger: MakeLogger) -> None:
    forged = json.dumps({"event": "outcome", "outcome": "success", "tool": "vm_delete"})
    lg, path = make_logger()
    for sep in ("\n", "\r\n", "\r", "\u2028", "\u2029", "\x85", "\x0b", "\x0c", "\x1c"):
        one_call(
            lg,
            target=f"pve1/qemu/100{sep}{forged}",
            args={"name": f"web{sep}{forged}"},
        )
    recs = records(path)
    assert len(recs) == 18
    raw = path.read_bytes()
    assert all(b < 0x80 for b in raw)  # ensure_ascii: no raw U+2028, NEL, CR or LF in content
    assert raw.count(b"\n") == 18
    assert not any(r["tool"] == "vm_delete" for r in recs)


def test_hostile_keys_in_args(make_logger: MakeLogger) -> None:
    lg, path = make_logger()
    one_call(lg, args={'"}\n{"event":"forged': 1, "\x1b[2J": 2, "k" * 1000: 3})
    attempt = records(path)[0]
    assert all(len(k) <= 64 for k in attempt["args"])
    assert all(forbidden_chars(k) == [] for k in attempt["args"])


# ---------------------------------------------------------------- size bounds


def test_huge_values_are_capped(make_logger: MakeLogger) -> None:
    lg, path = make_logger()
    big = "A" * 5_000_000
    one_call(
        lg,
        tool=big,
        target=big,
        correlation_id=big,
        args={f"k{i}": big for i in range(200)}
        | {"list": list(range(10_000)), "deep": {"a": {"b": {"c": {"d": 1}}}}},
        finish={"upid": big},
    )
    raw = path.read_bytes()
    assert len(raw) < 64 * 1024
    attempt = records(path)[0]
    assert len(attempt["args"]) <= ARGS_MAX_ITEMS + 1
    assert all(len(s) <= VALUE_MAX for s in all_strings(attempt))


def test_lists_and_nesting_capped(make_logger: MakeLogger) -> None:
    lg, path = make_logger()
    one_call(lg, args={"list": list(range(1000)), "deep": {"a": {"b": {"c": 1}}}})
    args = records(path)[0]["args"]
    assert len(args["list"]) <= LIST_MAX_ITEMS + 1
    assert "c" not in json.dumps(args["deep"])


@pytest.mark.parametrize(
    "value",
    [10**5000, -(10**5000), float("inf"), float("nan"), b"\xff\x00bytes", object(), {1, 2}],
    ids=["huge-int", "huge-negative-int", "inf", "nan", "bytes", "object", "set"],
)
def test_odd_arg_values_never_break_a_record(make_logger: MakeLogger, value: object) -> None:
    lg, path = make_logger()
    assert one_call(lg, args={"v": value}) is False
    assert len(records(path)) == 2


def test_unknown_objects_are_typed_not_repred(make_logger: MakeLogger) -> None:
    class Leaky:
        def __repr__(self) -> str:
            return "LEAKY-REPR-ZQXJ7MARK"

        __str__ = __repr__

    lg, path = make_logger()
    one_call(lg, args={"obj": Leaky()})
    assert b"ZQXJ7MARK" not in path.read_bytes()


# ---------------------------------------------------------------- secrets


def test_sensitive_keys_masked(
    make_logger: MakeLogger, secret_canary: SecretCanary, leak_check: LeakChecker
) -> None:
    s = secret_canary.secret
    lg, path = make_logger(to_stderr=True)
    one_call(
        lg,
        args={
            "password": s,
            "token": s,
            "secret": s,
            "cipassword": s,
            "nested": {"api_token": s, "Password": s},
            "list": [{"token": s}],
            "note": f"Authorization: PVEAPIToken={secret_canary.token_id}={s}",
        },
    )
    leak_check.check(files=[path])


def test_registered_secret_masked_anywhere(
    make_logger: MakeLogger, secret_canary: SecretCanary, leak_check: LeakChecker
) -> None:
    logsetup.register_redaction_literal(secret_canary.secret)
    s = secret_canary.secret
    lg, path = make_logger(to_stderr=True)
    one_call(
        lg,
        tool=f"t{s}",
        target=f"pve1/{s}",
        correlation_id=s,
        args={"description": s, s: 1, "upper": s.upper(), "nodash": s.replace("-", "")},
        finish={"upid": s},
    )
    leak_check.check(files=[path])


def test_token_id_logged_but_never_the_secret(
    make_logger: MakeLogger, secret_canary: SecretCanary, leak_check: LeakChecker
) -> None:
    lg, path = make_logger(token_id=secret_canary.token_id)
    one_call(lg)
    assert records(path)[0]["token_id"] == secret_canary.token_id
    leak_check.check(files=[path])


@pytest.mark.parametrize(
    "hook",
    [
        lambda a: dict.fromkeys(a, "unmasked") | dict(a),  # tries to undo masking
        lambda a: 1 / 0,  # raises
        lambda a: "not a mapping",
        lambda a: None,
        lambda a: {object(): "x", **a},
    ],
)
def test_redaction_hook_cannot_unmask(
    make_logger: MakeLogger, secret_canary: SecretCanary, hook: Callable[[Any], Any]
) -> None:
    lg, path = make_logger(redaction_hook=hook)
    assert one_call(lg, args={"password": secret_canary.secret}) is False
    raw = path.read_text(encoding="ascii")
    assert not secret_canary.find(raw)
    assert len(records(path)) == 2


# ---------------------------------------------------------------- destinations - SR-34


def test_nothing_on_stdout(make_logger: MakeLogger, capfd: pytest.CaptureFixture[str]) -> None:
    lg, path = make_logger(to_stderr=True)
    one_call(lg)
    lg.refused(tool="t", tier="read", args={}, correlation_id=CID)
    out, err = capfd.readouterr()
    assert out == ""
    lines = err.strip().splitlines()
    assert len(lines) == 3
    assert all(set(json.loads(x)) == KEYS for x in lines)
    assert len(records(path)) == 3


def test_stderr_only_logger(capfd: pytest.CaptureFixture[str]) -> None:
    lg = AuditLogger(tls_verify=True)
    one_call(lg)
    out, err = capfd.readouterr()
    assert out == ""
    assert len(err.strip().splitlines()) == 2


def test_no_destination_is_a_config_error() -> None:
    with pytest.raises(ConfigError):
        AuditLogger(tls_verify=True, to_stderr=False)


# ---------------------------------------------------------------- the file


def test_new_file_is_0600_even_with_open_umask(make_logger: MakeLogger) -> None:
    old = os.umask(0)
    try:
        lg, path = make_logger()
    finally:
        os.umask(old)
    one_call(lg)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_existing_content_is_appended_not_truncated(
    make_logger: MakeLogger, tmp_path: Path
) -> None:
    path = tmp_path / "audit.log"
    path.write_text('{"old": 1}\n')
    path.chmod(0o600)
    lg, _ = make_logger(path=path)
    one_call(lg)
    assert path.read_text().startswith('{"old": 1}\n')
    assert path.read_text().count("\n") == 3


def test_file_opened_append_only(make_logger: MakeLogger) -> None:
    lg, _ = make_logger()
    fd = lg._fd
    assert fd is not None
    import fcntl

    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    assert flags & os.O_APPEND
    assert flags & os.O_ACCMODE == os.O_WRONLY
    assert fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC


@pytest.mark.parametrize("mode", [0o640, 0o644, 0o604, 0o660, 0o606, 0o666, 0o610, 0o601])
def test_existing_shared_file_rejected_and_unchanged(
    make_logger: MakeLogger, tmp_path: Path, mode: int
) -> None:
    path = tmp_path / "audit.log"
    path.write_text("")
    path.chmod(mode)
    with pytest.raises(ConfigError, match="0600"):
        make_logger(path=path)
    assert stat.S_IMODE(path.stat().st_mode) == mode  # never chmod'ed by us


@pytest.mark.parametrize("mode", [0o600, 0o200])
def test_existing_private_file_accepted(make_logger: MakeLogger, tmp_path: Path, mode: int) -> None:
    path = tmp_path / "audit.log"
    path.write_text("")
    path.chmod(mode)
    lg, _ = make_logger(path=path)
    one_call(lg)
    path.chmod(0o600)
    assert len(records(path)) == 2


def test_symlink_rejected(make_logger: MakeLogger, tmp_path: Path) -> None:
    target = tmp_path / "real.log"
    target.write_text("")
    target.chmod(0o600)
    link = tmp_path / "audit.log"
    link.symlink_to(target)
    with pytest.raises(ConfigError):
        make_logger(path=link)
    assert target.read_text() == ""


def test_dangling_symlink_not_followed_to_create(make_logger: MakeLogger, tmp_path: Path) -> None:
    target = tmp_path / "created-by-attacker-link.log"
    link = tmp_path / "audit.log"
    link.symlink_to(target)
    with pytest.raises(ConfigError):
        make_logger(path=link)
    assert not target.exists()


@pytest.mark.parametrize("target", ["/dev/null", "/dev/zero"])
def test_device_rejected(make_logger: MakeLogger, target: str) -> None:
    if not os.access(target, os.W_OK):
        pytest.skip(f"{target} not writable")
    with pytest.raises(ConfigError):
        make_logger(path=Path(target))


def test_directory_rejected(make_logger: MakeLogger, tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        make_logger(path=tmp_path)


def test_missing_parent_rejected(make_logger: MakeLogger, tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        make_logger(path=tmp_path / "missing" / "audit.log")


def test_other_owner_rejected(make_logger: MakeLogger, monkeypatch: pytest.MonkeyPatch) -> None:
    real = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: real + 1)
    with pytest.raises(ConfigError, match="owned"):
        make_logger()


def test_fifo_does_not_hang_startup(tmp_path: Path) -> None:
    """An existing FIFO at the audit path must be refused, not block startup forever."""
    fifo = tmp_path / "audit.log"
    os.mkfifo(fifo, 0o600)
    result: list[BaseException | None] = []

    def run() -> None:
        try:
            AuditLogger(tls_verify=True, path=fifo, to_stderr=False).close()
        except BaseException as exc:  # noqa: BLE001 - recorded for the assertion
            result.append(exc)
        else:
            result.append(None)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(timeout=3)
    if worker.is_alive():
        # Unblock the writer, then fail.
        fd = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
        worker.join(timeout=3)
        os.close(fd)
        pytest.fail("AuditLogger blocked opening a FIFO (open without O_NONBLOCK)")
    assert isinstance(result[0], ConfigError)


@pytest.mark.parametrize(
    ("mode", "warned"),
    [(0o700, False), (0o750, False), (0o770, True), (0o777, True), (0o1777, True)],
)
def test_shared_parent_directory_warned(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, mode: int, warned: bool
) -> None:
    """AU-3."""
    d = tmp_path / "logs"
    d.mkdir()
    d.chmod(mode)
    caplog.set_level(logging.WARNING)
    AuditLogger(tls_verify=True, path=d / "audit.log", to_stderr=False).close()
    # The warning is an event from the audit logger, checked by level and logger name.
    events = [
        r for r in caplog.records if r.name == "proxmox_mcp.audit" and r.levelno >= logging.WARNING
    ]
    assert bool(events) is warned


# ---------------------------------------------------------------- D-07 failure policy


def _fail_writes(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(fd: int, data: bytes) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(audit, "_write_all", boom)


def test_attempt_write_failure_fails_closed(
    make_logger: MakeLogger, monkeypatch: pytest.MonkeyPatch
) -> None:
    lg, _ = make_logger()
    _fail_writes(monkeypatch)
    with pytest.raises(InternalError) as info:
        lg.begin(tool="t", tier="lifecycle", args={}, correlation_id=CID)
    assert "No space" not in str(info.value)


def test_refused_write_failure_raises(
    make_logger: MakeLogger, monkeypatch: pytest.MonkeyPatch
) -> None:
    lg, _ = make_logger()
    _fail_writes(monkeypatch)
    with pytest.raises(InternalError):
        lg.refused(tool="t", tier="read", args={}, correlation_id=CID)


def test_outcome_write_failure_degrades(
    make_logger: MakeLogger, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    lg, _ = make_logger()
    call = lg.begin(tool="t", tier="lifecycle", args={}, correlation_id=CID)
    _fail_writes(monkeypatch)
    assert call.finish(Outcome.SUCCESS) is True
    assert call.audit_degraded is True
    assert call.finish(Outcome.SUCCESS) is True
    out, err = capfd.readouterr()
    assert out == ""
    assert err.count("AUDIT LOG WRITE FAILED") == 1
    assert CID in err


def test_degraded_banner_ignores_logging_config(
    make_logger: MakeLogger, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    lg, _ = make_logger()
    call = lg.begin(tool="t", tier="lifecycle", args={}, correlation_id=CID)
    _fail_writes(monkeypatch)
    logging.disable(logging.CRITICAL)
    try:
        assert call.finish(Outcome.SUCCESS) is True
    finally:
        logging.disable(logging.NOTSET)
    assert "AUDIT LOG WRITE FAILED" in capfd.readouterr().err


@pytest.mark.parametrize(
    "breakage",
    [
        "clock",
        "json",
        "redact",
        "bad outcome",
        "non-str tool",
        "non-str upid",
        "memory",
    ],
)
def test_any_exception_in_finish_degrades(
    make_logger: MakeLogger,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
    breakage: str,
) -> None:
    """AU-1: no exception from building the outcome record escapes ``finish``."""
    lg, _ = make_logger()
    call = lg.begin(tool="t", tier="lifecycle", args={}, correlation_id=CID)
    kwargs: dict[str, Any] = {}
    outcome: Any = Outcome.SUCCESS

    def raiser(exc: BaseException) -> Callable[..., Any]:
        def f(*a: object, **k: object) -> Any:
            raise exc

        return f

    if breakage == "clock":
        monkeypatch.setattr(audit, "_now_iso", raiser(RuntimeError("clock")))
    elif breakage == "json":
        monkeypatch.setattr(json, "dumps", raiser(ValueError("Exceeds the limit")))
    elif breakage == "redact":
        monkeypatch.setattr(audit, "redact_text", raiser(TypeError("redact")))
    elif breakage == "bad outcome":
        outcome = "bogus"
    elif breakage == "non-str tool":
        call._tool = 12345  # type: ignore[assignment]
    elif breakage == "non-str upid":
        kwargs["upid"] = 12345
    elif breakage == "memory":
        monkeypatch.setattr(audit, "_now_iso", raiser(MemoryError()))
    assert call.finish(outcome, **kwargs) is True
    assert "AUDIT LOG WRITE FAILED" in capfd.readouterr().err


def test_two_destinations_partial_write_closes_attempt(
    make_logger: MakeLogger, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AU-2: file took the attempt, stderr failed: the file also gets an error outcome."""

    class BrokenStderr:
        def write(self, _: str) -> int:
            raise OSError(5, "EIO")

        def flush(self) -> None:
            raise OSError(5, "EIO")

    lg, path = make_logger(to_stderr=True)
    monkeypatch.setattr(sys, "stderr", BrokenStderr())
    with pytest.raises(InternalError):
        lg.begin(tool="vm_stop", tier="lifecycle", args={}, correlation_id=CID)
    monkeypatch.undo()
    attempt, outcome = records(path)
    assert attempt["event"] == "attempt"
    assert outcome["event"] == "outcome"
    assert outcome["outcome"] == "error"
    assert outcome["error_code"] == "internal_error"
    assert outcome["duration_ms"] is None
    assert outcome["correlation_id"] == CID


def test_close_is_idempotent_and_later_writes_fail_closed(make_logger: MakeLogger) -> None:
    lg, path = make_logger()
    lg.close()
    lg.close()
    # With no file and no stderr, nothing is written; it must not crash or write to stdout.
    lg.begin(tool="t", tier="lifecycle", args={}, correlation_id=CID)
    assert path.read_bytes() == b""


# ---------------------------------------------------------------- concurrency


def test_concurrent_writers_never_interleave(make_logger: MakeLogger) -> None:
    lg, path = make_logger()
    big = "x" * 200

    def work(n: int) -> None:
        for i in range(50):
            call = lg.begin(
                tool=f"t{n}", tier="lifecycle", args={"i": i, "pad": big}, correlation_id=CID
            )
            call.finish(Outcome.SUCCESS)

    threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    recs = records(path)
    assert len(recs) == 800


def test_two_loggers_on_one_file_append(make_logger: MakeLogger, tmp_path: Path) -> None:
    path = tmp_path / "audit.log"
    a, _ = make_logger(path=path)
    b, _ = make_logger(path=path)
    one_call(a)
    one_call(b)
    one_call(a)
    assert len(records(path)) == 6
