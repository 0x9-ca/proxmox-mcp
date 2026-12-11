"""Developer unit tests for proxmox_mcp.audit (T-015; SR-27, SR-31, SR-34)."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator, Mapping
from pathlib import Path

import pytest
from tests.fakes.canary import LeakChecker, SecretCanary

from proxmox_mcp import audit, logsetup
from proxmox_mcp.audit import (
    ARGS_MAX_ITEMS,
    LIST_MAX_ITEMS,
    VALUE_MAX,
    AuditLogger,
    Outcome,
)
from proxmox_mcp.errors import InternalError, TargetNotAllowed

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
    "confirmation",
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


@pytest.mark.parametrize("outcome", list(Outcome))
def test_all_outcomes(audit_path: Path, outcome: Outcome) -> None:
    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=False)
    call = logger.begin(tool="pve_t", tier="lifecycle", args={}, correlation_id=CID)
    call.finish(outcome)
    logger.close()
    assert _lines(audit_path)[-1]["outcome"] == outcome.value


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


# ---------------------------------------------------------------- injection and size


def _string_leaves(obj: object) -> Iterator[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, Mapping):
        for k, v in obj.items():
            yield from _string_leaves(k)
            yield from _string_leaves(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _string_leaves(v)


def test_values_capped(audit_path: Path) -> None:
    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=False)
    big = "A" * 100_000
    args: dict[str, object] = {f"k{i}": big for i in range(ARGS_MAX_ITEMS + 10)}
    args["k0"] = list(range(LIST_MAX_ITEMS * 4))
    args["k1"] = {"deep": {"deeper": {"deepest": 1}}}
    _start(logger, args=args, target=big, upid=big)
    logger.close()
    raw = audit_path.read_bytes()
    # The input is over 4 MB; an uncapped record would be far larger than this bound.
    assert len(raw) < 64 * 1024
    rec = _lines(audit_path)[0]
    recorded = rec["args"]
    assert isinstance(recorded, dict)
    assert len(recorded) <= ARGS_MAX_ITEMS + 1
    k0 = recorded["k0"]
    assert isinstance(k0, list)
    assert len(k0) <= LIST_MAX_ITEMS + 1
    assert "deepest" not in json.dumps(recorded)  # nesting beyond the depth cap is dropped
    assert all(len(s) <= VALUE_MAX for s in _string_leaves(rec))
    target = rec["target"]
    assert isinstance(target, str)
    assert target != big
    assert target.startswith("A")


def test_unknown_objects_recorded_by_type_only(audit_path: Path) -> None:
    class Leaky:
        def __repr__(self) -> str:
            return "LEAK-CONTENT-7f3a"

    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=False)
    _start(logger, args={"o": Leaky(), "f": float("nan"), "g": 1.5, "b": b"bytes", "n": None})
    logger.close()
    raw = audit_path.read_text(encoding="ascii")
    assert "LEAK-CONTENT-7f3a" not in raw
    args = _lines(audit_path)[0]["args"]
    assert isinstance(args, dict)
    assert "Leaky" in str(args["o"])  # the type is recorded, the content is not
    assert args["f"] is None
    assert args["g"] == 1.5
    assert isinstance(args["b"], str)
    assert args["n"] is None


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


def test_both_destinations(audit_path: Path, capfd: pytest.CaptureFixture[str]) -> None:
    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=True)
    _start(logger)
    logger.close()
    out, err = capfd.readouterr()
    assert out == ""
    assert err.encode("ascii") == audit_path.read_bytes()


def test_missing_stderr_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys

    logger = AuditLogger(tls_verify=True)
    monkeypatch.setattr(sys, "stderr", None)
    with pytest.raises(InternalError):
        logger.begin(tool="pve_t", tier="lifecycle", args={}, correlation_id=CID)


def _break_file(logger: AuditLogger) -> None:
    logger.close()
    logger._fd = os.open(os.devnull, os.O_RDONLY)  # writes now fail with EBADF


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


# ---------------------------------------------------------------- D-09 findings


def test_file_failure_refuses_call_and_reports_nothing(
    audit_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    """The file write fails (disk full) while stderr works: the attempt is refused (D-07)."""

    def disk_full(fd: int, data: bytes) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(audit, "_write_all", disk_full)
    logger = AuditLogger(tls_verify=True, path=audit_path, to_stderr=True)
    try:
        with pytest.raises(InternalError):
            logger.begin(tool="pve_t", tier="lifecycle", args={}, correlation_id=CID)
    finally:
        logger.close()
    # The attempt was never written, so it must not appear on stderr either.
    assert capfd.readouterr().err == ""
