"""Self-tests for the secret-canary helpers (tests/fakes/canary.py)."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

import pytest
from pydantic import BaseModel

from tests.fakes.canary import LeakChecker, SecretCanary, assert_no_leak

log = logging.getLogger("proxmox_mcp.test")


def test_canary_is_unique_and_uuid_shaped(secret_canary: SecretCanary) -> None:
    other = SecretCanary.new()
    assert secret_canary.secret != other.secret
    assert [len(g) for g in secret_canary.secret.split("-")] == [8, 4, 4, 4, 12]
    assert secret_canary.header_value == (
        f"PVEAPIToken={secret_canary.token_id}={secret_canary.secret}"
    )


def test_find_catches_fragments_and_case(secret_canary: SecretCanary) -> None:
    s = secret_canary.secret
    assert secret_canary.find("nothing here") == []
    assert s in secret_canary.find(f"x{s}x")
    assert s in secret_canary.find(s.upper())
    assert secret_canary.find(s.replace("-", ""))
    assert secret_canary.find("...clipped " + s[-12:])  # last hex group alone


def test_write_secret_file(secret_canary: SecretCanary, tmp_path: Path) -> None:
    path = secret_canary.write_secret_file(tmp_path)
    assert path.read_text() == secret_canary.secret + "\n"
    assert path.stat().st_mode & 0o777 == 0o600
    loose = secret_canary.write_secret_file(tmp_path, "loose", mode=0o644)
    assert loose.stat().st_mode & 0o777 == 0o644


def test_clean_run_passes(leak_check: LeakChecker, secret_canary: SecretCanary) -> None:
    log.debug("token id %s loaded", secret_canary.token_id)  # the token id is not secret
    sys.stderr.write("startup ok\n")
    leak_check.check({"result": "ok", "items": [1, 2]})


class _Result(BaseModel):
    text: str


@pytest.mark.parametrize(
    "where",
    ["stdout", "stderr", "log_msg", "log_args", "log_exc", "log_extra", "result", "model", "exc"],
)
@pytest.mark.allow_secret_output  # plants the canary in logs on purpose
def test_leaks_are_detected(
    leak_check: LeakChecker, secret_canary: SecretCanary, where: str
) -> None:
    s = secret_canary.secret
    result: object = None
    if where == "stdout":
        sys.stdout.write(f"oops {s}\n")
    elif where == "stderr":
        sys.stderr.write(f"oops {s}\n")
    elif where == "log_msg":
        log.debug("header %s", "x" + s)
    elif where == "log_args":
        log.info("config: %r", {"secret": s})
    elif where == "log_exc":
        try:
            raise ValueError(s)  # noqa: TRY301 - exercising exc_info capture
        except ValueError:
            log.exception("failed")
    elif where == "log_extra":
        log.warning("request", extra={"headers": {"Authorization": "Bearer " + s}})
    elif where == "result":
        result = {"content": [{"type": "text", "text": f"error: {s[:23]}"}]}  # truncated leak
    elif where == "model":
        result = _Result(text=s)
    else:
        try:
            raise RuntimeError("wrapped") from KeyError(s)  # noqa: TRY301
        except RuntimeError as exc:
            result = exc
    with pytest.raises(AssertionError, match="secret canary leaked"):
        leak_check.check(result)


def test_auth_marker_detected(leak_check: LeakChecker) -> None:
    sys.stderr.write("Authorization: PVEAPIToken=***\n")
    with pytest.raises(AssertionError, match="Authorization header marker"):
        leak_check.check()
    leak_check.check(forbid_auth_marker=False)


def test_file_leak_detected(
    leak_check: LeakChecker, secret_canary: SecretCanary, tmp_path: Path
) -> None:
    audit = tmp_path / "audit.jsonl"
    audit.write_text('{"event":"attempt"}\n')
    leak_check.check(files=[audit])
    audit.write_text(f'{{"token":"{secret_canary.secret}"}}\n')
    with pytest.raises(AssertionError, match="file"):
        leak_check.check(files=[audit])


def test_assert_no_leak_standalone(secret_canary: SecretCanary) -> None:
    assert_no_leak(secret_canary, "fine", {"a": [1, b"bytes"]}, ValueError("x"))
    with pytest.raises(AssertionError):
        assert_no_leak(secret_canary, [{"deep": (b"..." + secret_canary.secret.encode(),)}])


def test_broken_repr_does_not_hide_leak(secret_canary: SecretCanary) -> None:
    class Broken:
        def __init__(self) -> None:
            self.payload = secret_canary.secret

        def __repr__(self) -> str:
            raise RuntimeError

    with pytest.raises(AssertionError):
        assert_no_leak(secret_canary, Broken())
