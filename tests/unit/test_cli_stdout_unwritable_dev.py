"""A command whose standard output cannot be written ends with status 74 (T-231; T201-3).

``>/dev/full`` gives ``ENOSPC`` on every write. Before, a command ended with "internal error"
and then with status 120 from the interpreter's own flush, and ``token import`` had
stored its files by then without saying so. Now: one message, status 74, no traceback,
and the files of a writing command are whole and named.
"""

from __future__ import annotations

import errno
import os
import subprocess
import sys
from pathlib import Path

import pytest
from tests.fakes.canary import LeakChecker

from proxmox_mcp import cli
from proxmox_mcp.__main__ import main
from proxmox_mcp.cli import emit as emit_module
from proxmox_mcp.server import ExitCode

SECRET = "00000000-1111-2222-3333-444444444444"  # noqa: S105 - test data
URL = "https://pve.test:8006"
TOKEN_ID = "mcp@pve!read"  # noqa: S105 - token ID, not a secret

needs_dev_full = pytest.mark.skipif(not Path("/dev/full").exists(), reason="no /dev/full")


def run_full(*argv: str, home: Path, data: str = "") -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("PROXMOX_MCP_")}
    env["HOME"] = str(home)
    with Path("/dev/full").open("w") as full:
        return subprocess.run(  # noqa: S603 - fixed argv of this project
            [sys.executable, "-I", "-m", "proxmox_mcp", *argv],
            input=data,
            stdout=full,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            cwd=home,
            timeout=60,
            check=False,
        )


def assert_clean(done: subprocess.CompletedProcess[str]) -> None:
    assert done.returncode == ExitCode.OUTPUT, done.stderr
    assert "cannot write to standard output" in done.stderr or "cannot write the report" in (
        done.stderr
    )
    assert "internal error" not in done.stderr
    assert "Exception ignored" not in done.stderr
    assert "Traceback" not in done.stderr


@needs_dev_full
def test_doctor_ends_with_74(tmp_path: Path) -> None:
    assert_clean(run_full("doctor", "--config", str(tmp_path / "none.toml"), home=tmp_path))


@needs_dev_full
def test_doctor_json_ends_with_74(tmp_path: Path) -> None:
    assert_clean(run_full("doctor", "--json", "--config", str(tmp_path / "x.toml"), home=tmp_path))


@needs_dev_full
def test_token_import_leaves_a_whole_set_and_names_it(tmp_path: Path) -> None:
    keys = tmp_path / "keys"
    done = run_full(
        *("token", "import", "--name", "lab", "--from", "stdin", "--token-id", TOKEN_ID),
        *("--base-url", URL, "--dir", str(keys)),
        home=tmp_path,
        data=SECRET,
    )
    assert_clean(done)
    assert sorted(p.name for p in keys.iterdir()) == ["lab.intent", "lab.toml", "token-lab.secret"]
    assert (keys / "token-lab.secret").read_text() == SECRET
    assert "The files were written, all of them" in done.stderr
    assert str(keys / "lab.toml") in done.stderr
    assert SECRET not in done.stderr


@needs_dev_full
def test_init_names_its_files_too(tmp_path: Path) -> None:
    keys = tmp_path / "keys"
    done = run_full(
        *("init", "--non-interactive", "--name", "lab", "--from", "stdin", "--token-id", TOKEN_ID),
        *("--base-url", URL, "--dir", str(keys)),
        home=tmp_path,
        data=SECRET,
    )
    assert_clean(done)
    assert sorted(p.name for p in keys.iterdir()) == ["lab.intent", "lab.toml", "token-lab.secret"]
    assert "The files were written, all of them" in done.stderr


class _Full:
    def write(self, _text: str) -> int:
        raise OSError(errno.ENOSPC, "No space left on device")

    def flush(self) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")


@pytest.mark.parametrize(
    "failure", [OSError(errno.ENOSPC, "full"), BrokenPipeError(), ValueError()]
)
def test_in_process_status_and_message(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    leak_check: LeakChecker,
    failure: BaseException,
) -> None:
    class Broken(_Full):
        def write(self, _text: str) -> int:
            raise failure

    abandoned: list[bool] = []
    monkeypatch.setattr(sys, "stdout", Broken())
    monkeypatch.setattr(cli, "abandon_stdout", lambda: abandoned.append(True))
    assert main(["doctor", "--config", str(tmp_path / "none.toml")]) == ExitCode.OUTPUT
    assert abandoned == [True]  # the interpreter's own flush is made harmless
    leak_check.check()
    assert "cannot write to standard output" in leak_check.stderr


def test_emit_is_still_the_only_writer_and_names_one_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdout", _Full())
    with pytest.raises(emit_module.OutputError):
        emit_module.emit("x")


def test_the_status_is_in_the_documented_table() -> None:
    docs = Path(__file__).resolve().parents[2] / "docs" / "CONFIGURATION.md"
    text = docs.read_text()
    assert text.count("| 74 |") >= 3  # doctor, token import and init


def test_abandon_points_descriptor_one_at_the_null_device(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, tuple[object, ...]]] = []
    real_open = os.open

    def record_open(path: str, flags: int, *rest: int) -> int:
        calls.append(("open", (path,)))
        return real_open(path, flags, *rest)

    monkeypatch.setattr(os, "open", record_open)
    monkeypatch.setattr(os, "dup2", lambda src, dst: calls.append(("dup2", (dst,))))
    emit_module.abandon_stdout()
    assert calls == [("open", (os.devnull,)), ("dup2", (1,))]


def test_abandon_ignores_a_null_device_that_cannot_be_opened(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refuse(*_args: object, **_kwargs: object) -> int:
        raise OSError(errno.EACCES, "denied")

    monkeypatch.setattr(os, "open", refuse)
    emit_module.abandon_stdout()  # nothing to do, and nothing raised


def test_emit_refuses_in_a_server_process(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(emit_module, "server_path_entered", lambda: True)
    with pytest.raises(RuntimeError, match="reserved for MCP frames"):
        emit_module.emit("x")
