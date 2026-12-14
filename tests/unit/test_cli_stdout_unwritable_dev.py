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

from proxmox_mcp.__main__ import main
from proxmox_mcp.cli import emit as emit_module
from proxmox_mcp.server import ExitCode

SECRET = "00000000-1111-2222-3333-444444444444"  # noqa: S105 - test data
URL = "https://pve.test:8006"
TOKEN_ID = "mcp@pve!read"  # noqa: S105 - token ID, not a secret

needs_dev_full = pytest.mark.skipif(not Path("/dev/full").exists(), reason="no /dev/full")


def run_full(
    *argv: str, home: Path, data: str = "", target: str = "/dev/full", **env_changes: str
) -> subprocess.CompletedProcess[str]:
    """Run a command with standard output at *target*; ``"closed"`` closes descriptor 1."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("PROXMOX_MCP_")}
    env["HOME"] = str(home)
    env.update(env_changes)
    command = [sys.executable, "-s", "-P", "-m", "proxmox_mcp", *argv]
    if target == "closed":
        command = ["sh", "-c", 'exec "$@" >&-', "sh", *command]
        out: object = subprocess.DEVNULL
    else:
        out = Path(target).open("w")  # noqa: SIM115 - closed below
    try:
        return subprocess.run(  # noqa: S603 - fixed argv of this project
            command,
            input=data,
            stdout=out,  # type: ignore[arg-type]
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            cwd=home,
            timeout=60,
            check=False,
        )
    finally:
        if hasattr(out, "close"):
            out.close()  # type: ignore[attr-defined]


def assert_clean(done: subprocess.CompletedProcess[str]) -> None:
    assert done.returncode == ExitCode.OUTPUT, done.stderr
    assert "cannot write to standard output" in done.stderr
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
    monkeypatch.setattr(emit_module, "abandon_stdout", lambda: abandoned.append(True))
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


def _import_args(keys: Path) -> list[str]:
    return [
        *("token", "import", "--name", "lab", "--from", "stdin", "--token-id", TOKEN_ID),
        *("--base-url", URL, "--dir", str(keys)),
    ]


def test_a_closed_standard_output_is_an_output_error(tmp_path: Path) -> None:
    """S3: no descriptor 1 at all (``>&-``): status 74, the files named, not "internal error"."""
    keys = tmp_path / "keys"
    done = run_full(*_import_args(keys), home=tmp_path, data=SECRET, target="closed")
    assert_clean(done)
    assert "it is closed" in done.stderr
    assert sorted(p.name for p in keys.iterdir()) == ["lab.intent", "lab.toml", "token-lab.secret"]
    assert str(keys / "lab.toml") in done.stderr
    assert SECRET not in done.stderr


def test_a_closed_standard_output_does_not_hide_doctor_either(tmp_path: Path) -> None:
    done = run_full(
        "doctor", "--config", str(tmp_path / "none.toml"), home=tmp_path, target="closed"
    )
    assert_clean(done)


def test_a_character_that_stdout_cannot_encode_is_not_a_full_disk(tmp_path: Path) -> None:
    keys = tmp_path / "k\u00e9ys"
    done = run_full(
        *_import_args(keys),
        home=tmp_path,
        data=SECRET,
        target=os.devnull,
        PYTHONIOENCODING="ascii",
    )
    assert_clean(done)
    assert "full disk" not in done.stderr
    assert "cannot show a character" in done.stderr
    assert (keys / "lab.toml").exists()
    assert "\\xe9" in done.stderr  # the path is named, escaped


def test_an_encoding_failure_and_a_closed_stream_do_not_touch_descriptor_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touched: list[bool] = []
    monkeypatch.setattr(emit_module, "abandon_stdout", lambda: touched.append(True))

    class Ascii(_Full):
        def write(self, text: str) -> int:
            return len(text.encode("ascii"))

    monkeypatch.setattr(sys, "stdout", Ascii())
    with pytest.raises(emit_module.OutputError) as encoding:
        emit_module.emit("caf\u00e9")
    monkeypatch.setattr(sys, "stdout", None)
    with pytest.raises(emit_module.OutputError) as closed:
        emit_module.emit("x")
    for error in (encoding.value, closed.value):
        error.settle()
    assert touched == []
    monkeypatch.setattr(sys, "stdout", _Full())
    with pytest.raises(emit_module.OutputError) as full:
        emit_module.emit("x")
    full.value.settle()
    assert touched == [True]
