"""SIGTERM, SIGHUP and leftover temporary files of the operator commands (T-197; T196-1, T196-4).

A signal that is not handled kills the process, so the tests that send one do it
in a child process.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import termios
from collections.abc import Iterator
from pathlib import Path

import pytest

from proxmox_mcp import cli
from proxmox_mcp.cli.files import open_secret_dir
from proxmox_mcp.cli.refusal import RefusedError
from proxmox_mcp.server import ExitCode

NAME = "token-lab.secret"
OLD = b"old-content-0000"
NEW = b"new-content-1111"
ROOT = Path(__file__).resolve().parents[2]


def write(directory: Path, data: bytes, *, replace: bool = False) -> None:
    with open_secret_dir(directory) as opened:
        opened.write(NAME, data, replace=replace)


# ---------------------------------------------------------------- leftovers


def leftover(directory: Path, name: str = NAME, tail: str = "0123456789abcdef") -> Path:
    return directory / f".{name}.{tail}.tmp"


@pytest.fixture
def secrets_dir(tmp_path: Path) -> Path:
    path = tmp_path / "secrets"
    path.mkdir(mode=0o700)
    path.chmod(0o700)
    return path


def test_replace_after_a_kill_between_link_and_unlink_leaves_no_old_secret(
    secrets_dir: Path,
) -> None:
    write(secrets_dir, OLD)
    os.link(secrets_dir / NAME, leftover(secrets_dir))  # what such a kill leaves
    write(secrets_dir, NEW, replace=True)
    assert [p.name for p in secrets_dir.iterdir()] == [NAME]
    assert (secrets_dir / NAME).read_bytes() == NEW


@pytest.mark.parametrize(
    "keep",
    [
        f".other.{'0' * 16}.tmp",
        f".{NAME}.{'0' * 15}.tmp",
        f".{NAME}.{'G' * 16}.tmp",
        f".{NAME}.{'0' * 16}.bak",
        f"x.{NAME}.{'0' * 16}.tmp",
        f".{NAME.replace('.', 'x')}.{'0' * 16}.tmp",
    ],
)
def test_only_the_writers_own_leftovers_are_removed(secrets_dir: Path, keep: str) -> None:
    (secrets_dir / keep).write_bytes(OLD)
    write(secrets_dir, NEW)
    assert sorted(p.name for p in secrets_dir.iterdir()) == sorted([keep, NAME])


def test_a_leftover_that_is_not_a_file_is_left_alone(secrets_dir: Path, tmp_path: Path) -> None:
    target = tmp_path / "outside"
    target.write_bytes(OLD)
    leftover(secrets_dir).symlink_to(target)
    os.mkfifo(leftover(secrets_dir, tail="f" * 16))
    write(secrets_dir, NEW)
    assert leftover(secrets_dir).is_symlink()
    assert leftover(secrets_dir, tail="f" * 16).is_fifo()


def test_a_leftover_of_another_user_is_left_alone(
    secrets_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    leftover(secrets_dir).write_bytes(OLD)
    other = os.geteuid() + 1
    with open_secret_dir(secrets_dir) as opened, monkeypatch.context() as m:
        m.setattr(os, "geteuid", lambda: other)
        opened.write(NAME, NEW)
    assert leftover(secrets_dir).read_bytes() == OLD


def test_a_leftover_that_cannot_be_removed_stops_the_write(
    secrets_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    leftover(secrets_dir).write_bytes(OLD)

    def refuse(*_a: object, **_k: object) -> None:
        raise PermissionError

    with open_secret_dir(secrets_dir) as opened, monkeypatch.context() as m:
        m.setattr(os, "unlink", refuse)
        with pytest.raises(RefusedError, match="nothing was changed"):
            opened.write(NAME, NEW)
    assert not (secrets_dir / NAME).exists()


def test_an_existing_temporary_name_is_never_written_through(
    secrets_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """T196-3: ``O_EXCL``, should the sweep and the random name ever fail."""
    monkeypatch.setattr("proxmox_mcp.cli.files.secrets.token_hex", lambda _n: "0" * 16)
    monkeypatch.setattr("proxmox_mcp.cli.files._remove_leftovers", lambda *_a: None)
    leftover(secrets_dir, tail="0" * 16).write_bytes(OLD)
    with pytest.raises(RefusedError):
        write(secrets_dir, NEW)
    assert not (secrets_dir / NAME).exists()


# ---------------------------------------------------------------- signals

# The command is replaced by one write that signals its own process just before
# the data is synced, when the temporary file exists and holds the data.
_CHILD = """
import os, signal, sys
from pathlib import Path
from proxmox_mcp import cli
from proxmox_mcp.cli.files import open_secret_dir

directory, signame, ignored = sys.argv[1], sys.argv[2], sys.argv[3:]
if ignored:
    signal.signal(getattr(signal, ignored[0]), signal.SIG_IGN)
real = os.fsync

def fsync(fd):
    os.fsync = real
    os.kill(os.getpid(), getattr(signal, signame))
    real(fd)

def run(argv, env_secret):
    with open_secret_dir(Path(directory)) as opened:
        os.fsync = fsync
        opened.write("token-lab.secret", b"new-content-1111")
    return 0

cli._run = run
sys.exit(cli.main(["token", "import"]))
"""


def child(directory: Path, signame: str, *ignored: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - this interpreter, a literal script
        [sys.executable, "-c", _CHILD, str(directory), signame, *ignored],
        env={"PYTHONPATH": str(ROOT / "src"), "HOME": str(directory.parent)},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


@pytest.mark.parametrize("signame", ["SIGTERM", "SIGHUP", "SIGINT"])
def test_a_signal_during_a_write_exits_130_and_leaves_no_file(
    secrets_dir: Path, signame: str
) -> None:
    result = child(secrets_dir, signame)
    assert result.returncode == ExitCode.INTERRUPTED, result.stderr
    assert list(secrets_dir.iterdir()) == []
    assert "Traceback" not in result.stderr


def test_an_ignored_hangup_stays_ignored(secrets_dir: Path) -> None:
    result = child(secrets_dir, "SIGHUP", "SIGHUP")
    assert result.returncode == 0, result.stderr
    assert (secrets_dir / NAME).read_bytes() == NEW


@pytest.fixture
def handlers() -> Iterator[dict[signal.Signals, object]]:
    saved = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGHUP)}
    yield {**saved}
    for signum, handler in saved.items():
        signal.signal(signum, handler)


def test_the_handlers_are_restored_after_a_command(handlers: dict[signal.Signals, object]) -> None:
    with cli._signals_interrupt():
        assert signal.getsignal(signal.SIGTERM) is cli._interrupt
        assert signal.getsignal(signal.SIGHUP) is cli._interrupt
    assert {s: signal.getsignal(s) for s in handlers} == handlers


def test_a_second_signal_cannot_cut_the_clean_up_short(
    handlers: dict[signal.Signals, object],
) -> None:
    with cli._signals_interrupt():
        with pytest.raises(KeyboardInterrupt):
            signal.raise_signal(signal.SIGTERM)
        signal.raise_signal(signal.SIGHUP)  # ignored: the process lives and nothing is raised
        signal.raise_signal(signal.SIGTERM)
    assert {s: signal.getsignal(s) for s in handlers} == handlers


# The hidden prompt on a pseudo-terminal that is the child's controlling terminal.
_PROMPT = """
import os, sys
from proxmox_mcp import cli
from proxmox_mcp.cli.intake import prompt_secret
os.open(sys.argv[1], os.O_RDWR)

def run(argv, env_secret):
    prompt_secret()
    return 0

cli._run = run
sys.exit(cli.main(["token", "import"]))
"""


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGHUP], ids=["SIGTERM", "SIGHUP"])
def test_a_signal_at_the_prompt_restores_the_echo(signum: signal.Signals) -> None:
    master, slave = os.openpty()
    try:
        proc = subprocess.Popen(  # noqa: S603 - this interpreter, a literal script
            [sys.executable, "-c", _PROMPT, os.ttyname(slave)],
            env={"PYTHONPATH": str(ROOT / "src")},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        with proc:
            screen = b""
            while b"hidden): " not in screen:
                screen += os.read(master, 1024)
            assert not termios.tcgetattr(slave)[3] & termios.ECHO
            proc.send_signal(signum)
            assert proc.wait(timeout=30) == ExitCode.INTERRUPTED
        assert termios.tcgetattr(slave)[3] & termios.ECHO
    finally:
        os.close(master)
        os.close(slave)
