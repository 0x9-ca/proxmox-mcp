"""``init`` in a pipeline with a command that asks on the terminal (``ssh`` asking a password).

The command feeding the pipe may ask on the controlling terminal while ``init`` has
already started. ``init`` must leave the terminal alone until the pipe is finished: no mode
change, no question (R1). A stand-in for ``ssh`` asks a password with echo off, as
``readpassphrase`` does, then prints the ``pveum`` JSON.
"""

from __future__ import annotations

import contextlib
import os
import pty
import signal
import sys
import termios
import time
from pathlib import Path

import pytest
from tests.fakes.waiting import readable

from proxmox_mcp.cli import intake
from proxmox_mcp.cli.ask import check_terminal
from proxmox_mcp.cli.refusal import RefusedError
from proxmox_mcp.server import ExitCode

PASSWORD = b"hunter2-not-a-real-password"
TOKEN = "mcp@pve!read"  # noqa: S105 - test data
STAND_IN_SSH = """
import json, os, sys, termios, time, uuid
time.sleep(1.0)  # init has started by now
fd = os.open("/dev/tty", os.O_RDWR)
saved = termios.tcgetattr(fd)
off = termios.tcgetattr(fd)
off[3] &= ~termios.ECHO
termios.tcsetattr(fd, termios.TCSAFLUSH, off)
os.write(fd, b"root@node's password: ")
line = b""
while not line.endswith(b"\\n"):
    got = os.read(fd, 100)
    if not got:
        break
    line += got
termios.tcsetattr(fd, termios.TCSAFLUSH, saved)
os.write(fd, b"\\n")
open(sys.argv[1], "w").write(str(line.strip() == sys.argv[2].encode()))
print(json.dumps({"full-tokenid": sys.argv[3], "info": {"privsep": 1, "expire": 0},
                  "value": str(uuid.uuid4())}))
"""


class Session:
    def __init__(self, command: str, home: Path) -> None:
        env = {k: v for k, v in os.environ.items() if not k.startswith("PROXMOX_MCP_")}
        env["HOME"] = str(home)
        self.out = b""
        pid, self.master = pty.fork()
        if pid == 0:  # pragma: no cover - the child process
            os.chdir(home)
            os.execve("/bin/sh", ["sh", "-c", command], env)  # noqa: S606
        self.pid = pid
        self.done = False

    def wait_for(self, text: bytes, seconds: float = 20.0) -> None:
        end = time.monotonic() + seconds
        while text not in self.out and time.monotonic() < end:
            if readable(self.master, 0.2):
                try:
                    self.out += os.read(self.master, 4096)
                except OSError:
                    return

    def send(self, data: bytes) -> None:
        os.write(self.master, data)

    def echo_is_on(self) -> bool:
        return bool(termios.tcgetattr(self.master)[3] & termios.ECHO)

    def finish(self) -> int:
        end = time.monotonic() + 20.0
        while time.monotonic() < end:
            self.wait_for(b"\0", 0.3)  # drain what is left
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                self.done = True
                return os.waitstatus_to_exitcode(status)
        return -1

    def close(self) -> None:
        if not self.done:  # a failed test: do not leave the pipeline behind
            with contextlib.suppress(OSError):
                os.killpg(self.pid, signal.SIGKILL)  # the whole pipeline
            with contextlib.suppress(OSError):
                os.waitpid(self.pid, 0)
        os.close(self.master)


def pipeline(tmp_path: Path) -> tuple[Session, Path, Path]:
    script = tmp_path / "fake_ssh.py"
    script.write_text(STAND_IN_SSH)
    note, keys = tmp_path / "ssh.note", tmp_path / "keys"
    command = (
        f"{sys.executable} {script} {note} {PASSWORD.decode()} {TOKEN} | "
        f"{sys.executable} -m proxmox_mcp init --name lab --from pveum-json "
        f"--dir {keys} --base-url https://pve.example.test:8006"
    )
    return Session(command, tmp_path), note, keys


def answer_questions(session: Session) -> None:
    for prompt in (b"Tier: ", b"allowed_nodes", b"allowed_vmids", b"allowed_pools"):
        session.wait_for(prompt)
        session.send(b"\n")
    session.wait_for(b"CA certificate file")
    session.send(b"\n")
    session.wait_for(b"to confirm: ")


def test_init_leaves_the_terminal_to_the_command_that_feeds_the_pipe(tmp_path: Path) -> None:
    session, note, keys = pipeline(tmp_path)
    try:
        session.wait_for(b"password: ")
        assert b"password: " in session.out
        # init is waiting for the pipe: it asked nothing and left echo as ssh set it (off)
        assert b"Tier" not in session.out
        assert not session.echo_is_on()
        session.send(PASSWORD + b"\n")
        answer_questions(session)
        assert PASSWORD not in session.out  # not shown, not taken as an answer
        session.send(b"yes\n")
        status = session.finish()
        output = session.out.decode(errors="replace")
    finally:
        session.close()
    assert note.read_text() == "True"  # the stand-in got the password, not init
    assert status == ExitCode.OK, output
    assert (keys / "lab.toml").exists()


def test_a_declined_confirmation_after_the_read_says_the_pipe_is_used_up(tmp_path: Path) -> None:
    session, _, keys = pipeline(tmp_path)
    try:
        session.wait_for(b"password: ")
        session.send(PASSWORD + b"\n")
        answer_questions(session)
        session.send(b"no\n")
        status = session.finish()
        output = session.out
    finally:
        session.close()
    assert status == ExitCode.CONFIG
    assert b"the piped input was used up" in output
    assert not keys.exists()


def test_the_terminal_probe_changes_nothing_and_keeps_what_was_typed_ahead(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R1: while ssh asks, the probe leaves modes alone and does not flush typed-ahead bytes."""
    master, slave = pty.openpty()
    try:
        mode = termios.tcgetattr(slave)
        mode[3] = (mode[3] | termios.ICANON) & ~termios.ECHO  # line mode, echo off
        termios.tcsetattr(slave, termios.TCSANOW, mode)
        before = termios.tcgetattr(slave)
        os.write(master, b"typed ahead\n")
        time.sleep(0.2)  # let the line reach the slave side
        monkeypatch.setattr(intake, "TTY_PATH", os.ttyname(slave))
        check_terminal()
        assert termios.tcgetattr(slave) == before
        os.set_blocking(slave, False)  # a flushed line must fail, not wait
        assert os.read(slave, 100) == b"typed ahead\n"
    finally:
        os.close(master)
        os.close(slave)


def test_a_probe_that_sets_modes_with_a_flush_is_caught(monkeypatch: pytest.MonkeyPatch) -> None:
    """The same checks fail for a probe that sets and restores the modes with a flush."""
    master, slave = pty.openpty()
    try:
        mode = termios.tcgetattr(slave)
        mode[3] = (mode[3] | termios.ICANON) & ~termios.ECHO
        termios.tcsetattr(slave, termios.TCSANOW, mode)
        os.write(master, b"typed ahead\n")
        time.sleep(0.2)
        fd = os.open(os.ttyname(slave), os.O_RDWR | os.O_NOCTTY)
        try:  # what a mode-setting probe would do
            saved = termios.tcgetattr(fd)
            termios.tcsetattr(fd, termios.TCSAFLUSH, saved)
        finally:
            os.close(fd)
        os.set_blocking(slave, False)
        with pytest.raises(BlockingIOError):
            os.read(slave, 100)  # the typed-ahead line is gone
    finally:
        os.close(master)
        os.close(slave)


def test_a_path_that_opens_but_is_not_a_terminal_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``/dev/null`` opens read-write but has no terminal modes: the probe refuses (T-254)."""
    monkeypatch.setattr(intake, "TTY_PATH", "/dev/null")
    with pytest.raises(RefusedError, match="needs a controlling terminal"):
        check_terminal()
