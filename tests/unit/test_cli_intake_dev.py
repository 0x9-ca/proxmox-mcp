"""Developer tests for secret intake (T-196; SR-44, SR-46).

The hidden prompt runs against a real pseudo-terminal: most tests point
``intake.TTY_PATH`` at its slave side, and one child process gets it as its
controlling terminal and opens ``/dev/tty`` for real.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import select
import subprocess
import sys
import termios
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from tests.fakes.canary import SecretCanary, assert_no_leak

from proxmox_mcp import logsetup
from proxmox_mcp.auth import read_secret_file
from proxmox_mcp.cli import intake
from proxmox_mcp.cli.intake import (
    PROMPT_MAX,
    STDIN_MAX,
    Secret,
    prompt_secret,
    read_stdin,
    secret_from_input,
)
from proxmox_mcp.cli.refusal import RefusedError
from proxmox_mcp.errors import ConfigError

FIRST = b"Token secret (input is hidden): "
SECOND = b"Enter it again: "


def lflag(fd: int) -> int:
    return int(termios.tcgetattr(fd)[3])


class Terminal:
    """A pseudo-terminal and the person at it: reads the screen, types lines."""

    def __init__(self) -> None:
        self.master, self.slave = os.openpty()
        self.path = os.ttyname(self.slave)
        self.screen = bytearray()
        self.seen_at_prompt: list[list[Any]] = []
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def type_at_prompts(self, *replies: tuple[bytes, bytes]) -> None:
        """For each ``(prompt, keys)``: wait for the prompt on screen, then type the keys."""
        self._thread = threading.Thread(target=self._run, args=(list(replies),), daemon=True)
        self._thread.start()

    def _run(self, replies: list[tuple[bytes, bytes]]) -> None:
        deadline = time.monotonic() + 10
        offset = 0
        while not self._stop.is_set():
            if replies and replies[0][0] in self.screen[offset:]:
                prompt, keys = replies.pop(0)
                offset = self.screen.index(prompt, offset) + len(prompt)
                self.seen_at_prompt.append(termios.tcgetattr(self.slave))
                os.write(self.master, keys)
            self._drain(0.01)
            if time.monotonic() > deadline:  # do not leave the reader blocked
                os.write(self.master, b"\x04")
                time.sleep(0.1)

    def _drain(self, wait: float) -> None:
        while select.select([self.master], [], [], wait)[0]:
            try:
                data = os.read(self.master, 4096)
            except OSError:
                return
            if not data:
                return
            self.screen += data
            wait = 0

    def finish(self) -> bytes:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=10)
        self._drain(0.05)
        return bytes(self.screen)

    def unread_input(self) -> bool:
        return bool(select.select([self.slave], [], [], 0.05)[0])

    def close(self) -> None:
        self.finish()
        os.close(self.master)
        os.close(self.slave)


@pytest.fixture
def terminal(monkeypatch: pytest.MonkeyPatch) -> Iterator[Terminal]:
    term = Terminal()
    monkeypatch.setattr(intake, "TTY_PATH", term.path)
    yield term
    term.close()


def typed(value: str) -> bytes:
    return value.encode() + b"\n"


def twice(value: str) -> tuple[tuple[bytes, bytes], tuple[bytes, bytes]]:
    return (FIRST, typed(value)), (SECOND, typed(value))


# ---------------------------------------------------------------- hidden prompt


def test_the_terminal_harness_sees_an_echo(terminal: Terminal) -> None:
    """Control: with echo on, typed text does reach the screen."""
    os.write(terminal.master, b"visible-text\n")
    assert b"visible-text" in terminal.finish()


def test_prompt_reads_the_secret_with_echo_off(
    terminal: Terminal, secret_canary: SecretCanary
) -> None:
    before = termios.tcgetattr(terminal.slave)
    assert lflag(terminal.slave) & termios.ECHO
    terminal.type_at_prompts(*twice(secret_canary.secret))
    with prompt_secret() as secret:
        assert bytes(secret.view()) == secret_canary.secret.encode()
    screen = terminal.finish()
    assert_no_leak(secret_canary, screen)
    assert screen.count(FIRST) == screen.count(SECOND) == 1
    assert len(terminal.seen_at_prompt) == 2
    for attrs in terminal.seen_at_prompt:
        assert not attrs[3] & (termios.ECHO | termios.ECHONL)
        assert attrs[3] & termios.ICANON
        assert attrs[6][termios.VSUSP] == attrs[6][termios.VQUIT] == b"\x00"
    assert termios.tcgetattr(terminal.slave) == before


def test_prompt_needs_a_terminal_that_was_left_raw(
    terminal: Terminal, secret_canary: SecretCanary
) -> None:
    """A terminal with line editing and CR translation off is set up to edit a line."""
    attrs = termios.tcgetattr(terminal.slave)
    attrs[0] = (attrs[0] & ~termios.ICRNL) | termios.IGNCR
    attrs[3] &= ~termios.ICANON
    termios.tcsetattr(terminal.slave, termios.TCSANOW, attrs)
    before = termios.tcgetattr(terminal.slave)
    line = secret_canary.secret.encode() + b"z\x7f\r"  # a typo, rubbed out
    terminal.type_at_prompts((FIRST, line), (SECOND, line))
    assert bytes(prompt_secret().view()) == secret_canary.secret.encode()
    assert termios.tcgetattr(terminal.slave) == before


def _ignore(*_args: object) -> None:
    return None


def _fail_tcsetattr(*_args: object) -> None:
    raise termios.error(5, "Input/output error")


@pytest.mark.parametrize("broken", [_ignore, _fail_tcsetattr], ids=["ignored", "error"])
def test_echo_that_cannot_be_cleared_aborts_before_any_read(
    terminal: Terminal, monkeypatch: pytest.MonkeyPatch, broken: Callable[..., None]
) -> None:
    reads: list[int] = []
    monkeypatch.setattr(termios, "tcsetattr", broken)
    monkeypatch.setattr(intake, "_read_line", lambda fd, _prompt: reads.append(fd))
    with pytest.raises(RefusedError, match=r"echo|cannot be hidden"):
        prompt_secret()
    assert reads == []
    assert terminal.finish() == b""


def test_terminal_is_restored_after_ctrl_c(
    terminal: Terminal, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = termios.tcgetattr(terminal.slave)

    def interrupted(fd: int, _buffers: object) -> int:
        assert not lflag(fd) & termios.ECHO
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "readv", interrupted)
    with pytest.raises(KeyboardInterrupt):
        prompt_secret()
    assert termios.tcgetattr(terminal.slave) == before


@pytest.mark.parametrize("target", ["missing", "regular file"])
def test_no_controlling_terminal_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, target: str
) -> None:
    path = tmp_path / "tty"
    if target == "regular file":
        path.write_bytes(b"not-a-terminal\n")
    monkeypatch.setattr(intake, "TTY_PATH", str(path))
    with pytest.raises(RefusedError, match=r"controlling terminal|terminal"):
        prompt_secret()


def test_a_terminal_read_error_is_refused(
    terminal: Terminal, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_args: object) -> int:
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(os, "readv", broken)
    with pytest.raises(RefusedError, match="cannot read from the terminal"):
        prompt_secret()
    assert lflag(terminal.slave) & termios.ECHO


def test_entries_that_differ_are_refused(terminal: Terminal, secret_canary: SecretCanary) -> None:
    other = SecretCanary.new().secret
    terminal.type_at_prompts((FIRST, typed(secret_canary.secret)), (SECOND, typed(other)))
    with pytest.raises(RefusedError, match="differ") as refused:
        prompt_secret()
    assert_no_leak(secret_canary, refused.value, terminal.finish())


def test_first_entry_is_wiped_when_the_second_is_interrupted(
    terminal: Terminal, monkeypatch: pytest.MonkeyPatch, secret_canary: SecretCanary
) -> None:
    held: list[Secret] = []
    real_validate, real_read = intake.secret_from_input, intake._read_line

    def validate(raw: bytearray, *, allow_nonstandard: bool) -> Secret:
        held.append(real_validate(raw, allow_nonstandard=allow_nonstandard))
        return held[-1]

    def read(fd: int, prompt: str) -> bytearray:
        if held:
            raise KeyboardInterrupt
        return real_read(fd, prompt)

    monkeypatch.setattr(intake, "secret_from_input", validate)
    monkeypatch.setattr(intake, "_read_line", read)
    terminal.type_at_prompts((FIRST, typed(secret_canary.secret)))
    with pytest.raises(KeyboardInterrupt):
        prompt_secret()
    assert bytes(held[0].view()) == bytes(len(secret_canary.secret))


@pytest.mark.parametrize(
    "keys",
    [
        "\x1b[200~{c}\x1b[201~",  # bracketed paste
        "| value | {c} |",  # a whole table row
        "{c} ",
    ],
    ids=["bracketed paste", "table row", "trailing space"],
)
def test_a_bad_first_entry_is_refused_without_a_second_prompt(
    terminal: Terminal, secret_canary: SecretCanary, keys: str
) -> None:
    terminal.type_at_prompts((FIRST, typed(keys.format(c=secret_canary.secret))))
    with pytest.raises(RefusedError, match="input rejected") as refused:
        prompt_secret()
    screen = terminal.finish()
    assert SECOND not in screen
    assert_no_leak(secret_canary, refused.value, screen)


def test_nonstandard_secret_needs_the_override(terminal: Terminal) -> None:
    value = "Not-A-Uuid-But-Printable!"
    terminal.type_at_prompts((FIRST, typed(value)))
    with pytest.raises(RefusedError, match="--allow-nonstandard-secret"):
        prompt_secret()
    terminal.finish()
    terminal._stop.clear()
    terminal.screen.clear()
    terminal.type_at_prompts(*twice(value))
    assert bytes(prompt_secret(allow_nonstandard=True).view()) == value.encode()


@pytest.mark.parametrize(("length", "accepted"), [(512, True), (513, False), (2000, False)])
def test_line_length_is_capped_and_the_rest_is_discarded(
    terminal: Terminal, length: int, accepted: bool
) -> None:
    value = "x" * length
    terminal.type_at_prompts(*twice(value))
    if accepted:
        assert len(prompt_secret(allow_nonstandard=True).view()) == length
    else:
        with pytest.raises(RefusedError, match="input rejected"):
            prompt_secret(allow_nonstandard=True)
    terminal.finish()
    assert not terminal.unread_input()  # nothing left for the shell to run or show


def test_read_line_never_reads_past_the_cap(terminal: Terminal) -> None:
    with intake._hidden_input(terminal.slave):
        os.write(terminal.master, b"y" * (PROMPT_MAX + 100) + b"\n")
        with pytest.raises(RefusedError, match="too long"):
            intake._read_line(terminal.slave, "p: ")


def test_end_of_input_is_refused(terminal: Terminal) -> None:
    terminal.type_at_prompts((FIRST, b"\x04"))
    with pytest.raises(RefusedError, match="no complete line"):
        prompt_secret()


def test_extra_pasted_lines_are_not_taken_as_the_second_entry(
    terminal: Terminal, secret_canary: SecretCanary
) -> None:
    paste = typed(secret_canary.secret) + b"second pasted line\n"
    terminal.type_at_prompts((FIRST, paste), (SECOND, typed(secret_canary.secret)))
    assert bytes(prompt_secret().view()) == secret_canary.secret.encode()
    terminal.finish()
    assert not terminal.unread_input()


_CHILD = """
import hashlib, os, sys
from proxmox_mcp.cli.intake import prompt_secret
from proxmox_mcp.cli.refusal import RefusedError
if len(sys.argv) > 1:
    os.open(sys.argv[1], os.O_RDWR)  # a new session's first terminal becomes controlling
try:
    with prompt_secret() as secret:
        sys.stdout.write(hashlib.sha256(secret.view()).hexdigest())
except RefusedError as exc:
    sys.stdout.write(str(exc))
"""


def test_a_real_controlling_terminal(secret_canary: SecretCanary) -> None:
    term = Terminal()
    try:
        term.type_at_prompts(*twice(secret_canary.secret))
        result = subprocess.run(  # noqa: S603 - this interpreter, a literal script
            [sys.executable, "-c", _CHILD, term.path],
            capture_output=True,
            text=True,
            timeout=30,
            start_new_session=True,
            check=True,
        )
        assert result.stdout == hashlib.sha256(secret_canary.secret.encode()).hexdigest()
        assert_no_leak(secret_canary, term.finish(), result.stdout, result.stderr)
    finally:
        term.close()


def test_a_process_without_a_controlling_terminal_is_refused() -> None:
    result = subprocess.run(  # noqa: S603 - this interpreter, a literal script
        [sys.executable, "-c", _CHILD],
        capture_output=True,
        text=True,
        input="11111111-1111-1111-1111-111111111111\n",
        timeout=30,
        start_new_session=True,
        check=True,
    )
    assert "no controlling terminal" in result.stdout


# ---------------------------------------------------------------- standard input


@pytest.fixture
def pipe() -> Iterator[tuple[int, int]]:
    read_end, write_end = os.pipe()
    yield read_end, write_end
    for fd in (read_end, write_end):
        with contextlib.suppress(OSError):
            os.close(fd)


def _feed(pipe: tuple[int, int], data: bytes) -> int:
    read_end, write_end = pipe
    os.write(write_end, data)
    os.close(write_end)
    return read_end


def test_stdin_is_read_to_the_end_even_in_pieces(
    pipe: tuple[int, int], monkeypatch: pytest.MonkeyPatch
) -> None:
    real = os.readv
    monkeypatch.setattr(os, "readv", lambda fd, bufs: real(fd, [bufs[0][:7]]))
    data = b"a line\nand another\n" * 5
    assert read_stdin(_feed(pipe, data)) == data


def test_stdin_limit(pipe: tuple[int, int]) -> None:
    assert len(read_stdin(_feed(pipe, b"z" * STDIN_MAX))) == STDIN_MAX


def test_stdin_over_the_limit_is_refused(pipe: tuple[int, int]) -> None:
    with pytest.raises(RefusedError, match="larger than 16384"):
        read_stdin(_feed(pipe, b"z" * (STDIN_MAX + 1)))


def test_empty_stdin_is_refused(pipe: tuple[int, int]) -> None:
    with pytest.raises(RefusedError, match="empty"):
        read_stdin(_feed(pipe, b""))


def test_a_terminal_on_stdin_is_refused_unread(terminal: Terminal) -> None:
    os.write(terminal.master, b"typed-at-a-terminal\n\x04")  # then end of input
    with pytest.raises(RefusedError, match="is a terminal"):
        read_stdin(terminal.slave)
    assert terminal.unread_input()


def test_a_closed_stdin_is_refused(pipe: tuple[int, int]) -> None:
    read_end, _ = pipe
    os.close(read_end)
    with pytest.raises(RefusedError, match="cannot read standard input"):
        read_stdin(read_end)


# ---------------------------------------------------------------- the secret rule

_UUID = b"0f8aeba1-9002-4e9c-8104-e6a3463d6a2d"

CORPUS: list[bytes] = [
    b"",
    b"\n",
    b"a" * 7,
    b"a" * 8,
    b"a" * 7 + b"\n",
    b"a" * 512,
    b"a" * 512 + b"\n",
    b"a" * 512 + b"\r\n",
    b"a" * 513,
    b"a" * 2000,
    _UUID,
    _UUID + b"\n",
    _UUID + b"\r\n",
    _UUID + b"\r",
    _UUID + b"\n\n",
    _UUID + b" ",
    b" " + _UUID,
    _UUID + b"\t",
    _UUID + b"\x00",
    b"\x1b[200~" + _UUID,
    _UUID + b"\x7f",
    _UUID + "é".encode(),
    b"abcd\nefgh",
    b"!~!~!~!~",
]


@pytest.mark.parametrize("raw", CORPUS, ids=repr)
def test_secret_rule_is_the_servers_secret_file_rule(tmp_path: Path, raw: bytes) -> None:
    path = tmp_path / "secret"
    path.write_bytes(raw)
    path.chmod(0o600)
    try:
        server: str | None = read_secret_file(path).get_secret_value()
    except ConfigError:
        server = None
    try:
        ours: str | None = bytes(secret_from_input(raw, allow_nonstandard=True).view()).decode()
    except RefusedError:
        ours = None
    assert ours == server


@pytest.mark.parametrize(
    "value",
    ["a" * 35, "a" * 37, "A" * 36, "g" * 36, "0" * 35 + "_", "a" * 512],
)
def test_standard_shape_is_required_by_default(value: str) -> None:
    with pytest.raises(RefusedError, match="36-character"):
        secret_from_input(value.encode())
    assert bytes(secret_from_input(value.encode(), allow_nonstandard=True).view()) == value.encode()


def test_secret_never_shows_itself(secret_canary: SecretCanary) -> None:
    raw = bytearray(secret_canary.secret.encode() + b"\n")
    with secret_from_input(raw) as secret:
        assert_no_leak(secret_canary, repr(secret), str(secret), f"{secret}", secret)
        with pytest.raises(TypeError):
            secret.view()[0] = 0
        assert secret.matches(secret_from_input(raw))
        assert not secret.matches(secret_from_input(SecretCanary.new().secret.encode()))
        view = secret.view()
    assert bytes(view) == bytes(36)  # wiped on leaving


@pytest.mark.parametrize("suffix", [b" ", b"\x00", b"x" * 600, "é".encode()])
def test_rejection_holds_no_input(secret_canary: SecretCanary, suffix: bytes) -> None:
    with pytest.raises(RefusedError) as refused:
        secret_from_input(secret_canary.secret.encode() + suffix)
    assert_no_leak(secret_canary, refused.value)
    assert refused.value.__context__ is None


def test_accepted_secret_is_known_to_the_log_redactor(secret_canary: SecretCanary) -> None:
    secret_from_input(secret_canary.secret.encode())
    assert secret_canary.secret not in logsetup.redact_text(f"x {secret_canary.secret} y")
