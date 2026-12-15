"""Questions and typed confirmations on the controlling terminal (T-198; SR-48).

Everything is read from ``/dev/tty``, never from standard input, so a process
without a controlling terminal cannot answer. Input that is already waiting is
discarded before each prompt: the rest of a multi-line paste is never taken as
the next answer, least of all as a confirmation. The secret is not read here
(see `proxmox_mcp.cli.intake`).
"""

# RefusedError takes a server-authored message by design; TRY003 does not apply.
# ruff: noqa: TRY003

from __future__ import annotations

import os
import termios
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Final

from proxmox_mcp.cli import intake
from proxmox_mcp.cli.refusal import RefusedError

__all__ = ["Terminal", "check_terminal", "controlling_terminal"]

_NO_TERMINAL: Final = (
    "init needs a controlling terminal for its questions and confirmations; "
    "--non-interactive writes a read-tier config from options alone"
)

_LINE_MAX: Final = 4096
"""The longest line a terminal in canonical mode delivers, its newline included."""
_TRIES: Final = 3
_IFLAG, _LFLAG = 0, 3


class Terminal:
    """The controlling terminal. Get one from `controlling_terminal`."""

    def __init__(self, fd: int) -> None:
        self._fd = fd

    def say(self, text: str) -> None:
        """Show *text*. Never pass it a secret (SR-46)."""
        data = memoryview(text.encode("utf-8", "replace"))
        while data:
            data = data[os.write(self._fd, data) :]

    def ask(self, prompt: str) -> str:
        """Show *prompt* and read one line, without the spaces around it."""
        try:
            termios.tcflush(self._fd, termios.TCIFLUSH)
            self.say(prompt)
            line = b""
            while not line.endswith(b"\n"):
                got = os.read(self._fd, _LINE_MAX - len(line))
                if not got:
                    raise RefusedError("no answer on the terminal; nothing was written")
                line += got
            return line[:-1].decode("utf-8").strip(" ")
        except (OSError, termios.error, UnicodeDecodeError):
            raise RefusedError("cannot read an answer from the terminal") from None

    def question[T](self, prompt: str, parse: Callable[[str], T]) -> T:
        """Ask until *parse* accepts the answer, at most three times."""
        for _ in range(_TRIES):
            text = self.ask(prompt)
            try:
                return parse(text)
            except RefusedError as exc:
                self.say(f"{exc}\n")
        raise RefusedError("no usable answer; nothing was written")


def check_terminal() -> None:
    """Refuse if the controlling terminal cannot be opened and read; change nothing.

    ``init`` calls it before it reads a pipe: the command that feeds the pipe (``ssh``)
    may be asking for a password on that terminal, so no mode is set until the pipe is done.
    """
    try:
        fd = os.open(intake.TTY_PATH, os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
    except OSError:
        raise RefusedError(_NO_TERMINAL) from None
    try:
        termios.tcgetattr(fd)
    except termios.error:
        raise RefusedError(_NO_TERMINAL) from None
    finally:
        os.close(fd)


@contextmanager
def controlling_terminal() -> Iterator[Terminal]:
    """Open ``/dev/tty`` in line mode with echo, and restore it afterwards."""
    refusal = _NO_TERMINAL
    try:
        fd = os.open(intake.TTY_PATH, os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
    except OSError:
        raise RefusedError(refusal) from None
    try:
        try:
            saved = termios.tcgetattr(fd)
            lines = termios.tcgetattr(fd)
            lines[_IFLAG] = (lines[_IFLAG] | termios.ICRNL) & ~(termios.INLCR | termios.IGNCR)
            lines[_LFLAG] |= termios.ICANON | termios.ISIG | termios.ECHO
            termios.tcsetattr(fd, termios.TCSAFLUSH, lines)
        except termios.error:
            raise RefusedError(refusal) from None
        try:
            yield Terminal(fd)
        finally:
            termios.tcsetattr(fd, termios.TCSAFLUSH, saved)
    finally:
        os.close(fd)
