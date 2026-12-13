"""Secret intake for the operator command line (T-196; SR-44, SR-46).

There are two channels and no third: a hidden prompt on the controlling
terminal (`prompt_secret`) and standard input when it is not a terminal
(`read_stdin`). Neither uses `getpass`, which falls back to an echoing read.

The secret is held in `bytearray` objects, which are zeroed when done with.
Python cannot promise that no other copy is left in memory (the log redactor,
for one, keeps its own).
"""

# RefusedError takes a server-authored message by design; TRY003 does not apply.
# ruff: noqa: TRY003

from __future__ import annotations

import hmac
import os
import re
import termios
from collections.abc import Iterator
from contextlib import contextmanager
from types import TracebackType
from typing import Final, Self

from proxmox_mcp import logsetup
from proxmox_mcp.auth import SECRET_MAX_LEN, SECRET_MIN_LEN
from proxmox_mcp.cli.refusal import RefusedError

__all__ = [
    "PROMPT_MAX",
    "STDIN_MAX",
    "Secret",
    "prompt_secret",
    "read_stdin",
    "secret_from_input",
]

PROMPT_MAX: Final = SECRET_MAX_LEN + 2
"""Longest line the hidden prompt reads, its newline included."""
STDIN_MAX: Final = 16 * 1024
"""Most bytes accepted from standard input (SR-44)."""
TTY_PATH: Final = "/dev/tty"

# The form of a Proxmox token secret (a UUID). The commonest mistake is pasting a
# whole table row or a terminal escape, so anything else needs the override.
_STANDARD_SHAPE_RE: Final = re.compile(rb"[0-9a-f-]{36}")
_IFLAG, _LFLAG, _CC = 0, 3, 6
_ECHO_FLAGS: Final = termios.ECHO | termios.ECHONL


def _wipe(buf: bytearray) -> None:
    buf[:] = bytes(len(buf))


class Secret:
    """A validated token secret. ``repr`` and ``str`` never show it.

    Use as a context manager, or call `wipe`, to zero the buffer.
    """

    __slots__ = ("_buf",)

    def __init__(self, buf: bytearray) -> None:
        self._buf = buf

    def view(self) -> memoryview:
        """The secret bytes, without a copy. For the secret file writer only."""
        return memoryview(self._buf).toreadonly()

    def matches(self, other: Secret) -> bool:
        """True if both hold the same bytes (constant-time comparison)."""
        return hmac.compare_digest(self._buf, other._buf)

    def wipe(self) -> None:
        """Zero the buffer."""
        _wipe(self._buf)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.wipe()

    def __repr__(self) -> str:
        return "Secret(**********)"


def secret_from_input(
    raw: bytes | bytearray | memoryview, *, allow_nonstandard: bool = False
) -> Secret:
    """Validate *raw* as a token secret; one trailing newline is not part of it.

    The rule is the server's own for a secret file (`auth.read_secret_file`):
    8 to 512 printable ASCII characters without spaces. In addition the secret
    must be 36 characters of ``0-9``, ``a-f`` and ``-`` unless
    *allow_nonstandard* is true. The caller wipes its own *raw* buffer.
    """
    value = bytearray(raw)
    if value.endswith(b"\n"):
        del value[-(2 if value.endswith(b"\r\n") else 1) :]
    if not (SECRET_MIN_LEN <= len(value) <= SECRET_MAX_LEN) or not all(
        0x21 <= b <= 0x7E for b in value
    ):
        _wipe(value)
        raise RefusedError(
            f"input rejected: a token secret is {SECRET_MIN_LEN}-{SECRET_MAX_LEN} printable "
            "ASCII characters without spaces"
        )
    if not allow_nonstandard and _STANDARD_SHAPE_RE.fullmatch(value) is None:
        _wipe(value)
        raise RefusedError(
            "input rejected: not the 36-character form of a Proxmox token secret "
            "(--allow-nonstandard-secret accepts another form)"
        )
    # Defence in depth: nothing here logs the secret, but the redactor knows it anyway.
    logsetup.register_redaction_literal(value.decode("ascii"))
    return Secret(value)


# ---------------------------------------------------------------- hidden prompt


@contextmanager
def _hidden_input(fd: int) -> Iterator[None]:
    """Turn echo off on terminal *fd*, verify it, and restore the terminal after.

    Both changes discard unread input (``TCSAFLUSH``), so the rest of a rejected
    or multi-line paste never reaches the shell. Suspend and quit keys are off
    meanwhile: both would leave the terminal without this function's restore.
    """
    try:
        saved = termios.tcgetattr(fd)
        hidden = termios.tcgetattr(fd)
        hidden[_IFLAG] = (hidden[_IFLAG] | termios.ICRNL) & ~(termios.INLCR | termios.IGNCR)
        hidden[_LFLAG] = (hidden[_LFLAG] | termios.ICANON | termios.ISIG) & ~_ECHO_FLAGS
        hidden[_CC][termios.VSUSP] = hidden[_CC][termios.VQUIT] = b"\x00"
        try:
            termios.tcsetattr(fd, termios.TCSAFLUSH, hidden)
            # tcsetattr succeeds if it could make any of the changes, so read back.
            if termios.tcgetattr(fd)[_LFLAG] & _ECHO_FLAGS:
                raise RefusedError("cannot turn off terminal echo; nothing was read")
            yield
        finally:
            termios.tcsetattr(fd, termios.TCSAFLUSH, saved)
    except termios.error:
        raise RefusedError("cannot control the terminal, so input cannot be hidden") from None


def _say_on(fd: int, text: str) -> None:
    data = memoryview(text.encode("ascii"))
    while data:
        data = data[os.write(fd, data) :]


def _read_line(fd: int, prompt: str) -> bytearray:
    """Show *prompt* and read one line of at most `PROMPT_MAX` bytes from *fd*."""
    _say_on(fd, prompt)
    buf = bytearray(PROMPT_MAX)
    length = 0
    try:
        with memoryview(buf) as view:
            while True:
                got = os.readv(fd, [view[length:]])
                length += got
                if got and buf[length - 1] == ord("\n"):
                    return buf[:length]
                if not got or length == len(buf):
                    raise RefusedError("input rejected: no complete line, or a line too long")
    finally:
        _wipe(buf)
        _say_on(fd, "\n")


def _confirm(fd: int, secret: Secret) -> None:
    """Read the second entry and require it to be *secret*."""
    termios.tcflush(fd, termios.TCIFLUSH)
    again = _read_line(fd, "Enter it again: ")
    del again[-1:]  # the newline
    same = hmac.compare_digest(again, secret.view())
    _wipe(again)
    if not same:
        raise RefusedError("input rejected: the two entries differ")


def prompt_secret(*, allow_nonstandard: bool = False) -> Secret:
    """Ask for the secret twice on the controlling terminal, with echo off.

    Raises `RefusedError` if there is no controlling terminal, if echo cannot be
    turned off, if the input is not a valid secret or if the two entries differ.
    ``KeyboardInterrupt`` passes through, with the terminal restored.
    """
    try:
        fd = os.open(TTY_PATH, os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
    except OSError:
        raise RefusedError(
            "there is no controlling terminal for a hidden prompt; "
            "pipe the secret to standard input instead"
        ) from None
    try:
        with _hidden_input(fd):
            raw = _read_line(fd, "Token secret (input is hidden): ")
            try:
                secret = secret_from_input(raw, allow_nonstandard=allow_nonstandard)
            finally:
                _wipe(raw)
            try:
                _confirm(fd, secret)
            except BaseException:
                secret.wipe()
                raise
            return secret
    except OSError:
        raise RefusedError("cannot read from the terminal") from None
    finally:
        os.close(fd)


# ---------------------------------------------------------------- standard input


def read_stdin(fd: int = 0) -> bytearray:
    """Read all of a piped standard input, at most `STDIN_MAX` bytes.

    Refused when *fd* is a terminal (use `prompt_secret`), when it is empty (a
    failed command earlier in the pipe) and when it is larger than the limit.
    The caller wipes the returned buffer.
    """
    if os.isatty(fd):
        raise RefusedError("standard input is a terminal; use the hidden prompt instead")
    buf = bytearray(STDIN_MAX + 1)
    length = 0
    try:
        with memoryview(buf) as view:
            while length < len(buf):
                got = os.readv(fd, [view[length:]])
                if not got:
                    break
                length += got
        if not length:
            raise RefusedError("standard input is empty")
        if length > STDIN_MAX:
            raise RefusedError(f"standard input is larger than {STDIN_MAX} bytes")
        return buf[:length]
    except OSError:
        raise RefusedError("cannot read standard input") from None
    finally:
        _wipe(buf)
