"""A pseudo-terminal with a scripted person at it, for the hidden prompt (T-196, T-197)."""

from __future__ import annotations

import os
import select
import termios
import threading
import time
from typing import Any

FIRST = b"Token secret (input is hidden): "
SECOND = b"Enter it again: "


def _readable(fd: int, wait: float) -> bool:
    """Wait up to *wait* seconds for *fd*.

    With ``poll``: ``select`` refuses descriptors from 1024 up, which a long-running test
    worker reaches. The person's thread then died and the prompt waited for ever.
    """
    poller = select.poll()
    poller.register(fd, select.POLLIN)
    return bool(poller.poll(wait * 1000))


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
        while _readable(self.master, wait):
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
        return _readable(self.slave, 0.05)

    def close(self) -> None:
        self.finish()
        os.close(self.master)
        os.close(self.slave)


def typed(value: str) -> bytes:
    return value.encode() + b"\n"


def twice(value: str) -> tuple[tuple[bytes, bytes], tuple[bytes, bytes]]:
    return (FIRST, typed(value)), (SECOND, typed(value))
