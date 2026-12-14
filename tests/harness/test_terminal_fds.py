"""The pty person works in a test worker that holds more than 1023 descriptors (T-201)."""

from __future__ import annotations

import fcntl
import os
import resource
import select
from collections.abc import Iterator

import pytest

from tests.fakes.terminal import Terminal

_HIGH = 1100  # past FD_SETSIZE, the limit of select()


@pytest.fixture
def room() -> Iterator[None]:
    """Allow descriptors above `_HIGH` where the soft limit is the usual 1024."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if hard != resource.RLIM_INFINITY and hard <= _HIGH + 10:
        pytest.skip("the hard descriptor limit is too low")
    if soft != resource.RLIM_INFINITY and soft <= _HIGH + 10:
        resource.setrlimit(resource.RLIMIT_NOFILE, (_HIGH + 100, hard))
    yield
    resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


def _move_up(fd: int) -> int:
    high = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, _HIGH)
    os.close(fd)
    return high


@pytest.mark.usefixtures("room")
def test_the_person_types_on_descriptors_past_1023() -> None:
    person = Terminal()
    person.master, person.slave = _move_up(person.master), _move_up(person.slave)
    try:
        assert person.master >= _HIGH
        person.type_at_prompts((b"ask: ", b"yes\n"))
        fd = os.open(person.path, os.O_RDWR | os.O_NOCTTY)
        try:
            os.write(fd, b"ask: ")
            waiting = select.poll()
            waiting.register(fd, select.POLLIN)
            assert waiting.poll(5000), "nobody answered the prompt"
            assert os.read(fd, 100) == b"yes\n"
        finally:
            os.close(fd)
        assert not person.unread_input()
        assert b"ask: " in person.finish()
    finally:
        person.close()
