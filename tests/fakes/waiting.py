"""Wait for a descriptor to become readable, without ``select()`` (T-233).

``select()`` refuses a descriptor numbered 1024 or more with ``ValueError``; a test worker
can hold that many. ``poll()`` has no such limit, so every wait in the tests goes through
here (``tests/harness/test_no_select.py`` fails on a ``select.select`` call).
"""

from __future__ import annotations

import select


def readable(fd: int, wait: float) -> bool:
    """True when *fd* can be read (data, end of file or hang-up) within *wait* seconds."""
    poller = select.poll()
    poller.register(fd, select.POLLIN)
    return bool(poller.poll(max(0.0, wait) * 1000))
