"""The ``os.fsync`` stand-in of ``tests/conftest.py`` against the real call (QS-TEST-6).

Every test in this process runs the product's ``os.fsync`` calls on a stand-in that never
touches the disk (T-229). These tests keep that honest: the stand-in refuses the
descriptors the kernel refuses (closed, or opened with ``O_PATH``, which ``fstat`` alone
accepts), and the secret writer is run on the real call, in this process, for both ways
of naming the file.
"""

from __future__ import annotations

import errno
import os
import posix
import stat
from collections.abc import Callable
from pathlib import Path

import pytest

from proxmox_mcp.cli.files import open_secret_dir

REAL: Callable[[int], None] = posix.fsync
"""``os.fsync`` is the stand-in here; the ``posix`` module still holds the system call."""


def test_the_suite_runs_on_the_stand_in() -> None:
    assert os.fsync is not REAL


@pytest.mark.parametrize("fsync", [REAL, os.fsync], ids=["real", "stand-in"])
def test_both_accept_a_file_and_a_directory(fsync: Callable[[int], None], tmp_path: Path) -> None:
    for flags, path in (
        (os.O_WRONLY | os.O_CREAT, tmp_path / "file"),
        (os.O_RDONLY, tmp_path / "file"),
        (os.O_RDONLY | os.O_DIRECTORY, tmp_path),
    ):
        fd = os.open(path, flags, 0o600)
        try:
            fsync(fd)
        finally:
            os.close(fd)


@pytest.mark.parametrize("fsync", [REAL, os.fsync], ids=["real", "stand-in"])
def test_both_refuse_a_path_only_and_a_closed_descriptor(
    fsync: Callable[[int], None], tmp_path: Path
) -> None:
    fd = os.open(tmp_path, os.O_PATH | os.O_DIRECTORY)
    try:
        with pytest.raises(OSError, match="Bad file descriptor") as caught:
            fsync(fd)
        assert caught.value.errno == errno.EBADF
    finally:
        os.close(fd)
    with pytest.raises(OSError, match="Bad file descriptor") as caught:
        fsync(fd)
    assert caught.value.errno == errno.EBADF


@pytest.mark.parametrize("replace", [False, True], ids=["new", "replace"])
def test_the_secret_writer_works_on_the_real_fsync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, replace: bool
) -> None:
    synced: list[str] = []

    def fsync(fd: int) -> None:
        REAL(fd)
        synced.append("directory" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file")

    monkeypatch.setattr(os, "fsync", fsync)
    directory = tmp_path / "secrets"
    with open_secret_dir(directory) as opened:
        if replace:
            opened.write("token.secret", b"old-content-0000")
        path = opened.write("token.secret", b"new-content-1111", replace=replace)
    assert path.read_bytes() == b"new-content-1111"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert synced[-2:] == ["file", "directory"]
