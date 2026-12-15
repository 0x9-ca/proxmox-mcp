"""Developer tests for the secret directory and atomic writer (T-196; SR-45).

Every write stays under pytest's temporary directories. The tests that name
``/`` and ``/tmp`` only expect a refusal, which comes before any write.
"""

from __future__ import annotations

import os
import pwd
import signal
import stat
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from tests.fakes.canary import LeakChecker, SecretCanary, assert_no_leak

from proxmox_mcp.auth import read_secret_file
from proxmox_mcp.cli.files import (
    chmod_would_harm,
    open_secret_dir,
    secret_file_name,
    validate_name,
)
from proxmox_mcp.cli.intake import read_stdin, secret_from_input
from proxmox_mcp.cli.intent_writer import Intent, write_intent
from proxmox_mcp.cli.refusal import RefusedError

NAME = "token-lab.secret"
OLD = b"old-content-0000"
NEW = b"new-content-1111"


def names(directory: Path) -> list[str]:
    return sorted(p.name for p in directory.iterdir())


def mode(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


@pytest.fixture
def secrets_dir(tmp_path: Path) -> Path:
    path = tmp_path / "secrets"
    path.mkdir(mode=0o700)
    path.chmod(0o700)
    return path


@pytest.fixture(params=[0o000, 0o077, 0o277, 0o777], ids=lambda u: f"umask {u:03o}")
def umask(request: pytest.FixtureRequest) -> Iterator[int]:
    old = os.umask(request.param)
    yield request.param
    os.umask(old)


def write(directory: Path, data: bytes = NEW, *, replace: bool = False) -> Path:
    with open_secret_dir(directory) as opened:
        return opened.write(NAME, data, replace=replace)


# ---------------------------------------------------------------- modes


def test_modes_are_exact_whatever_the_umask(tmp_path: Path, umask: int) -> None:
    path = write(tmp_path / "new-dir")
    assert mode(tmp_path / "new-dir") == 0o700
    assert mode(path) == 0o600
    assert path.read_bytes() == NEW
    assert os.umask(umask) == umask  # the process umask is as it was


def test_a_new_directory_does_not_inherit_setgid(tmp_path: Path) -> None:
    parent = tmp_path / "shared"
    parent.mkdir()
    parent.chmod(0o2700)
    assert mode(parent) == 0o2700
    write(parent / "secrets")
    assert mode(parent / "secrets") == 0o700


def test_mode_is_0600_on_the_descriptor_before_the_first_byte(
    secrets_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[tuple[int, int]] = []
    real = os.write

    def watching(fd: int, data: bytes) -> int:
        st = os.fstat(fd)
        seen.append((stat.S_IMODE(st.st_mode), st.st_size))
        return real(fd, data)

    old = os.umask(0o277)
    try:
        with monkeypatch.context() as m:
            m.setattr(os, "write", watching)
            write(secrets_dir)
    finally:
        os.umask(old)
    assert seen[0] == (0o600, 0)


def test_short_writes_are_completed(secrets_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = os.write
    with monkeypatch.context() as m:
        m.setattr(os, "write", lambda fd, data: real(fd, data[:3]))
        path = write(secrets_dir)
    assert path.read_bytes() == NEW


# ---------------------------------------------------------------- directory rules


@pytest.mark.parametrize("loose", [0o755, 0o750, 0o770, 0o701, 0o500])
def test_an_existing_directory_that_is_not_0700_is_refused_and_left_alone(
    secrets_dir: Path, loose: int
) -> None:
    secrets_dir.chmod(loose)
    with pytest.raises(RefusedError) as refused:
        write(secrets_dir)
    assert f"chmod 700 {secrets_dir}" in str(refused.value)
    assert mode(secrets_dir) == loose
    secrets_dir.chmod(0o700)
    assert list(secrets_dir.iterdir()) == []


def test_the_chmod_line_is_quoted_for_the_shell(tmp_path: Path) -> None:
    path = tmp_path / "my keys"
    path.mkdir()
    path.chmod(0o755)
    with pytest.raises(RefusedError, match=r"chmod 700 '.*/my keys'"):
        write(path)


@pytest.mark.parametrize("shared", [0o1777, 0o1700, 0o777, 0o702])
def test_no_chmod_advice_for_a_shared_directory(tmp_path: Path, shared: int) -> None:
    path = tmp_path / "drop"
    path.mkdir()
    path.chmod(shared | 0o010)  # not 0700 either way
    with pytest.raises(RefusedError, match="system or shared directory") as refused:
        write(path)
    assert "chmod 700" not in str(refused.value)
    assert list(path.iterdir()) == []


def test_no_chmod_advice_for_a_directory_of_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """As root, ``--dir /etc`` must not print ``chmod 700 /etc`` (simulated uid 0)."""
    path = tmp_path / "etc"
    path.mkdir()
    path.chmod(0o755)
    real = os.fstat

    def owned_by_root(fd: int) -> Any:
        st = real(fd)
        return SimpleNamespace(st_uid=0, st_mode=st.st_mode, st_dev=st.st_dev, st_ino=st.st_ino)

    with monkeypatch.context() as m:
        m.setattr(os, "geteuid", lambda: 0)
        m.setattr(os, "fstat", owned_by_root)
        with pytest.raises(RefusedError, match="system or shared directory") as refused:
            write(path)
    assert "chmod 700" not in str(refused.value)
    assert mode(path) == 0o755


@pytest.mark.parametrize("path", ["/", "/tmp", "HOME"])  # noqa: S108
def test_chmod_would_harm_the_directories_that_are_never_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(home))
    assert chmod_would_harm(os.stat(home if path == "HOME" else path))  # noqa: PTH116
    (tmp_path / "own").mkdir()
    (tmp_path / "own").chmod(0o755)
    assert not chmod_would_harm((tmp_path / "own").stat())


def test_a_setgid_directory_without_group_access_is_accepted(secrets_dir: Path) -> None:
    secrets_dir.chmod(0o2700)
    write(secrets_dir)
    assert mode(secrets_dir) == 0o2700


@pytest.mark.parametrize("path", ["/", "/tmp", "/var/tmp"])  # noqa: S108
def test_shared_system_directories_are_refused(path: str) -> None:
    with pytest.raises(RefusedError, match="must not be"), open_secret_dir(Path(path)):
        pass


@pytest.mark.parametrize("source", ["HOME", "passwd"])
def test_the_home_directory_itself_is_refused(
    secrets_dir: Path, monkeypatch: pytest.MonkeyPatch, source: str
) -> None:
    if source == "HOME":
        monkeypatch.setenv("HOME", str(secrets_dir))
    else:
        monkeypatch.setattr(pwd, "getpwuid", lambda _uid: SimpleNamespace(pw_dir=str(secrets_dir)))
    with pytest.raises(RefusedError, match="must not be"):
        write(secrets_dir)
    assert list(secrets_dir.iterdir()) == []


def test_a_user_without_a_passwd_entry_still_works(
    secrets_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unknown(_uid: int) -> object:
        raise KeyError

    monkeypatch.setattr(pwd, "getpwuid", unknown)
    assert write(secrets_dir).read_bytes() == NEW


@pytest.mark.parametrize("path", ["relative/dir", "~/secrets", ".", "/abs/../dir", "/a\x00b"])
def test_paths_that_are_not_plain_absolute_are_refused(path: str) -> None:
    with pytest.raises(RefusedError, match="absolute path"), open_secret_dir(Path(path)):
        pass


@pytest.mark.parametrize("where", ["leaf", "middle", "dangling"])
def test_a_symlink_anywhere_in_the_path_is_refused(tmp_path: Path, where: str) -> None:
    real = tmp_path / "real"
    (real / "inner").mkdir(parents=True)
    real.chmod(0o700)  # so only the symlink rule stands in the way
    (real / "inner").chmod(0o700)
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "gone" if where == "dangling" else real)
    target = link / "inner" if where == "middle" else link
    with pytest.raises(RefusedError, match="holds a symlink"):
        write(target)
    assert list((real / "inner").iterdir()) == []
    assert names(real) == ["inner"]
    assert not (tmp_path / "gone").exists()


def test_a_file_in_place_of_the_directory_is_refused(tmp_path: Path) -> None:
    (tmp_path / "file").write_bytes(b"x")
    with pytest.raises(RefusedError, match="not a directory"):
        write(tmp_path / "file")


def test_only_the_last_component_is_created(tmp_path: Path) -> None:
    with pytest.raises(RefusedError, match="does not exist"):
        write(tmp_path / "a" / "b")
    assert not (tmp_path / "a").exists()


def test_an_unreadable_directory_is_refused(secrets_dir: Path) -> None:
    secrets_dir.chmod(0o000)
    try:
        with pytest.raises(RefusedError, match="cannot open"):
            write(secrets_dir)
    finally:
        secrets_dir.chmod(0o700)


@pytest.mark.parametrize("depth", ["parent", "grandparent"])
@pytest.mark.parametrize(("loose", "accepted"), [(0o777, False), (0o703, False), (0o1777, True)])
def test_world_writable_ancestors_need_the_sticky_bit(
    tmp_path: Path, depth: str, loose: int, accepted: bool
) -> None:
    top = tmp_path / "top"
    parent = top / "mid" if depth == "grandparent" else top
    parent.mkdir(parents=True)
    top.chmod(loose)
    if accepted:
        assert write(parent / "secrets").read_bytes() == NEW
    else:
        with pytest.raises(RefusedError, match="world-writable"):
            write(parent / "secrets")
        assert not (parent / "secrets").exists()


def test_a_directory_of_another_user_is_refused(
    secrets_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    other = os.geteuid() + 1
    with monkeypatch.context() as m:
        m.setattr(os, "geteuid", lambda: other)
        with pytest.raises(RefusedError, match="another user"):
            write(secrets_dir)
    assert list(secrets_dir.iterdir()) == []


def test_renaming_the_directory_away_cannot_redirect_a_write(secrets_dir: Path) -> None:
    moved = secrets_dir.with_name("moved")
    with open_secret_dir(secrets_dir) as opened:
        secrets_dir.rename(moved)
        secrets_dir.symlink_to(secrets_dir.parent)
        opened.write(NAME, NEW)
    assert (moved / NAME).read_bytes() == NEW
    assert not (secrets_dir.parent / NAME).exists()


def test_descriptors_are_closed(secrets_dir: Path, tmp_path: Path) -> None:
    before = len(list(Path("/proc/self/fd").iterdir()))
    write(secrets_dir)
    (tmp_path / "loose").mkdir()
    (tmp_path / "loose").chmod(0o755)
    with pytest.raises(RefusedError):
        write(tmp_path / "loose")
    assert len(list(Path("/proc/self/fd").iterdir())) == before


# ---------------------------------------------------------------- existing files


def test_an_existing_file_is_not_overwritten_without_replace(secrets_dir: Path) -> None:
    write(secrets_dir, OLD)
    with open_secret_dir(secrets_dir) as opened:
        with pytest.raises(RefusedError, match="--replace"):
            opened.check_target(NAME, replace=False)
        with pytest.raises(RefusedError, match="--replace"):
            opened.write(NAME, NEW)
    assert (secrets_dir / NAME).read_bytes() == OLD
    assert names(secrets_dir) == [NAME]


def test_a_file_that_appears_meanwhile_is_not_overwritten(
    secrets_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = os.fsync

    def racing(fd: int) -> None:
        if not (secrets_dir / NAME).exists():
            (secrets_dir / NAME).write_bytes(OLD)
        real(fd)

    monkeypatch.setattr(os, "fsync", racing)
    with pytest.raises(RefusedError, match="already exists"):
        write(secrets_dir, NEW)
    assert (secrets_dir / NAME).read_bytes() == OLD
    assert names(secrets_dir) == [NAME]


def test_replace_swaps_the_file_and_never_rewrites_it(secrets_dir: Path) -> None:
    write(secrets_dir, OLD)
    with (secrets_dir / NAME).open("rb") as before:
        write(secrets_dir, NEW, replace=True)
        assert before.read() == OLD  # a reader of the old file still sees all of it
    assert (secrets_dir / NAME).read_bytes() == NEW
    assert mode(secrets_dir / NAME) == 0o600
    assert names(secrets_dir) == [NAME]


def test_replace_narrows_a_loose_old_file(secrets_dir: Path) -> None:
    write(secrets_dir, OLD)
    (secrets_dir / NAME).chmod(0o644)
    write(secrets_dir, NEW, replace=True)
    assert mode(secrets_dir / NAME) == 0o600


@pytest.mark.parametrize("kind", ["symlink", "directory", "fifo", "other owner"])
def test_replace_only_replaces_a_regular_file_of_ours(
    secrets_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    target = secrets_dir / NAME
    outside = tmp_path / "outside"
    outside.write_bytes(OLD)
    if kind == "symlink":
        target.symlink_to(outside)
    elif kind == "directory":
        target.mkdir()
    elif kind == "fifo":
        os.mkfifo(target)
    else:
        target.write_bytes(OLD)
    with open_secret_dir(secrets_dir) as opened, monkeypatch.context() as m:
        if kind == "other owner":
            uid = os.geteuid() + 1
            m.setattr(os, "geteuid", lambda: uid)
        with pytest.raises(RefusedError, match="not a regular file of yours"):
            opened.write(NAME, NEW, replace=True)
    assert outside.read_bytes() == OLD
    assert names(secrets_dir) == [NAME]
    assert target.is_symlink() == (kind == "symlink")


@pytest.mark.parametrize(
    ("content", "bits", "owner", "held"),
    [
        (OLD, 0o600, "me", True),
        (OLD, 0o644, "me", False),  # a kept anchor is 0600 or tighter (S6c)
        (OLD, 0o400, "me", True),
        (OLD + b"more", 0o600, "me", False),
        (OLD[:-1], 0o600, "me", False),
        (OLD, 0o620, "me", False),
        (OLD, 0o602, "me", False),
        (OLD, 0o600, "other", False),
    ],
    ids=[
        "same",
        "readable",
        "read-only",
        "longer",
        "shorter",
        "group writes",
        "all write",
        "other owner",
    ],
)
def test_holds_wants_the_whole_content_in_a_file_only_we_can_write(
    secrets_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    content: bytes,
    bits: int,
    owner: str,
    held: bool,
) -> None:
    (secrets_dir / NAME).write_bytes(content)
    (secrets_dir / NAME).chmod(bits)
    with open_secret_dir(secrets_dir) as opened, monkeypatch.context() as m:
        if owner == "other":
            uid = os.geteuid() + 1
            m.setattr(os, "geteuid", lambda: uid)
        assert opened.holds(NAME, OLD) is held


@pytest.mark.parametrize("name", ["", ".", "..", ".hidden", "a/b", "../x", "a\n", "x" * 129])
def test_file_names_are_checked(secrets_dir: Path, name: str) -> None:
    with open_secret_dir(secrets_dir) as opened, pytest.raises(RefusedError, match="file name"):
        opened.write(name, NEW, replace=True)
    assert list(secrets_dir.iterdir()) == []


def test_an_unexaminable_target_is_refused(
    secrets_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_args: object, **_kwargs: object) -> None:
        raise PermissionError

    with open_secret_dir(secrets_dir) as opened, monkeypatch.context() as m:
        m.setattr(os, "stat", broken)
        with pytest.raises(RefusedError, match="cannot examine"):
            opened.check_target(NAME, replace=False)


@pytest.mark.parametrize("name", ["lab", "lab-lifecycle", "a.b_c", "9", "x" * 64])
def test_good_names(name: str) -> None:
    assert validate_name(name) == name
    assert secret_file_name(name) == f"token-{name}.secret"


@pytest.mark.parametrize("name", ["", "-x", ".x", "a/b", "a b", "a\n", "é", "x" * 65])
def test_bad_names(name: str) -> None:
    with pytest.raises(RefusedError, match="a name is"):
        secret_file_name(name)


# ---------------------------------------------------------------- fault injection

# Each step of a write, as (os function, which call of it, only with replace?).
STEPS = [
    ("open", "temp", None),
    ("fchmod", 1, None),
    ("write", 1, None),
    ("write", 2, None),
    ("fsync", 1, None),
    ("rename", 1, True),
    ("link", 1, False),
    ("fsync", 2, None),
]


def _faulty(function: str, which: int | str, fail: Callable[[], None], *, after: bool) -> Any:
    """``os.<function>`` that calls *fail* before or after doing its *which*-th call."""
    real = getattr(os, function)
    calls = 0

    def step(*args: Any, **kwargs: Any) -> Any:
        nonlocal calls
        if which == "temp":
            if not str(args[0]).endswith(".tmp"):
                return real(*args, **kwargs)
        else:
            calls += 1
        if function == "write":  # short writes, so that there is a second one
            args = (args[0], args[1][:5])
        if which != "temp" and calls != which:
            return real(*args, **kwargs)
        if after:
            real(*args, **kwargs)
        fail()
        return real(*args, **kwargs)

    return step


def _disk_error() -> None:
    raise OSError(28, "No space left on device")


def _ctrl_c() -> None:
    signal.raise_signal(signal.SIGINT)


@pytest.mark.parametrize("replace", [False, True], ids=["new", "replace"])
@pytest.mark.parametrize(
    ("fail", "after"),
    [(_disk_error, False), (_ctrl_c, False), (_ctrl_c, True)],
    ids=["disk error", "SIGINT before", "SIGINT after"],
)
@pytest.mark.parametrize(("function", "which", "only"), STEPS, ids=lambda v: str(v))
def test_a_failure_at_any_step_leaves_old_or_new_and_no_temp(
    secrets_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    function: str,
    which: int | str,
    only: bool | None,
    fail: Callable[[], None],
    after: bool,
    replace: bool,
) -> None:
    if only is not None and only != replace:
        pytest.skip("this step belongs to the other way of naming the file")
    if replace:
        write(secrets_dir, OLD)
    expected_error = RefusedError if fail is _disk_error else KeyboardInterrupt
    with open_secret_dir(secrets_dir) as opened, monkeypatch.context() as m:
        m.setattr(os, function, _faulty(function, which, fail, after=after))
        with pytest.raises(expected_error):
            opened.write(NAME, NEW, replace=replace)
    left = {p.name: p.read_bytes() for p in secrets_dir.iterdir()}
    old = {NAME: OLD} if replace else {}
    assert left in (old, {NAME: NEW})
    if left:
        assert mode(secrets_dir / NAME) == 0o600


def test_the_file_is_synced_before_it_is_named_and_the_directory_after(
    secrets_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    done: list[str] = []
    real_fsync, real_link = os.fsync, os.link

    def fsync(fd: int) -> None:
        done.append("sync dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "sync file")
        real_fsync(fd)

    def link(*args: Any, **kwargs: Any) -> None:
        done.append("name")
        real_link(*args, **kwargs)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "link", link)
    write(secrets_dir)
    assert done == ["sync file", "name", "sync dir"]


def test_the_error_message_says_what_happened(
    secrets_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for which, message in ((1, "nothing was changed"), (2, "was written but")):
        with open_secret_dir(secrets_dir) as opened, monkeypatch.context() as m:
            m.setattr(os, "fsync", _faulty("fsync", which, _disk_error, after=False))
            with pytest.raises(RefusedError, match=message):
                opened.write(NAME, NEW)


# ---------------------------------------------------------------- SR-46


@pytest.mark.parametrize("function", ["write", "fsync", "link"])
def test_a_failed_secret_write_shows_and_leaves_nothing_of_the_secret(
    secrets_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    secret_canary: SecretCanary,
    function: str,
) -> None:
    secret = secret_from_input(secret_canary.secret.encode())
    with open_secret_dir(secrets_dir) as opened:
        with monkeypatch.context() as m:
            m.setattr(os, function, _faulty(function, 1, _disk_error, after=False))
            with pytest.raises(RefusedError) as refused:
                opened.write(secret_file_name("lab"), secret.view())
        assert_no_leak(secret_canary, refused.value)
        assert list(secrets_dir.iterdir()) == []
        path = opened.write(secret_file_name("lab"), secret.view())
    assert path.read_bytes() == secret_canary.secret.encode()
    assert list(secrets_dir.iterdir()) == [path]


def test_from_pipe_to_files_only_the_secret_file_holds_the_secret(
    tmp_path: Path, leak_check: LeakChecker
) -> None:
    canary = leak_check.canary
    read_end, write_end = os.pipe()
    os.write(write_end, canary.secret.encode() + b"\n")
    os.close(write_end)
    try:
        raw = read_stdin(read_end)
    finally:
        os.close(read_end)
    with secret_from_input(raw) as secret, open_secret_dir(tmp_path / "secrets") as directory:
        path = directory.write(secret_file_name("lab"), secret.view())
        intent = write_intent(directory, "lab", Intent(token_id=canary.token_id))
        with pytest.raises(RefusedError) as again:
            directory.write(secret_file_name("lab"), secret.view())
    assert read_secret_file(path).get_secret_value() == canary.secret
    assert names(tmp_path / "secrets") == [intent.name, path.name]
    leak_check.check(secret, again.value, path, files=[intent])
