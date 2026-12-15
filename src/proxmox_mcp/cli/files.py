"""The secret directory and its atomic, owner-only file writer (T-196; SR-45).

`open_secret_dir` walks the path one component at a time without following a
symlink and keeps a descriptor of the directory; every later step is relative to
that descriptor, so renaming or replacing a parent cannot redirect a write.

A file is written to a new temporary name at mode 0600, synced and only then
given its real name: with ``replace`` by ``rename``, without it by ``link``,
which fails instead of overwriting. A failure or ``KeyboardInterrupt`` leaves the
old file or the new one, never part of one, and removes the temporary file. The
commands turn SIGTERM and SIGHUP into ``KeyboardInterrupt``. A process that is
killed outright (SIGKILL, power loss) can leave the temporary file behind, at
mode 0600 inside the 0700 directory. Such a leftover holds the data, and after
``link`` it keeps the old secret alive through a later ``replace``, so every
write first removes the leftovers of the file it is about to write.
"""

# RefusedError takes a server-authored message by design; TRY003 does not apply.
# ruff: noqa: TRY003

from __future__ import annotations

import os
import pwd
import re
import secrets
import shlex
import stat
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Final

from proxmox_mcp.cli.refusal import RefusedError

__all__ = [
    "SecretDir",
    "ca_exposure",
    "chmod_would_harm",
    "default_secret_dir",
    "make_default_parent",
    "open_secret_dir",
    "secret_file_name",
    "validate_name",
]

_NAME_RE: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", re.ASCII)
_FILE_NAME_RE: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", re.ASCII)
_DIR_MODE: Final = 0o700
_FILE_MODE: Final = 0o600
_TRAVERSE: Final = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_OPEN_DIR: Final = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ: Final = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY
_CREATE: Final = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


def validate_name(name: str) -> str:
    """Return *name* if it can be part of a file name (the ``--name`` rule)."""
    if _NAME_RE.fullmatch(name) is None:
        raise RefusedError(
            "a name is 1-64 ASCII letters, digits, '.', '_' or '-', and starts "
            "with a letter or digit"
        )
    return name


def secret_file_name(name: str) -> str:
    """The secret file's name for the configuration called *name*."""
    return f"token-{validate_name(name)}.secret"


def _shown(path: Path) -> str:
    text = str(path)
    return text if text.isprintable() else ascii(text)


# ---------------------------------------------------------------- a named trust anchor


def _directories_above(path: Path) -> list[Path]:
    """Every directory on the way to *path*, as written and with links resolved."""
    written = Path(os.path.abspath(path))  # noqa: PTH100 - keeps the links, unlike resolve()
    return list(dict.fromkeys([*written.parents, *path.resolve().parents]))


def ca_exposure(path: Path) -> str | None:
    """How another local user could change the CA file *path*, or None (T198-1).

    A file that others can write, or one under a directory where others can
    create names, lets them put their own trust anchor there; with a network
    position they can then read the token. A sticky directory counts too: what
    was cleared out of a temporary directory can be created again by anyone.
    Group-writable directories are not looked at. The answer names no path.
    """
    owners = {0, os.geteuid()}
    try:
        st = path.stat()
        if st.st_mode & 0o022:
            return "it is writable by group or others"
        if st.st_uid not in owners:
            return "it belongs to another user"
        for directory in _directories_above(path):
            above = directory.stat()
            if above.st_mode & stat.S_IWOTH:
                return "it lies under a world-writable directory"
            if above.st_uid not in owners:
                return "it lies under a directory of another user"
    except (OSError, RuntimeError):
        return "its permissions cannot be examined"
    return None


# ---------------------------------------------------------------- the directory


def _inodes_never_used() -> set[tuple[int, int]]:
    """``/``, the temporary directories and the home directory, by device and inode."""
    # Named to be refused; nothing is created in them (the B108 finding is the reverse case).
    paths = ["/", "/tmp", "/var/tmp", os.environ.get("HOME", "")]  # noqa: S108  # nosec B108
    with suppress(KeyError):
        paths.append(pwd.getpwuid(os.geteuid()).pw_dir)
    found: set[tuple[int, int]] = set()
    for path in filter(None, paths):
        with suppress(OSError):
            st = os.stat(path)  # noqa: PTH116 - follows a symlinked home on purpose
            found.add((st.st_dev, st.st_ino))
    return found


def chmod_would_harm(st: os.stat_result) -> bool:
    """True for a directory whose mode nobody should be told to change (T196-2).

    ``/``, the temporary and home directories, anything owned by root (system
    directories, and every directory when the command runs as root) and sticky
    or world-writable ones: other users or the system depend on their mode, so
    the advice is a dedicated directory instead.
    """
    return (
        (st.st_dev, st.st_ino) in _inodes_never_used()
        or st.st_uid == 0
        or bool(st.st_mode & (stat.S_ISVTX | stat.S_IWOTH))
    )


def _check_ancestor(fd: int, path: Path) -> None:
    mode = os.fstat(fd).st_mode
    if mode & stat.S_IWOTH and not mode & stat.S_ISVTX:
        raise RefusedError(
            f"secret directory {_shown(path)} is under a world-writable directory "
            "without the sticky bit, so another user could replace it"
        )


def _make_private(parent: int, name: str) -> bool:
    """Create directory *name* if it is not there; True if this call created it."""
    old = os.umask(0o077)  # so that any umask gives a directory we can open
    try:
        os.mkdir(name, _DIR_MODE, dir_fd=parent)
    except FileExistsError:
        return False
    finally:
        os.umask(old)
    return True


def _check_leaf(fd: int, path: Path, *, created: bool) -> None:
    """Refuse a secret directory that is shared, foreign or loose; finish a new one."""
    st = os.fstat(fd)
    if (st.st_dev, st.st_ino) in _inodes_never_used():
        raise RefusedError(
            "the secret directory must not be /, /tmp, /var/tmp or the home "
            "directory itself; use a directory of its own"
        )
    if st.st_uid != os.geteuid():
        raise RefusedError(f"secret directory {_shown(path)} belongs to another user")
    if created:
        os.fchmod(fd, _DIR_MODE)  # also clears a setgid bit inherited from the parent
    elif stat.S_IMODE(st.st_mode) & 0o777 != _DIR_MODE:
        if chmod_would_harm(st):
            raise RefusedError(
                f"secret directory {_shown(path)} must have mode 0700, but it is a system "
                "or shared directory: do not change its mode, give a directory of its own "
                "(--dir)"
            )
        # Never changed here: a directory this command did not make is the operator's.
        raise RefusedError(
            f"secret directory {_shown(path)} must have mode 0700; run: "
            f"chmod 700 {shlex.quote(_shown(path))}"
        )


def _open_leaf(parent: int, path: Path, *, create: bool = True) -> int:
    """Open (creating if absent) the secret directory itself inside *parent*.

    With ``create=False`` nothing is made: an absent directory gives ``-1`` once
    *parent* is known to let this user make it.
    """
    if not create:
        try:
            fd = os.open(path.name, _OPEN_DIR, dir_fd=parent)
        except FileNotFoundError:
            if not os.access(".", os.W_OK | os.X_OK, dir_fd=parent):
                raise RefusedError(
                    f"cannot open or create secret directory {_shown(path)}"
                ) from None
            return -1
        created = False
    else:
        created = _make_private(parent, path.name)
        fd = os.open(path.name, _OPEN_DIR, dir_fd=parent)
    try:
        _check_leaf(fd, path, created=created)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _open_dir(path: Path, *, create: bool = True) -> int:
    """Walk to the secret directory, refusing what `open_secret_dir` refuses.

    With ``create=False`` (T-243) nothing is made: ``-1`` says the directory is
    absent and could be made.
    """
    if not path.is_absolute() or ".." in path.parts or "\x00" in str(path):
        raise RefusedError("the secret directory must be an absolute path without '..'")
    if len(path.parts) == 1:
        raise RefusedError("the secret directory must not be /")
    try:
        parent = os.open("/", _TRAVERSE)
        try:
            _check_ancestor(parent, path)
            for part in path.parts[1:-1]:
                child = os.open(part, _TRAVERSE, dir_fd=parent)
                os.close(parent)
                parent = child
                _check_ancestor(parent, path)
            return _open_leaf(parent, path, create=create)
        finally:
            os.close(parent)
    except NotADirectoryError:
        raise RefusedError(
            f"secret directory path {_shown(path)} holds a symlink or something that "
            "is not a directory"
        ) from None
    except FileNotFoundError:
        raise RefusedError(
            f"the parent of secret directory {_shown(path)} does not exist"
        ) from None
    except OSError:
        raise RefusedError(f"cannot open or create secret directory {_shown(path)}") from None


# ---------------------------------------------------------------- the default directory


def default_secret_dir() -> Path:
    """``.config/proxmox-mcp`` below the account's home; nothing is created.

    The home comes from the password database, not ``$HOME``, and is resolved
    once, so a home reached through a symlink (``/home`` to ``/var/home``) works.
    """
    home: Path | None = None
    with suppress(KeyError, OSError, RuntimeError):
        entry = pwd.getpwuid(os.geteuid()).pw_dir
        if os.path.isabs(entry):  # noqa: PTH117 - "" would mean the current directory
            home = Path(entry).resolve(strict=True)
    if home is None:
        raise RefusedError("this account has no usable home directory; give --dir")
    return home / ".config" / "proxmox-mcp"


def make_default_parent(directory: Path) -> None:
    """Create ``.config`` (0700) for `default_secret_dir` if it is not there.

    An existing one is never changed, and a symlink or a file in its place is
    refused. Only for the default directory: ``--dir`` needs an existing parent.
    """
    parent = directory.parent
    try:
        home = os.open(parent.parent, _TRAVERSE)
        try:
            if os.fstat(home).st_uid != os.geteuid():
                raise RefusedError("the home directory belongs to another user; give --dir")
            if _make_private(home, parent.name):
                fd = os.open(parent.name, _OPEN_DIR, dir_fd=home)
                try:
                    os.fchmod(fd, _DIR_MODE)
                finally:
                    os.close(fd)
            elif not stat.S_ISDIR(os.stat(parent.name, dir_fd=home, follow_symlinks=False).st_mode):
                raise RefusedError(
                    f"{_shown(parent)} is a symlink or not a directory; give --dir with a "
                    "directory of its own"
                )
        finally:
            os.close(home)
    except OSError:
        raise RefusedError(f"cannot create {_shown(parent)}; give --dir") from None


def check_default_parent(directory: Path) -> bool:
    """Refuse what `make_default_parent` would refuse, creating nothing (T-243).

    True if ``.config`` is there, False if it is absent and could be made.
    """
    parent = directory.parent
    try:
        home = os.open(parent.parent, _TRAVERSE)
        try:
            if os.fstat(home).st_uid != os.geteuid():
                raise RefusedError("the home directory belongs to another user; give --dir")
            try:
                st = os.stat(parent.name, dir_fd=home, follow_symlinks=False)
            except FileNotFoundError:
                if not os.access(".", os.W_OK | os.X_OK, dir_fd=home):
                    raise RefusedError(f"cannot create {_shown(parent)}; give --dir") from None
                return False
            if not stat.S_ISDIR(st.st_mode):
                raise RefusedError(
                    f"{_shown(parent)} is a symlink or not a directory; give --dir with a "
                    "directory of its own"
                )
            return True
        finally:
            os.close(home)
    except OSError:
        raise RefusedError(f"cannot create {_shown(parent)}; give --dir") from None


# ---------------------------------------------------------------- the writer


def _remove_leftovers(dir_fd: int, name: str) -> None:
    """Remove the temporary files an interrupted write of *name* left behind.

    Only the writer's own name pattern, and only regular files of this user.
    """
    pattern = re.compile(rf"\.{re.escape(name)}\.[0-9a-f]{{16}}\.tmp", re.ASCII)
    for entry in os.listdir(dir_fd):
        if pattern.fullmatch(entry) is None:
            continue
        with suppress(FileNotFoundError):  # another run removed it first
            st = os.stat(entry, dir_fd=dir_fd, follow_symlinks=False)
            if stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid():
                os.unlink(entry, dir_fd=dir_fd)


def _write_new(dir_fd: int, name: str, data: bytes | bytearray | memoryview) -> None:
    fd = os.open(name, _CREATE, _FILE_MODE, dir_fd=dir_fd)
    try:
        os.fchmod(fd, _FILE_MODE)  # before the first byte, whatever the umask
        with memoryview(data) as view:
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
        os.fsync(fd)
    finally:
        os.close(fd)


class SecretDir:
    """An open, checked secret directory. Get one from `open_secret_dir`."""

    def __init__(self, fd: int, path: Path) -> None:
        self._fd = fd
        self.path = path

    def check_target(self, name: str, *, replace: bool) -> None:
        """Refuse now if `write` of *name* would be refused.

        For a command that writes several files: check them all first, so that
        nothing is written when one of them is in the way.
        """
        if _FILE_NAME_RE.fullmatch(name) is None:
            raise RefusedError("not a usable file name")
        shown = _shown(self.path / name)
        try:
            st = os.stat(name, dir_fd=self._fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        except OSError:
            raise RefusedError(f"cannot examine {shown}") from None
        if not replace:
            raise RefusedError(f"{shown} already exists; --replace overwrites it")
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            raise RefusedError(
                f"{shown} exists and is not a regular file of yours; it is not replaced"
            )

    def holds(self, name: str, data: bytes | bytearray | memoryview) -> bool:
        """True if *name* is a file of this user, 0600 or tighter, with exactly *data*."""
        try:
            fd = os.open(name, _READ, dir_fd=self._fd)
        except OSError:
            return False
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
                return False
            with open(fd, "rb", closefd=False) as handle:
                return handle.read(len(data) + 1) == data
        except OSError:
            return False
        finally:
            os.close(fd)

    def write(
        self, name: str, data: bytes | bytearray | memoryview, *, replace: bool = False
    ) -> Path:
        """Write *data* to the file *name*, mode 0600, all or nothing. Returns its path.

        Without *replace* an existing file is never overwritten, even one that
        appears while this runs.
        """
        self.check_target(name, replace=replace)
        path = self.path / name
        temp = f".{name}.{secrets.token_hex(8)}.tmp"
        try:
            _remove_leftovers(self._fd, name)
            try:
                _write_new(self._fd, temp, data)
                if replace:
                    os.rename(temp, name, src_dir_fd=self._fd, dst_dir_fd=self._fd)
                else:
                    os.link(temp, name, src_dir_fd=self._fd, dst_dir_fd=self._fd)
            finally:
                with suppress(FileNotFoundError):  # gone already after a rename
                    os.unlink(temp, dir_fd=self._fd)
        except FileExistsError:
            raise RefusedError(f"{_shown(path)} already exists; --replace overwrites it") from None
        except OSError:
            raise RefusedError(f"cannot write {_shown(path)}; nothing was changed") from None
        try:
            os.fsync(self._fd)
        except OSError:
            raise RefusedError(
                f"{_shown(path)} was written but the directory could not be synced"
            ) from None
        return path


@contextmanager
def open_secret_dir(path: Path) -> Iterator[SecretDir]:
    """Check *path* as a secret directory, creating it at 0700 if it is not there.

    Refused: a relative path or ``..``, a symlink anywhere in the path, ``/``,
    ``/tmp``, ``/var/tmp`` or the home directory itself, a parent that is
    world-writable without the sticky bit, a directory of another user, and an
    existing directory whose mode is not 0700 (the message gives the ``chmod``
    line, except where `chmod_would_harm`). Only the last component is created
    (see `make_default_parent` for the one exception).
    """
    fd = _open_dir(path)
    try:
        yield SecretDir(fd, path)
    finally:
        os.close(fd)


@contextmanager
def check_secret_dir(path: Path, *, default: bool = False) -> Iterator[SecretDir | None]:
    """Judge *path* as `open_secret_dir` will, but create nothing (T-243).

    A command calls it before it reads a secret, so a refusal that does not
    depend on the secret never uses the secret up. Yields the opened directory,
    or None when it is absent and could be made.
    """
    if default and not check_default_parent(path):
        yield None
        return
    fd = _open_dir(path, create=False)
    if fd < 0:
        yield None
        return
    try:
        if not os.access(".", os.W_OK | os.X_OK, dir_fd=fd):  # a read-only file system, say
            raise RefusedError(f"cannot open or create secret directory {_shown(path)}")
        yield SecretDir(fd, path)
    finally:
        os.close(fd)
