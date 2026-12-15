"""``init`` and ``token import`` refuse before they read the secret (T-243).

A piped secret can be read once. Every refusal that does not depend on its content
(the directory, its parents, the files in the way) must therefore come before the
read, or a refused command loses the token. Each case here sets up one such refusal
and shows that stdin is never read, nothing is made, and the message does not claim
that the input was used up.
"""

from __future__ import annotations

import os
import pwd
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

import pytest
from tests.fakes.canary import LeakChecker
from tests.unit.test_cli_token_import_dev import piped

from proxmox_mcp import cli
from proxmox_mcp.__main__ import main
from proxmox_mcp.cli import token_import
from proxmox_mcp.server import ExitCode

SECRET = "00000000-1111-2222-3333-444444444444"  # noqa: S105 - test data
URL = "https://pve.test:8006"
TOKEN_ID = "mcp@pve!read"  # noqa: S105 - token ID, not a secret

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="root ignores the modes used here")


@pytest.fixture(autouse=True)
def fake_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir(mode=0o755)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(pwd, "getpwuid", lambda _uid: SimpleNamespace(pw_dir=str(home)))
    for key in [k for k in os.environ if k.startswith("PROXMOX_MCP_")]:
        monkeypatch.delenv(key)
    monkeypatch.setattr(cli, "disable_core_dumps", lambda: None)
    return home


def _never(*_a: object, **_k: object) -> None:
    raise AssertionError  # the secret must not be read


def _world_writable_parent(tmp: Path, _home: Path) -> Path | None:
    parent = tmp / "open"
    parent.mkdir()
    parent.chmod(0o777)
    return parent / "keys"


def _loose_directory(tmp: Path, _home: Path) -> Path | None:
    keys = tmp / "keys"
    keys.mkdir(mode=0o755)
    keys.chmod(0o755)
    return keys


def _holding(name: str) -> Callable[[Path, Path], Path | None]:
    def make(tmp: Path, _home: Path) -> Path | None:
        keys = tmp / "keys"
        keys.mkdir(mode=0o700)
        (keys / name).write_text("old")
        (keys / name).chmod(0o600)
        return keys

    return make


def _missing_parent(tmp: Path, _home: Path) -> Path | None:
    return tmp / "nowhere" / "keys"


def _unwritable_parent(tmp: Path, _home: Path) -> Path | None:
    parent = tmp / "closed"
    parent.mkdir()
    parent.chmod(0o500)
    return parent / "keys"


def _symlinked_directory(tmp: Path, _home: Path) -> Path | None:
    real = tmp / "real"
    real.mkdir(mode=0o700)
    (tmp / "keys").symlink_to(real)
    return tmp / "keys"


def _symlinked_parent(tmp: Path, _home: Path) -> Path | None:
    real = tmp / "real"
    real.mkdir(mode=0o700)
    (tmp / "link").symlink_to(real)
    return tmp / "link" / "keys"


def _default_home_cannot_make_config(_tmp: Path, home: Path) -> Path | None:
    home.chmod(0o555)
    return None  # no --dir: the default directory under the home


def _default_config_is_a_symlink(tmp: Path, home: Path) -> Path | None:
    (tmp / "elsewhere").mkdir()
    (home / ".config").symlink_to(tmp / "elsewhere")
    return None


CASES: dict[str, Callable[[Path, Path], Path | None]] = {
    "world-writable parent": _world_writable_parent,
    "directory mode 0755": _loose_directory,
    "secret file in the way": _holding("token-lab.secret"),
    "intent file in the way": _holding("lab.intent"),
    "config in the way": _holding("lab.toml"),
    "parent missing": _missing_parent,
    "parent not writable": _unwritable_parent,
    "directory is a symlink": _symlinked_directory,
    "parent is a symlink": _symlinked_parent,
    "default: home cannot make .config": _default_home_cannot_make_config,
    "default: .config is a symlink": _default_config_is_a_symlink,
}


def _tree(root: Path) -> list[str]:
    return sorted(str(p.relative_to(root)) for p in root.rglob("*"))


def _argv(command: str, directory: Path | None, source: str) -> list[str]:
    where = [] if directory is None else ["--dir", str(directory)]
    if command == "init":
        argv = ["init", "--name", "lab", *where, "--non-interactive"]
    else:
        argv = ["token", "import", "--name", "lab", *where]
    argv += ["--from", source, "--base-url", URL]
    if source != "pveum-json":
        argv += ["--token-id", TOKEN_ID]
    return argv


@pytest.mark.parametrize("source", ["stdin", "pveum-json"])
@pytest.mark.parametrize("command", ["init", "token import"])
@pytest.mark.parametrize("case", CASES.values(), ids=CASES.keys())
def test_a_refusal_leaves_the_pipe_unread(
    tmp_path: Path,
    fake_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    leak_check: LeakChecker,
    case: Callable[[Path, Path], Path | None],
    command: str,
    source: str,
) -> None:
    workspace = tmp_path / "work"
    workspace.mkdir()
    directory = case(workspace, fake_home)
    monkeypatch.setattr(token_import, "read_stdin", _never)
    monkeypatch.setattr(token_import, "prompt_secret", _never)
    before = _tree(tmp_path)
    try:
        with piped(SECRET.encode()):
            code = main(_argv(command, directory, source))
            assert os.read(0, 100) == SECRET.encode()  # the pipe still holds the secret
    finally:
        for path in tmp_path.rglob("*"):  # let the fixtures' directories be removed
            if path.is_dir() and not path.is_symlink():
                path.chmod(0o700)
        fake_home.chmod(0o755)
    assert code == ExitCode.CONFIG
    assert _tree(tmp_path) == before
    leak_check.check()
    assert "used up" not in leak_check.stderr  # it was not read
    assert (
        leak_check.stderr.count("the piped input was not read and no secret is confirmed as stored")
        == 1
    )


def test_replace_over_a_directory_is_refused_before_the_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, leak_check: LeakChecker
) -> None:
    keys = tmp_path / "keys"
    keys.mkdir(mode=0o700)
    (keys / "token-lab.secret").mkdir()
    monkeypatch.setattr(token_import, "read_stdin", _never)
    argv = [*_argv("token import", keys, "stdin"), "--replace"]
    argv.remove("--base-url")
    argv.remove(URL)
    with piped(SECRET.encode()):
        assert main(argv) == ExitCode.CONFIG
        assert os.read(0, 100) == SECRET.encode()
    leak_check.check()
    assert "not a regular file of yours" in leak_check.stderr
    assert "used up" not in leak_check.stderr
    assert "was not read" in leak_check.stderr


def test_a_missing_directory_that_can_be_made_is_not_made_by_the_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, leak_check: LeakChecker
) -> None:
    """The check passes, and a later refusal (a bad secret) is still reported as a lost pipe."""
    keys = tmp_path / "keys"
    with piped(b"not a secret at all\n"):
        code = main(_argv("token import", keys, "stdin"))
    leak_check.check()
    assert code == ExitCode.SECRET
    assert "used up" in leak_check.stderr
    assert not keys.exists()


@pytest.mark.parametrize("command", ["init", "token import"])
def test_a_directory_that_cannot_be_written_is_refused_before_the_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    leak_check: LeakChecker,
    command: str,
) -> None:
    """S6f: an existing 0700 directory that is not writable (a read-only file system)."""
    keys = tmp_path / "keys"
    keys.mkdir(mode=0o700)
    real_access = os.access

    def access(path: object, mode: int, **kwargs: object) -> bool:
        if kwargs.get("dir_fd") is not None and path == ".":
            return False
        return real_access(path, mode, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "access", access)
    monkeypatch.setattr(token_import, "read_stdin", _never)
    with piped(SECRET.encode()):
        assert main(_argv(command, keys, "stdin")) == ExitCode.CONFIG
    leak_check.check()
    assert "cannot open or create secret directory" in leak_check.stderr
    assert "was not read" in leak_check.stderr
