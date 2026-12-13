"""`audit.check_audit_path` predicts `_open_audit_file` without writing (T-193, SR-47)."""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path

import pytest

from proxmox_mcp.audit import AuditLogger, check_audit_path
from proxmox_mcp.errors import ConfigError


def _file(path: Path, mode: int = 0o600) -> Path:
    path.write_text("")
    path.chmod(mode)
    return path


def _absent(d: Path) -> Path:
    return d / "audit.log"


def _good(d: Path) -> Path:
    return _file(d / "audit.log")


def _group_readable(d: Path) -> Path:
    return _file(d / "audit.log", 0o640)


def _read_only(d: Path) -> Path:
    return _file(d / "audit.log", 0o400)


def _symlink(d: Path) -> Path:
    _file(d / "real.log")
    (d / "audit.log").symlink_to(d / "real.log")
    return d / "audit.log"


def _directory(d: Path) -> Path:
    (d / "audit.log").mkdir(mode=0o700)
    return d / "audit.log"


def _fifo(d: Path) -> Path:
    os.mkfifo(d / "audit.log", 0o600)
    return d / "audit.log"


def _missing_parent(d: Path) -> Path:
    return d / "nowhere" / "audit.log"


def _read_only_parent(d: Path) -> Path:
    (d / "ro").mkdir()
    (d / "ro").chmod(0o500)
    return d / "ro" / "audit.log"


def _unsearchable_parent(d: Path) -> Path:
    (d / "closed").mkdir()
    (d / "closed").chmod(0)
    return d / "closed" / "audit.log"


CASES: list[Callable[[Path], Path]] = [
    _absent,
    _good,
    _group_readable,
    _read_only,
    _symlink,
    _directory,
    _fifo,
    _missing_parent,
    _read_only_parent,
    _unsearchable_parent,
]


def _refusal(action: Callable[[], object]) -> str | None:
    try:
        action()
    except ConfigError as exc:
        return exc.safe_message()
    return None


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores permission bits")
@pytest.mark.parametrize("case", CASES, ids=lambda f: f.__name__.lstrip("_"))
def test_check_agrees_with_the_server_and_creates_nothing(
    tmp_path: Path, case: Callable[[Path], Path]
) -> None:
    path = case(tmp_path)
    before = sorted(str(p) for p in tmp_path.rglob("*"))
    predicted = _refusal(lambda: check_audit_path(path))
    assert sorted(str(p) for p in tmp_path.rglob("*")) == before

    def server() -> None:
        AuditLogger(tls_verify=True, path=path, to_stderr=False).close()

    actual = _refusal(server)
    for locked in ("ro", "closed"):
        if (tmp_path / locked).exists():
            (tmp_path / locked).chmod(0o700)
    if case is _fifo:  # the server fails at open(), the check at the file type
        assert predicted is not None
        assert actual is not None
    else:
        assert predicted == actual
    assert (actual is None) == (case in (_absent, _good))


def test_check_refuses_another_users_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _good(tmp_path)
    uid = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: uid + 1)
    with pytest.raises(ConfigError, match="not owned by this user"):
        check_audit_path(path)
