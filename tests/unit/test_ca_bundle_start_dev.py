"""A ``ca_bundle`` that another local user could change is refused at start (T-245).

The rule is `cli.files.ca_exposure`, shared with ``doctor`` (D-09): the file is
owned by the running user or root and neither group nor others can write it
(read bits are fine, a CA is public). ``tests/conftest.py`` stops the directory
walk at pytest's base directory, so every case builds what is wrong below
``tmp_path``.
"""

from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

import pytest
from tests.unit.test_cli_ca_exposure_dev import ca_file

from proxmox_mcp import tls
from proxmox_mcp.cli import files
from proxmox_mcp.errors import TLSError
from proxmox_mcp.tls import build_ssl_context


def refusal(path: Path) -> TLSError:
    with pytest.raises(TLSError) as info:
        build_ssl_context(path, insecure=False)
    return info.value


@pytest.mark.parametrize("mode", [0o600, 0o640, 0o644, 0o444, 0o400])
def test_a_ca_file_with_read_bits_only_is_accepted(tmp_path: Path, mode: int) -> None:
    build_ssl_context(ca_file(tmp_path / "ca", mode), insecure=False)


@pytest.mark.parametrize("mode", [0o620, 0o660, 0o664], ids=["group", "group+r", "group+rw+o-r"])
def test_group_write_is_refused(tmp_path: Path, mode: int) -> None:
    path = ca_file(tmp_path / "ca", mode)
    err = refusal(path)
    assert "writable by group or others" in str(err)


@pytest.mark.parametrize("mode", [0o602, 0o646, 0o666], ids=["other", "other+r", "all"])
def test_other_write_is_refused(tmp_path: Path, mode: int) -> None:
    path = ca_file(tmp_path / "ca", mode)
    assert "writable by group or others" in str(refusal(path))


def _owned_by(monkeypatch: pytest.MonkeyPatch, target: Path, uid: int) -> None:
    real = Path.stat

    def lie(self: Path, *args: object, **kwargs: object) -> object:
        st = real(self, *args, **kwargs)  # type: ignore[arg-type]
        if self != target:
            return st
        return SimpleNamespace(st_mode=st.st_mode, st_uid=uid)

    monkeypatch.setattr(Path, "stat", lie)


def test_a_file_of_another_user_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = ca_file(tmp_path / "ca")
    _owned_by(monkeypatch, path, os.geteuid() + 4242)
    assert "another user" in str(refusal(path))


def test_a_file_of_root_is_accepted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = ca_file(tmp_path / "ca")
    _owned_by(monkeypatch, path, 0)
    build_ssl_context(path, insecure=False)


def test_a_file_of_the_running_user_is_accepted_when_not_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = ca_file(tmp_path / "ca")
    _owned_by(monkeypatch, path, os.geteuid())
    build_ssl_context(path, insecure=False)


def test_the_comparison_uses_the_effective_user(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = ca_file(tmp_path / "ca")
    other = os.geteuid() + 77
    monkeypatch.setattr(os, "geteuid", lambda: other)
    assert "another user" in str(refusal(path))
    real = Path.stat
    monkeypatch.setattr(
        Path,
        "stat",
        lambda self, *a, **k: SimpleNamespace(st_mode=real(self, *a, **k).st_mode, st_uid=other),
    )
    build_ssl_context(path, insecure=False)


def test_a_symlink_is_judged_as_ca_exposure_judges_it(tmp_path: Path) -> None:
    target = ca_file(tmp_path / "ca", 0o666)
    link = tmp_path / "ca" / "link.pem"
    link.symlink_to(target)
    assert files.ca_exposure(link) is not None
    assert "writable by group or others" in str(refusal(link))


def test_a_directory_others_can_write_is_refused(tmp_path: Path) -> None:
    path = ca_file(tmp_path / "ca")
    path.parent.chmod(0o777)
    assert "world-writable directory" in str(refusal(path))


def test_the_text_names_no_path_and_no_content(tmp_path: Path) -> None:
    path = ca_file(tmp_path / "ca", 0o666)
    err = refusal(path)
    text = f"{err} {err.safe_message()}"
    assert str(tmp_path) not in text
    assert path.name not in text
    assert "BEGIN" not in text
    assert "lab cluster CA" not in text


def test_the_rule_is_the_one_doctor_uses(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No second copy: what `ca_exposure` says is what the start refuses."""
    path = ca_file(tmp_path / "ca")
    monkeypatch.setattr(tls, "ca_exposure", lambda _p: "its permissions cannot be examined")
    assert "cannot be examined" in str(refusal(path))
    monkeypatch.setattr(tls, "ca_exposure", lambda _p: None)
    build_ssl_context(ca_file(tmp_path / "ca2", 0o666), insecure=False)


def test_the_system_store_is_not_judged(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tls, "ca_exposure", lambda _p: pytest.fail("no ca_bundle, no check"))
    build_ssl_context(None, insecure=False)
