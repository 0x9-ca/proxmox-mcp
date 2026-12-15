"""A CA file that another local user could change (T198-1; D-09).

``tests/conftest.py`` stops the walk at pytest's base directory, so every case
here builds what is wrong below ``tmp_path``; one test uses the real walk.
"""

from __future__ import annotations

import os
import stat
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest
from tests.unit.test_cli_init_dev import fake_home, keys
from tests.unit.test_tls import make_ca

from proxmox_mcp import capath
from proxmox_mcp import server as server_mod
from proxmox_mcp.__main__ import main
from proxmox_mcp.cli import files
from proxmox_mcp.server import ExitCode

__all__ = ["fake_home", "keys"]  # fixtures

_REAL_WALK = capath._directories_above

GROUP = "writable by group or others"
WORLD = "world-writable directory"


@pytest.fixture(autouse=True)
def _not_a_server(monkeypatch: pytest.MonkeyPatch) -> None:
    """A server test in the same worker leaves stdout reserved for MCP (SR-34)."""
    monkeypatch.setattr(server_mod, "_SERVER_PATH", threading.Event())


def ca_file(directory: Path, mode: int = 0o644) -> Path:
    directory.mkdir(exist_ok=True)
    path = directory / "ca.pem"
    path.write_bytes(make_ca("lab cluster CA").pem)
    path.chmod(mode)
    return path


def writable_file(tmp: Path) -> Path:
    return ca_file(tmp / "plain", 0o666)


def group_writable_file(tmp: Path) -> Path:
    return ca_file(tmp / "plain", 0o664)


def in_a_shared_directory(tmp: Path) -> Path:
    path = ca_file(tmp / "shared")
    path.parent.chmod(0o1777)
    return path


def deeper_in_a_shared_directory(tmp: Path) -> Path:
    (tmp / "shared").mkdir()
    (tmp / "shared").chmod(0o1777)
    return ca_file(tmp / "shared" / "mine")


def a_link_out_of_a_shared_directory(tmp: Path) -> Path:
    path = in_a_shared_directory(tmp)
    link = tmp / "link.pem"
    link.symlink_to(path)
    return link


def a_link_in_a_shared_directory(tmp: Path) -> Path:
    path = ca_file(tmp / "plain")
    shared = tmp / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    (shared / "link.pem").symlink_to(path)
    return shared / "link.pem"


EXPOSED = {
    "world-writable file": (writable_file, GROUP),
    "group-writable file": (group_writable_file, GROUP),
    "file in a 1777 directory": (in_a_shared_directory, WORLD),
    "below a 1777 directory": (deeper_in_a_shared_directory, WORLD),
    "link into a shared directory": (a_link_out_of_a_shared_directory, WORLD),
    "link in a shared directory": (a_link_in_a_shared_directory, WORLD),
}


@pytest.mark.parametrize("mode", [0o600, 0o640, 0o644, 0o444])
def test_a_private_ca_file_is_not_reported(tmp_path: Path, mode: int) -> None:
    assert files.ca_exposure(ca_file(tmp_path / "plain", mode)) is None


@pytest.mark.parametrize("case", list(EXPOSED))
def test_an_exposed_ca_file_is_reported(tmp_path: Path, case: str) -> None:
    build, needle = EXPOSED[case]
    why = files.ca_exposure(build(tmp_path))
    assert why is not None
    assert needle in why
    assert str(tmp_path) not in why, "the reason names no path"


@pytest.mark.parametrize("what", ["file", "directory"])
def test_a_ca_of_another_user_is_reported(
    tmp_path: Path, what: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = ca_file(tmp_path / "plain")
    other = path if what == "file" else path.parent
    real = Path.stat

    def lie(self: Path, *args: object, **kwargs: object) -> object:
        st = real(self, *args, **kwargs)  # type: ignore[arg-type]
        if self != other:
            return st
        return SimpleNamespace(st_mode=st.st_mode, st_uid=os.geteuid() + 4242)

    monkeypatch.setattr(Path, "stat", lie)
    why = files.ca_exposure(path)
    assert why is not None
    assert "another user" in why


def test_what_cannot_be_examined_is_reported(tmp_path: Path) -> None:
    assert files.ca_exposure(tmp_path / "absent") == "its permissions cannot be examined"


def test_the_real_walk_reaches_the_root_and_reports_the_temporary_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(capath, "_directories_above", _REAL_WALK)
    path = ca_file(tmp_path / "plain")
    above = capath._directories_above(path)
    assert above[0] == path.parent
    assert Path("/") in above
    shared = [d for d in above if d.stat().st_mode & stat.S_IWOTH]
    if shared:  # /tmp, on any usual system
        assert files.ca_exposure(path) == "it lies under a world-writable directory"


@pytest.mark.parametrize("case", list(EXPOSED))
def test_init_refuses_an_exposed_ca_and_writes_nothing(
    keys: Path, tmp_path: Path, case: str, capfd: pytest.CaptureFixture[str]
) -> None:
    build, needle = EXPOSED[case]
    ca = build(tmp_path)
    argv = ["init", "--non-interactive", "--from", "stdin", "--name", "lab", "--dir", str(keys)]
    argv += ["--base-url", "https://pve.test:8006", "--token-id", "mcp@pve!read"]
    assert main([*argv, "--ca-bundle", str(ca)]) == ExitCode.USAGE
    assert not keys.exists()
    err = capfd.readouterr().err
    assert "another user could change that CA file" in err
    assert needle in err
    assert str(ca) not in err


@pytest.mark.parametrize("exposed", [True, False], ids=["exposed", "private"])
def test_doctor_fails_on_an_exposed_ca_under_d09_as_the_server_start_does(
    tmp_path: Path, exposed: bool, capfd: pytest.CaptureFixture[str]
) -> None:
    ca = ca_file(tmp_path / "plain", 0o666 if exposed else 0o644)
    secret = tmp_path / "plain" / "token.secret"
    secret.write_text("11111111-1111-1111-1111-111111111111")
    secret.chmod(0o600)
    secret.parent.chmod(0o700)
    config = tmp_path / "plain" / "lab.toml"
    config.write_text(
        'base_url = "https://pve.test:8006"\ntoken_id = "mcp@pve!read"\n'
        f'token_secret_file = "{secret}"\nca_bundle = "{ca}"\n'
    )
    config.chmod(0o600)
    assert main(["doctor", "--config", str(config)]) == (ExitCode.TLS if exposed else ExitCode.OK)
    lines = capfd.readouterr().out.splitlines()
    failed = [ln for ln in lines if "D-09" in ln and GROUP in ln]
    assert len(failed) == int(exposed)
    if exposed:
        assert failed[0].startswith("[FAIL]")
        assert str(ca) not in failed[0]
    assert not [ln for ln in lines if "another local user" in ln]
