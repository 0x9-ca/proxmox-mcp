"""The intent file reader (T-193; design 5.3, SR-46, SR-47)."""

from __future__ import annotations

import datetime
import os
from pathlib import Path

import pytest
from tests.fakes.canary import SecretCanary, assert_no_leak

from proxmox_mcp.cli.intent import Intent, IntentError, intent_path, read_intent
from proxmox_mcp.config import Tier, VmidRange
from proxmox_mcp.validation import VMID


def _write(tmp_path: Path, text: str | bytes, mode: int = 0o600) -> Path:
    path = tmp_path / "lab.intent"
    path.write_bytes(text.encode() if isinstance(text, str) else text)
    path.chmod(mode)
    return path


def test_intent_sits_next_to_the_config() -> None:
    assert intent_path(Path("/c/lab-read.toml")) == Path("/c/lab-read.intent")
    assert intent_path(Path("/c/lab")) == Path("/c/lab.intent")


def test_every_key_is_read(tmp_path: Path) -> None:
    text = (
        'token_id = "mcp@pve!read"\n'
        'tier = "lifecycle"\n'
        'allowed_nodes = ["pve1"]\n'
        'allowed_vmids = [100, "200-209"]\n'
        'allowed_pools = ["mcp-lab"]\n'
        'expires = "2027-01-11"\n'
        'secret_fp = "0123abcd"\n'
        'issued_by = "pve-lab.sh"\n'
    )
    assert read_intent(_write(tmp_path, text)) == Intent(
        token_id="mcp@pve!read",  # noqa: S106 - token ID, not a secret
        tier=Tier.LIFECYCLE,
        allowed_nodes=frozenset({"pve1"}),
        allowed_vmids=(
            VmidRange(VMID(100), VMID(100)),
            VmidRange(VMID(200), VMID(209)),
        ),
        allowed_pools=frozenset({"mcp-lab"}),
        expires=datetime.date(2027, 1, 11),
        secret_fp="0123abcd",  # noqa: S106
        issued_by="pve-lab.sh",
    )


def test_an_empty_file_records_nothing(tmp_path: Path) -> None:
    assert read_intent(_write(tmp_path, "")) == Intent()


def test_a_bare_toml_date_is_accepted(tmp_path: Path) -> None:
    intent = read_intent(_write(tmp_path, "expires = 2027-01-11\n"))
    assert intent is not None
    assert intent.expires == datetime.date(2027, 1, 11)


def test_no_file_is_not_an_error(tmp_path: Path) -> None:
    assert read_intent(tmp_path / "none.intent") is None


BAD_VALUES = {
    "token_id": ['"mcp@pve"', '"root@pam!x1"', "5"],
    "tier": ['"admin"', '"READ"', '["read"]', "1"],
    "allowed_nodes": ["[]", '"pve1"', '["a b"]', "[1]"],
    "allowed_vmids": ["[]", "100", "[99]", '["200-100"]', "[true]"],
    "allowed_pools": ["[]", '["a/b"]', "[1]"],
    "expires": ['"2027-13-01"', '"20270111"', '"2027-01-11T00:00:00Z"', "2027-01-11T00:00:00", "5"],
    "secret_fp": ['"0123ABCD"', '"0123abc"', '"0123abcde"', "12345678"],
    "issued_by": ["5", '"' + "a" * 129 + '"'],
}


@pytest.mark.parametrize(
    ("key", "literal"), [(k, v) for k, values in BAD_VALUES.items() for v in values]
)
def test_a_bad_value_names_the_key_only(tmp_path: Path, key: str, literal: str) -> None:
    with pytest.raises(IntentError) as info:
        read_intent(_write(tmp_path, f"{key} = {literal}\n"))
    assert str(info.value) == f"has an invalid '{key}'"
    assert info.value.__context__ is None


def test_a_long_list_is_refused(tmp_path: Path) -> None:
    ids = ", ".join(str(100 + i) for i in range(1025))
    with pytest.raises(IntentError, match="allowed_vmids"):
        read_intent(_write(tmp_path, f"allowed_vmids = [{ids}]\n"))


@pytest.mark.parametrize(
    "text",
    [
        'token_secret = "{c}"\n',
        '"{c}" = 1\n',
        "[{c}]\nx = 1\n",
        'tier = "{c}"\n',
        'secret_fp = "{c}"\n',
        "{c}\n",
        'issued_by = "{c}\n',
    ],
)
def test_a_pasted_secret_is_never_in_the_error(
    tmp_path: Path, secret_canary: SecretCanary, text: str
) -> None:
    path = _write(tmp_path, text.replace("{c}", secret_canary.secret))
    with pytest.raises(IntentError) as info:
        read_intent(path)
    assert_no_leak(secret_canary, info.value)


def test_an_unknown_key_spoils_the_file(tmp_path: Path) -> None:
    with pytest.raises(IntentError, match="unknown key"):
        read_intent(_write(tmp_path, 'tier = "read"\nallowed_vmid = [100]\n'))


@pytest.mark.parametrize("content", [b"\xff\xfe", b"tier = \n", b"a = " + b"[" * 5000])
def test_unparsable_content(tmp_path: Path, content: bytes) -> None:
    with pytest.raises(IntentError, match="not valid UTF-8 TOML"):
        read_intent(_write(tmp_path, content))


def test_size_cap(tmp_path: Path) -> None:
    assert read_intent(_write(tmp_path, "#" * (64 * 1024))) == Intent()
    with pytest.raises(IntentError, match="larger than"):
        read_intent(_write(tmp_path, "#" * (64 * 1024 + 1)))


@pytest.mark.parametrize("mode", [0o620, 0o602, 0o666])
def test_a_file_others_can_write_is_not_used(tmp_path: Path, mode: int) -> None:
    with pytest.raises(IntentError, match="writable"):
        read_intent(_write(tmp_path, 'tier = "read"\n', mode))


def test_another_users_file_is_not_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _write(tmp_path, "")
    uid = os.geteuid()
    if uid == 0:
        pytest.skip("root owns the file, which is allowed")
    monkeypatch.setattr(os, "geteuid", lambda: uid + 1)
    with pytest.raises(IntentError, match="not owned"):
        read_intent(path)


def test_symlinks_are_not_followed(tmp_path: Path) -> None:
    real = _write(tmp_path, "")
    link = tmp_path / "link.intent"
    link.symlink_to(real)
    with pytest.raises(IntentError, match="cannot be opened"):
        read_intent(link)


def test_fifo_and_directory_are_refused_without_blocking(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "fifo.intent", 0o600)
    (tmp_path / "dir.intent").mkdir(mode=0o700)
    for name in ("fifo.intent", "dir.intent"):
        with pytest.raises(IntentError, match="not a regular file"):
            read_intent(tmp_path / name)


def test_a_read_failure_is_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _write(tmp_path, "")

    def fail(_fd: int) -> None:
        raise OSError

    with monkeypatch.context() as patch:
        patch.setattr(os, "fstat", fail)
        with pytest.raises(IntentError, match="cannot be read"):
            read_intent(path)
