"""``proxmox-mcp token import`` (T-197; SR-44, SR-45, SR-46).

Every write stays under pytest's temporary directories: ``fake_home`` points the
password database and ``$HOME`` there for every test, so that a run without
``--dir`` cannot reach the real home.
"""

from __future__ import annotations

import contextlib
import datetime
import hashlib
import json
import os
import pwd
import shlex
import stat
import tomllib
from collections.abc import Iterator
from dataclasses import fields
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from tests.fakes.canary import LeakChecker
from tests.fakes.terminal import Terminal, twice

from proxmox_mcp import cli
from proxmox_mcp.__main__ import main
from proxmox_mcp.cli import intake, intent, intent_writer, token_import
from proxmox_mcp.cli.files import SecretDir, open_secret_dir
from proxmox_mcp.config import Tier, VmidRange
from proxmox_mcp.server import ExitCode

TOKEN_ID = "mcp@pve!read"  # noqa: S105 - token ID, not a secret
URL = "https://pve.test:8006"
NAME = "lab"
FILES = ("token-lab.secret", "lab.intent", "lab.toml")


@pytest.fixture(autouse=True)
def fake_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir(mode=0o755)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(pwd, "getpwuid", lambda _uid: SimpleNamespace(pw_dir=str(home)))
    for key in [k for k in os.environ if k.startswith("PROXMOX_MCP_")]:
        monkeypatch.delenv(key)
    # Not lowering the test process's hard core-dump limit.
    monkeypatch.setattr(cli, "disable_core_dumps", lambda: None)
    return home


@pytest.fixture
def keys(tmp_path: Path) -> Path:
    """A ``--dir`` that does not exist yet."""
    return tmp_path / "keys"


@contextlib.contextmanager
def piped(data: bytes) -> Iterator[None]:
    """*data* on file descriptor 0, then end of input."""
    saved = os.dup(0)
    read_end, write_end = os.pipe()
    try:
        os.write(write_end, data)
        os.close(write_end)
        os.dup2(read_end, 0)
        yield
    finally:
        os.dup2(saved, 0)
        os.close(saved)
        os.close(read_end)


def command(directory: Path | None, *extra: str, source: str = "stdin", url: bool = True) -> int:
    argv = ["token", "import", "--name", NAME, "--from", source]
    if source != "pveum-json":
        argv += ["--token-id", TOKEN_ID]
    if directory is not None:
        argv += ["--dir", str(directory)]
    if url:
        argv += ["--base-url", URL]
    return main([*argv, *extra])


def run(data: str | bytes, directory: Path | None, *extra: str, **kwargs: Any) -> int:
    with piped(data.encode() if isinstance(data, str) else data):
        return command(directory, *extra, **kwargs)


def pveum(secret: str, **changes: Any) -> str:
    """The shape V-1 found: both ``info`` values are strings."""
    document: dict[str, Any] = {
        "full-tokenid": "mcp@pve!lifecycle",
        "value": secret,
        "info": {"expire": "1900000000", "privsep": "1"},
    }
    document.update(changes)
    return json.dumps(document)


def fingerprint(secret: str) -> str:
    return hashlib.sha256(b"proxmox-mcp fp v1\n" + secret.encode()).hexdigest()[:8]


def open_files(tmp_path: Path) -> list[Path]:
    """Every file under *tmp_path* that is not a secret file."""
    return [p for p in tmp_path.rglob("*") if p.is_file() and p.suffix != ".secret"]


def mode(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


def names(directory: Path) -> list[str]:
    return sorted(p.name for p in directory.iterdir())


# ---------------------------------------------------------------- the three sources


def test_stdin_writes_the_three_files(
    keys: Path,
    tmp_path: Path,
    leak_check: LeakChecker,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = leak_check.canary.secret
    monkeypatch.setenv("PROXMOX_MCP_TOKEN_SECRET", "99999999-9999-9999-9999-999999999999")
    assert run(f"{secret}\n", keys) == ExitCode.OK
    assert names(keys) == sorted(FILES)
    assert mode(keys) == 0o700
    assert [mode(keys / name) for name in FILES] == [0o600] * 3
    assert (keys / "token-lab.secret").read_bytes() == secret.encode()  # not the variable
    assert tomllib.loads((keys / "lab.toml").read_text()) == {
        "base_url": URL,
        "token_id": TOKEN_ID,
        "token_secret_file": str(keys / "token-lab.secret"),
        "tier": "read",
    }
    assert intent.read_intent(keys / "lab.intent") == intent.Intent(
        token_id=TOKEN_ID,
        secret_fp=fingerprint(secret),
        issued_by="proxmox-mcp token import",
    )
    leak_check.check(files=open_files(tmp_path))
    out = leak_check.stdout.splitlines()
    assert f"fingerprint: {fingerprint(secret)}" in out
    assert f"check it with: proxmox-mcp doctor --config {keys / 'lab.toml'}" in out
    assert f"wrote {keys / 'lab.toml'} (tier read, no allowlists)" in out
    assert not [line for line in out if line.startswith("expires")]


def test_doctor_accepts_what_was_written(keys: Path, leak_check: LeakChecker) -> None:
    assert run(leak_check.canary.secret, keys) == ExitCode.OK
    assert main(["doctor", "--strict", "--config", str(keys / "lab.toml")]) == ExitCode.OK
    leak_check.check()
    assert f"secret fp: {fingerprint(leak_check.canary.secret)}" in leak_check.stdout


def test_pveum_json_names_the_token_and_its_expiry(
    keys: Path, tmp_path: Path, leak_check: LeakChecker
) -> None:
    assert run(pveum(leak_check.canary.secret), keys, source="pveum-json") == ExitCode.OK
    assert (keys / "token-lab.secret").read_text() == leak_check.canary.secret
    assert tomllib.loads((keys / "lab.toml").read_text())["token_id"] == "mcp@pve!lifecycle"  # noqa: S105 - test data, not a credential
    written = intent.read_intent(keys / "lab.intent")
    assert written is not None
    assert written.token_id == "mcp@pve!lifecycle"  # noqa: S105 - test data, not a credential
    assert written.expires == datetime.date(2030, 3, 17)
    leak_check.check(files=open_files(tmp_path))
    assert "expires: 2030-03-17" in leak_check.stdout
    assert "warning" not in leak_check.stderr


@pytest.mark.parametrize(
    ("info", "expires", "warned"),
    [
        ({"expire": "0", "privsep": "1"}, None, False),
        ({"privsep": "1"}, None, False),
        ({"expire": 1900000000, "privsep": 1}, datetime.date(2030, 3, 17), False),
        ({"expire": "0", "privsep": "0"}, None, True),
        ({"expire": "0"}, None, True),
    ],
    ids=["never", "no expire", "integers", "no privsep", "privsep unknown"],
)
def test_pveum_info(
    keys: Path,
    leak_check: LeakChecker,
    info: dict[str, object],
    expires: datetime.date | None,
    warned: bool,
) -> None:
    document = pveum(leak_check.canary.secret, info=info)
    assert run(document, keys, source="pveum-json") == ExitCode.OK
    written = intent.read_intent(keys / "lab.intent")
    assert written is not None
    assert written.expires == expires
    leak_check.check()
    assert f"expires: {expires or 'never'}" in leak_check.stdout
    assert ("not marked as privilege-separated" in leak_check.stderr) is warned
    assert ("this token never expires" in leak_check.stderr) is (expires is None)  # T197-4


BAD_JSON: dict[str, str] = {
    "not JSON": "value {s}",
    "truncated": '{{"full-tokenid": "mcp@pve!read", "value": "{s}"',
    "a list": '["{s}"]',
    "a string": '"{s}"',
    "deep": "[" * 16000 + '"{s}"',  # within the 16 KiB of standard input
    "no value": '{{"full-tokenid": "mcp@pve!read", "info": {{}}, "secret": "{s}"}}',
    "value not text": '{{"full-tokenid": "mcp@pve!read", "info": {{}}, "value": ["{s}"]}}',
    "no token ID": '{{"info": {{}}, "value": "{s}"}}',
    "token ID not text": '{{"full-tokenid": ["mcp@pve!read"], "info": {{}}, "value": "{s}"}}',
    "bad token ID": '{{"full-tokenid": "{s}", "info": {{}}, "value": "{s}"}}',
    "top-level expire not a number": '{{"full-tokenid": "mcp@pve!read", "value": "{s}",'
    ' "expire": "{s}"}}',
    "info not a table": '{{"full-tokenid": "mcp@pve!read", "value": "{s}", "info": "1"}}',
    "expire not a number": '{{"full-tokenid": "mcp@pve!read", "value": "{s}",'
    ' "info": {{"expire": "{s}"}}}}',
    "expire negative": '{{"full-tokenid": "mcp@pve!read", "value": "{s}",'
    ' "info": {{"expire": -1}}}}',
    "expire a boolean": '{{"full-tokenid": "mcp@pve!read", "value": "{s}",'
    ' "info": {{"expire": true}}}}',
    "expire too long": '{{"full-tokenid": "mcp@pve!read", "value": "{s}",'
    ' "info": {{"expire": "999999999999"}}}}',
    "secret with a surrogate": '{{"full-tokenid": "mcp@pve!read", "value": "{s}\\ud800",'
    ' "info": {{}}}}',
    "secret of another form": '{{"full-tokenid": "mcp@pve!read", "value": "x{s}", "info": {{}}}}',
}


@pytest.mark.parametrize("document", BAD_JSON.values(), ids=BAD_JSON.keys())
def test_bad_pveum_json_writes_nothing_and_echoes_nothing(
    keys: Path, leak_check: LeakChecker, document: str
) -> None:
    data = document.format(s=leak_check.canary.secret)
    assert run(data, keys, source="pveum-json") == ExitCode.SECRET
    assert not keys.exists()
    leak_check.check()
    assert leak_check.stdout == ""
    assert "Traceback" not in leak_check.stderr


@pytest.mark.parametrize(
    ("expire", "privsep", "expires", "warned"),
    [
        ("1900000000", "1", datetime.date(2030, 3, 17), False),
        (1900000000, 1, datetime.date(2030, 3, 17), False),
        ("0", "0", None, True),
    ],
    ids=["strings", "numbers", "no expiry, full privileges"],
)
def test_the_json_of_a_regenerated_token_is_accepted(
    keys: Path,
    leak_check: LeakChecker,
    expire: object,
    privsep: object,
    expires: datetime.date | None,
    warned: bool,
) -> None:
    """``token modify --regenerate 1`` has no ``info``: its fields are at the top (T197-3)."""
    secret = leak_check.canary.secret
    document = {"full-tokenid": TOKEN_ID, "value": secret, "expire": expire, "privsep": privsep}
    assert run(json.dumps(document), keys, source="pveum-json") == ExitCode.OK
    assert (keys / "token-lab.secret").read_bytes() == secret.encode()
    recorded = intent.read_intent(keys / "lab.intent")
    assert recorded is not None
    assert (recorded.token_id, recorded.expires) == (TOKEN_ID, expires)
    leak_check.check()
    assert ("privilege-separated" in leak_check.stderr) is warned


CONSUMED = "the piped input was used up"
NOT_READ = "the piped input was not read"


def assert_works_on_pve_8(message: str) -> None:
    """PVE 8 has no ``--regenerate`` (T221-1): remove, add and set the ACLs again."""
    remove, add = "pveum user token remove", "pveum user token add"
    assert -1 < message.find(remove) < message.find(add) < message.find("ACLs again")
    assert "--privsep 1" in message
    assert "PVE 9 can instead run 'pveum user token modify" in message


@pytest.mark.parametrize("doc", ["docs/PROXMOX_SETUP.md", "docs/CONFIGURATION.md"])
def test_the_docs_offer_regenerate_for_pve_9_only(doc: str) -> None:
    text = (Path(__file__).parents[2] / doc).read_text()
    offered = [p for p in text.split("\n\n") if "--regenerate" in p]
    assert offered
    assert [p for p in offered if "PVE 9" not in p] == []


def _raises(error: type[BaseException]) -> Any:
    def stop(*_args: object, **_kwargs: object) -> None:
        raise error

    return stop


@pytest.mark.parametrize(
    "case", ["shape", "argument", "config exists", "file exists", "interrupt", "internal"]
)
def test_a_refused_pipe_says_that_the_secret_is_gone(
    keys: Path, leak_check: LeakChecker, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    data = pveum(leak_check.canary.secret)
    extra: list[str] = []
    expected = ExitCode.CONFIG
    if case == "shape":
        data, expected = json.dumps({"value": leak_check.canary.secret}), ExitCode.SECRET
    elif case == "argument":
        extra, expected = ["--name", "../x"], ExitCode.USAGE
    elif case in ("config exists", "file exists"):
        keys.mkdir(mode=0o700)
        (keys / ("lab.toml" if case == "config exists" else "token-lab.secret")).touch(0o600)
    else:
        error = KeyboardInterrupt if case == "interrupt" else RuntimeError
        monkeypatch.setattr(token_import, "_plan", _raises(error))
        expected = ExitCode.INTERRUPTED if case == "interrupt" else ExitCode.INTERNAL
    assert run(data, keys, *extra, source="pveum-json") == expected
    leak_check.check()
    # Refused before the read (T-243): the same advice, in words that say it was not read.
    said = CONSUMED if case in ("shape", "interrupt", "internal") else NOT_READ
    assert leak_check.stderr.count(said) == 1
    assert (CONSUMED in leak_check.stderr) is (said == CONSUMED)
    assert_works_on_pve_8(leak_check.stderr[leak_check.stderr.index(said) :])


@pytest.mark.parametrize("case", ["success", "secret written", "prompt", "terminal"])
def test_nothing_is_said_to_be_lost_when_it_is_not(
    keys: Path, leak_check: LeakChecker, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    data = leak_check.canary.secret
    if case == "success":
        assert run(data, keys) == ExitCode.OK
    elif case == "secret written":
        fail_on(monkeypatch, "lab.intent", OSError(28, "no space"))
        assert run(data, keys) == ExitCode.CONFIG
        assert (keys / "token-lab.secret").exists()
    elif case == "prompt":  # refused before the prompt, whatever descriptor 0 is
        assert run("", keys, "--name", "../x", source="prompt") == ExitCode.USAGE
    else:  # --from stdin typed at a terminal: nothing was piped
        monkeypatch.setattr(os, "isatty", lambda _fd: True)
        assert command(keys, "--name", "../x") == ExitCode.USAGE
    leak_check.check()
    assert CONSUMED not in leak_check.stderr
    assert NOT_READ not in leak_check.stderr


def test_bytes_that_are_not_utf8_are_refused(keys: Path, leak_check: LeakChecker) -> None:
    data = b'{"value": "\xff' + leak_check.canary.secret.encode() + b'"}'
    assert run(data, keys, source="pveum-json") == ExitCode.SECRET
    assert not keys.exists()
    leak_check.check()
    assert "not the JSON" in leak_check.stderr


def test_a_root_token_in_the_json_is_refused(keys: Path, leak_check: LeakChecker) -> None:
    data = pveum(leak_check.canary.secret, **{"full-tokenid": "root@pam!x1"})
    assert run(data, keys, source="pveum-json") == ExitCode.TOKEN_REFUSED
    assert not keys.exists()
    leak_check.check()


def test_the_prompt_is_the_default_source(
    keys: Path, leak_check: LeakChecker, monkeypatch: pytest.MonkeyPatch
) -> None:
    term = Terminal()
    monkeypatch.setattr(intake, "TTY_PATH", term.path)
    try:
        term.type_at_prompts(*twice(leak_check.canary.secret))
        argv = ["token", "import", "--name", NAME, "--token-id", TOKEN_ID, "--dir", str(keys)]
        assert main(argv) == ExitCode.OK
        screen = term.finish()
    finally:
        term.close()
    assert (keys / "token-lab.secret").read_text() == leak_check.canary.secret
    leak_check.check(screen.decode())


def test_a_nonstandard_secret_needs_the_option(keys: Path) -> None:
    value = "Not-A-Uuid-But-Printable!"
    for source, data in (("stdin", value), ("pveum-json", pveum(value))):
        assert run(data, keys, source=source) == ExitCode.SECRET
        assert not keys.exists()
    assert run(value, keys, "--allow-nonstandard-secret") == ExitCode.OK
    assert (keys / "token-lab.secret").read_text() == value
    options = ["--replace", "--allow-nonstandard-secret"]
    assert run(pveum(value), keys, *options, source="pveum-json", url=False) == 0


@pytest.mark.parametrize("source", ["stdin", "pveum-json"])
def test_a_terminal_on_stdin_is_not_read(keys: Path, leak_check: LeakChecker, source: str) -> None:
    term = Terminal()
    saved = os.dup(0)
    try:
        os.dup2(term.slave, 0)
        assert command(keys, source=source) == ExitCode.SECRET
    finally:
        os.dup2(saved, 0)
        os.close(saved)
        term.close()
    assert not keys.exists()
    leak_check.check()
    assert "standard input is a terminal" in leak_check.stderr


# ---------------------------------------------------------------- arguments


BAD_ARGUMENTS: dict[str, tuple[list[str], str, ExitCode]] = {
    "name": (["--name", "a/b"], "a name is", ExitCode.USAGE),
    "no token ID": ([], "--token-id is required", ExitCode.USAGE),
    "bad token ID": (["--token-id", "mcp"], "must have the form", ExitCode.USAGE),
    "root": (["--token-id", "root@pam!x1"], "root@pam", ExitCode.TOKEN_REFUSED),
    "token ID with pveum": (
        ["--from", "pveum-json", "--token-id", TOKEN_ID],
        "not used with pveum-json",
        ExitCode.USAGE,
    ),
    "relative dir": (["--dir", "keys"], "absolute path", ExitCode.USAGE),
    "dir with ..": (["--dir", "/x/../y"], "absolute path", ExitCode.USAGE),
    "dir with a newline": (["--dir", "/x/a\nb"], "absolute path", ExitCode.USAGE),
    "http": (["--base-url", "http://pve.test"], "base_url", ExitCode.USAGE),
    "url with a user": (["--base-url", "https://u@pve.test"], "base_url", ExitCode.USAGE),
}


@pytest.mark.parametrize(
    ("extra", "message", "code"), BAD_ARGUMENTS.values(), ids=BAD_ARGUMENTS.keys()
)
def test_bad_arguments_are_refused_before_any_secret_is_read(
    keys: Path,
    capfd: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    extra: list[str],
    message: str,
    code: ExitCode,
) -> None:
    def never(*_a: object, **_k: object) -> None:
        raise AssertionError

    monkeypatch.setattr(token_import, "prompt_secret", never)
    monkeypatch.setattr(token_import, "read_stdin", never)
    argv = ["token", "import", *extra]
    defaults = {"--name": NAME, "--dir": str(keys), "--base-url": URL, "--token-id": TOKEN_ID}
    if not extra:  # the "no token ID" case
        del defaults["--token-id"]
    if "--from" in extra:
        del defaults["--token-id"]  # the case gives its own, next to pveum-json
    for option, value in defaults.items():
        if option not in extra:
            argv += [option, value]
    assert main(argv) == code
    assert not keys.exists()
    out, err = capfd.readouterr()
    assert out == ""
    assert message in err


@pytest.mark.parametrize("where", ["name", "token ID", "URL", "dir"])
def test_a_secret_that_is_also_an_argument_is_not_stored_in_the_open(
    tmp_path: Path, leak_check: LeakChecker, where: str
) -> None:
    secret = leak_check.canary.secret
    name = secret if where == "name" else NAME
    token_id = f"mcp@pve!t{secret.upper()}" if where == "token ID" else TOKEN_ID
    url = f"https://{secret}.test:8006" if where == "URL" else URL
    directory = tmp_path / (secret if where == "dir" else "keys")
    with piped(secret.encode()):
        argv = ["token", "import", "--name", name, "--from", "stdin", "--token-id", token_id]
        assert main([*argv, "--dir", str(directory), "--base-url", url]) == ExitCode.SECRET
    assert not directory.exists()
    leak_check.check()
    assert "also appears in" in leak_check.stderr
    assert "command line" in leak_check.stderr  # T197-5
    assert "treat the secret as exposed and replace it" in leak_check.stderr
    assert_works_on_pve_8(leak_check.stderr)


# ---------------------------------------------------------------- existing files


@pytest.mark.parametrize("present", FILES)
def test_one_file_in_the_way_stops_all_of_them(
    keys: Path, leak_check: LeakChecker, present: str
) -> None:
    keys.mkdir(mode=0o700)
    (keys / present).write_text("old")
    assert run(leak_check.canary.secret, keys) == ExitCode.CONFIG
    assert names(keys) == [present]
    assert (keys / present).read_text() == "old"
    leak_check.check()
    assert "--replace" in leak_check.stderr


def test_replace_rotates_the_secret_and_leaves_the_config_without_base_url(
    keys: Path, tmp_path: Path, leak_check: LeakChecker
) -> None:
    assert run("00000000-1111-2222-3333-444444444444", keys) == ExitCode.OK
    config = keys / "lab.toml"
    config.write_text(config.read_text() + "allowed_vmids = [100]\n")
    before = config.read_bytes()
    assert run(leak_check.canary.secret, keys, "--replace", url=False) == ExitCode.OK
    assert (keys / "token-lab.secret").read_text() == leak_check.canary.secret
    written = intent.read_intent(keys / "lab.intent")
    assert written is not None
    assert written.secret_fp == fingerprint(leak_check.canary.secret)
    assert config.read_bytes() == before
    assert names(keys) == sorted(FILES)
    leak_check.check(files=open_files(tmp_path))


HAND_EDITED = """base_url = "https://pve.test:8006"
token_id = "mcp@pve!read"
token_secret_file = "/somewhere/token-lab.secret"
tier = "lifecycle"
allowed_vmids = ["100-109"]
allowed_nodes = ["pve1"]
audit_log_path = "/somewhere/audit.log"
"""


@pytest.mark.parametrize("replace", [["--replace"], []], ids=["replace", "new"])
@pytest.mark.parametrize("source", ["prompt", "stdin", "pveum-json"])
def test_an_existing_config_is_never_rewritten_and_no_secret_is_read(
    keys: Path,
    capfd: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    source: str,
    replace: list[str],
) -> None:
    """T197-1: rewriting would drop the tier, the allowlists and the audit log."""
    keys.mkdir(mode=0o700)
    old = {"lab.toml": HAND_EDITED, "lab.intent": "old intent", "token-lab.secret": "old secret"}
    for name, text in old.items():
        (keys / name).write_text(text)

    def never(*_a: object, **_k: object) -> None:
        raise AssertionError

    monkeypatch.setattr(token_import, "prompt_secret", never)
    monkeypatch.setattr(token_import, "read_stdin", never)
    assert command(keys, *replace, source=source) == ExitCode.CONFIG
    assert {p.name: p.read_text() for p in keys.iterdir()} == old
    assert "never rewrites a config; leave --base-url out" in capfd.readouterr().err


def test_a_dangling_symlink_counts_as_an_existing_config(
    keys: Path, tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    keys.mkdir(mode=0o700)
    (keys / "lab.toml").symlink_to(tmp_path / "gone")
    assert run("00000000-1111-2222-3333-444444444444", keys, "--replace") == ExitCode.CONFIG
    assert names(keys) == ["lab.toml"]
    assert "never rewrites a config" in capfd.readouterr().err


def test_a_config_that_appears_after_the_first_check_is_not_rewritten(
    keys: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    keys.mkdir(mode=0o700)

    def read() -> bytearray:
        (keys / "lab.toml").write_text(HAND_EDITED)
        return bytearray(b"00000000-1111-2222-3333-444444444444")

    monkeypatch.setattr(token_import, "read_stdin", read)
    assert command(keys, "--replace") == ExitCode.CONFIG
    assert names(keys) == ["lab.toml"]
    assert (keys / "lab.toml").read_text() == HAND_EDITED


def test_without_base_url_the_lines_to_add_are_printed(keys: Path, leak_check: LeakChecker) -> None:
    assert run(leak_check.canary.secret, keys, url=False) == ExitCode.OK
    assert names(keys) == ["lab.intent", "token-lab.secret"]
    leak_check.check()
    out = leak_check.stdout
    assert f"no config written; put these lines in {keys / 'lab.toml'}" in out
    lines = [line for line in out.splitlines() if " = " in line]
    assert tomllib.loads("\n".join(lines)) == {
        "token_id": TOKEN_ID,
        "token_secret_file": str(keys / "token-lab.secret"),
    }


def test_the_doctor_command_is_quoted_for_the_shell(
    tmp_path: Path, leak_check: LeakChecker
) -> None:
    directory = tmp_path / "my 'keys'; x"
    assert run(leak_check.canary.secret, directory) == ExitCode.OK
    leak_check.check()
    last = leak_check.stdout.splitlines()[-1].removeprefix("check it with: ")
    assert shlex.split(last) == ["proxmox-mcp", "doctor", "--config", str(directory / "lab.toml")]


# ---------------------------------------------------------------- what the intent file keeps

OLD_SCOPE = """tier = "lifecycle"
allowed_nodes = ["pve2", "pve1"]
allowed_vmids = [100, "200-209"]
allowed_pools = ["mcp-lab"]
expires = "2027-03-01"
secret_fp = "0123abcd"
issued_by = "lab script"
"""
SECRET = "00000000-1111-2222-3333-444444444444"  # noqa: S105 - test data, not a credential


def old_intent(keys: Path, text: str) -> None:
    keys.mkdir(mode=0o700)
    (keys / "lab.intent").write_text(text)
    (keys / "lab.intent").chmod(0o600)


@pytest.mark.parametrize("owner", [f'token_id = "{TOKEN_ID}"\n', ""], ids=["same", "unnamed"])
def test_replace_keeps_the_recorded_tier_and_allowlists(
    keys: Path, capfd: pytest.CaptureFixture[str], owner: str
) -> None:
    """T197-2: without them doctor cannot report a widened configuration."""
    old_intent(keys, owner + OLD_SCOPE)
    assert run(SECRET, keys, "--replace", url=False) == ExitCode.OK
    assert intent.read_intent(keys / "lab.intent") == intent.Intent(
        token_id=TOKEN_ID,
        tier=Tier.LIFECYCLE,
        allowed_nodes=frozenset({"pve1", "pve2"}),
        allowed_vmids=(VmidRange.parse(100), VmidRange.parse("200-209")),
        allowed_pools=frozenset({"mcp-lab"}),
        secret_fp=fingerprint(SECRET),  # the old expiry and issuer described the old secret
        issued_by="proxmox-mcp token import",
    )
    assert "warning" not in capfd.readouterr().err


def test_doctor_still_sees_a_widened_config_after_a_rotation(
    keys: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    assert run(SECRET, keys) == ExitCode.OK
    with (keys / "lab.intent").open("a") as handle:
        handle.write('allowed_vmids = ["100-109"]\n')
    assert run(SECRET, keys, "--replace", url=False) == ExitCode.OK
    capfd.readouterr()
    assert main(["doctor", "--strict", "--config", str(keys / "lab.toml")]) == ExitCode.DOCTOR_WARN
    assert "[WARN] D-13" in capfd.readouterr().out


@pytest.mark.parametrize(
    ("text", "warning"),
    [
        ('token_id = "mcp@pve!other"\n' + OLD_SCOPE, "records another token"),
        ('token_id = "mcp@pve!other"\nsecret_fp = "0123abcd"\n', None),
        ("tier = \n", "is not valid UTF-8 TOML; nothing in it is kept"),
    ],
    ids=["another token", "another token, no scope", "unreadable"],
)
def test_replace_says_what_it_cannot_keep(
    keys: Path, capfd: pytest.CaptureFixture[str], text: str, warning: str | None
) -> None:
    old_intent(keys, text)
    assert run(SECRET, keys, "--replace", url=False) == ExitCode.OK
    written = intent.read_intent(keys / "lab.intent")
    assert written is not None
    assert (written.token_id, written.tier, written.allowed_vmids) == (TOKEN_ID, None, None)
    err = capfd.readouterr().err
    assert (warning in err) if warning else ("warning" not in err)


def test_an_intent_file_is_not_read_without_replace(
    keys: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def never(_path: Path) -> None:
        raise AssertionError

    monkeypatch.setattr(token_import, "read_intent", never)
    assert run(SECRET, keys) == ExitCode.OK


# ---------------------------------------------------------------- failures part way


def fail_on(monkeypatch: pytest.MonkeyPatch, file_name: str, error: BaseException) -> None:
    real = os.link

    def link(src: str, dst: str, **kwargs: Any) -> None:
        if dst == file_name:
            raise error
        real(src, dst, **kwargs)

    monkeypatch.setattr(os, "link", link)


@pytest.mark.parametrize(
    ("error", "code"),
    [(OSError(28, "full"), ExitCode.CONFIG), (KeyboardInterrupt(), ExitCode.INTERRUPTED)],
    ids=["disk full", "interrupt"],
)
@pytest.mark.parametrize("failing", FILES)
def test_a_failure_part_way_says_which_files_are_there(
    keys: Path,
    tmp_path: Path,
    leak_check: LeakChecker,
    monkeypatch: pytest.MonkeyPatch,
    failing: str,
    error: BaseException,
    code: ExitCode,
) -> None:
    fail_on(monkeypatch, failing, error)
    assert run(leak_check.canary.secret, keys) == code
    done = list(FILES[: FILES.index(failing)])
    assert names(keys) == sorted(done)  # the secret first, and no temporary file
    leak_check.check(files=open_files(tmp_path))
    written = ", ".join(done) or "nothing"
    left = ", ".join(FILES[len(done) :])
    assert f"stopped in {keys}. Written: {written}. Not completed: {left}" in leak_check.stderr
    assert leak_check.stdout == ""


def test_an_unexpected_failure_shows_nothing_and_writes_nothing(
    keys: Path, leak_check: LeakChecker, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_a: object) -> str:
        raise RuntimeError(leak_check.canary.secret)

    monkeypatch.setattr(token_import, "render_intent", broken)
    assert run(leak_check.canary.secret, keys) == ExitCode.INTERNAL
    assert not keys.exists()
    leak_check.check()
    assert "internal error" in leak_check.stderr


@pytest.mark.parametrize("source", ["stdin", "pveum-json"])
def test_the_buffers_are_wiped(keys: Path, monkeypatch: pytest.MonkeyPatch, source: str) -> None:
    buffers: list[bytearray] = []
    secrets: list[intake.Secret] = []
    real_read, real_secret = intake.read_stdin, intake.secret_from_input

    def read() -> bytearray:
        buffers.append(real_read())
        return buffers[-1]

    def parse(raw: bytearray, **kwargs: Any) -> intake.Secret:
        buffers.append(raw)
        secrets.append(real_secret(raw, **kwargs))
        return secrets[-1]

    monkeypatch.setattr(token_import, "read_stdin", read)
    monkeypatch.setattr(token_import, "secret_from_input", parse)
    value = "00000000-1111-2222-3333-444444444444"
    assert run(pveum(value) if source == "pveum-json" else value, keys, source=source) == 0
    assert len(secrets) == 1
    held = [bytes(secrets[0].view()), *map(bytes, buffers)]
    assert all(buffer == bytes(len(buffer)) for buffer in held)


# ---------------------------------------------------------------- the default directory


def test_the_default_directory_and_its_parent_are_made_private(
    fake_home: Path, leak_check: LeakChecker
) -> None:
    old = os.umask(0o000)
    try:
        assert run(leak_check.canary.secret, None) == ExitCode.OK
    finally:
        os.umask(old)
    config = fake_home / ".config"
    assert mode(config) == 0o700
    assert mode(config / "proxmox-mcp") == 0o700
    assert names(config / "proxmox-mcp") == sorted(FILES)
    leak_check.check()
    assert str(config / "proxmox-mcp" / "lab.toml") in leak_check.stdout


def test_an_existing_config_parent_keeps_its_mode(fake_home: Path) -> None:
    (fake_home / ".config").mkdir()
    (fake_home / ".config").chmod(0o755)
    assert run("00000000-1111-2222-3333-444444444444", None) == ExitCode.OK
    assert mode(fake_home / ".config") == 0o755


def test_a_refusal_creates_no_config_parent(fake_home: Path) -> None:
    assert run("not a secret", None) == ExitCode.SECRET
    assert names(fake_home) == []


@pytest.mark.parametrize("kind", ["symlink", "dangling", "file"])
def test_a_config_parent_that_is_not_a_directory_is_refused(
    fake_home: Path, tmp_path: Path, leak_check: LeakChecker, kind: str
) -> None:
    elsewhere = tmp_path / "elsewhere"
    if kind == "file":
        (fake_home / ".config").write_text("x")
    else:
        if kind == "symlink":
            elsewhere.mkdir()
        (fake_home / ".config").symlink_to(elsewhere)
    assert run(leak_check.canary.secret, None) == ExitCode.CONFIG
    assert not elsewhere.exists() or names(elsewhere) == []
    leak_check.check()
    assert "a symlink or not a directory; give --dir" in leak_check.stderr


def test_a_home_reached_through_a_symlink_works(
    fake_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    link = tmp_path / "link-home"
    link.symlink_to(fake_home)
    monkeypatch.setattr(pwd, "getpwuid", lambda _uid: SimpleNamespace(pw_dir=str(link)))
    assert run("00000000-1111-2222-3333-444444444444", None) == ExitCode.OK
    assert names(fake_home / ".config" / "proxmox-mcp") == sorted(FILES)


def test_the_home_of_the_account_is_used_not_the_variable(
    fake_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "other"))
    assert run("00000000-1111-2222-3333-444444444444", None) == ExitCode.OK
    assert (fake_home / ".config" / "proxmox-mcp" / "lab.toml").is_file()


@pytest.mark.parametrize("home", ["", "relative", "/nonexistent/home", None])
def test_an_account_without_a_home_is_asked_for_dir(
    tmp_path: Path, leak_check: LeakChecker, monkeypatch: pytest.MonkeyPatch, home: str | None
) -> None:
    monkeypatch.chdir(tmp_path)  # where a relative home would otherwise land

    def entry(_uid: int) -> object:
        if home is None:
            raise KeyError
        return SimpleNamespace(pw_dir=home)

    monkeypatch.setattr(pwd, "getpwuid", entry)
    assert run(leak_check.canary.secret, None) == ExitCode.USAGE
    assert names(tmp_path) == ["home"]
    leak_check.check()
    assert "no usable home directory; give --dir" in leak_check.stderr


def test_a_home_of_another_user_gets_no_directory(
    fake_home: Path, leak_check: LeakChecker, monkeypatch: pytest.MonkeyPatch
) -> None:
    other = os.geteuid() + 1
    monkeypatch.setattr(os, "geteuid", lambda: other)
    assert run(leak_check.canary.secret, None) == ExitCode.CONFIG
    assert names(fake_home) == []
    leak_check.check()
    assert "home directory belongs to another user" in leak_check.stderr


def test_a_config_parent_that_cannot_be_made_is_reported(
    fake_home: Path, leak_check: LeakChecker
) -> None:
    fake_home.chmod(0o500)
    try:
        assert run(leak_check.canary.secret, None) == ExitCode.CONFIG
    finally:
        fake_home.chmod(0o755)
    leak_check.check()
    assert "cannot create" in leak_check.stderr


def test_dir_needs_an_existing_parent(tmp_path: Path, leak_check: LeakChecker) -> None:
    assert run(leak_check.canary.secret, tmp_path / "a" / "keys") == ExitCode.CONFIG
    assert not (tmp_path / "a").exists()
    leak_check.check()
    assert "does not exist" in leak_check.stderr


# ---------------------------------------------------------------- writer to reader (cli/intent.py)


def test_the_reader_and_the_writer_know_the_same_keys_and_limits() -> None:
    assert [f.name for f in fields(intent_writer.Intent)] == [f.name for f in fields(intent.Intent)]
    assert intent_writer._LIST_MAX == intent._LIST_MAX
    assert intent_writer._FILE_MAX == intent._FILE_MAX
    assert intent_writer._ISSUED_BY_MAX == intent._ISSUER_MAX
    assert intent_writer._FINGERPRINT_RE.pattern == intent._FINGERPRINT_RE.pattern


@pytest.mark.parametrize("name", ["lab", "a.b_c-d", "x.toml"])
def test_every_intent_key_reads_back(tmp_path: Path, name: str) -> None:
    with open_secret_dir(tmp_path / "keys") as directory:
        path = intent_writer.write_intent(
            directory,
            name,
            intent_writer.Intent(
                token_id=TOKEN_ID,
                tier="lifecycle",
                allowed_nodes=["pve1", "pve2"],
                allowed_vmids=[100, "200-209"],
                allowed_pools=["mcp-lab"],
                expires=datetime.date(2027, 3, 1),
                secret_fp="0123abcd",  # noqa: S106 - test data, not a credential
                issued_by='a "quoted" \\ issuer' + "x" * 100,
            ),
        )
    assert path == intent.intent_path(tmp_path / "keys" / f"{name}.toml")
    assert intent.read_intent(path) == intent.Intent(
        token_id=TOKEN_ID,
        tier=Tier.LIFECYCLE,
        allowed_nodes=frozenset({"pve1", "pve2"}),
        allowed_vmids=(VmidRange.parse(100), VmidRange.parse("200-209")),
        allowed_pools=frozenset({"mcp-lab"}),
        expires=datetime.date(2027, 3, 1),
        secret_fp="0123abcd",  # noqa: S106 - test data, not a credential
        issued_by='a "quoted" \\ issuer' + "x" * 100,
    )


def test_the_command_writes_through_the_checked_directory_only(
    keys: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every file goes through `SecretDir.write` (SR-45), the secret first."""
    written: list[str] = []
    real = SecretDir.write

    def write(self: SecretDir, name: str, data: bytes, *, replace: bool = False) -> Path:
        written.append(name)
        return real(self, name, data, replace=replace)

    monkeypatch.setattr(SecretDir, "write", write)
    assert run("00000000-1111-2222-3333-444444444444", keys) == ExitCode.OK
    assert written == list(FILES)
