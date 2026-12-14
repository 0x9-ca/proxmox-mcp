"""``proxmox-mcp init`` (T-198; SR-44 to SR-46, SR-48).

Every write stays under pytest's temporary directories (``fake_home``). The
person at the terminal is a pseudo-terminal (`tests.fakes.terminal`), and no
test can reach the real controlling terminal of whoever runs the suite.
"""

from __future__ import annotations

import datetime as dt
import os
import pwd
import subprocess
import sys
import termios
import tomllib
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from tests.fakes.canary import LeakChecker
from tests.fakes.terminal import FIRST, SECOND, Terminal, typed
from tests.unit.test_cli_doctor_dev import make_cert
from tests.unit.test_cli_token_import_dev import (
    fingerprint,
    mode,
    names,
    open_files,
    piped,
    pveum,
)

from proxmox_mcp import cli
from proxmox_mcp.__main__ import main
from proxmox_mcp.cli import init, intake, intent, token_import, tomlemit
from proxmox_mcp.config import Tier, VmidRange
from proxmox_mcp.server import ExitCode

TOKEN_ID = "mcp@pve!read"  # noqa: S105 - token ID, not a secret
URL = "https://pve.test:8006"
SECRET = "00000000-1111-2222-3333-444444444444"  # noqa: S105 - test data, not a credential
FILES = ("lab.intent", "lab.toml", "token-lab.secret")
LISTS = ("allowed_nodes", "allowed_vmids", "allowed_pools")


@pytest.fixture(autouse=True)
def fake_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir(mode=0o755)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(pwd, "getpwuid", lambda _uid: SimpleNamespace(pw_dir=str(home)))
    for key in [k for k in os.environ if k.startswith("PROXMOX_MCP_")]:
        monkeypatch.delenv(key)
    monkeypatch.setattr(cli, "disable_core_dumps", lambda: None)
    # Without a scripted person there is no terminal at all.
    monkeypatch.setattr(intake, "TTY_PATH", str(tmp_path / "no-tty"))
    return home


@pytest.fixture
def keys(tmp_path: Path) -> Path:
    """A ``--dir`` that does not exist yet."""
    return tmp_path / "keys"


@pytest.fixture
def person(monkeypatch: pytest.MonkeyPatch) -> Iterator[Terminal]:
    term = Terminal()
    monkeypatch.setattr(intake, "TTY_PATH", term.path)
    yield term
    term.close()


Replies = list[tuple[bytes, bytes]]


def script(
    *confirm: str,
    url: str | None = URL,
    token: str | None = TOKEN_ID,
    tier: str | None = "",
    nodes: str | None = "",
    vmids: str | None = "",
    pools: str | None = "",
    ca: str | None = "",
    secret: str | None = SECRET,
) -> Replies:
    """What the person types at each question; None for a question not expected."""
    replies = [
        (prompt, typed(value))
        for prompt, value in (
            (b"Proxmox URL", url),
            (b"Token ID (", token),
            (b"Tier: ", tier),
            (b"allowed_nodes (", nodes),
            (b"allowed_vmids (", vmids),
            (b"allowed_pools (", pools),
            (b"CA certificate file", ca),
        )
        if value is not None
    ]
    replies += [(b"to confirm: ", typed(phrase)) for phrase in confirm]
    if secret is not None:
        replies += [(FIRST, typed(secret)), (SECOND, typed(secret))]
    return replies


def init_argv(directory: Path | None, *extra: str) -> list[str]:
    where = [] if directory is None else ["--dir", str(directory)]
    return ["init", "--name", "lab", *where, *extra]


def interactive(person: Terminal, directory: Path | None, replies: Replies, *extra: str) -> int:
    person.type_at_prompts(*replies)
    return main(init_argv(directory, *extra))


def unattended(directory: Path, *extra: str, data: str = SECRET) -> int:
    argv = init_argv(directory, "--non-interactive", "--from", "stdin")
    argv += ["--token-id", TOKEN_ID, "--base-url", URL, *extra]
    with piped(data.encode()):
        return main(argv)


def config(directory: Path) -> dict[str, Any]:
    return tomllib.loads((directory / "lab.toml").read_text())


def never(*_a: object, **_k: object) -> None:
    raise AssertionError


# ---------------------------------------------------------------- what is written


def test_the_defaults_give_a_read_tier_config(
    person: Terminal, keys: Path, tmp_path: Path, leak_check: LeakChecker
) -> None:
    secret = leak_check.canary.secret
    assert interactive(person, keys, script("yes", secret=secret)) == ExitCode.OK
    screen = person.finish().decode()
    assert names(keys) == list(FILES)
    assert mode(keys) == 0o700
    assert [mode(keys / name) for name in FILES] == [0o600] * 3
    assert (keys / "token-lab.secret").read_bytes() == secret.encode()
    assert config(keys) == {
        "base_url": URL,
        "token_id": TOKEN_ID,
        "token_secret_file": str(keys / "token-lab.secret"),
        "tier": "read",
    }
    assert intent.read_intent(keys / "lab.intent") == intent.Intent(
        token_id=TOKEN_ID,
        tier=Tier.READ,
        secret_fp=fingerprint(secret),
        issued_by="proxmox-mcp init",
    )
    assert "pve.test port 8006" in screen  # echoed back before anything is written
    assert "tier:          read" in screen
    assert "allowed_vmids: no limit" in screen
    leak_check.check(screen, files=open_files(tmp_path))
    out = leak_check.stdout.splitlines()
    assert f"fingerprint: {fingerprint(secret)}" in out
    assert out[0] == f"created a tier read configuration for {TOKEN_ID}"
    assert out[-1] == f"check it with: proxmox-mcp doctor --config {keys / 'lab.toml'}"
    assert main(["doctor", "--strict", "--config", str(keys / "lab.toml")]) == ExitCode.OK


def test_a_higher_tier_with_allowlists_and_a_ca_after_its_phrase(
    person: Terminal, keys: Path, tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    ca = make_cert(tmp_path / "ca.pem", "lab CA")
    replies = script(
        "I allow lifecycle",
        token="mcp@pve!lifecycle",  # noqa: S106 - token ID
        tier="lifecycle",
        nodes="pve1, pve2",
        vmids="100-109,200",
        pools="mcp-lab",
        ca=str(ca),
    )
    assert interactive(person, keys, replies) == ExitCode.OK
    assert config(keys) == {
        "base_url": URL,
        "token_id": "mcp@pve!lifecycle",
        "token_secret_file": str(keys / "token-lab.secret"),
        "tier": "lifecycle",
        "allowed_nodes": ["pve1", "pve2"],
        "allowed_vmids": ["100-109", "200"],
        "allowed_pools": ["mcp-lab"],
        "ca_bundle": str(keys / "lab.ca.pem"),  # a copy in the secret directory (S5)
    }
    assert (keys / "lab.ca.pem").read_bytes() == ca.read_bytes()
    assert (keys / "lab.ca.pem").stat().st_mode & 0o777 == 0o600
    assert set(config(keys)) <= set(tomlemit.CONFIG_KEYS)
    recorded = intent.read_intent(keys / "lab.intent")
    assert recorded is not None
    assert (recorded.tier, recorded.allowed_nodes, recorded.allowed_pools) == (
        Tier.LIFECYCLE,
        frozenset({"pve1", "pve2"}),
        frozenset({"mcp-lab"}),
    )
    assert recorded.allowed_vmids == (VmidRange.parse("100-109"), VmidRange.parse(200))
    capfd.readouterr()
    assert main(["doctor", "--strict", "--config", str(keys / "lab.toml")]) == ExitCode.OK
    assert "created" not in capfd.readouterr().out


@pytest.mark.parametrize("key", ["nodes", "vmids", "pools"])
def test_any_one_allowlist_is_enough_above_read(person: Terminal, keys: Path, key: str) -> None:
    value = {"nodes": "pve1", "vmids": "100", "pools": "mcp-lab"}[key]
    replies = script("I allow destructive", tier="destructive", **{key: value})
    assert interactive(person, keys, replies) == ExitCode.OK
    assert config(keys)["tier"] == "destructive"


@pytest.mark.parametrize("tier", ["lifecycle", "destructive"])
def test_a_higher_tier_without_an_allowlist_is_refused(
    person: Terminal, keys: Path, leak_check: LeakChecker, tier: str
) -> None:
    replies = script(f"I allow {tier}", tier=tier, secret=None)
    assert interactive(person, keys, replies) == ExitCode.USAGE
    assert not keys.exists()
    leak_check.check()
    assert f"tier {tier} needs at least one of allowed_nodes" in leak_check.stderr


def test_options_answer_questions_but_not_the_phrase(person: Terminal, keys: Path) -> None:
    options = ["--base-url", URL, "--tier", "lifecycle", "--allowed-vmids", "100-109"]
    options += ["--allowed-nodes", "pve1", "--allowed-pools", "mcp-lab"]
    nothing = {"url": None, "tier": None, "nodes": None, "vmids": None, "pools": None}
    replies = script("yes", **nothing)
    assert interactive(person, keys, replies, *options) == ExitCode.CONFIG
    assert not keys.exists()
    screen = person.finish().decode()
    assert "Type 'I allow lifecycle' to confirm: " in screen
    assert "Proxmox URL" not in screen
    assert "Tier: " not in screen


def test_the_default_directory(person: Terminal, fake_home: Path) -> None:
    assert interactive(person, None, script("yes")) == ExitCode.OK
    assert names(fake_home / ".config" / "proxmox-mcp") == list(FILES)


# ---------------------------------------------------------------- the confirmations


@pytest.mark.parametrize(
    "phrase",
    ["", "yes", "i allow lifecycle", "I allow destructive", "I allow lifecycle!", "I allow"],
)
def test_only_the_exact_phrase_confirms_a_tier(
    person: Terminal, keys: Path, leak_check: LeakChecker, phrase: str
) -> None:
    replies = script(phrase, tier="lifecycle", vmids="100", secret=None)
    assert interactive(person, keys, replies) == ExitCode.CONFIG
    assert not keys.exists()
    leak_check.check()
    assert "not confirmed; nothing was written" in leak_check.stderr


@pytest.mark.parametrize("answer", ["", "y", "no", "YES"])
def test_a_read_config_needs_yes(person: Terminal, keys: Path, answer: str) -> None:
    assert interactive(person, keys, script(answer, secret=None)) == ExitCode.CONFIG
    assert not keys.exists()


@pytest.mark.parametrize(
    ("vmids", "width"),
    [
        ("100-1099", None),
        ("100-1099,100-1099,500", None),
        ("100-1100", 1001),
        ("100-600,601-1101", 1002),
        ("100-699,5000-5400", 1001),
        ("100-199,150-1100", 1001),
        ("100-999999999", 999999900),
    ],
    ids=["1000", "overlaps", "1001", "adjacent", "apart", "nested", "everything"],
)
def test_more_than_1000_vmids_need_their_number_typed(
    person: Terminal, keys: Path, vmids: str, width: int | None
) -> None:
    phrase = "yes" if width is None else f"I allow {width} guests"
    assert interactive(person, keys, script(phrase, vmids=vmids)) == ExitCode.OK
    assert f"Type '{phrase}' to confirm: " in person.finish().decode()


@pytest.mark.parametrize(
    "phrases",
    [["yes"], ["I allow 1000 guests"], ["I allow lifecycle", "yes"]],
    ids=["yes", "another number", "only the tier"],
)
def test_a_wide_range_is_not_confirmed_by_anything_else(
    person: Terminal, keys: Path, phrases: list[str]
) -> None:
    tier = "lifecycle" if len(phrases) > 1 else ""
    replies = script(*phrases, tier=tier, vmids="100-1100", secret=None)
    assert interactive(person, keys, replies) == ExitCode.CONFIG
    assert not keys.exists()


def test_a_wide_range_at_a_higher_tier_needs_both_phrases(person: Terminal, keys: Path) -> None:
    replies = script("I allow lifecycle", "I allow 1001 guests", tier="lifecycle", vmids="100-1100")
    assert interactive(person, keys, replies) == ExitCode.OK


def test_a_pasted_phrase_is_not_a_confirmation(person: Terminal, keys: Path) -> None:
    """Input waiting before a prompt is discarded (a multi-line paste)."""
    replies = script(tier="lifecycle", vmids="100", ca=None, secret=None)
    replies.append((b"CA certificate file", b"\nI allow lifecycle\n"))
    replies.append((b"to confirm: ", b"\x04"))
    assert interactive(person, keys, replies) == ExitCode.CONFIG
    assert not keys.exists()


def test_end_of_input_is_not_a_default(person: Terminal, keys: Path) -> None:
    replies = script(tier=None, nodes=None, vmids=None, pools=None, ca=None, secret=None)
    replies.append((b"Tier: ", b"\x04"))
    assert interactive(person, keys, replies) == ExitCode.USAGE
    assert not keys.exists()


@pytest.mark.parametrize("source", ["prompt", "stdin", "pveum-json"])
def test_without_a_terminal_a_higher_tier_cannot_be_had(
    keys: Path, leak_check: LeakChecker, source: str
) -> None:
    argv = init_argv(keys, "--from", source, "--tier", "lifecycle", "--allowed-vmids", "100")
    argv += ["--base-url", URL]
    if source != "pveum-json":
        argv += ["--token-id", TOKEN_ID]
    secret = leak_check.canary.secret
    data = pveum(secret) if source == "pveum-json" else secret
    with piped(data.encode()):
        assert main(argv) == ExitCode.USAGE
    assert not keys.exists()
    leak_check.check()
    assert "needs a controlling terminal" in leak_check.stderr
    assert "used up" not in leak_check.stderr  # it was never read (S4)
    assert ("the piped input was not read" in leak_check.stderr) is (source != "prompt")


def test_a_process_without_a_controlling_terminal_takes_no_phrase_from_stdin(
    keys: Path,
) -> None:
    """A real process in its own session: ``/dev/tty`` cannot be opened."""
    argv = init_argv(keys, "--token-id", TOKEN_ID, "--base-url", URL)
    argv += ["--tier", "lifecycle", "--allowed-vmids", "100"]
    done = subprocess.run(  # noqa: S603 - this interpreter, fixed arguments
        [sys.executable, "-m", "proxmox_mcp", *argv],
        input=f"\n\n\n\nI allow lifecycle\n{SECRET}\n{SECRET}\n",
        capture_output=True,
        text=True,
        start_new_session=True,
        timeout=30,
        check=False,
    )
    assert done.returncode == ExitCode.USAGE
    assert "needs a controlling terminal" in done.stderr
    assert done.stdout == ""
    assert not keys.exists()


def test_the_answers_are_never_read_from_stdin(
    keys: Path, person: Terminal, leak_check: LeakChecker
) -> None:
    """The secret is piped; the person still answers at the terminal."""
    person.type_at_prompts(*script("yes", token=None, secret=None))
    with piped(pveum(leak_check.canary.secret).encode()):
        assert main(init_argv(keys, "--from", "pveum-json")) == ExitCode.OK
    assert config(keys)["token_id"] == "mcp@pve!lifecycle"  # noqa: S105 - test data
    assert config(keys)["tier"] == "read"  # not taken from the token's name
    recorded = intent.read_intent(keys / "lab.intent")
    assert recorded is not None
    assert recorded.expires == dt.date(2030, 3, 17)
    screen = person.finish().decode()
    assert "Token ID (" not in screen
    assert "token ID:      the one in the piped JSON" in screen  # named after the read
    assert "token ID:      mcp@pve!lifecycle" not in screen
    leak_check.check(screen)
    assert "expires: 2030-03-17" in leak_check.stdout
    assert "configuration for mcp@pve!lifecycle" in leak_check.stdout


def test_a_piped_secret_is_read_after_the_last_question(
    keys: Path, person: Terminal, monkeypatch: pytest.MonkeyPatch
) -> None:
    """S4: nothing the person is asked can refuse after the pipe has been used up."""
    seen: list[bytes] = []

    def read() -> bytearray:
        seen.append(bytes(person.screen))
        return bytearray(SECRET.encode())

    monkeypatch.setattr(token_import, "read_stdin", read)
    person.type_at_prompts(*script("yes", token=None, secret=None))
    assert main(init_argv(keys, "--from", "stdin", "--token-id", TOKEN_ID)) == ExitCode.OK
    assert len(seen) == 1
    assert b"Type 'yes' to confirm" in seen[0]  # every question and the confirmation are done


def _never_read(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(token_import, "read_stdin", never)
    monkeypatch.setattr(token_import, "prompt_secret", never)


@pytest.mark.parametrize("source", ["stdin", "pveum-json"])
@pytest.mark.parametrize(
    "case", ["declined", "bad answers", "tier needs a list", "no terminal", "end of input"]
)
def test_what_the_person_is_asked_refuses_before_the_pipe_is_read(
    keys: Path,
    person: Terminal,
    monkeypatch: pytest.MonkeyPatch,
    leak_check: LeakChecker,
    source: str,
    case: str,
) -> None:
    _never_read(monkeypatch)
    extra = ["--token-id", TOKEN_ID] if source == "stdin" else []
    argv = init_argv(keys, "--from", source, *extra)
    token = None
    if case == "declined":
        person.type_at_prompts(*script("no", token=token, secret=None))
        expected = ExitCode.CONFIG
    elif case == "bad answers":
        bad = [(b"Proxmox URL", typed("not a url"))] * 3
        person.type_at_prompts(*bad)
        expected = ExitCode.USAGE
    elif case == "tier needs a list":
        person.type_at_prompts(*script(tier="lifecycle", token=token, secret=None))
        expected = ExitCode.USAGE
    elif case == "end of input":
        person.type_at_prompts((b"Proxmox URL", b"\x04"))
        expected = ExitCode.USAGE
    else:
        monkeypatch.setattr(intake, "TTY_PATH", str(keys.parent / "no-tty"))
        argv += ["--tier", "lifecycle", "--allowed-vmids", "100"]
        expected = ExitCode.USAGE
    with piped(SECRET.encode()):
        assert main(argv) == expected
        assert os.read(0, 100) == SECRET.encode()  # the pipe still holds the secret
    leak_check.check()
    assert "was not read" in leak_check.stderr
    assert "used up" not in leak_check.stderr
    assert not keys.exists()


def test_a_terminal_on_stdin_is_not_the_controlling_terminal(keys: Path) -> None:
    """A program can hand a pseudo-terminal to ``init``; only ``/dev/tty`` counts."""
    handed = Terminal()
    saved = os.dup(0)
    try:
        os.dup2(handed.slave, 0)
        handed.type_at_prompts(*script("I allow lifecycle", tier="lifecycle", vmids="100"))
        assert main(init_argv(keys)) == ExitCode.USAGE
    finally:
        os.dup2(saved, 0)
        os.close(saved)
        handed.close()
    assert not keys.exists()


# ---------------------------------------------------------------- the terminal itself


def lflags(term: Terminal) -> int:
    return int(termios.tcgetattr(term.slave)[3])


def test_a_terminal_left_raw_works_and_is_put_back(person: Terminal, keys: Path) -> None:
    raw = termios.tcgetattr(person.slave)
    raw[3] &= ~(termios.ICANON | termios.ECHO)
    raw[0] &= ~termios.ICRNL
    termios.tcsetattr(person.slave, termios.TCSANOW, raw)
    before = termios.tcgetattr(person.slave)
    assert interactive(person, keys, script("yes")) == ExitCode.OK
    assert termios.tcgetattr(person.slave) == before
    # The questions were asked in line mode with echo; the secret with echo off.
    assert [bool(a[3] & termios.ECHO) for a in person.seen_at_prompt] == [True] * 8 + [False] * 2
    assert all(a[3] & termios.ICANON for a in person.seen_at_prompt)


def test_an_interrupt_at_a_question_restores_the_terminal(
    person: Terminal, keys: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    termios.tcsetattr(person.slave, termios.TCSANOW, _without_echo(person))
    before = lflags(person)
    real = os.read

    def interrupted(fd: int, size: int) -> bytes:
        if os.isatty(fd) and os.ttyname(fd) == person.path:
            raise KeyboardInterrupt
        return real(fd, size)

    monkeypatch.setattr(os, "read", interrupted)
    assert main(init_argv(keys)) == ExitCode.INTERRUPTED
    monkeypatch.undo()
    assert lflags(person) == before
    assert not keys.exists()


def _without_echo(term: Terminal) -> list[Any]:
    attributes = termios.tcgetattr(term.slave)
    attributes[3] &= ~termios.ECHO
    return attributes


def test_a_terminal_that_cannot_be_controlled_is_refused(
    keys: Path, person: Terminal, monkeypatch: pytest.MonkeyPatch, leak_check: LeakChecker
) -> None:
    def fail(*_a: object) -> None:
        raise termios.error

    monkeypatch.setattr(termios, "tcgetattr", fail)
    assert main(init_argv(keys)) == ExitCode.USAGE
    leak_check.check()
    assert "needs a controlling terminal" in leak_check.stderr


def test_an_answer_that_is_not_utf8_is_refused(person: Terminal, keys: Path) -> None:
    replies = [(b"Proxmox URL", b"\xff\xfe\n")]
    assert interactive(person, keys, replies) == ExitCode.USAGE
    assert not keys.exists()


# ---------------------------------------------------------------- the answers' rules


def test_a_typing_mistake_is_asked_again(person: Terminal, keys: Path) -> None:
    replies = [(b"Proxmox URL", b"http://pve.test\n"), *script("yes", token=None)]
    replies.insert(2, (b"Token ID (", b"mcp\n"))
    replies.insert(3, (b"Token ID (", typed(f"  {TOKEN_ID}  ")))
    assert interactive(person, keys, replies) == ExitCode.OK
    assert config(keys)["token_id"] == TOKEN_ID
    screen = person.finish().decode()
    assert "the server would refuse this configuration: base_url" in screen
    assert "must have the form" in screen


@pytest.mark.parametrize(
    ("answers", "code"),
    [
        ({"token": "root@pam!x1"}, ExitCode.TOKEN_REFUSED),
        ({"tier": "admin"}, ExitCode.USAGE),
        ({"vmids": "99"}, ExitCode.USAGE),  # below 100 is not a VMID at all
        ({"vmids": "200-100"}, ExitCode.USAGE),
        ({"nodes": "pve1,,pve2"}, ExitCode.USAGE),
    ],
    ids=["root", "tier", "below 100", "reversed", "empty item"],
)
def test_an_answer_the_server_would_refuse(
    person: Terminal, keys: Path, answers: dict[str, str], code: ExitCode
) -> None:
    key, value = next(iter(answers.items()))
    prompt = {
        "token": b"Token ID (",
        "tier": b"Tier: ",
        "vmids": b"allowed_vmids (",
        "nodes": b"allowed_nodes (",
    }[key]
    replies = script("yes", secret=None)
    at = next(i for i, (p, _) in enumerate(replies) if p == prompt)
    replies[at : at + 1] = [(prompt, typed(value))] * 3
    assert interactive(person, keys, replies) == code
    assert not keys.exists()


HOSTILE: tuple[str, ...] = (
    'x"\ntier = "destructive',
    'pve1"]\ntier = "destructive"\nx = ["',
    "pve1'\ntier = 'destructive",
    "\n[table]\n",
    "[table]",
    '""" tier = "destructive" """',
    "a\\",
    "a\x00b",
    "a\x1b[200~b",
    "a\u0085b",
    "a\u2028tier = 1",
    "a\u202eb",
    "a\ud800b",
    "a b",
    "# comment",
)
HOSTILE_URLS = tuple(f"{URL}{tail}" for tail in HOSTILE) + HOSTILE


def _given(option: str) -> list[str]:
    if option == "--base-url":
        return list(HOSTILE_URLS)
    if option == "--token-id":
        return [f"{TOKEN_ID}{tail}" for tail in HOSTILE]
    if option == "--ca-bundle":
        return [f"/{tail}" for tail in HOSTILE]
    return [f"pve1{tail}" for tail in HOSTILE]


@pytest.mark.parametrize(
    "option", ["--base-url", "--token-id", "--ca-bundle", *(f"--{k}" for k in LISTS)]
)
def test_hostile_option_values_write_nothing(
    keys: Path,
    capfd: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    option: str,
) -> None:
    monkeypatch.setattr(token_import, "read_stdin", never)  # refused before the secret
    option = option.replace("_", "-")
    for value in _given(option):
        argv = init_argv(keys, "--from", "stdin", f"{option}={value}")
        if option != "--token-id":
            argv += ["--token-id", TOKEN_ID]
        assert main(argv) == ExitCode.USAGE, ascii(value)
        assert not keys.exists()
    assert capfd.readouterr().out == ""


@pytest.mark.parametrize("option", ["--name", "--dir"])
def test_hostile_name_and_directory_are_refused(keys: Path, tmp_path: Path, option: str) -> None:
    for tail in ('"\ntier = "destructive', "\x1b[2J", "\x00"):
        value = f"lab{tail}" if option == "--name" else f"{tmp_path}/d{tail}"
        argv = ["init", "--non-interactive", "--from", "stdin", "--base-url", URL]
        argv += ["--token-id", TOKEN_ID, "--dir", str(keys), option, value]
        with piped(SECRET.encode()):
            assert main(argv) == ExitCode.USAGE
    assert names(tmp_path) == ["home"]


HOSTILE_ANSWERS: dict[bytes, str] = {  # each question, with a start its rule would accept
    b"Proxmox URL": URL,
    b"Token ID (": TOKEN_ID,
    b"Tier: ": "read",
    b"allowed_nodes (": "pve1",
    b"allowed_vmids (": "100",
    b"allowed_pools (": "pool",
    b"CA certificate file": "/a",
}


@pytest.mark.parametrize(
    "tail", ['"] tier = "destructive" \x1b[200~', ' tier = "destructive"'], ids=["escape", "plain"]
)
@pytest.mark.parametrize("prompt", list(HOSTILE_ANSWERS))
def test_hostile_answers_write_nothing(
    person: Terminal, keys: Path, prompt: bytes, tail: str, capfd: pytest.CaptureFixture[str]
) -> None:
    """SR-48: the injection is typed into every question (T198-2)."""
    replies = script("yes", secret=None)
    at = next(i for i, (p, _) in enumerate(replies) if p == prompt)
    value = f"{HOSTILE_ANSWERS[prompt]}{tail}\n".encode()
    replies[at : at + 1] = [(prompt, value)] * 3
    assert interactive(person, keys, replies) == ExitCode.USAGE
    assert not keys.exists()
    # The question's own rule refused it three times; nothing after it was asked.
    assert "no usable answer" in capfd.readouterr().err
    assert person.finish().count(prompt) == 3


def test_the_config_goes_through_the_round_trip_check(
    keys: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = tomlemit._quote

    def broken(text: str) -> str:
        return real(text) + ("\ninclude_untrusted_text = true" if text == "read" else "")

    monkeypatch.setattr(tomlemit, "_quote", broken)
    assert unattended(keys) == ExitCode.USAGE
    assert not keys.exists()


@pytest.mark.parametrize(
    "option",
    [
        ["--tls-insecure-skip-verify"],
        ["--i-understand-tls-risk"],
        ["--allow-overprivileged-token"],
        ["--include-untrusted-text"],
        ["--confirm-destructive", "client"],
        ["--proxy", "http://proxy:3128"],
        ["--replace"],
    ],
    ids=lambda o: o[0],
)
def test_no_option_weakens_the_server_or_overwrites(keys: Path, option: list[str]) -> None:
    assert unattended(keys, *option) == ExitCode.USAGE
    assert not keys.exists()


# ---------------------------------------------------------------- the CA bundle


@pytest.mark.parametrize(
    ("make", "message"),
    [
        ({"ca": False}, "only CA certificates"),
        ({"days": -1}, "not valid now"),
        (
            {"starts": dt.datetime(2099, 1, 1, tzinfo=dt.UTC), "days": 40000},
            "not valid now",
        ),
        (None, "not found"),
    ],
    ids=["leaf", "expired", "not yet", "missing"],
)
def test_the_ca_bundle_must_hold_a_current_ca(
    keys: Path,
    tmp_path: Path,
    leak_check: LeakChecker,
    make: dict[str, Any] | None,
    message: str,
) -> None:
    path = tmp_path / "ca.pem"
    if make is not None:
        make_cert(path, "x", **make)
    assert unattended(keys, "--ca-bundle", str(path)) == ExitCode.USAGE
    assert not keys.exists()
    leak_check.check()
    assert message in leak_check.stderr


def test_a_relative_ca_path_is_refused(
    keys: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, leak_check: LeakChecker
) -> None:
    make_cert(tmp_path / "ca.pem", "x")
    monkeypatch.chdir(tmp_path)
    assert unattended(keys, "--ca-bundle", "ca.pem") == ExitCode.USAGE
    leak_check.check()
    assert "must be absolute" in leak_check.stderr


# ---------------------------------------------------------------- unattended


def test_non_interactive_writes_read_without_touching_the_terminal(
    keys: Path, tmp_path: Path, leak_check: LeakChecker, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(init, "controlling_terminal", never)
    monkeypatch.setattr(token_import, "prompt_secret", never)
    ca = make_cert(tmp_path / "ca.pem", "x")
    secret = leak_check.canary.secret
    options = ["--allowed-vmids", "100-1099", "--ca-bundle", str(ca), "--tier", "read"]
    assert unattended(keys, *options, data=secret) == ExitCode.OK
    assert config(keys)["tier"] == "read"
    assert config(keys)["allowed_vmids"] == ["100-1099"]
    assert config(keys)["ca_bundle"] == str(keys / "lab.ca.pem")
    assert (keys / "lab.ca.pem").read_bytes() == ca.read_bytes()
    leak_check.check(files=open_files(tmp_path))


def test_non_interactive_takes_the_piped_json(keys: Path, leak_check: LeakChecker) -> None:
    argv = init_argv(keys, "--non-interactive", "--from", "pveum-json", "--base-url", URL)
    data = pveum(leak_check.canary.secret, info={"privsep": "1"})
    with piped(data.encode()):
        assert main(argv) == ExitCode.OK
    assert config(keys)["tier"] == "read"
    leak_check.check()
    assert "this token never expires" in leak_check.stderr  # T197-4
    assert "expires: never" in leak_check.stdout


@pytest.mark.parametrize(
    ("options", "message"),
    [
        (["--tier", "lifecycle", "--allowed-vmids", "100"], "writes tier read only"),
        (["--tier", "destructive", "--allowed-vmids", "100"], "writes tier read only"),
        (["--allowed-vmids", "100-1100"], "at most 1000 VMIDs"),
        (["--allowed-vmids", "100-999999999"], "at most 1000 VMIDs"),
        (["--allowed-vmids", ""], "--allowed-vmids is empty"),
        (["--allowed-nodes", "  "], "--allowed-nodes is empty"),
        (["--allowed-pools="], "--allowed-pools is empty"),
        (["--ca-bundle", ""], "--ca-bundle is empty"),
    ],
    ids=[
        "lifecycle",
        "destructive",
        "wide",
        "everything",
        "empty vmids",
        "blank nodes",
        "empty pools",
        "empty ca",
    ],
)
def test_non_interactive_refuses_before_the_secret_is_read(
    keys: Path,
    monkeypatch: pytest.MonkeyPatch,
    leak_check: LeakChecker,
    options: list[str],
    message: str,
) -> None:
    monkeypatch.setattr(token_import, "read_stdin", never)
    monkeypatch.setattr(init, "controlling_terminal", never)
    assert unattended(keys, *options) == ExitCode.USAGE
    assert not keys.exists()
    leak_check.check()
    assert message in leak_check.stderr


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["--non-interactive", "--base-url", URL, "--token-id", TOKEN_ID], "needs --from"),
        (["--non-interactive", "--from", "stdin", "--token-id", TOKEN_ID], "needs --base-url"),
        (["--non-interactive", "--from", "stdin", "--base-url", URL], "--token-id is required"),
        (["--from", "pveum-json", "--token-id", TOKEN_ID], "not used with pveum-json"),
        (["--dir", "relative"], "absolute path"),
    ],
    ids=["prompt", "no url", "no token ID", "token ID with JSON", "relative dir"],
)
def test_missing_or_clashing_options(
    keys: Path,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
    argv: list[str],
    message: str,
) -> None:
    monkeypatch.setattr(token_import, "read_stdin", never)
    monkeypatch.setattr(token_import, "prompt_secret", never)
    monkeypatch.setattr(init, "controlling_terminal", never)
    assert main(init_argv(keys, *argv)) == ExitCode.USAGE
    assert not keys.exists()
    assert message in capfd.readouterr().err


def test_a_root_token_as_an_option_has_its_own_status(
    keys: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(token_import, "read_stdin", never)
    assert unattended(keys, "--token-id", "root@pam!x1") == ExitCode.TOKEN_REFUSED
    assert not keys.exists()


# ---------------------------------------------------------------- never overwrite


@pytest.mark.parametrize("present", FILES)
@pytest.mark.parametrize("kind", ["file", "dangling"])
def test_an_existing_file_stops_init_before_any_question_or_secret(
    keys: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
    present: str,
    kind: str,
) -> None:
    keys.mkdir(mode=0o700)
    if kind == "file":
        (keys / present).write_text("old")
    else:
        (keys / present).symlink_to(tmp_path / "gone")
    monkeypatch.setattr(token_import, "read_stdin", never)
    monkeypatch.setattr(token_import, "prompt_secret", never)
    monkeypatch.setattr(init, "controlling_terminal", never)
    for source in (["--from", "stdin", "--token-id", TOKEN_ID], []):
        assert main(init_argv(keys, *source)) == ExitCode.CONFIG
    assert names(keys) == [present]
    assert not (tmp_path / "gone").exists()
    assert "init never overwrites a file" in capfd.readouterr().err


@pytest.mark.parametrize("appears", FILES)
def test_a_file_that_appears_later_is_not_overwritten(
    keys: Path, monkeypatch: pytest.MonkeyPatch, appears: str
) -> None:
    keys.mkdir(mode=0o700)

    def read() -> bytearray:
        (keys / appears).write_text("old")
        return bytearray(SECRET.encode())

    monkeypatch.setattr(token_import, "read_stdin", read)
    assert unattended(keys) == ExitCode.CONFIG
    assert names(keys) == [appears]
    assert (keys / appears).read_text() == "old"


# ---------------------------------------------------------------- the secret


def test_a_bad_secret_writes_nothing(keys: Path, person: Terminal, leak_check: LeakChecker) -> None:
    replies = script("yes", secret=None)
    replies.append((FIRST, typed("x" + leak_check.canary.secret)))
    assert interactive(person, keys, replies) == ExitCode.SECRET
    assert not keys.exists()
    leak_check.check(person.finish().decode())


@pytest.mark.parametrize("where", ["name", "allowed-pools", "base-url", "dir"])
def test_a_secret_among_the_options_is_not_stored(
    tmp_path: Path, leak_check: LeakChecker, where: str
) -> None:
    secret = leak_check.canary.secret
    name = secret if where == "name" else "lab"
    directory = tmp_path / (secret if where == "dir" else "keys")
    url = f"https://{secret}.test:8006" if where == "base-url" else URL
    argv = ["init", "--name", name, "--dir", str(directory), "--non-interactive"]
    argv += ["--from", "stdin", "--token-id", TOKEN_ID, "--base-url", url]
    if where == "allowed-pools":
        argv += ["--allowed-pools", secret]
    with piped(secret.encode()):
        assert main(argv) == ExitCode.SECRET
    assert not directory.exists()
    leak_check.check()
    assert "treat the secret as exposed and replace it" in leak_check.stderr


@pytest.mark.parametrize("source", ["prompt", "stdin"])
def test_a_secret_typed_as_an_answer_is_neither_stored_nor_shown_back(
    keys: Path, person: Terminal, leak_check: LeakChecker, source: str
) -> None:
    secret = leak_check.canary.secret
    if source == "prompt":
        replies = script("yes", pools=secret, secret=secret)
        assert interactive(person, keys, replies) == ExitCode.SECRET
    else:
        person.type_at_prompts(*script("yes", token=None, pools=secret, secret=None))
        argv = init_argv(keys, "--from", "stdin", "--token-id", TOKEN_ID)
        with piped(secret.encode()):
            assert main(argv) == ExitCode.SECRET
        screen = person.finish().decode()
        # The answer is asked first (S4), so the summary can show what was typed; the secret
        # is only known once the pipe is read, and then nothing is written.
        assert "to confirm" in screen
    assert not keys.exists()
    leak_check.check()
    assert "also appears in" in leak_check.stderr


@pytest.mark.parametrize("source", ["stdin", "prompt"])
def test_the_secret_is_wiped(
    keys: Path, person: Terminal, monkeypatch: pytest.MonkeyPatch, source: str
) -> None:
    held: list[intake.Secret] = []
    real = token_import.receive

    def receive(args: Any, say: Any) -> token_import.Received:
        got = real(args, say)
        held.append(got.secret)
        return got

    monkeypatch.setattr(init, "receive", receive)
    if source == "prompt":
        assert interactive(person, keys, script("yes")) == ExitCode.OK
    else:
        assert unattended(keys) == ExitCode.OK
    assert [bytes(s.view()) for s in held] == [bytes(len(SECRET))]


def test_a_failure_part_way_says_what_is_there(
    keys: Path, monkeypatch: pytest.MonkeyPatch, leak_check: LeakChecker
) -> None:
    real = os.link

    def link(src: str, dst: str, **kwargs: Any) -> None:
        if dst == "lab.toml":
            raise OSError(28, "full")
        real(src, dst, **kwargs)

    monkeypatch.setattr(os, "link", link)
    assert unattended(keys, data=leak_check.canary.secret) == ExitCode.CONFIG
    assert names(keys) == ["lab.intent", "token-lab.secret"]  # the secret went first
    leak_check.check()
    assert "Written: token-lab.secret, lab.intent. Not completed: lab.toml" in leak_check.stderr


def test_a_stored_ca_with_other_content_stops_init_before_the_read(
    keys: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, leak_check: LeakChecker
) -> None:
    """S5: init stores the CA like token import does, and never replaces a trust anchor."""
    keys.mkdir(mode=0o700)
    (keys / "lab.ca.pem").write_bytes(make_cert(tmp_path / "other.pem", "other").read_bytes())
    (keys / "lab.ca.pem").chmod(0o600)
    ca = make_cert(tmp_path / "ca.pem", "lab CA")
    monkeypatch.setattr(token_import, "read_stdin", never)
    assert unattended(keys, "--ca-bundle", str(ca)) == ExitCode.CONFIG
    leak_check.check()
    assert "never replaces a trust anchor" in leak_check.stderr
    assert "was not read" in leak_check.stderr
    assert sorted(p.name for p in keys.iterdir()) == ["lab.ca.pem"]


@pytest.mark.parametrize("what", ["a key block", "a trusted block"])
def test_init_refuses_a_ca_file_with_other_pem_blocks(
    keys: Path, tmp_path: Path, leak_check: LeakChecker, what: str
) -> None:
    path = make_cert(tmp_path / "ca.pem", "lab CA")
    text = path.read_text()
    if what == "a key block":
        text += "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
    else:
        text = text.replace("CERTIFICATE", "TRUSTED CERTIFICATE")
    path.write_text(text)
    path.chmod(0o644)
    assert unattended(keys, "--ca-bundle", str(path)) == ExitCode.USAGE
    leak_check.check()
    assert "only CERTIFICATE blocks" in leak_check.stderr
    assert not keys.exists()


def test_the_summary_says_the_ca_is_copied(person: Terminal, keys: Path, tmp_path: Path) -> None:
    ca = make_cert(tmp_path / "ca.pem", "lab CA")
    assert interactive(person, keys, script("yes", ca=str(ca))) == ExitCode.OK
    assert f"CA:            a copy of {ca}" in person.finish().decode()
