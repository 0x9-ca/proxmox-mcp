"""T-201: the operator command line leak sweep and injection corpus (SR-44 to SR-48).

The developers' tests cover each refusal by itself. This adds what none of them does:

* every option the parser has, taken from the parser, is given the secret as its value;
* every operating system call of every writing command fails in turn (error, interrupt,
  unexpected exception), with the root logger at DEBUG;
* editing keys and broken input at the hidden prompt, through the whole command;
* the init answer corpus against the other two writers of a config, pveum JSON and bundle.
"""

from __future__ import annotations

import argparse
import errno
import json
import logging
import os
import pwd
import shlex
import stat
import termios
import threading
import tomllib
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from tests.fakes.canary import SecretCanary, log_record_text
from tests.fakes.fastbuild import fast_build
from tests.fakes.terminal import FIRST, SECOND, Terminal
from tests.unit.test_cli_bundle_dev import fields as bundle_fields
from tests.unit.test_cli_bundle_dev import make as make_bundle
from tests.unit.test_cli_bundle_dev import pem
from tests.unit.test_cli_init_dev import HOSTILE
from tests.unit.test_cli_token_import_dev import piped, pveum
from tests.unit.test_tls import make_ca

from proxmox_mcp import cli, logsetup
from proxmox_mcp import server as server_mod
from proxmox_mcp.__main__ import main
from proxmox_mcp.cli import files, init, intake, token_import
from proxmox_mcp.server import ExitCode

TOKEN_ID = "mcp@pve!read"  # noqa: S105 - token ID, not a secret
URL = "https://pve.test:8006"


@pytest.fixture(autouse=True)
def _sealed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No real home, terminal or PROXMOX_MCP_* variable, and every log record is made."""
    home = tmp_path / "home"
    home.mkdir(mode=0o755)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(pwd, "getpwuid", lambda _uid: SimpleNamespace(pw_dir=str(home)))
    monkeypatch.chdir(home)  # a relative path given by mistake stays in here
    for key in [k for k in os.environ if k.startswith("PROXMOX_MCP_")]:
        monkeypatch.delenv(key)
    monkeypatch.setattr(cli, "disable_core_dumps", lambda: None)
    monkeypatch.setattr(intake, "TTY_PATH", str(tmp_path / "no-tty"))
    monkeypatch.setattr(server_mod, "_SERVER_PATH", threading.Event())
    real = logsetup.configure_logging
    monkeypatch.setattr(logsetup, "configure_logging", lambda *_a, **_k: real("DEBUG"))


class Sinks:
    """Everything one run wrote: the two streams and every log record."""

    def __init__(
        self,
        canary: SecretCanary,
        capfd: pytest.CaptureFixture[str],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        self.canary, self._capfd, self._caplog = canary, capfd, caplog
        caplog.set_level(logging.DEBUG)
        self.out = self.err = ""

    def start(self) -> None:
        """Forget the last run, the redactor's knowledge of the secret included."""
        self._capfd.readouterr()
        self._caplog.clear()
        logsetup._clear_registered_secrets()

    def check(self, what: str) -> None:
        self.out, self.err = self._capfd.readouterr()
        records = (t for r in self._caplog.records for t in log_record_text(r))
        for where, text in (("stdout", self.out), ("stderr", self.err), ("log", "".join(records))):
            assert not self.canary.find(text), f"{what}: the secret is in {where}"
            assert "Traceback" not in text, f"{what}: a traceback in {where}"


@pytest.fixture
def sinks(
    secret_canary: SecretCanary,
    capfd: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> Sinks:
    return Sinks(secret_canary, capfd, caplog)


def holding(root: Path, canary: SecretCanary) -> list[Path]:
    """Every file under *root* whose name or content holds the secret."""
    return [
        p
        for p in root.rglob("*")
        if canary.find(p.name)
        or (p.is_file() and canary.find(p.read_bytes().decode("utf-8", "replace")))
    ]


# ---------------------------------------------------------------- every option of every command


def _leaves(
    parser: argparse.ArgumentParser, words: tuple[str, ...] = ()
) -> Iterator[tuple[tuple[str, ...], argparse.ArgumentParser]]:
    subs = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
    if not subs:
        yield words, parser
    for action in subs:
        for name, child in action.choices.items():
            yield from _leaves(child, (*words, name))


VALUE_OPTIONS = [
    (words, action.option_strings[-1])
    for words, parser in _leaves(cli._parser())
    for action in parser._actions
    if action.option_strings and action.nargs != 0
]


def _base_argv(words: tuple[str, ...], tmp_path: Path) -> list[str]:
    """An invocation of *words* that succeeds but for the option under test."""
    stored = ["--name", "lab", "--from", "stdin", "--token-id", TOKEN_ID]
    stored += ["--dir", str(tmp_path / "keys"), "--base-url", URL]
    config = tmp_path / "c.toml"
    secret = tmp_path / "s.secret"
    secret.write_text("00000000-1111-2222-3333-444444444444\n")
    secret.chmod(0o600)
    config.write_text(f'base_url="{URL}"\ntoken_id="{TOKEN_ID}"\ntoken_secret_file="{secret}"\n')
    config.chmod(0o600)
    more = {
        ("token", "import"): stored,
        ("init",): [*stored, "--non-interactive"],
        ("doctor",): ["--config", str(config)],
        ("print-client-config",): ["--client", "json", "--config", str(config)],
    }
    return [*words, *more[words]]  # a new command fails here until it is swept


def test_the_option_sweep_sees_every_command() -> None:
    assert {words for words, _ in VALUE_OPTIONS} == {
        ("doctor",),
        ("init",),
        ("token", "import"),
        ("print-client-config",),
    }


@pytest.mark.parametrize(
    ("words", "option"), VALUE_OPTIONS, ids=[" ".join([*w, o]) for w, o in VALUE_OPTIONS]
)
def test_the_secret_as_any_option_value_is_neither_shown_nor_stored(
    words: tuple[str, ...], option: str, tmp_path: Path, sinks: Sinks
) -> None:
    """The same secret is on standard input, as when an operator repeats it by mistake."""
    secret = sinks.canary.secret
    argv = [*_base_argv(words, tmp_path), f"{option}={secret}"]  # the last value wins
    sinks.start()
    with piped(secret.encode()):
        code = main(argv)
    sinks.check(option)
    assert code != ExitCode.OK
    assert holding(tmp_path, sinks.canary) == []


# ---------------------------------------------------------------- a fault at every system call


class _Faults:
    """Stands in for ``os`` in the command line's modules; call number *at* fails."""

    CALLS = frozenset(
        {
            *("open", "read", "readv", "write", "fsync", "rename", "link"),
            *("unlink", "stat", "fstat", "fchmod", "mkdir", "listdir", "close"),
        }
    )

    def __init__(self, at: int | None, error: Callable[[], BaseException]) -> None:
        self.at, self.error, self.seen = at, error, 0
        self.failed: str | None = None

    def __getattr__(self, name: str) -> Any:
        real = getattr(os, name)
        if name not in self.CALLS:
            return real

        def call(*args: Any, **kwargs: Any) -> Any:
            number, self.seen = self.seen, self.seen + 1
            if number != self.at:
                return real(*args, **kwargs)
            self.failed = name
            if name == "close":  # the descriptor is gone even when close reports an error
                real(*args, **kwargs)
            raise self.error()

        return call


OLD = "0fedcba9-9999-8888-7777-666666666666"
STORED = ("token-lab.secret", "lab.intent", "lab.toml")


def _writers(secret: str, ca: str) -> dict[str, tuple[list[str], bytes, tuple[str, ...]]]:
    """Command, standard input and the files a success leaves, per writing command."""
    imported = ["token", "import", "--name", "lab", "--base-url", URL]
    stdin = [*imported, "--from", "stdin", "--token-id", TOKEN_ID]
    rotate = [*stdin[:4], "--from", "stdin", "--token-id", TOKEN_ID, "--replace"]
    unattended = ["init", "--non-interactive", "--name", "lab", "--base-url", URL]
    unattended += ["--from", "stdin", "--token-id", TOKEN_ID]
    bundle = make_bundle(bundle_fields(secret), ca)
    return {
        "stdin": (stdin, secret.encode(), STORED),
        "pveum-json": ([*imported, "--from", "pveum-json"], pveum(secret).encode(), STORED),
        "bundle": ([*imported, "--from", "bundle"], bundle.encode(), (*STORED, "lab.ca.pem")),
        "rotate": (rotate, secret.encode(), STORED[:2]),
        "init": (unattended, secret.encode(), STORED),
    }


@pytest.fixture(scope="module")
def ca_pem() -> str:
    return pem(make_ca("sweep CA"))


ERRORS: dict[str, Callable[[str], BaseException]] = {
    "os error": lambda _s: OSError(errno.EIO, "input/output error"),
    "interrupt": lambda _s: KeyboardInterrupt(),
    "unexpected": lambda s: RuntimeError(f"surprise {s}"),
}


def _check_left(
    keys: Path, canary: SecretCanary, what: str, failed: str | None, old: str | None
) -> None:
    """Only whole, owner-only files; the secret in the secret file alone."""
    if not keys.exists():
        return
    assert stat.S_IMODE(keys.stat().st_mode) == 0o700, what
    for path in keys.iterdir():
        if path.name.endswith(".tmp"):  # only a failed removal may leave one behind
            assert failed == "unlink", f"{what}: {path.name} left behind"
        assert stat.S_IMODE(path.stat().st_mode) == 0o600, f"{what}: {path.name}"
        if path.name == "token-lab.secret":
            assert path.read_text() in (canary.secret, old), f"{what}: part of a secret"
        elif not path.name.endswith(".tmp"):
            assert not canary.find(path.read_text()), f"{what}: secret in {path.name}"
            if path.suffix in (".toml", ".intent"):
                tomllib.loads(path.read_text())  # whole, not cut off


@pytest.mark.parametrize("kind", ERRORS)
@pytest.mark.parametrize("command", ["stdin", "pveum-json", "bundle", "rotate", "init"])
def test_a_fault_at_any_system_call_leaks_nothing(
    command: str,
    kind: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sinks: Sinks,
    ca_pem: str,
) -> None:
    secret = sinks.canary.secret
    argv, data, expected = _writers(secret, ca_pem)[command]
    old = OLD if command == "rotate" else None

    def run(at: int | None, keys: Path) -> tuple[int, _Faults]:
        if old is not None:
            keys.mkdir(mode=0o700)
            (keys / "token-lab.secret").write_text(old)
            (keys / "token-lab.secret").chmod(0o600)
        faults = _Faults(at, lambda: ERRORS[kind](secret))
        sinks.start()
        with piped(data), monkeypatch.context() as patch:
            for module in (files, intake, token_import, init):
                patch.setattr(module, "os", faults)
            code = main([*argv, "--dir", str(keys)])
        return code, faults

    code, clean = run(None, tmp_path / "clean")
    sinks.check("no fault")
    assert code == ExitCode.OK, sinks.err
    assert sorted(p.name for p in (tmp_path / "clean").iterdir()) == sorted(expected)
    assert clean.seen > 20  # the stand-in is in the way of the writer

    for at in range(clean.seen):
        keys = tmp_path / f"at{at}"
        code, faults = run(at, keys)
        what = f"{command}, {kind} at call {at} ({faults.failed})"
        assert faults.failed is not None, what
        sinks.check(what)
        _check_left(keys, sinks.canary, what, faults.failed, old)
        stored = keys / "token-lab.secret"
        if code == ExitCode.OK:  # a fault the command may pass over
            assert sorted(p.name for p in keys.iterdir()) >= sorted(expected), what
        elif not (stored.exists() and stored.read_text() == secret):
            assert "no secret is confirmed as stored" in sinks.err, what


# ---------------------------------------------------------------- the hidden prompt

# ``{s}`` is the secret; each pair is what is typed at the first and second prompt.
KEYSTROKES: dict[str, tuple[bytes, ...]] = {
    "line kill then again": (b"{s}\x15{s}\n", b"{s}\n"),
    "word erase": (b"{s}\x17\n",),
    "literal next": (b"\x16{s}\n", b"{s}\n"),
    "reprint": (b"{s}\x12\n", b"{s}\n"),
    "suspend and quit keys": (b"{s}\x1a\x1c\n",),
    "nul byte": (b"{s}\x00\n",),
    "not ascii": (b"{s}\xc3\xa9\n",),
    "carriage return": (b"{s}\r", b"{s}\r"),
    "far too long": (b"{s}" * 30 + b"\n",),
    "pasted twice": (b"{s}\n{s}\n", b"{s}\n"),
    "end of input": (b"\x04",),
    "end of input again": (b"{s}\n", b"\x04"),
    "another second entry": (b"{s}\n", b"{s}0\n"),
    "a shell command": (b"{s}; echo {s}\n",),
}


@pytest.mark.parametrize("case", KEYSTROKES)
def test_nothing_typed_at_the_hidden_prompt_is_shown(
    case: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sinks: Sinks
) -> None:
    secret = sinks.canary.secret.encode()
    typed_at = [keys.replace(b"{s}", secret) for keys in KEYSTROKES[case]]
    person = Terminal()
    monkeypatch.setattr(intake, "TTY_PATH", person.path)
    try:
        before = termios.tcgetattr(person.slave)
        person.type_at_prompts(*zip((FIRST, SECOND), typed_at, strict=False))
        sinks.start()
        keys = tmp_path / "keys"
        argv = ["token", "import", "--name", "lab", "--token-id", TOKEN_ID, "--dir", str(keys)]
        code = main(argv)
        screen = person.finish().decode("utf-8", "replace")
        assert not sinks.canary.find(screen), "echoed"
        assert termios.tcgetattr(person.slave) == before
        sinks.check(case)
    finally:
        person.close()
    if code == ExitCode.OK:
        assert (keys / "token-lab.secret").read_bytes() == secret
        assert holding(tmp_path, sinks.canary) == [keys / "token-lab.secret"]
    else:
        assert code == ExitCode.SECRET
        assert not keys.exists()


# ---------------------------------------------------------------- injection


def _hostile_documents(secret: str) -> Iterator[tuple[str, str, str]]:
    """(source, label, input): the corpus in every value of pveum JSON and bundle."""
    for i, tail in enumerate(HOSTILE):
        yield "pveum-json", f"full-tokenid {i}", pveum(secret, **{"full-tokenid": TOKEN_ID + tail})
        expire = {"expire": "1900000000" + tail, "privsep": "1"}
        yield "pveum-json", f"expire {i}", pveum(secret, info=expire)
        try:
            tail.encode()
        except UnicodeEncodeError:  # a lone surrogate: a bundle is bytes
            continue
        for key, start in (
            ("token_id", TOKEN_ID),
            ("tier", "read"),
            ("expires", "2030-01-02"),
            ("allowed_vmids", "100"),
            ("allowed_pools", "pool"),
            ("allowed_nodes", "pve1"),
            ("secret", secret),
        ):
            yield "bundle", f"{key} {i}", make_bundle(bundle_fields(secret, **{key: start + tail}))


def test_hostile_values_in_piped_input_write_nothing(tmp_path: Path, sinks: Sinks) -> None:
    keys = tmp_path / "keys"
    count = 0
    for source, label, data in _hostile_documents(sinks.canary.secret):
        argv = ["token", "import", "--name", "lab", "--from", source, "--dir", str(keys)]
        sinks.start()
        with piped(data.encode()):
            code = main([*argv, "--base-url", URL])
        sinks.check(label)
        assert code in (ExitCode.SECRET, ExitCode.TOKEN_REFUSED), label
        assert not keys.exists(), label
        assert "IGNORE" not in sinks.out + sinks.err
        assert "destructive" not in sinks.err, label  # nothing of the input is shown back
        count += 1
    assert count > 100


ODD_DIRECTORY = "d \"q\" 'r' \\ ] [t] # $(x) `y` ${z} é \U0001f511"


@pytest.mark.parametrize(
    "command",
    [["token", "import"], ["init", "--non-interactive"]],
    ids=["import", "init"],
)
def test_a_directory_full_of_metacharacters_is_written_as_it_is(
    command: list[str], tmp_path: Path, sinks: Sinks
) -> None:
    keys = tmp_path / ODD_DIRECTORY
    argv = [*command, "--name", "lab", "--from", "stdin", "--token-id", TOKEN_ID]
    sinks.start()
    with piped(sinks.canary.secret.encode()):
        assert main([*argv, "--dir", str(keys), "--base-url", URL]) == ExitCode.OK
    sinks.check("write")
    written = tomllib.loads((keys / "lab.toml").read_text())
    assert written["token_secret_file"] == str(keys / "token-lab.secret")
    assert set(written) == {"base_url", "token_id", "token_secret_file", "tier"}
    suggested = sinks.out.splitlines()[-1].removeprefix("check it with: ")
    assert shlex.split(suggested) == ["proxmox-mcp", "doctor", "--config", str(keys / "lab.toml")]
    sinks.start()
    with fast_build():
        assert main([*shlex.split(suggested)[1:], "--json"]) == ExitCode.OK
    sinks.check("doctor")
    assert all(c["severity"] != "fail" for c in json.loads(sinks.out)["checks"])


# ---------------------------------------------------------------- T201-1


@pytest.mark.parametrize("mode", [[], ["--json"]], ids=["human", "json"])
def test_doctor_hides_a_secret_that_was_put_into_the_token_name(
    mode: list[str], tmp_path: Path, sinks: Sinks
) -> None:
    secret = "abcdef01" + sinks.canary.secret[8:]  # a token name starts with a letter
    stored = tmp_path / "s.secret"
    stored.write_text(secret)
    stored.chmod(0o600)
    config = tmp_path / "c.toml"
    config.write_text(
        f'base_url="{URL}"\ntoken_id="mcp@pve!{secret}"\ntoken_secret_file="{stored}"\n'
    )
    config.chmod(0o600)
    sinks.start()
    with fast_build():
        main(["doctor", "--config", str(config), *mode])
    out = sinks._capfd.readouterr().out
    assert secret not in out


@pytest.mark.parametrize("mode", [[], ["--json"]], ids=["human", "json"])
@pytest.mark.parametrize(
    ("secret", "file_mode", "env"),
    [
        ("Abcd0123-not-a-uuid-secret", 0o600, False),  # loaded: only the redactor knows it
        ("abcdef01-2345-4789-abcd-ef0123456789", 0o644, False),  # refused file: never read
        ("Abcd0123-not-a-uuid-secret", 0o600, True),  # two sources: neither is loaded
    ],
    ids=["non-uuid", "file-refused", "both-sources"],
)
def test_doctor_hides_a_secret_in_the_token_name_however_the_load_ends(
    secret: str,
    file_mode: int,
    env: bool,
    mode: list[str],
    tmp_path: Path,
    sinks: Sinks,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stored = tmp_path / "s.secret"
    stored.write_text(secret)
    stored.chmod(file_mode)
    config = tmp_path / "c.toml"
    config.write_text(
        f'base_url="{URL}"\ntoken_id="mcp@pve!{secret}"\ntoken_secret_file="{stored}"\n'
    )
    config.chmod(0o600)
    if env:
        monkeypatch.setenv("PROXMOX_MCP_TOKEN_SECRET", secret)
    sinks.start()
    with fast_build():
        main(["doctor", "--config", str(config), *mode])
    out, err = sinks._capfd.readouterr()
    assert "D-07" in out
    assert secret not in out + err
