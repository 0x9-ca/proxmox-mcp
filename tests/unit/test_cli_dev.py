"""Developer tests for the command lines (T-192; SR-43, SR-44)."""

from __future__ import annotations

import io
import os
import re
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from tests.fakes.canary import LeakChecker, SecretCanary

from proxmox_mcp import __main__ as entry
from proxmox_mcp import cli
from proxmox_mcp import server as server_mod
from proxmox_mcp.__main__ import CLI_COMMANDS, main
from proxmox_mcp.cli.emit import emit
from proxmox_mcp.server import ExitCode, StartupError
from proxmox_mcp.tools import REGISTRY

REFUSAL = "arguments are not shown"


@pytest.fixture
def unconfigured(monkeypatch: pytest.MonkeyPatch) -> None:
    """No PROXMOX_MCP_* variable, and no start-up may happen."""
    for key in [k for k in os.environ if k.startswith("PROXMOX_MCP_")]:
        monkeypatch.delenv(key)

    async def never(**_k: object) -> None:
        raise AssertionError  # a command-line test must not start the server

    monkeypatch.setattr(server_mod, "startup", never)


# ---------------------------------------------------------------- SR-44: secret-looking arguments

# ``{c}`` is the canary. No command has any of these; several are guesses an
# operator would make, the rest reach other argparse error messages.
SPELLINGS: list[list[str]] = [
    ["--secret", "{c}"],
    ["--secret={c}"],
    ["--password", "{c}"],
    ["--password={c}"],
    ["--token", "{c}"],
    ["--token={c}"],
    ["--token-secret={c}"],
    ["--token-secret-file={c}"],
    ["--sec={c}"],  # abbreviation of nothing
    ["--conf={c}"],  # abbreviation of --config
    ["--log-lev={c}"],  # abbreviation of --log-level
    ["--hel"],  # abbreviation of --help
    ["--vers"],  # abbreviation of --version
    ["--log-level={c}"],  # invalid choice
    ["--version={c}"],  # explicit argument to a flag
    ["--help={c}"],
    ["-x{c}"],
    ["-s", "{c}"],
    ["-p{c}"],
    ["--{c}"],  # the secret pasted as an option
    ["{c}"],  # bare
    ["--", "{c}"],
]
PREFIXES: list[list[str]] = [
    [],  # the server
    ["doctor"],
    ["init"],
    ["token"],
    ["token", "import"],
    ["token", "import", "--name", "lab", "--token-id", "mcp@pve!read"],
    ["print-client-config"],
]


@pytest.fixture
def core_calls(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Record `disable_core_dumps` instead of lowering the test process's hard limit."""
    calls: list[str] = []
    monkeypatch.setattr(cli, "disable_core_dumps", lambda: calls.append("core"))
    return calls


@pytest.mark.usefixtures("unconfigured", "core_calls")
@pytest.mark.parametrize("prefix", PREFIXES, ids=lambda p: " ".join(p) or "server")
@pytest.mark.parametrize("spelling", SPELLINGS, ids=" ".join)
def test_bad_arguments_are_refused_without_showing_them(
    leak_check: LeakChecker, prefix: list[str], spelling: list[str]
) -> None:
    argv = prefix + [a.format(c=leak_check.canary.secret) for a in spelling]
    assert main(argv) == ExitCode.USAGE
    leak_check.check()
    assert leak_check.stdout == ""
    assert REFUSAL in leak_check.stderr


# ---------------------------------------------------------------- the four commands

COMMANDS = [["doctor"], ["init"], ["token", "import"], ["print-client-config"]]


@pytest.mark.usefixtures("unconfigured", "core_calls")
@pytest.mark.parametrize("command", [*COMMANDS, ["token"]], ids=" ".join)
def test_command_help_goes_to_stderr(capfd: pytest.CaptureFixture[str], command: list[str]) -> None:
    assert main([*command, "--help"]) == ExitCode.OK
    out, err = capfd.readouterr()
    assert out == ""
    assert f"usage: proxmox-mcp {' '.join(command)}" in err


@pytest.mark.parametrize(
    "argv", [["--config", "doctor"], ["--log-level", "init"], ["--config", "token", "import"]]
)
def test_a_command_word_after_the_first_argument_is_the_servers(
    monkeypatch: pytest.MonkeyPatch, argv: list[str]
) -> None:
    """T192-2: only the first argument selects the command line."""
    seen: list[list[str]] = []

    def server(args: list[str]) -> int:
        seen.append(args)
        return 0

    def command(_args: list[str]) -> int:
        raise AssertionError

    monkeypatch.setattr(entry, "server_main", server)
    monkeypatch.setattr(cli, "main", command)
    assert main(argv) == 0
    assert seen == [argv]


def test_dispatcher_and_parser_know_the_same_commands() -> None:
    assert {command[0] for command in COMMANDS} == CLI_COMMANDS


@pytest.mark.usefixtures("unconfigured", "core_calls")
def test_console_script_reads_sys_argv(
    monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["proxmox-mcp", "doctor"])
    assert main() == ExitCode.USAGE
    assert "not configured" in capfd.readouterr().err


@pytest.mark.usefixtures("core_calls")
@pytest.mark.parametrize("command", [*COMMANDS, ["doctor", "--nope"]], ids=" ".join)
def test_command_removes_the_secret_variable_without_showing_it(
    monkeypatch: pytest.MonkeyPatch, leak_check: LeakChecker, command: list[str]
) -> None:
    monkeypatch.setenv("PROXMOX_MCP_TOKEN_SECRET", leak_check.canary.secret)
    # doctor goes on to check the configuration, which is absent here.
    assert main(command) == (ExitCode.CONFIG if command == ["doctor"] else ExitCode.USAGE)
    assert "PROXMOX_MCP_TOKEN_SECRET" not in os.environ
    leak_check.check()
    assert "PROXMOX_MCP_TOKEN_SECRET is set" in leak_check.stderr


@pytest.mark.usefixtures("unconfigured")
@pytest.mark.parametrize("command", [*COMMANDS, ["doctor", "--nope"]], ids=" ".join)
def test_command_disables_core_dumps_before_parsing(
    monkeypatch: pytest.MonkeyPatch, command: list[str]
) -> None:
    order: list[str] = []
    real_parser = cli._parser

    def parser() -> server_mod.StderrArgumentParser:
        order.append("parse")
        return real_parser()

    monkeypatch.setattr(cli, "disable_core_dumps", lambda: order.append("core"))
    monkeypatch.setattr(cli, "_parser", parser)
    main(command)
    assert order == ["core", "parse"]


@pytest.mark.usefixtures("unconfigured")
def test_command_stops_if_core_dumps_cannot_be_disabled(
    monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    def refuse() -> None:
        raise OSError("denied")

    monkeypatch.setattr(cli, "disable_core_dumps", refuse)
    assert main(["doctor"]) == ExitCode.INTERNAL
    err = capfd.readouterr().err
    assert "core dumps" in err
    assert "not configured" not in err  # the command did not run


def test_doctor_warn_exit_code() -> None:
    assert ExitCode(9).name == "DOCTOR_WARN"


# ---------------------------------------------------------------- SR-43: separate from the server

# A fresh interpreter: the tests above have already imported `proxmox_mcp.cli` here.
_CHILD = """
import sys
from typing import Any
from proxmox_mcp import server
from proxmox_mcp.__main__ import main
from tests.fakes.pve import FakePVE

fake = FakePVE()
real_client = vars(server)["ProxmoxClient"]

def patched(settings: Any, token: Any, *, transport: Any = None) -> Any:
    return real_client(settings, token, transport=fake.transport)

vars(server)["ProxmoxClient"] = patched
code = main(sys.argv[1:])
loaded = sorted(m for m in sys.modules if m.split(".")[:2] == ["proxmox_mcp", "cli"])
sys.stderr.write(f"child: exit={code} cli={loaded}\\n")
"""


def _child(args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    root = Path(__file__).resolve().parents[2]
    return subprocess.run(  # noqa: S603 - this interpreter, a fixed script, no shell
        [sys.executable, "-c", _CHILD, *args],
        env={"PYTHONPATH": f"{root}{os.pathsep}{root / 'src'}", **env},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


def test_server_never_imports_the_cli(secret_canary: SecretCanary) -> None:
    """A real start-up and stdio serve, ended by end of input."""
    result = _child(
        [],
        {
            "PROXMOX_MCP_BASE_URL": "https://pve.test:8006",
            "PROXMOX_MCP_TOKEN_ID": "mcp@pve!read",
            "PROXMOX_MCP_TOKEN_SECRET": secret_canary.secret,
        },
    )
    assert "registered " in result.stderr, result.stderr  # start-up really completed
    assert "child: exit=0 cli=[]" in result.stderr, result.stderr


def test_the_import_check_sees_the_cli() -> None:
    result = _child(["doctor"], {})
    assert "child: exit=2 cli=['proxmox_mcp.cli', " in result.stderr, result.stderr


def test_no_tool_mentions_the_commands() -> None:
    words = re.compile(r"doctor|print.client.config|token.import|proxmox-mcp init", re.I)
    assert REGISTRY.specs
    assert [s.name for s in REGISTRY.specs if words.search(f"{s.name} {s.description}")] == []
    # What a client is sent, argument descriptions included (SR-43, T192-8). The golden
    # test holds these files equal to the real surface.
    surfaces = sorted((Path(__file__).parents[1] / "security").glob("mcp_surface*.golden.json"))
    # three tiers, the backup_tools surfaces (read, lifecycle) and the clone_tools one (destructive)
    assert len(surfaces) == 6
    assert [p.name for p in surfaces if words.search(p.read_text(encoding="utf-8"))] == []


# ---------------------------------------------------------------- cli/emit.py


@pytest.fixture
def no_server(monkeypatch: pytest.MonkeyPatch) -> None:
    """Forget start-ups run earlier in this test process."""
    monkeypatch.setattr(server_mod, "_SERVER_PATH", threading.Event())


@pytest.mark.usefixtures("no_server")
def test_emit_writes_a_line_to_stdout(capfd: pytest.CaptureFixture[str]) -> None:
    emit("report line")
    assert capfd.readouterr() == ("report line\n", "")


@pytest.mark.usefixtures("no_server")
async def test_emit_refuses_after_server_start_up(
    capfd: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    missing = tmp_path / "none.toml"
    with pytest.raises(StartupError):  # even a start-up that fails has entered the server path
        await server_mod.startup(config_path=missing, environ={}, stderr=io.StringIO())
    with pytest.raises(RuntimeError, match="reserved for MCP frames"):
        emit("report line")
    assert capfd.readouterr().out == ""
