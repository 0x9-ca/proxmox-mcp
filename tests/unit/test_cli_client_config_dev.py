"""``proxmox-mcp print-client-config`` (T-195; design T-191 4.3, SR-49).

The expected outputs are written out by hand: each is the shape the client was
checked against (see `proxmox_mcp.cli.client_config`), so a change to a key,
an added ``autoApprove`` or a changed order of the command fails here.
"""

from __future__ import annotations

import builtins
import io
import json
import os
import shlex
import threading
from pathlib import Path
from typing import Any

import pytest
from tests.fakes.canary import LeakChecker, SecretCanary

from proxmox_mcp import cli
from proxmox_mcp import server as server_mod
from proxmox_mcp.__main__ import main
from proxmox_mcp.cli import client_config
from proxmox_mcp.server import ExitCode

SECRET_VAR = "PROXMOX_MCP_TOKEN_SECRET"  # noqa: S105 - variable name
PATH = "/etc/pmcp/lab read.toml"
CLIENTS = ["claude-code", "claude-desktop", "kiro", "opencode", "json"]

MCP_SERVERS_ARGS = """\
{
  "mcpServers": {
    "lab": {
      "command": "proxmox-mcp",
      "args": [
        "--config",
        "/etc/pmcp/lab read.toml"
      ]
    }
  }
}"""
MCP_SERVERS_ENV = """\
{
  "mcpServers": {
    "lab": {
      "command": "proxmox-mcp",
      "env": {
        "PROXMOX_MCP_CONFIG": "/etc/pmcp/lab read.toml"
      }
    }
  }
}"""
PINNED = {
    ("claude-code", False): (
        "claude mcp add --scope user lab -- proxmox-mcp --config '/etc/pmcp/lab read.toml'"
    ),
    ("claude-code", True): (
        "claude mcp add --scope user lab -e 'PROXMOX_MCP_CONFIG=/etc/pmcp/lab read.toml' "
        "-- proxmox-mcp"
    ),
    ("claude-desktop", False): MCP_SERVERS_ARGS,
    ("claude-desktop", True): MCP_SERVERS_ENV,
    ("kiro", False): MCP_SERVERS_ARGS,
    ("kiro", True): MCP_SERVERS_ENV,
    ("json", False): MCP_SERVERS_ARGS,
    ("json", True): MCP_SERVERS_ENV,
    ("opencode", False): """\
{
  "mcp": {
    "servers": {
      "lab": {
        "type": "local",
        "command": [
          "proxmox-mcp",
          "--config",
          "/etc/pmcp/lab read.toml"
        ]
      }
    }
  }
}""",
    ("opencode", True): """\
{
  "mcp": {
    "servers": {
      "lab": {
        "type": "local",
        "command": [
          "proxmox-mcp"
        ],
        "environment": {
          "PROXMOX_MCP_CONFIG": "/etc/pmcp/lab read.toml"
        }
      }
    }
  }
}""",
}


@pytest.fixture(autouse=True)
def _cli_process(monkeypatch: pytest.MonkeyPatch) -> None:
    """A process that has only run the command line: clean env, no server start-up."""
    for key in [k for k in os.environ if k.startswith("PROXMOX_MCP_")]:
        monkeypatch.delenv(key)
    monkeypatch.setattr(cli, "disable_core_dumps", lambda: None)
    monkeypatch.setattr(server_mod, "_SERVER_PATH", threading.Event())


def write_config(
    directory: Path,
    extra: str = "",
    *,
    token_id: str = "mcp@pve!qa",  # noqa: S107
    secret: bool = True,
) -> Path:
    lines = ['base_url = "https://pve.test:8006"', f"token_id = {json.dumps(token_id)}"]
    if secret:
        lines.append(f"token_secret_file = {json.dumps(str(directory / 'token.secret'))}")
    path = directory / "lab.toml"
    path.write_text("\n".join([*lines, extra]) + "\n")
    path.chmod(0o600)
    return path


@pytest.fixture
def config(tmp_path: Path, secret_canary: SecretCanary) -> Path:
    directory = tmp_path / "cfg dir"
    directory.mkdir(mode=0o700)
    secret_canary.write_secret_file(directory)
    return write_config(directory)


def run(config: Path | str, *extra: str, client: str = "json") -> int:
    return main(["print-client-config", "--client", client, "--config", str(config), *extra])


def refused(capfd: pytest.CaptureFixture[str], code: int, expected: int, *messages: str) -> None:
    out, err = capfd.readouterr()
    assert code == expected, err
    assert out == ""
    for message in messages:
        assert message in err


# ---------------------------------------------------------------- the shapes


def test_the_clients() -> None:
    assert list(client_config.CLIENTS) == CLIENTS


@pytest.mark.parametrize(("client", "use_env"), list(PINNED))
def test_output_is_pinned(client: str, use_env: bool) -> None:
    assert client_config.render(client, "lab", PATH, use_env=use_env) == PINNED[client, use_env]


PROGRAM = "/opt/a b;$(id)/proxmox-mcp"


@pytest.mark.parametrize(("client", "use_env"), list(PINNED))
def test_output_with_a_command_path_is_pinned(client: str, use_env: bool) -> None:
    """Only the program changes, quoted for the shell where the output is a shell line."""
    if client == "claude-code":
        old, new = "-- proxmox-mcp", f"-- '{PROGRAM}'"
    else:
        old, new = '"proxmox-mcp"', f'"{PROGRAM}"'
    assert PINNED[client, use_env].count(old) == 1
    out = client_config.render(client, "lab", PATH, use_env=use_env, command=PROGRAM)
    assert out == PINNED[client, use_env].replace(old, new)


def test_the_command_option_reaches_the_entry(
    config: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    assert run(config, "--command", PROGRAM) == ExitCode.OK
    entry = json.loads(capfd.readouterr().out)["mcpServers"]["proxmox-read"]
    assert entry["command"] == PROGRAM


@pytest.mark.parametrize(
    ("program", "message"),
    [
        ("proxmox-mcp{c}", "--command must be an absolute path"),
        ("./{c}", "--command must be an absolute path"),
        ("~/{c}", "--command must be an absolute path"),
        ("", "--command must be an absolute path"),
        ("/{c}\nx", "--command must be an absolute path"),
        ("/{c}/${{HOME}}", "--command must not contain"),
        ("/{c}/{{file:x}}", "--command must not contain"),
    ],
)
def test_a_bad_command_is_refused_without_showing_it(
    config: Path, leak_check: LeakChecker, program: str, message: str
) -> None:
    value = program.format(c=leak_check.canary.secret)
    assert run(config, f"--command={value}") == ExitCode.USAGE
    leak_check.check()
    assert leak_check.stdout == ""
    assert message in leak_check.stderr


def test_an_abbreviated_command_option_is_refused_without_showing_it(
    config: Path, leak_check: LeakChecker
) -> None:
    assert run(config, f"--comman=/{leak_check.canary.secret}") == ExitCode.USAGE
    leak_check.check()
    assert leak_check.stdout == ""
    assert "invalid command line" in leak_check.stderr


@pytest.mark.parametrize("use_env", [False, True], ids=["args", "env"])
def test_claude_code_line_survives_a_shell(use_env: bool) -> None:
    path = """/a b/it's "x" ; $(id) `id`.toml"""
    words = shlex.split(client_config.render("claude-code", "lab", path, use_env=use_env))
    assert words[:6] == ["claude", "mcp", "add", "--scope", "user", "lab"]
    if use_env:
        assert words[6:] == ["-e", f"PROXMOX_MCP_CONFIG={path}", "--", "proxmox-mcp"]
    else:
        assert words[6:] == ["--", "proxmox-mcp", "--config", path]


@pytest.mark.parametrize("client", ["claude-desktop", "kiro", "opencode", "json"])
def test_a_path_is_escaped_by_the_serializer(client: str) -> None:
    path = '/a/q"uote\\back.toml'
    document = json.loads(client_config.render(client, "lab", path, use_env=True))
    servers = document["mcp"]["servers"] if client == "opencode" else document["mcpServers"]
    env = servers["lab"]["environment" if client == "opencode" else "env"]
    assert env == {"PROXMOX_MCP_CONFIG": path}


@pytest.mark.parametrize("use_env", [False, True], ids=["args", "env"])
def test_the_command_prints_the_rendered_entry(
    config: Path, capfd: pytest.CaptureFixture[str], use_env: bool
) -> None:
    extra = ["--use-env"] if use_env else []
    assert run(config, "--name", "lab", *extra, client="opencode") == ExitCode.OK
    out, err = capfd.readouterr()
    assert out == client_config.render("opencode", "lab", str(config), use_env=use_env) + "\n"
    assert err == ""


@pytest.mark.parametrize("tier", ["read", "lifecycle", "destructive"])
def test_the_default_name_is_the_configs_tier(
    config: Path, capfd: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, tier: str
) -> None:
    """The file alone decides: the client would not have this shell's variables."""
    write_config(config.parent, f'tier = "{tier}"')
    other = "read" if tier != "read" else "destructive"
    monkeypatch.setenv("PROXMOX_MCP_TIER", other)
    assert run(config) == ExitCode.OK
    assert list(json.loads(capfd.readouterr().out)["mcpServers"]) == [f"proxmox-{tier}"]


# ---------------------------------------------------------------- SR-49: paths only


@pytest.mark.parametrize("use_env", [False, True], ids=["args", "env"])
@pytest.mark.parametrize("client", CLIENTS)
def test_no_secret_from_any_source(
    config: Path,
    leak_check: LeakChecker,
    monkeypatch: pytest.MonkeyPatch,
    client: str,
    use_env: bool,
) -> None:
    secret = leak_check.canary.secret
    write_config(config.parent, f"# {secret}")
    monkeypatch.setenv(SECRET_VAR, secret)
    extra = ["--use-env"] if use_env else []
    assert run(config, *extra, client=client) == ExitCode.OK
    leak_check.check()
    assert "PROXMOX_MCP_TOKEN" not in leak_check.stdout
    assert "token.secret" not in leak_check.stdout
    assert str(config) in leak_check.stdout


def test_the_secret_file_is_never_opened(
    config: Path, capfd: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    opened: list[str] = []
    real_os_open, real_io_open = os.open, io.open

    def os_open(path: Any, *args: Any, **kwargs: Any) -> int:
        opened.append(str(path))
        return real_os_open(path, *args, **kwargs)

    def io_open(file: Any, *args: Any, **kwargs: Any) -> Any:
        opened.append(str(file))
        return real_io_open(file, *args, **kwargs)

    monkeypatch.setattr(os, "open", os_open)
    monkeypatch.setattr(io, "open", io_open)
    monkeypatch.setattr(builtins, "open", io_open)
    assert run(config) == ExitCode.OK
    assert str(config) in opened  # the spy sees the loader
    assert str(config.parent / "token.secret") not in opened
    capfd.readouterr()


def _tree(root: Path) -> dict[str, tuple[int, int, bytes]]:
    return {
        str(p): (p.lstat().st_mode, p.lstat().st_mtime_ns, p.read_bytes() if p.is_file() else b"")
        for p in sorted(root.rglob("*"))
    }


def test_nothing_is_written(
    config: Path, tmp_path: Path, capfd: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    for name in (".claude.json", ".kiro/settings/mcp.json", ".config/opencode/opencode.jsonc"):
        (home / name).parent.mkdir(parents=True, exist_ok=True)
        (home / name).write_text("{}")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(home)
    before = _tree(tmp_path)
    for client in CLIENTS:
        assert run(config, client=client) == ExitCode.OK
    assert _tree(tmp_path) == before
    capfd.readouterr()


# ---------------------------------------------------------------- refusals


@pytest.mark.parametrize("path", ["lab.toml", "~/lab.toml", "", "/a\nb.toml", "/a\x1b[2J.toml"])
def test_a_path_that_is_not_absolute_and_printable_is_refused(
    config: Path,
    capfd: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    path: str,
) -> None:
    monkeypatch.chdir(config.parent)  # so that "lab.toml" exists
    refused(capfd, run(path), ExitCode.USAGE, "--config must be an absolute path")


@pytest.mark.parametrize("part", ["${HOME}", "{env:X}", "{file:x}"])
def test_a_path_a_client_would_rewrite_is_refused(
    config: Path, capfd: pytest.CaptureFixture[str], part: str
) -> None:
    directory = config.parent / part
    directory.mkdir(mode=0o700)
    config.rename(directory / "lab.toml")
    refused(capfd, run(directory / "lab.toml"), ExitCode.USAGE, "MCP clients replace these")


@pytest.mark.parametrize("name", ["", "a b", "a.b", "a/b", "é", "a" * 65, "a\n", "-x", "_x", "--"])
def test_a_bad_server_name_is_refused(
    config: Path, capfd: pytest.CaptureFixture[str], name: str
) -> None:
    refused(capfd, run(config, f"--name={name}"), ExitCode.USAGE, "--name is 1-64")


@pytest.mark.parametrize("form", ["{s}", "proxmox-{s}", "{upper}", "{s}x"])
def test_a_secret_typed_as_the_server_name_is_not_printed(
    config: Path, leak_check: LeakChecker, form: str
) -> None:
    """T195-1: the command does not read the secret, so the form alone is refused."""
    secret = leak_check.canary.secret
    name = form.format(s=secret, upper=secret.upper())
    assert run(config, f"--name={name}") == ExitCode.USAGE
    leak_check.check()
    assert leak_check.stdout == ""
    assert "treat it as exposed and regenerate it" in leak_check.stderr


@pytest.mark.parametrize(
    "name", ["a", "9lives", "a" * 35, "proxmox-destructive_lab-pve1-cluster-7"]
)
def test_an_ordinary_server_name_is_accepted(config: Path, name: str) -> None:
    assert run(config, f"--name={name}") == ExitCode.OK


@pytest.mark.parametrize(
    ("damage", "status", "message"),
    [
        ("missing", ExitCode.CONFIG, "Config file cannot be accessed"),
        ("group-writable", ExitCode.CONFIG, "group- or world-writable"),
        ("symlink", ExitCode.CONFIG, "must not be a symlink"),
        ("root", ExitCode.TOKEN_REFUSED, "root@pam"),
        ("needs-env", ExitCode.CONFIG, "base_url"),
        ("no-secret-file", ExitCode.SECRET, "no token_secret_file"),
        ("secret-missing", ExitCode.SECRET, "Token secret file cannot be accessed"),
        ("secret-loose", ExitCode.SECRET, "must have mode 0600 or 0400"),
        ("secret-symlink", ExitCode.SECRET, "must not be a symlink"),
        ("secret-directory", ExitCode.SECRET, "must be a regular file"),
        ("secret-huge", ExitCode.SECRET, "too large"),
    ],
)
def test_a_config_the_server_would_refuse_prints_nothing(
    config: Path,
    capfd: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    damage: str,
    status: int,
    message: str,
) -> None:
    secret = config.parent / "token.secret"
    target = config
    if damage == "missing":
        target = config.parent / "absent.toml"
    elif damage == "group-writable":
        config.chmod(0o620)
    elif damage == "symlink":
        target = config.parent / "link.toml"
        target.symlink_to(config)
    elif damage == "root":
        write_config(config.parent, token_id="root@pam!lab")  # noqa: S106
    elif damage == "needs-env":
        config.write_text('token_id = "mcp@pve!qa"\n')
        monkeypatch.setenv("PROXMOX_MCP_BASE_URL", "https://pve.test:8006")
    elif damage == "no-secret-file":
        write_config(config.parent, secret=False)
    elif damage == "secret-loose":
        secret.chmod(0o640)
    elif damage == "secret-huge":
        with secret.open("a") as fh:
            fh.write("x" * 10_000)
    else:
        moved = secret.rename(config.parent / "moved")
        if damage == "secret-symlink":
            secret.symlink_to(moved)
        elif damage == "secret-directory":
            secret.mkdir()
    refused(capfd, run(target), status, message)


@pytest.mark.parametrize("argv", [["--config", "/x"], ["--client", "json"]])
def test_client_and_config_are_required(capfd: pytest.CaptureFixture[str], argv: list[str]) -> None:
    refused(capfd, main(["print-client-config", *argv]), ExitCode.USAGE, "invalid command line")
