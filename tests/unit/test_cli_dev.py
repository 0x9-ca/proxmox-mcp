"""Developer tests for the command lines (T-192; SR-43, SR-44)."""

from __future__ import annotations

import os

import pytest
from tests.fakes.canary import LeakChecker

from proxmox_mcp import server as server_mod
from proxmox_mcp.__main__ import main
from proxmox_mcp.server import ExitCode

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
    ["print-client-config"],
]


@pytest.mark.usefixtures("unconfigured")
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
