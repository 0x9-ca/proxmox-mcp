"""The top-level ``--help`` names the operator commands (T-241; SR-44).

``proxmox-mcp --help`` goes to the server's parser, which knew no command; an operator who
did not know about ``doctor``, ``init`` and ``token import`` had to find them in the docs.
The help is on stderr (SR-34), shows no argument, and abbreviations stay refused.
"""

from __future__ import annotations

import pytest

from proxmox_mcp.__main__ import CLI_COMMANDS, main
from proxmox_mcp.server import OPERATOR_COMMANDS_HELP, ExitCode


def test_the_top_level_help_names_every_operator_command(
    capfd: pytest.CaptureFixture[str],
) -> None:
    assert main(["--help"]) == ExitCode.OK
    out, err = capfd.readouterr()
    assert out == ""
    for line in ("doctor", "init", "token import", "print-client-config"):
        assert any(row.strip().split("  ")[0] == line for row in err.splitlines()), line
    assert "operator commands" in err


@pytest.mark.parametrize("flag", ["--version", "--help"])
def test_version_and_help_write_nothing_to_stdout(
    capfd: pytest.CaptureFixture[str], flag: str
) -> None:
    """Both go to stderr (SR-34), so a stdout that cannot be written is no reason for 74."""
    assert main([flag]) == ExitCode.OK
    out, err = capfd.readouterr()
    assert out == ""
    assert err.startswith(("proxmox-mcp ", "usage: proxmox-mcp"))


def test_a_new_command_has_to_be_listed() -> None:
    """Every name `__main__` hands to the CLI appears in the help text."""
    for name in CLI_COMMANDS:
        assert name in OPERATOR_COMMANDS_HELP


def test_the_token_help_names_the_import_action(capfd: pytest.CaptureFixture[str]) -> None:
    assert main(["token", "--help"]) == ExitCode.OK
    _, err = capfd.readouterr()
    assert "import" in err


@pytest.mark.parametrize(
    "argv",
    [
        ["--hel"],  # an abbreviation of --help
        ["--conf=/x"],  # an abbreviation of --config
        ["--help=hunter2-canary-value"],
        ["--bogus=hunter2-canary-value"],
        ["hunter2-canary-value"],
    ],
)
def test_abbreviations_are_refused_and_no_argument_is_echoed(
    argv: list[str], capfd: pytest.CaptureFixture[str]
) -> None:
    assert main(argv) == ExitCode.USAGE
    out, err = capfd.readouterr()
    assert out == ""
    assert "hunter2-canary-value" not in err
    assert "--conf=" not in err
    assert "operator commands" not in err  # an error shows the usage line, not the help


def test_the_help_lists_nothing_a_command_does_not_have() -> None:
    names = {row.strip().split("  ")[0] for row in OPERATOR_COMMANDS_HELP.splitlines()[1:]}
    assert names == {"doctor", "init", "token import", "print-client-config"}
    assert {n.split()[0] for n in names} == set(CLI_COMMANDS)
