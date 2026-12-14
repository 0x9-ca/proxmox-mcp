"""``proxmox-mcp init`` (T-198; design T-191 section 4.2; SR-44 to SR-46, SR-48).

Creates one new configuration: ``<name>.toml``, ``token-<name>.secret`` and
``<name>.intent``, all 0600 in a 0700 directory. It takes the secret through the
intake of ``token import`` and writes through the same writer, the secret first.
Nothing is sent to Proxmox and no existing file is ever overwritten.

It generates agency, so the defaults are the narrowest: tier ``read``. A higher
tier needs at least one allowlist. A higher tier, and a ``allowed_vmids`` that
covers more than 1000 IDs, each need a phrase typed on the controlling terminal
(``/dev/tty``). ``--non-interactive`` never asks anything and can only write
tier ``read`` with a narrower VMID list than that. The settings that weaken the
server cannot be written at all (`tomlemit.CONFIG_KEYS`).

Order: the options and the absence of the three files are checked (with
``--non-interactive``, everything); a piped secret is read (before any question,
so that the command feeding the pipe has finished with the terminal); the
questions; the confirmations; then the hidden prompt, if that is the source;
then everything is built, checked and written.
"""

# RefusedError takes a server-authored message by design; TRY003 does not apply.
# ruff: noqa: TRY003

from __future__ import annotations

import argparse
import os
import shlex
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from proxmox_mcp.auth import TokenId
from proxmox_mcp.cli.ask import Terminal, controlling_terminal
from proxmox_mcp.cli.emit import emit
from proxmox_mcp.cli.files import default_secret_dir, secret_file_name, validate_name
from proxmox_mcp.cli.intent_writer import Intent, intent_file_name, render_intent
from proxmox_mcp.cli.refusal import RefusedError
from proxmox_mcp.cli.token_import import (
    CONSUMED,
    SOURCES,
    Files,
    Received,
    fingerprint_of,
    receive,
    require_openly_storable,
    require_usable_directory,
    write_files,
)
from proxmox_mcp.cli.tomlemit import render_config
from proxmox_mcp.config import Settings, Tier, VmidRange
from proxmox_mcp.errors import ProxmoxMCPError, TLSError, TokenRefused
from proxmox_mcp.server import ExitCode
from proxmox_mcp.tls import ca_certificates

__all__ = ["DESCRIPTION", "add_arguments", "run"]

DESCRIPTION: Final = (
    "Create a new configuration from a few questions, or from options alone with "
    "--non-interactive (tier read only). The secret is read from a hidden prompt or "
    "from a pipe, never from an argument. No file is overwritten."
)
_WIDE: Final = 1000
_ISSUED_BY: Final = "proxmox-mcp init"
_LISTS: Final = ("allowed_nodes", "allowed_vmids", "allowed_pools")
_STAND_IN_ID: Final = "check@pve!check"
"""A valid token ID, to judge one other setting with."""

Say = Callable[[str], None]


def add_arguments(parser: argparse.ArgumentParser) -> None:
    """The options of ``init``. Each one answers a question; none takes a secret."""
    parser.add_argument("--name", default="proxmox", help="name of the files (default: proxmox)")
    parser.add_argument(
        "--dir", type=Path, help="directory of its own (default: ~/.config/proxmox-mcp)"
    )
    parser.add_argument(
        "--from",
        dest="source",
        choices=SOURCES,
        default="prompt",
        help="where the secret is read from (default: a hidden prompt)",
    )
    parser.add_argument(
        "--allow-nonstandard-secret",
        action="store_true",
        help="accept a secret that does not have the 36-character Proxmox form",
    )
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="ask nothing; tier read only; needs --from stdin or pveum-json",
    )
    parser.add_argument("--base-url", help="https://host:8006")
    parser.add_argument(
        "--token-id", help="user@realm!tokenid (required with --from stdin; not with pveum-json)"
    )
    parser.add_argument("--tier", choices=[t.value for t in Tier])
    parser.add_argument("--allowed-nodes", help="node names, comma separated")
    parser.add_argument("--allowed-vmids", help="VMIDs and N-M ranges, comma separated")
    parser.add_argument("--allowed-pools", help="pool IDs, comma separated")
    parser.add_argument("--ca-bundle", help="absolute path of the cluster CA certificate (PEM)")


# ---------------------------------------------------------------- the rules of one answer


def _check_setting(key: str, value: object) -> None:
    """The server's own rule for one setting, on top of a stand-in config."""
    stand_in = {
        "base_url": "https://check.invalid",
        "token_id": _STAND_IN_ID,
        "token_secret_file": os.devnull,  # any absolute path
        "tier": "read",
    }
    render_config(stand_in | {key: value})


def _base_url(text: str) -> str:
    _check_setting("base_url", text)
    return text


def _token_id(text: str) -> str:
    try:
        TokenId(text)
    except TokenRefused:  # root@pam: its own exit status, not a typing mistake
        raise
    except ProxmoxMCPError as exc:
        raise RefusedError(exc.safe_message()) from None
    return text


def _tier(text: str) -> Tier:
    if not text:
        return Tier.READ
    if text not in (t.value for t in Tier):
        raise RefusedError("the tier is read, lifecycle or destructive")
    return Tier(text)


def _allowlist(key: str) -> Callable[[str], list[str] | None]:
    def parse(text: str) -> list[str] | None:
        if not text.strip(" "):
            return None
        items = [item.strip(" ") for item in text.split(",")]
        _check_setting(key, items)
        if key == "allowed_vmids":
            return [str(VmidRange.parse(item)) for item in items]
        return items

    return parse


def _ca_bundle(text: str) -> str | None:
    if not text:
        return None
    if not text.isprintable() or not os.path.isabs(text):  # noqa: PTH117 - a plain string
        raise RefusedError("the CA bundle path must be absolute")
    try:
        certificates = ca_certificates(Path(text))
    except TLSError as exc:
        raise RefusedError(exc.safe_message()) from None
    now = time.time()
    if not any(starts <= now < ends for _, starts, ends in certificates):
        raise RefusedError("no CA certificate in that file is valid now")
    _check_setting("ca_bundle", text)
    return text


_RULES: Final[dict[str, Callable[[str], object]]] = {
    "base_url": _base_url,
    "token_id": _token_id,
    "tier": _tier,
    **{key: _allowlist(key) for key in _LISTS},
    "ca_bundle": _ca_bundle,
}


# ---------------------------------------------------------------- the questions


@dataclass(frozen=True)
class _Answers:
    base_url: str
    token_id: str | None
    """None until the piped JSON names it."""
    tier: Tier
    allowed_nodes: list[str] | None
    allowed_vmids: list[str] | None
    allowed_pools: list[str] | None
    ca_bundle: str | None

    def lists(self) -> dict[str, list[str]]:
        return {key: value for key in _LISTS if (value := getattr(self, key)) is not None}

    def shown(self) -> Iterable[str]:
        """Every value that is shown and stored openly."""
        values = [self.base_url, self.token_id or "", self.ca_bundle or ""]
        return [*values, *(item for items in self.lists().values() for item in items)]


def _option[T](key: str, given: str, parse: Callable[[str], T]) -> T:
    value = parse(given)
    if value is None:  # an unset variable in a script must not mean "no limit"
        raise RefusedError(f"--{key.replace('_', '-')} is empty; leave the option out")
    return value


def _answer[T](
    args: argparse.Namespace,
    terminal: Terminal | None,
    key: str,
    prompt: str,
    parse: Callable[[str], T],
) -> T:
    """The option *key* if given, else the question; without a terminal, ``""``."""
    given = getattr(args, key)
    if given is not None:
        return _option(key, given, parse)
    if terminal is None:
        return parse("")
    return terminal.question(prompt, parse)


def _gather(args: argparse.Namespace, terminal: Terminal | None) -> _Answers:
    base_url = _answer(args, terminal, "base_url", "Proxmox URL (https://host:8006): ", _base_url)
    token_id = args.token_id
    if args.source == "prompt":
        token_id = _answer(args, terminal, "token_id", "Token ID (user@realm!name): ", _token_id)
    tier = _answer(args, terminal, "tier", "Tier: read, lifecycle or destructive [read]: ", _tier)
    if terminal is not None:
        terminal.say("Allowlists limit what the server may reach. Enter leaves one unset.\n")
    nodes, vmids, pools = (
        _answer(args, terminal, key, f"{key} (comma separated) [no limit]: ", _allowlist(key))
        for key in _LISTS
    )
    ca_bundle = _answer(
        args,
        terminal,
        "ca_bundle",
        "CA certificate file, e.g. a copy of pve-root-ca.pem [system CA store]: ",
        _ca_bundle,
    )
    answers = _Answers(base_url, token_id, tier, nodes, vmids, pools, ca_bundle)
    if tier > Tier.READ and not answers.lists():
        raise RefusedError(
            f"tier {tier.value} needs at least one of {', '.join(_LISTS)}; nothing was written"
        )
    return answers


# ---------------------------------------------------------------- the confirmations


def _width(vmids: list[str] | None) -> int:
    """How many different IDs ``allowed_vmids`` covers; 0 if it is unset."""
    covered = last_counted = 0
    for item in sorted(map(VmidRange.parse, vmids or ())):
        first = max(int(item.first), last_counted + 1)
        if int(item.last) >= first:
            covered += int(item.last) - first + 1
            last_counted = int(item.last)
    return covered


def _phrases(answers: _Answers) -> list[str]:
    """What the operator has to type before this may be written."""
    phrases = []
    if answers.tier > Tier.READ:
        phrases.append(f"I allow {answers.tier.value}")
    if (width := _width(answers.allowed_vmids)) > _WIDE:
        phrases.append(f"I allow {width} guests")
    return phrases


def _summary(answers: _Answers, token_id: str, directory: Path, name: str) -> str:
    settings = Settings.model_validate(
        {
            "base_url": answers.base_url,
            "token_id": token_id,
            "token_secret_file": os.devnull,
        }
    )
    lines = [
        f"\nProxmox:       {settings.host} port {settings.port}",
        f"token ID:      {token_id}",
        f"tier:          {answers.tier.value}",
    ]
    for key in _LISTS:
        items = getattr(answers, key)
        lines.append(f"{key + ':':<15}{'no limit' if items is None else ', '.join(items)}")
    lines.append(f"CA:            {answers.ca_bundle or 'the system CA store'}")
    lines.append(f"files:         {directory / name}.toml and its secret and intent files")
    return "\n".join(lines) + "\n"


def _unattended(args: argparse.Namespace) -> _Answers:
    """The answers of ``--non-interactive``: anything that needs a phrase is refused."""
    answers = _gather(args, None)
    if _phrases(answers):
        raise RefusedError(
            f"--non-interactive writes at most {_WIDE} VMIDs; run init at a terminal "
            "to confirm more"
        )
    return answers


def _confirm(
    terminal: Terminal, answers: _Answers, token_id: str, directory: Path, name: str
) -> None:
    terminal.say(_summary(answers, token_id, directory, name))
    for phrase in _phrases(answers) or ["yes"]:
        if terminal.ask(f"Type '{phrase}' to confirm: ") != phrase:
            raise RefusedError("not confirmed; nothing was written")


# ---------------------------------------------------------------- the run


def _check_arguments(args: argparse.Namespace) -> Path:
    """Check the options that need no question; return the directory."""
    validate_name(args.name)
    if args.source == "pveum-json" and args.token_id is not None:
        raise RefusedError("--token-id is not used with pveum-json: the JSON names the token")
    if args.source == "stdin" and args.token_id is None:
        raise RefusedError("--token-id is required with --from stdin")
    if args.non_interactive:
        if args.source == "prompt":
            raise RefusedError("--non-interactive needs --from stdin or --from pveum-json")
        if args.base_url is None:
            raise RefusedError("--non-interactive needs --base-url")
        if args.tier not in (None, Tier.READ.value):
            raise RefusedError("--non-interactive writes tier read only")
    for key, rule in _RULES.items():
        if (given := getattr(args, key)) is not None:
            _option(key, given, rule)
    directory: Path = default_secret_dir() if args.dir is None else args.dir
    require_usable_directory(directory)
    return directory


def _require_new_files(directory: Path, name: str) -> None:
    """Refuse before a question or a secret: ``init`` never overwrites (T197-1)."""
    for file_name in (f"{name}.toml", secret_file_name(name), intent_file_name(name)):
        if os.path.lexists(directory / file_name):
            raise RefusedError(
                f"{directory / file_name} exists and init never overwrites a file; give "
                "another --name (to rotate a secret, use 'token import --replace')"
            )


def _require_secret_free(
    args: argparse.Namespace, directory: Path, token_id: str, answers: _Answers
) -> None:
    """The secret must not be in anything that is shown or stored openly (SR-46)."""
    require_openly_storable((args.name, str(directory), token_id, *answers.shown()))


def _plan(
    args: argparse.Namespace, directory: Path, answers: _Answers, received: Received
) -> tuple[str, str, Files]:
    """The fingerprint, the config's name and the files, the secret first; nothing is written."""
    token_id = str(received.token_id)
    fingerprint = fingerprint_of(received)
    _require_secret_free(args, directory, token_id, answers)
    lists = answers.lists()
    values: dict[str, object] = {
        "base_url": answers.base_url,
        "token_id": token_id,
        "token_secret_file": str(directory / secret_file_name(args.name)),
        "tier": answers.tier.value,
        **lists,
    }
    if answers.ca_bundle is not None:
        values["ca_bundle"] = answers.ca_bundle
    intent = Intent(
        token_id=token_id,
        tier=answers.tier.value,
        expires=received.expires,
        secret_fp=fingerprint,
        issued_by=_ISSUED_BY,
        **lists,  # the keys are the three allowlist fields
    )
    config = f"{args.name}.toml"
    files: Files = [
        (secret_file_name(args.name), received.secret.view(), False),
        (intent_file_name(args.name), render_intent(intent).encode("utf-8"), False),
        (config, render_config(values).encode("utf-8"), False),
    ]
    return fingerprint, config, files


def run(args: argparse.Namespace, say: Say) -> int:
    """Run ``init``; *say* writes one line to stderr. Returns an `ExitCode`."""
    piped = args.source != "prompt" and not os.isatty(0)
    written: list[Path] = []
    received: Received | None = None
    stage = ExitCode.USAGE
    try:
        directory = _check_arguments(args)
        stage = ExitCode.CONFIG
        _require_new_files(directory, args.name)
        stage = ExitCode.USAGE
        answers = _unattended(args) if args.non_interactive else None
        if args.source != "prompt":
            stage = ExitCode.SECRET
            received = receive(args, say)
        if answers is None:
            stage = ExitCode.USAGE
            with controlling_terminal() as terminal:
                answers = _gather(args, terminal)
                token_id = answers.token_id
                if received is not None:  # before anything typed is shown back
                    token_id = str(received.token_id)
                    stage = ExitCode.SECRET
                    _require_secret_free(args, directory, token_id, answers)
                stage = ExitCode.CONFIG
                _confirm(terminal, answers, str(token_id), directory, args.name)
        if received is None:
            stage = ExitCode.SECRET
            received = receive(
                argparse.Namespace(**{**vars(args), "token_id": answers.token_id}), say
            )
        stage = ExitCode.SECRET
        fingerprint, config, files = _plan(args, directory, answers, received)
        stage = ExitCode.CONFIG
        write_files(directory, files, say, written, default=args.dir is None)
    except RefusedError as exc:
        say(str(exc))
        return stage
    except ProxmoxMCPError as exc:  # the token ID rules; the message holds no value
        say(exc.safe_message())
        return ExitCode.TOKEN_REFUSED if isinstance(exc, TokenRefused) else stage
    finally:  # an interrupt or an internal error too
        if received is not None:
            received.secret.wipe()
        if piped and not written:
            say(CONSUMED)
    emit(f"created a tier {answers.tier.value} configuration for {received.token_id}")
    for path in written:
        emit(f"wrote {path}")
    emit(f"fingerprint: {fingerprint}")
    if args.source == "pveum-json":
        emit(f"expires: {received.expires or 'never'}")
    emit(f"check it with: proxmox-mcp doctor --config {shlex.quote(str(directory / config))}")
    return ExitCode.OK
