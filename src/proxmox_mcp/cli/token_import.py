"""``proxmox-mcp token import`` (T-197; design T-191 section 4.2; SR-44 to SR-46).

Stores one API token secret that Proxmox VE has already issued: the secret file
``token-<name>.secret``, the advisory intent file ``<name>.intent`` and, with
``--base-url``, a new server configuration ``<name>.toml`` (tier ``read``, no
allowlists). All three are 0600 files in a 0700 directory, written by
`proxmox_mcp.cli.files`. Nothing is sent to Proxmox. ``--replace`` covers the
secret and the intent file: a configuration that exists is never rewritten, and
asking for that is refused before the secret is read (SR-45). A replaced intent
file keeps the tier and allowlists it recorded for the same token, against
which ``doctor`` compares the configuration.

The secret comes from the hidden prompt, from a pipe, or from the JSON that
``pveum user token add ... --output-format json`` prints, piped in; never from
an argument or a variable. The only value derived from it that is shown or
stored elsewhere is `auth.secret_fingerprint`.

Order: the arguments are checked, then the secret is read, then everything to
be written is built and checked, and only then is the directory opened (and
created). Every target is checked before the first is written; the secret is
written first. The exit status says which stage refused: 2 the arguments, 4 the
input, 3 the files, 8 a ``root@pam`` token.
"""

# RefusedError takes a server-authored message by design; TRY003 does not apply.
# ruff: noqa: TRY003

from __future__ import annotations

import argparse
import dataclasses
import datetime
import json
import os
import re
import shlex
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from pydantic import SecretStr

from proxmox_mcp import logsetup
from proxmox_mcp.auth import ApiToken, TokenId, secret_fingerprint
from proxmox_mcp.cli.emit import emit
from proxmox_mcp.cli.files import (
    default_secret_dir,
    make_default_parent,
    open_secret_dir,
    secret_file_name,
    validate_name,
)
from proxmox_mcp.cli.intake import Secret, prompt_secret, read_stdin, secret_from_input
from proxmox_mcp.cli.intent import IntentError, read_intent
from proxmox_mcp.cli.intent_writer import Intent, intent_file_name, render_intent
from proxmox_mcp.cli.refusal import RefusedError
from proxmox_mcp.cli.tomlemit import render_config, render_toml
from proxmox_mcp.errors import ProxmoxMCPError, TokenRefused
from proxmox_mcp.server import ExitCode

__all__ = [
    "CONSUMED",
    "DESCRIPTION",
    "SOURCES",
    "Files",
    "Received",
    "add_arguments",
    "fingerprint_of",
    "receive",
    "require_openly_storable",
    "require_usable_directory",
    "run",
    "write_files",
]

DESCRIPTION: Final = (
    "Store an API token secret that Proxmox has issued. The secret is read from a hidden "
    "prompt or from a pipe, never from an argument."
)
SOURCES: Final = ("prompt", "stdin", "pveum-json")
_ISSUED_BY: Final = "proxmox-mcp token import"
_EPOCH_RE: Final = re.compile(r"[0-9]{1,11}", re.ASCII)  # eleven digits still make a date
_NOT_PVEUM: Final = (
    "input rejected: not the JSON that 'pveum user token add' or "
    "'pveum user token modify --regenerate 1' prints with --output-format json"
)
CONSUMED: Final = (
    "the piped input was used up and no secret is confirmed as stored. If Proxmox has just "
    "created or regenerated the token, that secret cannot be read again: regenerate it "
    "(pveum user token modify USERID TOKENID --regenerate 1) and import the new one"
)

_NO_EXPIRY: Final = (
    "warning: this token never expires; give it an expiry "
    "(pveum user token modify USERID TOKENID --expire EPOCH_SECONDS)"
)
_IN_THE_OPEN: Final = (
    "the secret also appears in the name, token ID, URL, directory or another value that "
    "is shown and stored openly; nothing was written. A value typed as an option has been "
    "on the command line (shell history, process list): treat the secret as exposed and "
    "regenerate it (pveum user token modify USERID TOKENID --regenerate 1)"
)

Say = Callable[[str], None]


def add_arguments(parser: argparse.ArgumentParser) -> None:
    """The options of ``token import``. None takes a secret (SR-44)."""
    parser.add_argument("--name", required=True, help="name of the files to write")
    parser.add_argument(
        "--from",
        dest="source",
        choices=SOURCES,
        default="prompt",
        help="where the secret is read from (default: a hidden prompt)",
    )
    parser.add_argument(
        "--token-id",
        help="user@realm!tokenid; required, except with --from pveum-json, which names it",
    )
    parser.add_argument(
        "--dir",
        type=Path,
        help="directory of its own for the files (default: ~/.config/proxmox-mcp)",
    )
    parser.add_argument(
        "--base-url", help="https://host:8006; also write a new <name>.toml (tier read)"
    )
    parser.add_argument(
        "--replace",
        action="store_true",
        help="overwrite the secret and intent files (a config is never rewritten)",
    )
    parser.add_argument(
        "--allow-nonstandard-secret",
        action="store_true",
        help="accept a secret that does not have the 36-character Proxmox form",
    )


@dataclass(frozen=True)
class Received:
    secret: Secret
    token_id: TokenId
    expires: datetime.date | None = None


Files = list[tuple[str, bytes | memoryview, bool]]
"""Name, content and whether an existing file may be replaced."""


def _config_path(directory: Path, name: str) -> Path:
    return directory / f"{name}.toml"


def _require_new_config(directory: Path, name: str) -> None:
    """A configuration holds the operator's tier, allowlists and audit settings."""
    path = _config_path(directory, name)
    if os.path.lexists(path):
        raise RefusedError(
            f"{path} exists and a command never rewrites a config; leave --base-url out "
            "to keep it (with --replace to rotate the secret)"
        )


def _config(directory: Path, name: str, base_url: str, token_id: str) -> str:
    return render_config(
        {
            "base_url": base_url,
            "token_id": token_id,
            "token_secret_file": str(directory / secret_file_name(name)),
            "tier": "read",
        }
    )


def _directory(args: argparse.Namespace) -> Path:
    """Check every argument, before a secret is asked for; return the directory."""
    validate_name(args.name)
    if args.source == "pveum-json":
        if args.token_id is not None:
            raise RefusedError("--token-id is not used with pveum-json: the JSON names the token")
    elif args.token_id is None:
        raise RefusedError("--token-id is required with this source")
    else:
        TokenId(args.token_id)
    directory: Path = default_secret_dir() if args.dir is None else args.dir
    require_usable_directory(directory)
    if args.base_url is not None:  # with a stand-in token ID where the JSON will name it
        _config(directory, args.name, args.base_url, args.token_id or "check@pve!check")
    return directory


def require_usable_directory(directory: Path) -> None:
    """Refuse a directory that cannot be opened or named in a config, before anything else."""
    if not str(directory).isprintable() or not directory.is_absolute() or ".." in directory.parts:
        raise RefusedError("--dir must be an absolute path without '..' or control characters")


# ---------------------------------------------------------------- intake


def _expiry(value: object) -> datetime.date | None:
    """The UTC date of PVE's ``expire`` (epoch seconds as a string); None for never."""
    text = str(value) if type(value) is int else value
    if not isinstance(text, str) or not _EPOCH_RE.fullmatch(text):
        raise RefusedError(_NOT_PVEUM)
    seconds = int(text)
    return datetime.datetime.fromtimestamp(seconds, datetime.UTC).date() if seconds else None


def _json_object(raw: bytearray) -> dict[str, object] | None:
    # The caller raises outside this block: a JSON error holds the whole input.
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _from_pveum(raw: bytearray, say: Say, *, allow_nonstandard: bool) -> Received:
    data = _json_object(raw) or {}
    value, token_id = data.get("value"), data.get("full-tokenid")
    info = data.get("info", data)  # 'token add' nests expire and privsep, 'modify' does not
    if not isinstance(value, str) or not isinstance(token_id, str) or not isinstance(info, dict):
        raise RefusedError(_NOT_PVEUM)
    checked = TokenId(token_id)
    expires = _expiry(info.get("expire", "0"))
    encoded = bytearray(value, "utf-8", "surrogatepass")
    try:
        secret = secret_from_input(encoded, allow_nonstandard=allow_nonstandard)
    finally:
        encoded[:] = bytes(len(encoded))
    if str(info.get("privsep")) != "1":
        say(
            "warning: this token is not marked as privilege-separated, so it has every "
            "privilege of its user; create it with --privsep 1"
        )
    if expires is None:
        say(_NO_EXPIRY)
    return Received(secret, checked, expires)


def receive(args: argparse.Namespace, say: Say) -> Received:
    allow = args.allow_nonstandard_secret
    if args.source == "prompt":
        return Received(prompt_secret(allow_nonstandard=allow), TokenId(args.token_id))
    raw = read_stdin()
    try:
        if args.source == "pveum-json":
            return _from_pveum(raw, say, allow_nonstandard=allow)
        return Received(secret_from_input(raw, allow_nonstandard=allow), TokenId(args.token_id))
    finally:
        raw[:] = bytes(len(raw))


# ---------------------------------------------------------------- the files


def _recorded_scope(path: Path, token_id: str, say: Say) -> Intent:
    """The tier and allowlists of the intent file that is about to be replaced.

    ``init`` or the lab script recorded what the issuer meant; dropping that
    would end ``doctor``'s check for a widened configuration. Nothing else is
    taken over: the other values describe the old secret.
    """
    try:
        old = read_intent(path)
    except IntentError as exc:
        say(f"warning: {path} {exc}; nothing in it is kept")
        return Intent()
    if old is None:
        return Intent()
    scope = Intent(
        tier=None if old.tier is None else old.tier.value,
        allowed_nodes=None if old.allowed_nodes is None else sorted(old.allowed_nodes),
        allowed_vmids=None if old.allowed_vmids is None else [str(r) for r in old.allowed_vmids],
        allowed_pools=None if old.allowed_pools is None else sorted(old.allowed_pools),
    )
    if old.token_id in (None, token_id):
        return scope
    if scope != Intent():
        say(f"warning: {path} records another token; its tier and allowlists are not kept")
    return Intent()


def require_openly_storable(values: Iterable[str]) -> None:
    """Refuse if a value that will be shown or stored openly holds the secret.

    The redactor knows the secret from `secret_from_input` on, so this needs no
    second unwrap.
    """
    if any(logsetup.redact_text(value) != value for value in values):
        raise RefusedError(_IN_THE_OPEN)


def fingerprint_of(received: Received) -> str:
    """The secret's fingerprint (SR-46), the only value derived from it that is shown."""
    token = ApiToken(
        token_id=received.token_id, secret=SecretStr(str(received.secret.view(), "ascii"))
    )
    return secret_fingerprint(token)  # also makes the redactor know the secret


def _plan(
    args: argparse.Namespace, directory: Path, received: Received, say: Say
) -> tuple[str, Files]:
    """The fingerprint and everything to be written, the secret first; nothing is written."""
    fingerprint = fingerprint_of(received)
    require_openly_storable(
        (args.name, str(directory), args.base_url or "", str(received.token_id))
    )
    scope = Intent()
    if args.replace:
        path = directory / intent_file_name(args.name)
        scope = _recorded_scope(path, str(received.token_id), say)
    intent = dataclasses.replace(
        scope,
        token_id=str(received.token_id),
        expires=received.expires,
        secret_fp=fingerprint,
        issued_by=_ISSUED_BY,
    )
    files: Files = [
        (secret_file_name(args.name), received.secret.view(), args.replace),
        (intent_file_name(args.name), render_intent(intent).encode("utf-8"), args.replace),
    ]
    if args.base_url is not None:
        text = _config(directory, args.name, args.base_url, str(received.token_id))
        config = _config_path(directory, args.name).name
        files.append((config, text.encode("utf-8"), False))  # never replaced
    return fingerprint, files


def write_files(
    directory: Path, files: Files, say: Say, written: list[Path], *, default: bool
) -> None:
    """Write *files* and add each path to *written*, also when a later one fails."""
    if default:
        make_default_parent(directory)
    with open_secret_dir(directory) as opened:
        for file_name, _, replace in files:
            opened.check_target(file_name, replace=replace)
        try:
            for file_name, data, replace in files:
                written.append(opened.write(file_name, data, replace=replace))
        except BaseException:  # an interrupt too: say what is there now
            done = ", ".join(p.name for p in written) or "nothing"
            left = ", ".join(name for name, _, _ in files[len(written) :])
            say(f"stopped in {opened.path}. Written: {done}. Not completed: {left}")
            raise


def _report(
    args: argparse.Namespace,
    directory: Path,
    received: Received,
    fingerprint: str,
    written: list[Path],
) -> None:
    config = _config_path(directory, args.name)
    emit(f"imported the secret of {received.token_id}")
    for path in written:
        note = " (tier read, no allowlists)" if path == config else ""
        emit(f"wrote {path}{note}")
    emit(f"fingerprint: {fingerprint}")
    if args.source == "pveum-json":
        emit(f"expires: {received.expires or 'never'}")
    if args.base_url is None:
        emit(f"no config written; put these lines in {config} or your own config:")
        lines = {
            "token_id": str(received.token_id),
            "token_secret_file": str(directory / secret_file_name(args.name)),
        }
        emit(render_toml(lines).rstrip("\n"))
    emit(f"check it with: proxmox-mcp doctor --config {shlex.quote(str(config))}")


def run(args: argparse.Namespace, say: Say) -> int:
    """Run ``token import``; *say* writes one line to stderr. Returns an `ExitCode`."""
    # A pipe cannot be read again, and what fed it may have just made the secret.
    piped = args.source != "prompt" and not os.isatty(0)
    written: list[Path] = []
    stage = ExitCode.USAGE
    try:
        directory = _directory(args)
        if args.base_url is not None:
            stage = ExitCode.CONFIG
            _require_new_config(directory, args.name)
        stage = ExitCode.SECRET
        received = receive(args, say)
        with received.secret:
            fingerprint, files = _plan(args, directory, received, say)
            stage = ExitCode.CONFIG
            write_files(directory, files, say, written, default=args.dir is None)
    except RefusedError as exc:
        say(str(exc))
        return stage
    except ProxmoxMCPError as exc:  # the token ID rules; the message holds no value
        say(exc.safe_message())
        return ExitCode.TOKEN_REFUSED if isinstance(exc, TokenRefused) else stage
    finally:  # an interrupt or an internal error too; the secret file is written first
        if piped and not written:
            say(CONSUMED)
    _report(args, directory, received, fingerprint, written)
    return ExitCode.OK
