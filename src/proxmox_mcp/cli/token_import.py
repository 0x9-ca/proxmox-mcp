"""``proxmox-mcp token import`` (T-197; design T-191 section 4.2; SR-44 to SR-46).

Stores one API token secret that Proxmox VE has already issued: the secret file
``token-<name>.secret``, the advisory intent file ``<name>.intent`` and, with
``--base-url``, a new server configuration ``<name>.toml`` (tier ``read``, no
allowlists; with ``--ca-bundle`` it names that CA file, T-228). A bundle
(`proxmox_mcp.cli.bundle`) also says the tier and the allowlists, which go into
the configuration, and may carry the cluster CA, stored as ``<name>.ca.pem`` and
never replaced (T-199). All are 0600 files in a
0700 directory, written by `proxmox_mcp.cli.files`. Nothing is sent to Proxmox.
``--replace`` covers the secret and the intent file: a configuration that
exists is never rewritten, and asking for that is refused before the secret is
read (SR-45). A replaced intent file keeps the tier and allowlists it recorded
for the same token, against which ``doctor`` compares the configuration.

The secret comes from the hidden prompt, from a pipe, from the JSON that
``pveum user token add ... --output-format json`` prints, piped in, or from the
piped bundle of ``pve-lab.sh export``; never from an argument or a variable.
The only value derived from it that is shown or stored elsewhere is
`auth.secret_fingerprint`.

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
import stat
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from pydantic import SecretStr

from proxmox_mcp import logsetup
from proxmox_mcp.auth import ApiToken, TokenId, secret_fingerprint
from proxmox_mcp.cli.bundle import Bundle, parse_bundle
from proxmox_mcp.cli.emit import OutputError, abandon_stdout, emit
from proxmox_mcp.cli.files import (
    SecretDir,
    ca_exposure,
    check_secret_dir,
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
from proxmox_mcp.errors import ProxmoxMCPError, TLSError, TokenRefused
from proxmox_mcp.server import ExitCode
from proxmox_mcp.tls import ca_certificates, ca_certificates_from_pem

__all__ = [
    "CONSUMED",
    "DESCRIPTION",
    "IMPORT_SOURCES",
    "NOT_READ",
    "SOURCES",
    "Files",
    "Received",
    "add_arguments",
    "files_written_note",
    "fingerprint_of",
    "receive",
    "require_ca_bundle",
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
"""Where ``init`` can take a secret from."""
IMPORT_SOURCES: Final = (*SOURCES, "bundle")
_NAMES_ITS_TOKEN: Final = ("pveum-json", "bundle")
_ISSUED_BY: Final = "proxmox-mcp token import"
_EPOCH_RE: Final = re.compile(r"[0-9]{1,11}", re.ASCII)  # eleven digits still make a date
_NOT_PVEUM: Final = (
    "input rejected: not the JSON that 'pveum user token add' (or, on PVE 9, "
    "'token modify --regenerate 1') prints with --output-format json"
)
_HOW_TO_ROTATE: Final = (
    "run 'pveum user token remove USERID TOKENID', then 'pveum user token add USERID "
    "TOKENID --privsep 1 --expire EPOCH_SECONDS' and set the token's ACLs again (removing "
    "it drops them). PVE 9 can instead run 'pveum user token modify USERID TOKENID "
    "--regenerate 1'"
)
CONSUMED: Final = (
    "the piped input was used up and no secret is confirmed as stored. If Proxmox has just "
    "issued the secret, it cannot be read again: for a new one, " + _HOW_TO_ROTATE
)

NOT_READ: Final = (
    "the piped input was not read and no secret is confirmed as stored. If a command made "
    "the secret as it was piped in (pveum on the node), it is lost with the pipe: for a new one, "
    + _HOW_TO_ROTATE
    + ". If it came from a file or something else you can repeat, put the cause right "
    "and run the command again"
)

_CONSUMED_BUNDLE: Final = (
    "no secret is confirmed as stored. The token and its secret file on the Proxmox node "
    "are unchanged: put the cause right and run the export pipeline again"
)

_NO_EXPIRY_BUNDLE: Final = (
    "warning: the bundle gives no expiry for this token; if it has none, give it one "
    "(pveum user token modify USERID TOKENID --expire EPOCH_SECONDS)"
)
_NO_EXPIRY: Final = (
    "warning: this token never expires; give it an expiry "
    "(pveum user token modify USERID TOKENID --expire EPOCH_SECONDS)"
)
_IN_THE_OPEN: Final = (
    "the secret also appears in the name, token ID, URL, directory or another value that "
    "is shown and stored openly; nothing was written. A value typed as an option has been "
    "on the command line (shell history, process list): treat the secret as exposed and "
    "replace it: " + _HOW_TO_ROTATE
)

Say = Callable[[str], None]

_CA_FILE_LIMIT: Final = 64 * 1024
"""The most bytes read from a ``--ca-bundle`` file."""


def files_written_note(written: list[Path]) -> str:
    """What to tell when the report could not be printed: the files are all there (T-231)."""
    names = ", ".join(str(path) for path in written)
    return (
        "cannot write the report to standard output (full disk or closed pipe). "
        f"The files were written, all of them: {names}. Check them with 'proxmox-mcp doctor'"
    )


def _lost(consumed: bool) -> str:
    """What to tell about a pipe when no secret was stored: read or not."""
    return CONSUMED if consumed else NOT_READ


def add_arguments(parser: argparse.ArgumentParser) -> None:
    """The options of ``token import``. None takes a secret (SR-44)."""
    parser.add_argument("--name", required=True, help="name of the files to write")
    parser.add_argument(
        "--from",
        dest="source",
        choices=IMPORT_SOURCES,
        default="prompt",
        help="where the secret is read from (default: a hidden prompt)",
    )
    parser.add_argument(
        "--token-id",
        help="user@realm!tokenid; required with --from prompt and stdin (the others name it)",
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
        "--ca-bundle",
        help="absolute path of the cluster CA certificate (PEM) for a private CA; "
        "copied to <name>.ca.pem and named there by ca_bundle in the new <name>.toml "
        "(needs --base-url)",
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
    bundle: Bundle | None = None
    """What a bundle said about the token, besides the secret."""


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


def _ca_file_name(name: str) -> str:
    return f"{validate_name(name)}.ca.pem"


def _lines(
    directory: Path, name: str, token_id: str, bundle: Bundle | None, *, ca: bool = False
) -> dict[str, object]:
    """The settings a configuration for this token needs, without ``base_url``.

    *ca*: a CA certificate is stored as ``<name>.ca.pem`` (from ``--ca-bundle``;
    a bundle's own CA is known from *bundle*).
    """
    values: dict[str, object] = {
        "token_id": token_id,
        "token_secret_file": str(directory / secret_file_name(name)),
    }
    if bundle is not None:
        values |= {"tier": bundle.tier.value, **bundle.lists}
        ca = ca or bundle.ca is not None
    if ca:
        values["ca_bundle"] = str(directory / _ca_file_name(name))
    return values


def require_ca_bundle(text: str) -> None:
    """Refuse a ``--ca-bundle`` value that is not a usable trust anchor (T-228).

    The path must be absolute and name a regular file of CA certificates, one of
    them valid now, that no other local user could change. No message holds the
    path or the file's content.
    """
    if not text.isprintable() or not os.path.isabs(text):  # noqa: PTH117 - a plain string
        raise RefusedError("the CA bundle path must be absolute")
    path = Path(text)
    try:
        certificates = ca_certificates(path)
    except TLSError as exc:
        raise RefusedError(exc.safe_message()) from None
    now = time.time()
    if not any(starts <= now < ends for _, starts, ends in certificates):
        raise RefusedError("no CA certificate in that file is valid now")
    if (exposed := ca_exposure(path)) is not None:
        raise RefusedError(
            f"another user could change that CA file: {exposed}; "
            "keep a copy that only you can write (chmod go-w), in a directory of yours"
        )


def load_ca_file(text: str) -> str:
    """Read the file a ``--ca-bundle`` value names and return its PEM text (T-228).

    The file is read once, and what is checked is what is stored: an absolute path,
    a regular file that no other local user could change, only CA certificates, and
    every one of them valid now (an expired CA hidden by another is refused). No
    message holds the path or the file's content.
    """
    if not text.isprintable() or not os.path.isabs(text):  # noqa: PTH117 - a plain string
        raise RefusedError("the CA bundle path must be absolute")
    path = Path(text)
    try:  # O_NONBLOCK: a FIFO is judged by fstat, not waited for; O_NOCTTY: never a terminal
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
    except OSError:
        raise RefusedError("CA bundle file not found or not accessible.") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RefusedError("CA bundle path is not a regular file.")
        # The file that was opened is judged, not the name, which could be re-pointed.
        if st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022:
            raise RefusedError(_CA_FILE_CHANGEABLE)
        with os.fdopen(fd, "rb", closefd=False) as handle:
            data = handle.read(_CA_FILE_LIMIT + 1)
    except OSError:
        raise RefusedError("CA bundle file not found or not accessible.") from None
    finally:
        os.close(fd)
    if (exposed := ca_exposure(path)) is not None:  # the directories above it
        raise RefusedError(f"another user could change that CA file: {exposed}; {_CA_ADVICE}")
    if len(data) > _CA_FILE_LIMIT:
        raise RefusedError("the CA bundle file is larger than 64 KiB")
    try:
        pem_text = _certificate_blocks(data.decode("ascii"))
        certificates = ca_certificates_from_pem(pem_text)
    except (UnicodeDecodeError, TLSError) as exc:
        message = exc.safe_message() if isinstance(exc, TLSError) else "expected PEM text"
        raise RefusedError(f"CA bundle: {message}") from None
    now = time.time()
    if any(not starts <= now < ends for _, starts, ends in certificates):
        raise RefusedError("a CA certificate in that file is not valid now")
    return pem_text


_CA_ADVICE: Final = "keep a copy that only you can write (chmod go-w), in a directory of yours"
_CA_FILE_CHANGEABLE: Final = (
    f"another user could change that CA file: it is writable by group or others, or "
    f"belongs to another user; {_CA_ADVICE}"
)
_PEM_LABEL: Final = re.compile(r"-----BEGIN ([^-\r\n]*)-----")
_PEM_CERTIFICATE: Final = re.compile(
    r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\r\n ]*?-----END CERTIFICATE-----"
)


def _certificate_blocks(text: str) -> str:
    """The CERTIFICATE blocks of *text*, whole; any other PEM block is refused (S2).

    The server loads the stored copy with a loader that also reads other block
    kinds (a trusted certificate, a private key), so nothing but plain
    certificates may reach the copy, and only the blocks themselves are kept.
    """
    labels = _PEM_LABEL.findall(text)
    if any(label != "CERTIFICATE" for label in labels):
        raise TLSError("only CERTIFICATE blocks may be in the file.")
    blocks = _PEM_CERTIFICATE.findall(text)
    if not blocks or len(blocks) != len(labels):
        raise TLSError("the CA certificates could not be loaded (expected PEM).")
    return "".join(f"{block}\n" for block in blocks)


def _config(
    directory: Path,
    name: str,
    base_url: str,
    token_id: str,
    bundle: Bundle | None = None,
    *,
    ca: bool = False,
) -> str:
    values = {
        "base_url": base_url,
        "tier": "read",
        **_lines(directory, name, token_id, bundle, ca=ca),
    }
    # A stored CA must exist for the server's rules and is written just before this file.
    checked = render_config({k: v for k, v in values.items() if k != "ca_bundle"})
    return render_toml(values) if "ca_bundle" in values else checked


def _directory(args: argparse.Namespace) -> Path:
    """Check every argument, before a secret is asked for; return the directory."""
    validate_name(args.name)
    if args.source in _NAMES_ITS_TOKEN:
        if args.token_id is not None:
            raise RefusedError(
                f"--token-id is not used with {args.source}: the input names the token"
            )
    elif args.token_id is None:
        raise RefusedError("--token-id is required with this source")
    else:
        TokenId(args.token_id)
    if args.ca_bundle is not None:
        if args.base_url is None:
            raise RefusedError("--ca-bundle goes into the new config: it needs --base-url")
        if args.source == "bundle":
            raise RefusedError(
                "--ca-bundle is not used with bundle: the bundle carries its own CA "
                "certificate (or none)"
            )
        args.ca_pem = load_ca_file(args.ca_bundle)
    directory: Path = default_secret_dir() if args.dir is None else args.dir
    require_usable_directory(directory)
    if args.base_url is not None:  # with a stand-in token ID where the input will name it
        _config(
            directory,
            args.name,
            args.base_url,
            args.token_id or "check@pve!check",
            ca=args.ca_bundle is not None,
        )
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


def _from_bundle(raw: bytearray, say: Say, *, allow_nonstandard: bool) -> Received:
    bundle = parse_bundle(raw, allow_nonstandard=allow_nonstandard)
    if bundle.expires is None:
        say(_NO_EXPIRY_BUNDLE)
    return Received(bundle.secret, bundle.token_id, bundle.expires, bundle)


def receive(args: argparse.Namespace, say: Say) -> Received:
    allow = args.allow_nonstandard_secret
    if args.source == "prompt":
        return Received(prompt_secret(allow_nonstandard=allow), TokenId(args.token_id))
    raw = read_stdin()
    try:
        if args.source == "pveum-json":
            return _from_pveum(raw, say, allow_nonstandard=allow)
        if args.source == "bundle":
            return _from_bundle(raw, say, allow_nonstandard=allow)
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
    bundle = received.bundle
    shown = [
        args.name,
        str(directory),
        args.base_url or "",
        args.ca_bundle or "",
        str(received.token_id),
    ]
    if bundle is not None:
        shown += [bundle.ca or "", *(item for items in bundle.lists.values() for item in items)]
    require_openly_storable(shown)
    scope = Intent()
    if bundle is not None:  # the issuer's own words: nothing older is carried over
        scope = Intent(tier=bundle.tier.value, **bundle.lists)  # type: ignore[arg-type]
    elif args.replace:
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
    ca_pem = bundle.ca if bundle is not None else getattr(args, "ca_pem", None)
    if ca_pem is not None:  # before the config that names it
        files.append((_ca_file_name(args.name), ca_pem.encode("ascii"), False))
    if args.base_url is not None:
        text = _config(
            directory,
            args.name,
            args.base_url,
            str(received.token_id),
            bundle,
            ca=ca_pem is not None,
        )
        config = _config_path(directory, args.name).name
        files.append((config, text.encode("utf-8"), False))  # never replaced
    return fingerprint, files


def _missing(opened: SecretDir, files: Files, anchor: str | None) -> Files:
    """Check every target; return the files that still have to be written.

    *anchor* names the CA file: one with the same content is left as it is, and
    one with other content is never replaced, ``--replace`` or not.
    """
    wanted: Files = []
    for file_name, data, replace in files:
        if file_name == anchor:
            if opened.holds(file_name, data):
                continue
            if os.path.lexists(opened.path / file_name):
                raise RefusedError(
                    f"{opened.path / file_name} exists and does not hold this CA "
                    "certificate in a file of yours that only you can write or read; a command "
                    "never replaces a trust anchor: check it, then move it away, run "
                    "'chmod 600' on it if only its mode is wrong, or give another --name"
                )
        opened.check_target(file_name, replace=replace)
        wanted.append((file_name, data, replace))
    return wanted


def require_targets_free(
    directory: Path, files: Files, *, default: bool, anchor: str | None = None
) -> None:
    """Refuse now whatever `write_files` would refuse without seeing the secret (T-243).

    The directory (its parents, owner, mode) and every file in *files* (only the
    names and replace flags matter, except for the CA file *anchor*, whose content
    is known when it comes from ``--ca-bundle``). Nothing is created. What depends
    on the secret's content, or on a bundle's CA, is checked when the files are
    written.
    """
    with check_secret_dir(directory, default=default) as opened:
        if opened is None:
            return
        _missing(opened, files, anchor)


def write_files(
    directory: Path,
    files: Files,
    say: Say,
    written: list[Path],
    *,
    default: bool,
    anchor: str | None = None,
) -> None:
    """Write *files* and add each path to *written*, also when a later one fails."""
    if default:
        make_default_parent(directory)
    with open_secret_dir(directory) as opened:
        wanted = _missing(opened, files, anchor)
        try:
            for file_name, data, replace in wanted:
                written.append(opened.write(file_name, data, replace=replace))
        except BaseException:  # an interrupt too: say what is there now
            done = ", ".join(p.name for p in written) or "nothing"
            left = ", ".join(name for name, _, _ in wanted[len(written) :])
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
    bundle = received.bundle
    emit(f"imported the secret of {received.token_id}")
    if bundle is None:
        scope = "tier read, no allowlists"
    else:
        scope = f"tier {bundle.tier.value}, allowlists as the bundle gives them"
    for path in written:
        note = f" ({scope})" if path == config else ""
        emit(f"wrote {path}{note}")
    if bundle is not None:
        emit(f"tier: {bundle.tier.value}")
        for key, items in bundle.lists.items():
            emit(f"{key}: {', '.join(items)}")
        anchor = directory / _ca_file_name(args.name)
        if bundle.ca is None:
            emit("no CA certificate in the bundle: the system CA store is trusted")
        elif anchor not in written:
            emit(f"kept {anchor}: it already holds this CA certificate")
    if args.ca_bundle is not None:
        anchor = directory / _ca_file_name(args.name)
        emit(f"ca_bundle: {anchor} (a copy of the CA certificate you named)")
        if anchor not in written:
            emit(f"kept {anchor}: it already holds this CA certificate")
    emit(f"fingerprint: {fingerprint}")
    if args.source == "pveum-json":
        emit(f"expires: {received.expires or 'never'}")
    elif bundle is not None:
        emit(f"expires: {received.expires or 'not given'}")
    if args.base_url is None:
        emit(f"no config written; put these lines in {config} or your own config:")
        lines = _lines(directory, args.name, str(received.token_id), bundle)  # a bundle has its CA
        emit(render_toml(lines).rstrip("\n"))
    emit(f"check it with: proxmox-mcp doctor --config {shlex.quote(str(config))}")


def run(args: argparse.Namespace, say: Say) -> int:
    """Run ``token import``; *say* writes one line to stderr. Returns an `ExitCode`."""
    # A pipe cannot be read again, and what fed it may have just made the secret.
    piped = args.source != "prompt" and not os.isatty(0)
    written: list[Path] = []
    consumed = False
    stage = ExitCode.USAGE
    try:
        directory = _directory(args)
        stage = ExitCode.CONFIG
        if args.base_url is not None:
            _require_new_config(directory, args.name)
        # Before the secret is read: a refusal now must not use it up (T-243).
        targets: Files = [
            (secret_file_name(args.name), b"", args.replace),
            (intent_file_name(args.name), b"", args.replace),
        ]
        ca_pem = getattr(args, "ca_pem", None)
        if ca_pem is not None:
            targets.append((_ca_file_name(args.name), ca_pem.encode("ascii"), False))
        require_targets_free(
            directory,
            targets,
            default=args.dir is None,
            anchor=_ca_file_name(args.name) if ca_pem is not None else None,
        )
        stage = ExitCode.SECRET
        consumed = True
        received = receive(args, say)
        with received.secret:
            fingerprint, files = _plan(args, directory, received, say)
            stage = ExitCode.CONFIG
            write_files(
                directory,
                files,
                say,
                written,
                default=args.dir is None,
                anchor=_ca_file_name(args.name),
            )
    except RefusedError as exc:
        say(str(exc))
        return stage
    except ProxmoxMCPError as exc:  # the token ID rules; the message holds no value
        say(exc.safe_message())
        return ExitCode.TOKEN_REFUSED if isinstance(exc, TokenRefused) else stage
    finally:  # an interrupt or an internal error too; the secret file is written first
        if piped and not written:
            say(_CONSUMED_BUNDLE if args.source == "bundle" else _lost(consumed))
    try:
        _report(args, directory, received, fingerprint, written)
    except OutputError:
        abandon_stdout()
        say(files_written_note(written))
        return ExitCode.OUTPUT
    return ExitCode.OK
