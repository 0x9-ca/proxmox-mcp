"""The fixed TOML emitter for the files the command line writes (T-196; SR-48).

It writes flat ``key = value`` lines and only strings, booleans, integers and
lists of strings and integers. Strings with a non-printable character are
refused, so no value can start a line, and before any text is returned it is
parsed with `tomllib` and must give back exactly what was asked for.

`render_config` is for a server configuration: only the keys a command may set,
and the server's own `Settings` rules must accept the result.
"""

# RefusedError takes a server-authored message by design; TRY003 does not apply.
# ruff: noqa: TRY003

from __future__ import annotations

import re
import tomllib
from collections.abc import Mapping
from typing import Final

from pydantic import ValidationError

from proxmox_mcp.cli.refusal import RefusedError
from proxmox_mcp.config import Settings
from proxmox_mcp.errors import ProxmoxMCPError

__all__ = ["CONFIG_KEYS", "render_config", "render_toml"]

CONFIG_KEYS: Final = (
    "base_url",
    "token_id",
    "token_secret_file",
    "tier",
    "allowed_nodes",
    "allowed_vmids",
    "allowed_pools",
    "ca_bundle",
)
"""The only settings a command writes. Every weakening setting stays hand-edited (SR-48)."""

_KEY_RE: Final = re.compile(r"[a-z][a-z0-9_]{0,63}", re.ASCII)

type _Scalar = bool | int | str
type _Value = _Scalar | list[_Scalar]


def _scalar(key: str, value: object) -> _Scalar:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return int.__index__(value)
    if isinstance(value, str):
        text = str.__str__(value)
        if not text.isprintable():
            raise RefusedError(f"'{key}' holds a control or other non-printable character")
        return text
    raise RefusedError(f"'{key}' has a type that is not written to a file")


def _plain(key: str, value: object) -> _Value:
    """*value* as the built-in type `tomllib` would give back for it."""
    if isinstance(value, list | tuple):
        return [_scalar(key, item) for item in value]
    return _scalar(key, value)


def _quote(text: str) -> str:
    """A TOML basic string. *text* is printable, so only two characters need escaping."""
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _format(value: _Scalar) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return _quote(value) if isinstance(value, str) else str(value)


def _same(got: object, meant: object) -> bool:
    """Equality that does not take ``True`` for ``1``."""
    if isinstance(got, list) and isinstance(meant, list):
        return len(got) == len(meant) and all(map(_same, got, meant))
    return type(got) is type(meant) and got == meant


def _round_trip(text: str, meant: Mapping[str, _Value]) -> None:
    try:
        got = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        got = None
    if (
        got is None
        or got.keys() != meant.keys()
        or not all(_same(got[key], value) for key, value in meant.items())
    ):
        raise RefusedError("the file text would not read back as intended; nothing was written")


def render_toml(values: Mapping[str, object]) -> str:
    """*values* as TOML text, in their order. Raises `RefusedError`, never naming a value."""
    meant: dict[str, _Value] = {}
    lines: list[str] = []
    for key, value in values.items():
        if _KEY_RE.fullmatch(key) is None:
            raise RefusedError("a key is not a plain lower-case name")
        plain = meant[key] = _plain(key, value)
        if isinstance(plain, list):
            lines.append(f"{key} = [{', '.join(map(_format, plain))}]\n")
        else:
            lines.append(f"{key} = {_format(plain)}\n")
    text = "".join(lines)
    _round_trip(text, meant)
    return text


def render_config(values: Mapping[str, object]) -> str:
    """A server configuration file from *values*, checked against the server's rules.

    Only `CONFIG_KEYS` are accepted. A ``ca_bundle`` must already exist, as the
    server requires, so write the CA file first.
    """
    if not set(values) <= set(CONFIG_KEYS):
        raise RefusedError("only these settings are written: " + ", ".join(CONFIG_KEYS))
    text = render_toml(values)
    try:
        Settings.model_validate(tomllib.loads(text))
    except ValidationError as exc:
        wrong = sorted({str(e["loc"][0]) for e in exc.errors() if e["loc"]})
    except ProxmoxMCPError:  # the token ID rule raises its own error
        wrong = ["token_id"]
    else:
        return text
    named = ", ".join(key for key in wrong if key in CONFIG_KEYS)
    raise RefusedError(f"the server would refuse this configuration: {named or 'check the values'}")
