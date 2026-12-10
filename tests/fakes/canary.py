"""Secret canary: a unique token secret plus helpers that prove it never leaks.

Supports SR-20, SR-21, SR-22 and T-134. Each test gets a fresh UUID-shaped
secret (PVE token secrets are UUIDs, so format validators accept it). The
checker looks for the secret itself, its undashed form and its long hex
groups (to catch truncated or partly clipped leaks), plus the
``PVEAPIToken=`` header marker, in:

- captured stdout and stderr (fd level, via ``capfd``),
- every log record (message, args, exception text, stack, ``extra`` fields),
- any objects you pass in (tool results, exceptions, pydantic models,
  dicts and lists), checked through ``str``, ``repr`` and recursion,
- files (audit log and similar).
"""

from __future__ import annotations

import dataclasses
import logging
import os
import traceback
import uuid
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest

AUTH_MARKER = "PVEAPIToken="
SECRET_ENV_VAR = "PROXMOX_MCP_TOKEN_SECRET"  # noqa: S105 - env var name (SR-03)

_STD_LOG_ATTRS = frozenset(
    vars(logging.LogRecord("x", logging.INFO, "x", 0, "x", None, None)).keys()
) | {"message", "asctime"}


@dataclasses.dataclass(frozen=True)
class SecretCanary:
    token_id: str
    secret: str

    @classmethod
    def new(cls, token_id: str = "mcp@pve!qa-canary") -> SecretCanary:  # noqa: S107
        return cls(token_id=token_id, secret=str(uuid.uuid4()))

    @property
    def header_value(self) -> str:
        """The exact ``Authorization`` value the client should send."""
        return f"{AUTH_MARKER}{self.token_id}={self.secret}"

    @property
    def needles(self) -> tuple[str, ...]:
        """Substrings whose presence anywhere counts as a leak."""
        groups = [g for g in self.secret.split("-") if len(g) >= 8]
        return (self.secret, self.secret.replace("-", ""), *groups)

    def find(self, text: str) -> list[str]:
        """Return the needles present in ``text``, case-insensitively."""
        low = text.lower()
        return [n for n in self.needles if n in low]

    def write_secret_file(
        self, directory: Path, name: str = "token.secret", mode: int = 0o600
    ) -> Path:
        """Write the secret plus one trailing newline (SR-02 format), created with ``mode``."""
        path = directory / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(fd, "w") as fh:
            fh.write(self.secret + "\n")
        path.chmod(mode)  # umask may have narrowed it; make the mode exact
        return path


def iter_text(obj: object, *, _seen: set[int] | None = None, _depth: int = 0) -> Iterator[str]:
    """Yield every string view of ``obj``: ``str``, ``repr`` and nested content."""
    seen = _seen if _seen is not None else set()
    if id(obj) in seen or _depth > 50:
        return
    seen.add(id(obj))
    if isinstance(obj, str):
        yield obj
        return
    if isinstance(obj, bytes | bytearray):
        yield bytes(obj).decode("utf-8", errors="replace")
        yield bytes(obj).decode("latin-1")
        return
    for view in (str, repr):
        try:
            yield view(obj)
        except Exception as exc:  # noqa: BLE001 - a broken __repr__ must not hide a leak
            yield f"<{view.__name__} failed: {type(exc).__name__}>"
    children: Iterable[object] = ()
    if isinstance(obj, BaseException):
        yield "".join(traceback.format_exception(obj))
        children = [*obj.args, obj.__cause__, obj.__context__, *getattr(obj, "__notes__", [])]
    elif isinstance(obj, Mapping):
        children = [x for kv in obj.items() for x in kv]
    elif isinstance(obj, list | tuple | set | frozenset):
        children = obj
    elif hasattr(obj, "model_dump_json"):  # pydantic models (e.g. MCP CallToolResult)
        try:
            yield str(obj.model_dump_json())
        except Exception as exc:  # noqa: BLE001
            yield f"<model_dump_json failed: {type(exc).__name__}>"
    elif dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        children = [getattr(obj, f.name) for f in dataclasses.fields(obj)]
    elif hasattr(obj, "__dict__"):
        children = list(vars(obj).values())
    for child in children:
        if child is not None:
            yield from iter_text(child, _seen=seen, _depth=_depth + 1)


def log_record_text(record: logging.LogRecord) -> Iterator[str]:
    """Every text a handler or formatter could emit for ``record``."""
    try:
        yield record.getMessage()
    except Exception as exc:  # noqa: BLE001 - bad %-args; still check the raw parts
        yield f"<getMessage failed: {type(exc).__name__}>"
    yield from iter_text(record.msg)
    if record.args:
        yield from iter_text(record.args)
    if record.exc_info and record.exc_info[1] is not None:
        yield from iter_text(record.exc_info[1])
    if record.exc_text:
        yield record.exc_text
    if record.stack_info:
        yield record.stack_info
    for key, value in vars(record).items():
        if key not in _STD_LOG_ATTRS:
            yield key
            yield from iter_text(value)


def find_leaks(
    canary: SecretCanary, sources: Mapping[str, Iterable[str]], *, forbid_auth_marker: bool = True
) -> list[str]:
    """Return human-readable findings, ``[]`` if clean."""
    findings: list[str] = []
    for where, texts in sources.items():
        for text in texts:
            findings.extend(f"{where}: secret fragment {n!r}" for n in canary.find(text))
            if forbid_auth_marker and AUTH_MARKER.lower() in text.lower():
                findings.append(f"{where}: Authorization header marker {AUTH_MARKER!r}")
    return sorted(set(findings))


def assert_no_leak(canary: SecretCanary, *objects: Any, forbid_auth_marker: bool = True) -> None:
    """Assert the canary appears in none of ``objects`` (any ``str``/``repr``/nested form)."""
    sources = {f"object[{i}] ({type(o).__name__})": iter_text(o) for i, o in enumerate(objects)}
    leaks = find_leaks(canary, sources, forbid_auth_marker=forbid_auth_marker)
    assert not leaks, "secret canary leaked:\n  " + "\n  ".join(leaks)


class LeakChecker:
    """Collects stdout, stderr and log records for one test and asserts no canary leak.

    It uses ``capfd`` (fd level, which also catches C extensions and stray
    writes), so a test using it must not also request ``capsys``. Captured
    output is kept across ``check()`` calls and stays available in
    ``.stdout``/``.stderr``.
    """

    def __init__(
        self,
        canary: SecretCanary,
        capfd: pytest.CaptureFixture[str],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        self.canary = canary
        self._capfd = capfd
        self._caplog = caplog
        self.stdout = ""
        self.stderr = ""
        caplog.set_level(logging.DEBUG)  # SR-21: verify at DEBUG

    def _drain(self) -> None:
        out, err = self._capfd.readouterr()
        self.stdout += out
        self.stderr += err

    def check(
        self, *results: Any, files: Iterable[Path] = (), forbid_auth_marker: bool = True
    ) -> None:
        """Assert no leak in output so far, in log records, in ``results`` or in ``files``."""
        self._drain()
        sources: dict[str, Iterable[str]] = {
            "stdout": [self.stdout],
            "stderr": [self.stderr],
            "log records": [t for r in self._caplog.records for t in log_record_text(r)],
        }
        for i, obj in enumerate(results):
            sources[f"result[{i}] ({type(obj).__name__})"] = list(iter_text(obj))
        for path in files:
            sources[f"file {path}"] = [path.read_bytes().decode("utf-8", errors="replace")]
        leaks = find_leaks(self.canary, sources, forbid_auth_marker=forbid_auth_marker)
        assert not leaks, "secret canary leaked:\n  " + "\n  ".join(leaks)
