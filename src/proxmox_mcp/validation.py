"""Strict identifier types and the single safe URL path builder (SR-05, SR-06, SR-07).

Identifier types
----------------
Each identifier is a small ``str``/``int`` subclass whose constructor
validates, so a value of that type is known-good wherever it travels. Every
type also works as a pydantic v2 field type in strict mode (no coercion: a
VMID must be a JSON integer, ``"100"`` and ``true`` are rejected).

All regexes use ``re.fullmatch`` with ``re.ASCII`` and are equal to or
stricter than Proxmox VE's own rules (``pve-node``, ``pve-vmid``,
``pve-storage-id``, ``pve-configid`` with ``maxLength 40`` for snapshots,
``PVE::Tools::upid_decode``, pool names):

=============  =====================================================  ==========================
Type           Our rule (SR-07)                                       Proxmox rule
=============  =====================================================  ==========================
`NodeName`     DNS label, 1-63 chars                                  same pattern, no length cap
`VMID`         int 100..999999999                                     same
`StorageId`    ``[A-Za-z][A-Za-z0-9._-]{0,98}[A-Za-z0-9]``            same, no length cap
`SnapshotName` ``[A-Za-z][A-Za-z0-9_-]{1,39}``, not ``current``        same (``current`` reserved)
`PoolId`       ``[A-Za-z0-9][A-Za-z0-9_.-]{0,63}``                     ``[A-Za-z0-9._-]+``, nested
                                                                      pools ``a/b`` (not allowed)
`UPID`         uppercase hex fields, type ``[a-z0-9_.-]+``,           ``[^:\\s]`` fields
               id/user printable ASCII without ``:/%\\`` or space
=============  =====================================================  ==========================

Path builder
------------
`build_path` is the only way to make a Proxmox API path. It takes a static
template such as ``"/nodes/{node}/qemu/{vmid}/status/current"`` and keyword
segments; it re-validates every segment with the validator for its
placeholder (so values that came back from Proxmox are checked exactly like
client input, SR-06), rejects ``..``, ``/``, ``\\``, ``%``, NUL, control and
non-ASCII characters as a second line of defence, and percent-encodes each
segment with ``quote(value, safe="")``. The result is a `SafePath`.

For values taken from a Proxmox response, use `revalidate_upstream` so that a
failure is reported as `UpstreamDataError` (a flagged security event) rather
than as a client input error.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from functools import lru_cache
from typing import Annotated, ClassVar, Final, LiteralString, Self
from urllib.parse import quote

from pydantic import AfterValidator, Field, GetCoreSchemaHandler
from pydantic_core import core_schema

from proxmox_mcp.errors import InputValidationError, UpstreamDataError
from proxmox_mcp.output import strip_controls

__all__ = [
    "DESCRIPTION_MAX",
    "UPID",
    "UPID_ARGUMENT_MAX_LEN",
    "VMID",
    "DescriptionText",
    "GuestType",
    "ListLimit",
    "LogLimit",
    "LogStart",
    "NodeName",
    "PathValue",
    "PollIntervalSeconds",
    "PoolId",
    "SafePath",
    "SnapshotName",
    "StorageId",
    "TimeoutSeconds",
    "build_path",
    "parse_upid",
    "revalidate_upstream",
    "sanitize_description",
    "task_guest_vmid",
    "template_placeholders",
    "upid_guest_vmid",
]

# ---------------------------------------------------------------- shared rules

_FORBIDDEN_SEGMENT_RE: Final = re.compile(r"[^\x21-\x7e]|[/\\%]|\.\.")
"""Anything outside printable ASCII (incl. space, NUL, controls, non-ASCII), separators, ``%``."""


def _invalid(field: str, reason: str) -> InputValidationError:
    """Build a validation error naming *field* and the rule; never the rejected value."""
    return InputValidationError(reason, field=field)


def _require_str(value: object, field: str) -> str:
    # No coercion: ints, bytes, None etc. are rejected, never str()-ed.
    if not isinstance(value, str):
        raise _invalid(field, "must be a string")
    return str.__str__(value)


class _ValidatedStr(str):
    """Base for regex-validated identifier strings."""

    _pattern: ClassVar[re.Pattern[str]]
    _field: ClassVar[str]
    _rule: ClassVar[str]
    _max_len: ClassVar[int]

    def __new__(cls, value: object) -> Self:
        raw = _require_str(value, cls._field)
        # Length check first so the regex never runs on huge inputs.
        if len(raw) > cls._max_len or not cls._pattern.fullmatch(raw):
            raise _invalid(cls._field, cls._rule)
        cls._extra_check(raw)
        return super().__new__(cls, raw)

    @classmethod
    def _extra_check(cls, raw: str) -> None:
        """Hook for additional rules."""

    @classmethod
    def __get_pydantic_core_schema__(
        cls, source: object, handler: GetCoreSchemaHandler
    ) -> core_schema.CoreSchema:
        del source, handler
        return core_schema.no_info_after_validator_function(
            cls,
            core_schema.str_schema(strict=True, max_length=cls._max_len),
            serialization=core_schema.to_string_ser_schema(),
        )

    def __repr__(self) -> str:
        return f"{type(self).__name__}({str.__repr__(self)})"


class NodeName(_ValidatedStr):
    """A Proxmox node name: a DNS label (1-63 ASCII letters, digits, inner hyphens)."""

    _pattern = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", re.ASCII)
    _field = "node"
    _rule = "must be a DNS label of 1-63 ASCII letters, digits or inner hyphens"
    _max_len = 63


class StorageId(_ValidatedStr):
    """A storage ID: 2-100 chars, letter first, ``[A-Za-z0-9._-]``, alnum last."""

    _pattern = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,98}[A-Za-z0-9]", re.ASCII)
    _field = "storage"
    _rule = "must be 2-100 ASCII letters, digits, '.', '_' or '-', starting with a letter"
    _max_len = 100

    @classmethod
    def _extra_check(cls, raw: str) -> None:
        if ".." in raw:
            raise _invalid(cls._field, "must not contain '..'")


class SnapshotName(_ValidatedStr):
    """A snapshot name: 2-40 chars, letter first, ``[A-Za-z0-9_-]``; ``current`` is reserved."""

    _pattern = re.compile(r"[A-Za-z][A-Za-z0-9_-]{1,39}", re.ASCII)
    _field = "snapname"
    _rule = "must be 2-40 ASCII letters, digits, '_' or '-', starting with a letter"
    _max_len = 40

    @classmethod
    def _extra_check(cls, raw: str) -> None:
        if raw.lower() == "current":
            raise _invalid(cls._field, "'current' is reserved")


class PoolId(_ValidatedStr):
    """A resource pool ID: 1-64 chars of ``[A-Za-z0-9_.-]``, alnum first. No nested pools."""

    _pattern = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", re.ASCII)
    _field = "poolid"
    _rule = "must be 1-64 ASCII letters, digits, '.', '_' or '-', starting with a letter or digit"
    _max_len = 64

    @classmethod
    def _extra_check(cls, raw: str) -> None:
        if ".." in raw:
            raise _invalid(cls._field, "must not contain '..'")


class VMID(int):
    """A guest ID: an ``int`` (not ``bool``, not ``str``) in 100..999999999."""

    MIN: ClassVar[int] = 100
    MAX: ClassVar[int] = 999_999_999

    def __new__(cls, value: object) -> Self:
        if isinstance(value, bool) or not isinstance(value, int):
            raise _invalid("vmid", "must be an integer")
        if not cls.MIN <= value <= cls.MAX:
            raise _invalid("vmid", f"must be between {cls.MIN} and {cls.MAX}")
        return super().__new__(cls, int(value))

    @classmethod
    def __get_pydantic_core_schema__(
        cls, source: object, handler: GetCoreSchemaHandler
    ) -> core_schema.CoreSchema:
        del source, handler
        return core_schema.no_info_after_validator_function(
            cls,
            core_schema.int_schema(strict=True, ge=cls.MIN, le=cls.MAX),
            serialization=core_schema.plain_serializer_function_ser_schema(int),
        )

    def __repr__(self) -> str:
        return f"VMID({int(self)})"

    def __str__(self) -> str:
        return int.__repr__(self)


class GuestType(StrEnum):
    """Proxmox guest type; also the path segment (``/nodes/{node}/{type}/...``)."""

    QEMU = "qemu"
    LXC = "lxc"


# ---------------------------------------------------------------- UPID

_UPID_MAX_LEN: Final = 512
"""The parser's own limit, shared by every path. Do not lower it: a task row from Proxmox
between 257 and 512 characters must still parse, so it is left out whole, not a failed call."""
UPID_ARGUMENT_MAX_LEN: Final = 256
"""The longest UPID a client may send (the longest one that fits an output string). Argument
side only: `UPID.parse_argument`, the tool input schemas and `TaskRef.from_argument`."""
_UPID_FREE = r"[!-$&-.0-9;-\[\]-~]"  # printable ASCII except space : / % \
_UPID_RE: Final = re.compile(
    r"UPID:"
    r"(?P<node>[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?):"
    r"(?P<pid>[0-9A-F]{8}):"
    r"(?P<pstart>[0-9A-F]{8,9}):"
    r"(?P<starttime>[0-9A-F]{8}):"
    r"(?P<type>[a-z0-9_.-]{1,64}):"
    rf"(?P<id>{_UPID_FREE}{{0,128}}):"
    rf"(?P<user>{_UPID_FREE}{{1,128}}):",
    re.ASCII,
)


@dataclass(frozen=True, slots=True)
class UPID:
    """A parsed Proxmox task ID (``UPID:node:pid:pstart:starttime:type:id:user:``)."""

    node: NodeName
    pid: int
    pstart: int
    starttime: int
    task_type: str
    task_id: str
    user: str
    raw: str

    @classmethod
    def parse(
        cls, value: object, *, expected_node: object = None, max_len: int = _UPID_MAX_LEN
    ) -> UPID:
        """Parse and validate *value*; if *expected_node* is given the UPID's node must equal it.

        *max_len* is the longest text accepted; the default is the shared parser limit.
        """
        # A UPID instance is re-parsed from its raw text: the dataclass could
        # have been constructed directly, bypassing validation.
        raw = _require_str(value.raw if isinstance(value, UPID) else value, "upid")
        m = _UPID_RE.fullmatch(raw) if len(raw) <= max_len else None
        if m is None or ".." in raw:
            raise _invalid("upid", "is not a valid Proxmox UPID")
        upid = cls(
            node=NodeName(m["node"]),
            pid=int(m["pid"], 16),
            pstart=int(m["pstart"], 16),
            starttime=int(m["starttime"], 16),
            task_type=m["type"],
            task_id=m["id"],
            user=m["user"],
            raw=raw,
        )
        if expected_node is not None and upid.node != NodeName(expected_node):
            raise _invalid("upid", "UPID belongs to a different node")
        return upid

    @classmethod
    def parse_argument(cls, value: object, *, expected_node: object = None) -> UPID:
        """`parse` for a UPID given by the client: at most `UPID_ARGUMENT_MAX_LEN` characters."""
        return cls.parse(value, expected_node=expected_node, max_len=UPID_ARGUMENT_MAX_LEN)

    def __str__(self) -> str:
        return self.raw

    @classmethod
    def __get_pydantic_core_schema__(
        cls, source: object, handler: GetCoreSchemaHandler
    ) -> core_schema.CoreSchema:
        del source, handler
        return core_schema.no_info_after_validator_function(
            cls.parse_argument,
            core_schema.str_schema(strict=True, max_length=UPID_ARGUMENT_MAX_LEN),
            serialization=core_schema.plain_serializer_function_ser_schema(str),
        )


def parse_upid(value: object, *, expected_node: object = None) -> UPID:
    """Parse a UPID string; see `UPID.parse`."""
    return UPID.parse(value, expected_node=expected_node)


_GUEST_TASK_ID: Final = re.compile(r"[0-9]+", re.ASCII)
"""The one definition of "a task ID that names a single guest": ASCII digits only.

Everything that maps a task to a guest goes through `task_guest_vmid`, so the task
list filter and the by-ID task tools cannot disagree about which tasks are guest tasks.
"""


_GUEST_TASK_TYPE: Final = re.compile(
    r"(?:qm|vz)[a-z]+|ha(?:start|stop)|resize|move_volume", re.ASCII
)
"""UPID task types that act on one guest: ``qm*`` (QEMU), ``vz*`` (LXC), HA start/stop,
and the closed list ``resize``, ``move_volume``. Console, session and file types are
not guest types (see docs/TOOLS.md).

An allowlist: any other type (``cephcreatepool``, ``srvstart``, ...) is node-level, even
when its ID happens to be all digits.
"""


def task_guest_vmid(task_id: object) -> VMID | None:
    """The guest a task ID (the ``id`` field of a task or UPID) names, else ``None``.

    ``None`` means the task is not tied to exactly one guest: a node-level task
    (empty or non-numeric ID such as ``pveproxy``), a multi-guest task (``200,100``)
    or a non-string value. A purely numeric ID must be a valid `VMID`; one outside
    100..999999999 raises `ValueError` (fail closed, SR-12).
    """
    if not isinstance(task_id, str) or _GUEST_TASK_ID.fullmatch(task_id) is None:
        return None
    return VMID(int(task_id))


def upid_guest_vmid(value: object) -> VMID | None:
    """The guest a task belongs to, from its UPID: ``None`` for a task with no single guest.

    Only a guest task type (`_GUEST_TASK_TYPE`) with a numeric ID names a guest; any other
    type is node-level and fails closed under a VMID allowlist. See `task_guest_vmid`.
    An invalid UPID raises `ValueError` too, so policy
    refuses it rather than treating it as a node-level task (fail closed, SR-12).
    """
    upid = parse_upid(value)
    if _GUEST_TASK_TYPE.fullmatch(upid.task_type) is None:
        return None
    return task_guest_vmid(upid.task_id)


# ---------------------------------------------------------------- bounded ints and text

ListLimit = Annotated[int, Field(strict=True, ge=1, le=500)]
"""Number of list items a tool may return (SR-29)."""
TimeoutSeconds = Annotated[int, Field(strict=True, ge=1, le=300)]
"""Bounded wait for a task (D-02 Q5: default 60 s, cap 300 s)."""
PollIntervalSeconds = Annotated[int, Field(strict=True, ge=1, le=5)]
"""Task polling interval."""
LogStart = Annotated[int, Field(strict=True, ge=0, le=10_000_000)]
"""First task-log line to read."""
LogLimit = Annotated[int, Field(strict=True, ge=1, le=200)]
"""Number of task-log lines to read (SR-29)."""

DESCRIPTION_MAX: Final = 1024


def sanitize_description(value: object) -> str:
    """Validate a free-text value *we send* to Proxmox (SR-07).

    Control, bidi, zero-width, tag and other invisible characters are removed
    (newlines and tabs are kept). The text is **not** NFKC-normalized: it is
    sent as the user wrote it, and normalization can expand it many times over
    (one U+FDFA becomes 18 characters; T-031 V-3). The length limit of
    `DESCRIPTION_MAX` is checked on the raw input (to bound the work) and again
    on the final value that is sent. Over-long input is rejected, not truncated.
    """
    raw = _require_str(value, "description")
    if len(raw) > DESCRIPTION_MAX:
        raise _invalid("description", f"must be at most {DESCRIPTION_MAX} characters")
    final = strip_controls(raw, multiline=True, normalize=False)
    if len(final) > DESCRIPTION_MAX:
        raise _invalid("description", f"must be at most {DESCRIPTION_MAX} characters")
    return final


DescriptionText = Annotated[
    str,
    Field(strict=True, max_length=DESCRIPTION_MAX),
    AfterValidator(sanitize_description),
]
"""Pydantic type for free-text tool input (e.g. a snapshot description we send)."""


# ---------------------------------------------------------------- path builder


class SafePath(str):
    """A Proxmox API path produced by `build_path`. Not constructible elsewhere."""

    __slots__ = ()
    _TOKEN: ClassVar[object] = object()

    def __new__(cls, value: str, token: object = None) -> Self:
        if token is not cls._TOKEN:
            raise TypeError("SafePath can only be created by build_path()")  # noqa: TRY003
        return super().__new__(cls, value)


PathValue = str | int | GuestType | UPID
"""Values `build_path` accepts; each is re-validated for its placeholder."""


def _guest_type(value: object) -> GuestType:
    if isinstance(value, GuestType):
        return value
    raw = _require_str(value, "type")
    try:
        return GuestType(raw)
    except ValueError:
        raise _invalid("type", "must be 'qemu' or 'lxc'") from None


_VALIDATORS: Final[dict[str, Callable[[object], object]]] = {
    "node": NodeName,
    "vmid": VMID,
    "storage": StorageId,
    "snapname": SnapshotName,
    "poolid": PoolId,
    "upid": UPID.parse,
    "type": _guest_type,
}

_TEMPLATE_RE: Final = re.compile(r"(?:/(?:[a-z][a-z0-9_-]{0,63}|\{[a-z]+\}))+", re.ASCII)
_PLACEHOLDER_RE: Final = re.compile(r"\{([a-z]+)\}", re.ASCII)


@lru_cache(maxsize=256)
def _parse_template(template: str) -> tuple[str, ...]:
    if not isinstance(template, str) or not _TEMPLATE_RE.fullmatch(template):
        raise ValueError("invalid path template")  # noqa: TRY003
    names = tuple(_PLACEHOLDER_RE.findall(template))
    if len(set(names)) != len(names):
        raise ValueError("duplicate placeholder in path template")  # noqa: TRY003
    unknown = set(names) - _VALIDATORS.keys()
    if unknown:
        raise ValueError(f"unknown placeholder(s) in path template: {sorted(unknown)}")  # noqa: TRY003
    return names


def template_placeholders(template: str) -> tuple[str, ...]:
    """Validate a static path template and return its placeholder names, in order.

    Raises `ValueError` if the template is malformed or uses an unknown or
    repeated placeholder. Used by the endpoint registry at import time.
    """
    return _parse_template(template)


def _render(value: object) -> str:
    if isinstance(value, UPID):
        return value.raw
    if isinstance(value, GuestType):
        return value.value
    if isinstance(value, int):
        return int.__repr__(value)
    if isinstance(value, str):
        return str.__str__(value)
    raise TypeError("unexpected validated segment type")  # noqa: TRY003


def build_path(template: LiteralString, /, **segments: PathValue) -> SafePath:
    """Build a Proxmox API path from a static *template* and validated *segments*.

    * *template* must be a literal like ``"/nodes/{node}/qemu/{vmid}/config"``;
      static parts are lowercase ``[a-z0-9_-]``. Placeholders must be known
      (``node``, ``vmid``, ``storage``, ``snapname``, ``poolid``, ``upid``,
      ``type``), each used once, and exactly the supplied keywords.
    * Every segment is re-validated by its type's validator, even if it is
      already that type, and must not contain ``..``, ``/``, ``\\``, ``%``,
      whitespace, NUL, control or non-ASCII characters.
    * If the template has both ``{node}`` and ``{upid}``, the UPID's node must
      equal ``node``.
    * Each segment is percent-encoded with ``quote(value, safe="")``.

    Raises `InputValidationError` for a bad segment and `ValueError` for a
    programming error in the template or keywords.
    """
    names = _parse_template(template)
    if set(segments) != set(names):
        raise ValueError("path segments do not match the template placeholders")  # noqa: TRY003
    validated: dict[str, object] = {n: _VALIDATORS[n](segments[n]) for n in names}
    if "node" in validated and "upid" in validated:
        UPID.parse(validated["upid"], expected_node=validated["node"])
    encoded: dict[str, str] = {}
    for name, value in validated.items():
        text = _render(value)
        if not text or _FORBIDDEN_SEGMENT_RE.search(text):
            raise _invalid(name, "contains forbidden characters")
        encoded[name] = quote(text, safe="")
    path = _PLACEHOLDER_RE.sub(lambda m: encoded[m.group(1)], template)
    return SafePath(path, SafePath._TOKEN)


def revalidate_upstream[T](parse: Callable[[object], T], value: object) -> T:
    """Validate a value that came back from Proxmox before reusing it (SR-06).

    ``revalidate_upstream(NodeName, item.get("node"))`` returns the validated
    value or raises `UpstreamDataError` (category ``upstream_error``, flagged
    as a security event). The rejected value is never put in the error.

    Always pass the **raw** value from the Proxmox response, never the output
    of `proxmox_mcp.output.sanitize_text` or any other normalization. NFKC
    turns a fullwidth ``pve1`` (U+FF50 U+FF56 U+FF45 U+FF11) into ASCII
    ``pve1``, which would then validate and could name a different, real
    object (T-031 V-4). The validators themselves never normalize.
    """
    try:
        return parse(value)
    except InputValidationError as exc:
        raise UpstreamDataError() from exc
