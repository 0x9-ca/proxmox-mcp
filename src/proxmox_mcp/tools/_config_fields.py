"""Disk lines and network fields of a guest config, shown only when they match a pattern (T-263).

The values come from whoever can edit the guest config. A value is shown when it matches a
strict pattern for its field and is left out otherwise; it is never cut to a shorter value
that would look valid (SR-23, SR-24). Free text keys of a disk line (``serial``, ``wwn``, ...)
are not in the tables and so never appear.

* ``disk_spec`` rebuilds a disk or mount line from the volume and the recognised options.
* ``nic_fields`` and ``ipconfig_fields`` give the shown network fields of one device.

Every table maps a key to a full-match pattern or a check, so a new key cannot be shown
without one (``tests/unit/test_config_fields.py`` pins this against the output models).
"""

from __future__ import annotations

import re
from typing import Final, Literal

__all__ = ["SPEC_UNRECOGNISED", "disk_spec"]

SPEC_UNRECOGNISED: Final = "[unrecognised]"
"""Shown in place of a disk line whose volume is not a recognised volume ID."""

SPEC_MAX: Final = 256
"""The most a rebuilt line may hold; the model cap, never reached by clipping."""

_VOLUME_MAX: Final = 200
_PATH_MAX: Final = 128
_LABEL_MAX: Final = 64
"""Interface and bridge names: the API schema has no limit, so this is a documented choice."""

_STORAGE: Final = r"[a-z][a-z0-9_.-]*[a-z0-9]"
_VOLNAME: Final = r"[A-Za-z0-9_][A-Za-z0-9_.+@/-]*"
_VOLUME_RE: Final = re.compile(rf"{_STORAGE}:{_VOLNAME}", re.ASCII)
_DEVICE_RE: Final = re.compile(r"/dev/[A-Za-z0-9_][A-Za-z0-9_.:+/-]*", re.ASCII)
_PATH_RE: Final = re.compile(r"/(?:[A-Za-z0-9_.+@-]+(?:/[A-Za-z0-9_.+@-]+)*)?", re.ASCII)

_BOOL: Final = r"0|1|yes|no|true|false|on|off"
_SIZE: Final = r"[0-9]{1,12}(?:\.[0-9]{1,3})?[KMGT]?"

# key -> full-match pattern, per guest kind. A key missing here is never shown.
_COMMON_DISK: Final[dict[str, str]] = {
    "size": _SIZE,
    "backup": _BOOL,
    "replicate": _BOOL,
    "ro": _BOOL,
    "shared": _BOOL,
}
_QEMU_DISK: Final[dict[str, str]] = {
    **_COMMON_DISK,
    "media": r"cdrom|disk",
    "format": r"raw|qcow2|vmdk|subvol",
    "cache": r"none|writethrough|writeback|unsafe|directsync",
    "discard": r"ignore|on",
    "aio": r"native|threads|io_uring",
    "ssd": _BOOL,
    "iothread": _BOOL,
    "snapshot": _BOOL,
    "detect_zeroes": _BOOL,
    "queues": r"[0-9]{1,3}",
    "efitype": r"2m|4m",
    "pre-enrolled-keys": _BOOL,
    "version": r"v1\.2|v2\.0",
}
_LXC_DISK: Final[dict[str, str]] = {
    **_COMMON_DISK,
    "acl": _BOOL,
    "quota": _BOOL,
    "mountoptions": r"(?:noatime|nodev|noexec|nosuid)(?:;(?:noatime|nodev|noexec|nosuid)){0,3}",
}
_DISK_KEYS: Final = {
    "qemu": {k: re.compile(v, re.ASCII) for k, v in _QEMU_DISK.items()},
    "lxc": {k: re.compile(v, re.ASCII) for k, v in _LXC_DISK.items()},
}


def _volume(item: str, kind: str) -> str | None:
    """The volume ID when *item* is one, else ``None``."""
    if len(item) > _VOLUME_MAX or ".." in item:
        return None
    if item == "none" and kind == "qemu":
        return item
    if _VOLUME_RE.fullmatch(item):
        return item
    if kind == "qemu" and _DEVICE_RE.fullmatch(item):
        return item
    return None


def disk_spec(value: str, *, kind: Literal["qemu", "lxc"]) -> str:
    """The disk or mount line rebuilt from its volume and its recognised options.

    The volume is the first item, bare or as ``file=``. A line without a recognised volume
    is replaced by `SPEC_UNRECOGNISED`. Options with an unknown key or a value outside the
    pattern of the key are left out. A repeated key makes the line unrecognised: Proxmox
    refuses it, so it has no single true value. Entries that do not fit `SPEC_MAX` end the
    line; no entry is ever shortened.
    """
    items = value.split(",")
    first = items[0]
    if first.startswith("file="):
        first = first[len("file=") :]
    volume = _volume(first, kind)
    if volume is None:
        return SPEC_UNRECOGNISED
    keys = _DISK_KEYS[kind]
    seen: set[str] = set()
    shown: list[str] = []
    for part in items[1:]:
        key, sep, val = part.partition("=")
        if not sep:
            continue
        if key in seen:
            return SPEC_UNRECOGNISED
        seen.add(key)
        if key == "mp" and kind == "lxc":
            ok = len(val) <= _PATH_MAX and ".." not in val and bool(_PATH_RE.fullmatch(val))
        else:
            pattern = keys.get(key)
            ok = pattern is not None and bool(pattern.fullmatch(val))
        if ok:
            shown.append(f"{key}={val}")
    out = volume
    for entry in shown:
        if len(out) + 1 + len(entry) > SPEC_MAX:
            break
        out = f"{out},{entry}"
    return out
