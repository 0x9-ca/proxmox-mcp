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

import ipaddress
import re
from collections.abc import Callable
from typing import Final, Literal

__all__ = ["NIC_CHECKS", "SPEC_UNRECOGNISED", "disk_spec", "ipconfig_fields", "nic_fields"]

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
_MOUNT_OPTION: Final = r"(?:discard|lazytime|noatime|nodev|noexec|nosuid)"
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
    "ms-cert": r"2011|2023|2023w|2023k",
    "pre-enrolled-keys": _BOOL,
    "version": r"v1\.2|v2\.0",
}
_LXC_DISK: Final[dict[str, str]] = {
    **_COMMON_DISK,
    "acl": _BOOL,
    "quota": _BOOL,
    "mountoptions": rf"{_MOUNT_OPTION}(?:;{_MOUNT_OPTION}){{0,5}}",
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


# ---------------------------------------------------------------- network fields

_LABEL_RE: Final = re.compile(r"[-_.A-Za-z0-9]+", re.ASCII)
_VLAN_RE: Final = re.compile(r"[1-9][0-9]{0,3}", re.ASCII)
_RATE_RE: Final = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,3})?", re.ASCII)
_MTU_RE: Final = re.compile(r"[1-9][0-9]{0,4}", re.ASCII)
_FLAG_RE: Final = re.compile(r"[01]", re.ASCII)
_V4_RE: Final = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}", re.ASCII)
_V4_CIDR_RE: Final = re.compile(r"[0-9.]{7,15}/(?:0|[1-9][0-9]?)", re.ASCII)
_V6_RE: Final = re.compile(r"[0-9A-Fa-f:.]{2,45}", re.ASCII)
_V6_CIDR_RE: Final = re.compile(r"[0-9A-Fa-f:.]{2,45}/(?:0|[1-9][0-9]{0,2})", re.ASCII)


def _parses[T](parse: Callable[[str], T], value: str) -> bool:
    try:
        parse(value)
    except ValueError:  # includes AddressValueError and NetmaskValueError
        return False
    return True


def _label(value: str) -> bool:
    return len(value) <= _LABEL_MAX and bool(_LABEL_RE.fullmatch(value)) and value.strip(".") != ""


def _vlan(value: str) -> bool:
    return bool(_VLAN_RE.fullmatch(value)) and int(value) <= 4094


def _mtu(value: str) -> bool:
    return bool(_MTU_RE.fullmatch(value)) and int(value) <= 65535


def _ip4_cidr(value: str) -> bool:
    return bool(_V4_CIDR_RE.fullmatch(value)) and _parses(ipaddress.IPv4Interface, value)


def _ip4(value: str) -> bool:
    return bool(_V4_RE.fullmatch(value)) and _parses(ipaddress.IPv4Address, value)


def _ip6_cidr(value: str) -> bool:
    return bool(_V6_CIDR_RE.fullmatch(value)) and _parses(ipaddress.IPv6Interface, value)


def _ip6(value: str) -> bool:
    return bool(_V6_RE.fullmatch(value)) and _parses(ipaddress.IPv6Address, value)


NIC_CHECKS: Final[dict[str, Callable[[str], bool]]] = {
    "name": _label,
    "bridge": _label,
    "tag": _vlan,
    "rate": lambda v: bool(_RATE_RE.fullmatch(v)),
    "mtu": _mtu,
    "type": lambda v: v == "veth",
    "firewall": lambda v: bool(_FLAG_RE.fullmatch(v)),
    "link_down": lambda v: bool(_FLAG_RE.fullmatch(v)),
    "ip": lambda v: v in ("dhcp", "manual") or _ip4_cidr(v),
    "gw": _ip4,
    "ip6": lambda v: v in ("auto", "dhcp", "manual") or _ip6_cidr(v),
    "gw6": _ip6,
}
"""Field name -> check for a value of one network field. A field not in here is never shown."""

_NIC_KEYS: Final = {
    "qemu": ("bridge", "tag", "rate", "mtu", "firewall", "link_down"),
    "lxc": (
        "name", "bridge", "ip", "gw", "ip6", "gw6", "tag", "type", "rate", "mtu", "firewall",
        "link_down",
    ),
}  # fmt: skip
_IPCONFIG_KEYS: Final = ("ip", "gw", "ip6", "gw6")
_NIC_MODELS: Final = frozenset(
    {"virtio", "e1000", "e1000-82540em", "e1000-82544gc", "e1000-82545em", "e1000e", "rtl8139",
     "vmxnet3", "i82551", "i82557b", "i82559er", "ne2k_isa", "ne2k_pci", "pcnet", "tulip"}
)  # fmt: skip


def _fields(value: str, keys: tuple[str, ...], models: frozenset[str]) -> dict[str, str]:
    found: dict[str, str] = {}
    seen: set[str] = set()
    repeated: set[str] = set()
    for part in value.split(","):
        key, sep, val = part.partition("=")
        if key in models:
            name, shown = "model", key
        elif sep and key in keys:
            name, shown = key, val
        else:
            continue
        if name in seen:
            repeated.add(name)
        seen.add(name)
        if name == "model" or NIC_CHECKS[name](shown):
            found.setdefault(name, shown)
    return {k: v for k, v in found.items() if k not in repeated}


def nic_fields(value: str, *, kind: Literal["qemu", "lxc"]) -> dict[str, str]:
    """The shown fields of one ``netN`` value; the MAC address is never one of them.

    A field is shown when its value matches the pattern of the field; otherwise it is left
    out, never edited. A repeated field is left out, as Proxmox refuses it. The QEMU model
    is the key naming a known NIC model (``virtio=<MAC>``).
    """
    return _fields(value, _NIC_KEYS[kind], _NIC_MODELS if kind == "qemu" else frozenset())


def ipconfig_fields(value: str) -> dict[str, str]:
    """The shown fields of one QEMU ``ipconfigN`` value, by the same patterns."""
    return _fields(value, _IPCONFIG_KEYS, frozenset())
