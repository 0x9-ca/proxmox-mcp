"""Parameter types and result record of the two configuration tools (T-104, T-105).

Not a tool module. `qemu_config` and `lxc_config` build their request bodies
themselves, key by key; only what must not differ between them is here.

Every value rule is on the parameter type, so a bad value is refused before the
human is asked (SR-09, SR-16). The types are not ``| None``: an omitted
parameter takes its ``None`` default, an explicit JSON ``null`` is refused, and
the SDK leaves text such as ``null`` or ``[1]`` for a string parameter alone (it
turns it into a value for ``str | None``). ``""`` clears ``description`` or
``tags``.
"""

from __future__ import annotations

from typing import Annotated, Final

from pydantic import AfterValidator, Field, StrictBool

from proxmox_mcp.endpoints import TAGS_MAX, EndpointId, ParamValue, endpoint
from proxmox_mcp.output import NodeIdStr, UntrustedRecord

__all__ = [
    "Balloon",
    "Cores",
    "Digest",
    "Memory",
    "OnBoot",
    "Sockets",
    "Swap",
    "Tags",
    "UpdatedGuest",
    "VmName",
]

_MIB_MAX: Final = 8 * 1024 * 1024
_DNS_LABEL: Final = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"


def _registry_rule(key: str) -> AfterValidator:
    """The endpoint registry's own rule for *key*, run on the parameter."""
    rule = endpoint(EndpointId.QEMU_CONFIG_UPDATE).rule_for(key)

    def check(value: str) -> ParamValue:
        return rule(key, value)

    return AfterValidator(check)


VmName = Annotated[
    str,
    Field(strict=True, max_length=128, pattern=rf"^{_DNS_LABEL}(?:\.{_DNS_LABEL})*$"),
    _registry_rule("name"),
]
Tags = Annotated[str, Field(strict=True, max_length=TAGS_MAX * 65), _registry_rule("tags")]
Digest = Annotated[
    str,
    Field(strict=True, max_length=64, pattern=r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$"),
    _registry_rule("digest"),
]
OnBoot = StrictBool
Cores = Annotated[int, Field(strict=True, ge=1, le=1024)]
Sockets = Annotated[int, Field(strict=True, ge=1, le=64)]
Memory = Annotated[int, Field(strict=True, ge=16, le=_MIB_MAX)]
Balloon = Annotated[int, Field(strict=True, ge=0, le=_MIB_MAX)]
Swap = Annotated[int, Field(strict=True, ge=0, le=_MIB_MAX)]


class UpdatedGuest(UntrustedRecord):
    """The guest whose configuration was changed, from the call's own arguments."""

    node: NodeIdStr
    vmid: int
