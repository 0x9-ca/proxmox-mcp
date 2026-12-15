"""The ``confirm`` echo string: a wrong-target guard (T-116, team decision D-02 Q2).

**Not a security control.** The caller writes both the target arguments and the
echo, so anything that can ask for a deletion can also write the matching
string. It only catches a model that mixes up guests or snapshots between its
reasoning and its arguments. Human confirmation is `confirm.py` (SR-16).

Using it (every ``destructive`` tool, enforced at declaration)
--------------------------------------------------------------
Declare a required parameter named ``confirm``, typed `ConfirmEcho`::

    async def delete_vm(env: ToolEnv, node: NodeName, vmid: VMID, confirm: ConfirmEcho) -> ...:

and give the expected form, as plain words, in the tool description, e.g.
``confirm repeats the target as: delete vm VMID on NODE``. Nothing else is
needed: `policy` compares the string after the allowlists and before the rate
limit and the human is asked, and refuses a mismatch with `InputValidationError`.
The handler never reads it. The tool needs an entry in `CONFIRM_FORMATS`, and
parameters with the names in that entry (``node``, ``vmid``, ``new_vmid``, ``snapname``,
``guest_type``), typed with their `validation` types.

The comparison is exact: no case folding, trimming or Unicode normalizing. The
error repeats neither string (the expected one would let a wrong call be
completed by copying it), and the echo is not logged or audited.
"""

from __future__ import annotations

import string
from collections.abc import Mapping
from types import MappingProxyType
from typing import Annotated, Final

from pydantic import Field

from proxmox_mcp.errors import InputValidationError

__all__ = [
    "CONFIRM_FORMATS",
    "CONFIRM_MAX",
    "CONFIRM_PARAM",
    "ConfirmEcho",
    "check_confirm",
    "expected_confirm",
    "required_params",
]

CONFIRM_PARAM: Final = "confirm"
CONFIRM_MAX: Final = 192
"""Above the longest canonical string of any format (141: snapshot deletion)."""

ConfirmEcho = Annotated[
    str,
    Field(
        strict=True,
        max_length=CONFIRM_MAX,
        description=(
            "The target repeated in the form given in the tool description. "
            "A check against acting on the wrong target."
        ),
    ),
]

CONFIRM_FORMATS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "pve_rollback_snapshot": "rollback {guest_type} {vmid} on {node} to {snapname}",
        "pve_delete_snapshot": "delete snapshot {snapname} of {guest_type} {vmid} on {node}",
        "pve_delete_vm": "delete vm {vmid} on {node}",
        "pve_delete_container": "delete container {vmid} on {node}",
        "pve_update_vm_config": "update vm {vmid} on {node}",
        "pve_update_container_config": "update container {vmid} on {node}",
        "pve_clone_vm": "clone qemu {vmid} on {node} to {new_vmid}",
        "pve_clone_container": "clone lxc {vmid} on {node} to {new_vmid}",
    }
)
"""Canonical string per tool. ``{guest_type}`` is ``qemu`` or ``lxc``."""


def required_params(tool: str) -> frozenset[str]:
    """The parameters the canonical string of *tool* is built from (`KeyError` if none)."""
    parsed = string.Formatter().parse(CONFIRM_FORMATS[tool])
    return frozenset(field for _, field, _, _ in parsed if field is not None)


def expected_confirm(tool: str, args: Mapping[str, object]) -> str:
    """The string *tool* expects for the validated identifiers *args*.

    Raises `KeyError` for a tool without a format or a missing identifier (a
    declaration bug; the call then fails closed).
    """
    return CONFIRM_FORMATS[tool].format_map({name: str(value) for name, value in args.items()})


def check_confirm(
    tool: str, args: Mapping[str, object], confirm: object, *, correlation_id: str | None = None
) -> None:
    """Refuse (`InputValidationError`) unless *confirm* equals `expected_confirm` exactly."""
    expected = expected_confirm(tool, args)
    if not isinstance(confirm, str) or confirm != expected:
        raise InputValidationError(  # noqa: TRY003 - server-authored literal
            "does not match the target", field=CONFIRM_PARAM, correlation_id=correlation_id
        )
