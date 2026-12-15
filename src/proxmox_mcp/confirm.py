"""Human confirmation of destructive calls through MCP elicitation (T-100; SR-16, SR-33).

`ElicitationConfirmer` is the `policy.Confirmer` the server installs. Policy asks
it only for ``destructive`` tools, after every other check, and only when the
client can show a form (otherwise ``confirm_destructive`` decides). A client that
can is always asked, in both modes.

The only yes is action ``accept`` with ``approve`` set to the boolean ``true``.
Decline, cancel, a client error, a malformed or late answer, a lost connection or
an unknown protocol version mean no request, audited ``declined``. The prompt is
server-authored ASCII: the tool name, ``node``, ``vmid``, ``guest_type``,
``snapname``, one fixed sentence about the consequence and, for a configuration
update, the names of the changed keys with the values of integers and booleans
only, marking text that will be sent empty as ``(cleared)``. Nothing from
Proxmox, no free text, and not the ``confirm`` echo.

Two protocol eras
-----------------
* Handshake versions (up to 2025-11-25): the server sends ``elicitation/create``
  inside the tool call and waits at most `CONFIRM_TIMEOUT_S`. The wait holds the
  guest lock and one mutation slot (`guards`), so only one such question is open
  at a time; another destructive call is refused at once (``denied``).
* 2026-07-28 and later forbid server-initiated requests. The call returns an
  ``input_required`` result holding the question and a random ``requestState``,
  and releases everything. The client calls the tool again with the answer, which
  runs every policy check again, the rate limit included: one action uses two
  units. The state is accepted once, for the same tool and arguments, within
  `CONFIRM_TIMEOUT_S`, with at most `MAX_PENDING` open (then ``denied``). An
  answer without a live state is refused. This holds apart from the SDK's own
  sealing of ``requestState``.

The client is trusted to show the question to a human in both: elicitation cannot
prove that one saw it.
"""

# Messages of the errors raised here are server-authored literals (errors.py design).
# ruff: noqa: TRY003

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final

from mcp.server.mcpserver import Context
from mcp_types import (
    ElicitRequest,
    ElicitRequestedSchema,
    ElicitRequestFormParams,
    ElicitResult,
    InputRequiredResult,
)
from mcp_types.version import HANDSHAKE_PROTOCOL_VERSIONS, MODERN_PROTOCOL_VERSIONS

from proxmox_mcp.errors import Declined, PolicyDenied
from proxmox_mcp.policy import CONFIG_UPDATE_TOOLS, MutationRequest, changed_keys

__all__ = [
    "APPROVE_FIELD",
    "CONFIRM_TIMEOUT_S",
    "MAX_PENDING",
    "PROMPT_MAX",
    "RESPONSE_KEY",
    "ElicitationConfirmer",
    "confirmation_prompt",
]

_log = logging.getLogger(__name__)

CONFIRM_TIMEOUT_S: Final = 120.0
"""How long the human has to answer."""
MAX_PENDING: Final = 16
"""Open 2026-07-28 questions."""
PROMPT_MAX: Final = 600
RESPONSE_KEY: Final = "confirm"
"""Key of the question in ``inputRequests`` / ``inputResponses``."""
APPROVE_FIELD: Final = "approve"

_CONSEQUENCES: Final = MappingProxyType(
    {
        "pve_delete_vm": "The virtual machine and its disks are permanently deleted.",
        "pve_delete_container": "The container and its volumes are permanently deleted.",
        "pve_rollback_snapshot": (
            "Disk data and configuration changes made since the snapshot are lost, "
            "and a running guest may be stopped. A snapshot with RAM state starts the guest."
        ),
        "pve_delete_snapshot": "The snapshot is permanently deleted.",
        "pve_update_vm_config": "The configuration of the virtual machine is changed.",
        "pve_update_container_config": "The configuration of the container is changed.",
        "pve_clone_vm": (
            "A full copy of the virtual machine is made as a new VM and uses storage space. "
            "It keeps the source's protection, start-at-boot and network settings."
        ),
        "pve_clone_container": (
            "A full copy of the container is made as a new container and uses storage space. "
            "It keeps the source's host name and addresses."
        ),
    }
)
_IDENTIFIERS: Final = ("node", "vmid", "new_vmid", "guest_type", "snapname", "storage", "pool")
_IDENTIFIER_RE: Final = re.compile(r"[A-Za-z0-9_.-]{1,64}", re.ASCII)

_UNAVAILABLE: Final = "Confirmation could not be requested."


def _changes(request: MutationRequest) -> str:
    """The changed keys: names, values of integers and booleans only, empty text as cleared."""
    changed: list[str] = []
    for key in changed_keys(request.arguments):
        value = request.arguments[key]
        if isinstance(value, bool):
            changed.append(f"{key}={'true' if value else 'false'}")
        elif isinstance(value, int):
            changed.append(f"{key}={int(value)}")
        else:
            # The validated value is what is sent: input that normalizes to "" clears too.
            changed.append(f"{key} (cleared)" if value == "" else key)
    return ", ".join(changed)


def confirmation_prompt(request: MutationRequest) -> str:
    """The server-authored question; raises `Declined` if it cannot be built safely."""
    tool = request.spec.name
    consequence = _CONSEQUENCES.get(tool)
    if consequence is None:
        raise Declined(_UNAVAILABLE)
    lines = ["Confirm a destructive Proxmox operation.", f"tool: {tool}"]
    for name in _IDENTIFIERS:
        value = request.arguments.get(name)
        if value is None:
            continue
        text = str(value)
        if not _IDENTIFIER_RE.fullmatch(text):
            raise Declined(_UNAVAILABLE)
        lines.append(f"{name}: {text}")
    for name, value in request.facts.items():  # fixed words the server composed (T-257)
        if not _IDENTIFIER_RE.fullmatch(name) or not _IDENTIFIER_RE.fullmatch(value):
            raise Declined(_UNAVAILABLE)
        lines.append(f"{name}: {value}")
    if tool in CONFIG_UPDATE_TOOLS:
        lines.append(f"changes: {_changes(request)}")
    lines.append(consequence)
    message = "\n".join(lines)
    if len(message) > PROMPT_MAX or not message.isascii():
        raise Declined(_UNAVAILABLE)
    return message


def _schema() -> ElicitRequestedSchema:
    return {
        "type": "object",
        "properties": {APPROVE_FIELD: {"type": "boolean", "title": "Approve this operation"}},
        "required": [APPROVE_FIELD],
    }


def _approved(answer: object) -> bool:
    return (
        isinstance(answer, ElicitResult)
        and answer.action == "accept"
        and answer.content is not None
        and answer.content.get(APPROVE_FIELD) is True
    )


def _binding(request: MutationRequest) -> str:
    call = [request.spec.name, dict(request.arguments)]
    encoded = json.dumps(call, sort_keys=True, default=str, ensure_ascii=True)
    return hashlib.sha256(encoded.encode("ascii")).hexdigest()


@dataclass(frozen=True, slots=True)
class _Pending:
    binding: str
    expires: float


class ElicitationConfirmer:
    """Asks the human; True only on explicit approval (see the module docstring).

    Holds the open questions of one server process.
    """

    def __init__(
        self,
        *,
        timeout_s: float = CONFIRM_TIMEOUT_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if timeout_s <= 0:
            raise ValueError("timeout_s must be > 0")
        self._timeout_s = timeout_s
        self._clock = clock
        self._pending: dict[str, _Pending] = {}
        self._asking = False

    async def __call__(self, request: MutationRequest) -> bool | InputRequiredResult:
        ctx = request.context
        if ctx is None or not request.client_supports_elicitation:
            return False
        version = ctx.protocol_version
        if version in HANDSHAKE_PROTOCOL_VERSIONS:
            return await self._ask_in_call(ctx, request)
        if version not in MODERN_PROTOCOL_VERSIONS:
            return False
        if ctx.request_state is None and ctx.input_responses is None:
            return self._ask_by_result(request)
        return self._answered(ctx, request)

    # ---------------------------------------------------------- handshake versions

    async def _ask_in_call(self, ctx: Context[Any, Any], request: MutationRequest) -> bool:
        message = confirmation_prompt(request)
        if self._asking:
            raise PolicyDenied("Another confirmation is pending.")
        self._asking = True
        try:
            async with asyncio.timeout(self._timeout_s):
                # elicit_form, not Context.elicit: that one converts "yes" to true.
                answer = await ctx.session.elicit_form(message, _schema(), ctx.request_id)
        except Exception as exc:  # noqa: BLE001 - timeout or client fault: not accepted
            _log.warning(
                "confirmation not answered",
                extra={
                    "tool": request.spec.name,
                    "correlation_id": request.correlation_id,
                    "error_type": type(exc).__name__,
                },
            )
            return False
        finally:
            self._asking = False
        return _approved(answer)

    # ---------------------------------------------------------- 2026-07-28

    def _ask_by_result(self, request: MutationRequest) -> InputRequiredResult:
        question = ElicitRequest(
            params=ElicitRequestFormParams(
                message=confirmation_prompt(request), requested_schema=_schema()
            )
        )
        now = self._clock()
        for state in [s for s, p in self._pending.items() if now >= p.expires]:
            del self._pending[state]
        if len(self._pending) >= MAX_PENDING:
            raise PolicyDenied("Too many confirmations are pending.")
        state = secrets.token_urlsafe(32)
        self._pending[state] = _Pending(_binding(request), now + self._timeout_s)
        return InputRequiredResult(input_requests={RESPONSE_KEY: question}, request_state=state)

    def _answered(self, ctx: Context[Any, Any], request: MutationRequest) -> bool:
        state = ctx.request_state
        if state is None:  # an answer to a question never asked
            return False
        # Used up whatever the answer is. No await between lookup and removal.
        pending = self._pending.pop(state, None)
        if (
            pending is None
            or pending.binding != _binding(request)
            or self._clock() >= pending.expires
        ):
            return False
        return _approved((ctx.input_responses or {}).get(RESPONSE_KEY))
