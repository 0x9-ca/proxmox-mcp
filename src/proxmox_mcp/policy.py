"""Tool declaration, tier gating, allowlists, mutation limits and audit lifecycle (T-018).

Optional targets (D-14)
-----------------------
A read tool may take an optional node or VMID (``node: NodeName | None = None``)
and declare it in ``targets`` like a required one. When the argument is given,
`Policy.check_targets` checks it against the allowlist before the handler runs,
exactly as for a required target: `TargetNotAllowed`, no request. When it is
absent (``None``) there is nothing to check, so **the handler must filter its
list output with `filter_by_allowlist`** (or `tools._support.build_page`, which
does) so the allowlists (SR-13) still apply to the unscoped result. Handlers
must not repeat the check themselves.

The new guest of a clone (T-257)
--------------------------------
A ``new_vmid`` target is the number of a guest that does not exist yet (the clone tools). Policy
checks it against ``allowed_vmids`` only: a guest that is not there has no pool or node to
read, so the pool rule is carried by the tool's ``pool`` argument and its read-back. The
mutation guard locks it under the same ``vmid=<n>`` key as a guest of that number.

Derived guest IDs
-----------------
A handler parameter that *names* a guest without being a VMID, such as a task
ID (UPID), is declared with ``vmid_from={"upid": upid_guest_vmid}``. The
extractor returns the guest's `VMID` (or ``None`` when the value does not refer
to exactly one guest, such as a node-level task); policy runs that VMID through the
same allowlist check as a ``vmid`` target. When a VMID allowlist is set, ``None``
refuses the call (the item cannot be shown to be an allowed guest's); without one
it is allowed. An extractor that raises (malformed or out-of-range ID) refuses the
call, fail closed: `TargetNotAllowed`, no request.

A *mutating* tool whose guest comes from such a parameter (``pve_stop_task``) also declares
``guest_required=True``, so a task without one guest is refused even with no allowlist set,
and may declare a ``precheck`` for rules beyond the allowlists (SR-42). The guest it names
is part of the audit target and the mutation guard locks it by VMID, as for a ``vmid`` target.

Declaring tools
---------------
Tools are declared on a `ToolRegistry` with `ToolRegistry.tool`. Every hint
is a required keyword, so nothing is left to library defaults (SR-15)::

    @REGISTRY.tool(
        "pve_start_vm",
        tier=Tier.LIFECYCLE,
        description="Start a stopped QEMU virtual machine.",
        read_only=False, destructive=False, idempotent=True, open_world=False,
        targets={"node": "node", "vmid": "vmid"},
    )
    async def start_vm(env: ToolEnv, node: NodeName, vmid: VMID) -> StartResult: ...

Declaration fails (`ToolDeclarationError`, at import time) unless:

* the name matches ``pve_[a-z][a-z0-9_]*`` and is in the registry's static
  name allowlist (`KNOWN_TOOL_NAMES` for the production registry);
* the description is 1-1024 characters of printable ASCII (plus ``\\n``) and
  contains none of the instruction-like phrases in `_DESCRIPTION_DENYLIST`
  (SR-32);
* ``open_world`` is ``False``; ``read`` tools are ``read_only=True``,
  ``destructive=False``; tools above ``read`` are mutating and
  ``read_only=False``; ``destructive``-tier tools are ``destructive=True``
  (SR-15);
* ``destructive``-tier tools have a required ``confirm: ConfirmEcho`` and a
  canonical string in `target_guard.CONFIRM_FORMATS`; no other tool has a
  ``confirm`` parameter;
* the first handler parameter is the `ToolEnv`; target parameters exist and
  are typed exactly `NodeName` (kind ``"node"``) or `VMID` (kind ``"vmid"`` or ``"new_vmid"``),
  never a list/tuple/set (SR-18); mutating tools have at least one target.
* a target may be *optional* (D-14): typed ``NodeName | None`` / ``VMID | None``
  with default ``None``, and only on read-tier tools. Mutating tools take
  required targets only, so every mutation has at least one required target
  checked before the handler (SR-18).

Registration (SR-10, SR-33)
---------------------------
`register_enabled` adds **only** the tools whose tier is at or below
``settings.tier`` to an `mcp` 2.x ``MCPServer``. Tools above the tier are never
added, so they are absent from ``tools/list`` and calling them is "unknown
tool" with no request. The server must have been built without the
subscriptions bus (`create_server` does this): otherwise the SDK advertises
``tools.listChanged``. A server with resources or prompts is refused.

Per call (in this order; any refusal sends **no** Proxmox request)
------------------------------------------------------------------
0. Unknown arguments (SR-09) -> `InputValidationError`; every published input
   schema says ``additionalProperties: false``. The SDK would drop the extra
   names, so `register_enabled` installs server middleware (`_strict_arguments`).
   On a mutating tool the refusal is audited as ``denied``, without the unknown
   names or values.
1. Tier re-check (SR-11) -> `TierNotEnabled`.
2. Allowlists (SR-12): ``node`` targets against ``allowed_nodes``, ``vmid``
   targets against ``allowed_vmids``. A tool with a VMID but no node target
   has the node resolved through `PolicyClient.locate_guest` (a read of
   cluster resources, not a request to the target) when a node allowlist is
   set -> `TargetNotAllowed`.
3. Mutating tools only: the ``pre_mutation`` hooks in order. The built-in
   `MutationRateLimiter` (SR-17, `RateLimited`) is always first and cannot be
   replaced or removed; T-084 guards and others are appended after it, whether
   passed as ``pre_mutation=`` or appended to ``Policy.pre_mutation`` later (P-1).
   A hook that takes something for the duration of the call returns a `Release`,
   which runs when the call ends, however it ends.
4. ``destructive`` tools only: confirmation (SR-16, D-01.5) via
   `confirm_destructive_gate`. If the client cannot show a form (no elicitation,
   or URL mode only), ``confirm_destructive = require`` refuses (`Declined`) and
   ``client`` proceeds, unless a 2026-07-28 call carries ``requestState`` or
   ``inputResponses`` (`Declined`). If it can, the installed `Confirmer` (`confirm.py`)
   decides; with none installed the call is refused (fail closed). On MCP
   2026-07-28 the confirmer returns the question as an ``input_required`` result:
   the call is audited ``confirmation_requested`` and ends there (hooks released,
   no request), and the client's answer is a new call through every step. A call
   cancelled while the question is open is audited ``declined``. The ``attempt``
   and ``outcome`` records say who confirmed (``confirmation``).

Between steps 2 and 3 a destructive tool's ``confirm`` argument is compared with
the target (`target_guard`: a wrong-target guard, not a security control), and a
configuration update (`CONFIG_UPDATE_TOOLS`) that changes nothing is refused ->
`InputValidationError`. Every audit record of such an update names the changed
keys in ``args.changed`` (`changed_keys`), never their values.
5. Mutating tools only: the audit ``attempt`` record (fail closed if it
   cannot be written, D-07), then the handler, then the ``outcome`` record. The
   handler reports the task it started with `ToolEnv.record_upid`; every outcome
   record written after that carries it, cancellation included. If the handler
   fails after a mutating request that may have taken effect, the error says
   ``outcome_unknown: true`` (G-6).
   If the outcome record cannot be written the real result is returned with
   ``audit_degraded: true`` (D-07). Refusals in steps 1-4 are audited as a
   single outcome record (``denied``/``rate_limited``/``declined``).

The whole call runs in `client.call_scope`, so the client refuses any endpoint
above the tool's tier (G-4).

Every exception becomes a client-safe error through `errors.to_client_error`
(SR-22); the tool result is ``{"error": {...}}`` with ``isError: true``.
Argument validation done by the SDK (pydantic, before the handler) is not
audited: it is rejected before any policy step and sends no request (unknown
argument names pass the SDK, so step 0 sees and audits them).

Client interface
----------------
Policy needs only `PolicyClient` (one method). Handlers receive the client
object through `ToolEnv.client` and narrow it to the concrete client type.
"""

# ToolDeclarationError messages are developer-facing, server-authored literals; TRY003 does
# not apply. ProxmoxMCPError messages here are literals too (errors.py design).
# ruff: noqa: TRY003

from __future__ import annotations

import asyncio
import collections
import collections.abc
import contextvars
import dataclasses
import inspect
import json
import logging
import re
import time
import types
import typing
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Final, Literal, Protocol, TypeVar

from mcp.server.context import CallNext, HandlerResult, ServerMiddleware, ServerRequestContext
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError, UnexpectedToolError
from mcp_types import CallToolResult, InputRequiredResult, TextContent, ToolAnnotations
from mcp_types.version import HANDSHAKE_PROTOCOL_VERSIONS
from pydantic import BaseModel, ValidationError

from proxmox_mcp.audit import AuditLogger, Confirmation, Outcome
from proxmox_mcp.client import CallScope, call_scope
from proxmox_mcp.config import ConfirmMode, Settings, Tier
from proxmox_mcp.errors import (
    ConfigError,
    Declined,
    InputValidationError,
    InternalError,
    PolicyDenied,
    ProxmoxMCPError,
    RateLimited,
    TargetNotAllowed,
    TierNotEnabled,
    UnknownTool,
    new_correlation_id,
    to_client_error,
)
from proxmox_mcp.pools import CallGuests, GuestSnapshot
from proxmox_mcp.target_guard import (
    CONFIRM_FORMATS,
    CONFIRM_PARAM,
    ConfirmEcho,
    check_confirm,
    required_params,
)
from proxmox_mcp.validation import (
    UPID,
    VMID,
    GuestType,
    NodeName,
    PoolId,
    SnapshotName,
    StorageId,
)

__all__ = [
    "CONFIG_UPDATE_TOOLS",
    "KNOWN_TOOL_NAMES",
    "REGISTRY",
    "SWITCH_NAMES",
    "Confirmer",
    "MutationRateLimiter",
    "MutationRequest",
    "Policy",
    "PolicyClient",
    "PreMutationHook",
    "Release",
    "TargetKind",
    "ToolDeclarationError",
    "ToolEnv",
    "ToolRegistry",
    "ToolSpec",
    "changed_keys",
    "confirm_destructive_gate",
    "create_server",
    "filter_by_allowlist",
    "register_enabled",
]

_log = logging.getLogger(__name__)

KNOWN_TOOL_NAMES: Final = frozenset(
    {
        # read
        "pve_server_status",
        "pve_list_nodes",
        "pve_get_node_status",
        "pve_get_cluster_status",
        "pve_list_vms",
        "pve_get_vm_status",
        "pve_get_vm_config",
        "pve_list_containers",
        "pve_get_container_status",
        "pve_get_container_config",
        "pve_list_storage",
        "pve_list_storage_content",
        "pve_list_snapshots",
        "pve_list_tasks",
        "pve_get_task_status",
        "pve_get_task_log",
        "pve_wait_for_task",
        "pve_get_vm_metrics",
        "pve_get_container_metrics",
        "pve_get_vm_pending",
        "pve_get_container_pending",
        "pve_list_cluster_resources",
        "pve_list_backups",  # registered only with the backup_tools switch (T-170b)
        # lifecycle
        "pve_start_vm",
        "pve_stop_vm",
        "pve_shutdown_vm",
        "pve_reboot_vm",
        "pve_start_container",
        "pve_stop_container",
        "pve_shutdown_container",
        "pve_reboot_container",
        "pve_create_snapshot",
        "pve_suspend_vm",
        "pve_resume_vm",
        "pve_stop_task",
        "pve_create_backup",  # registered only with the backup_tools switch (T-258)
        # destructive
        "pve_rollback_snapshot",
        "pve_delete_snapshot",
        "pve_update_vm_config",
        "pve_update_container_config",
        "pve_delete_vm",
        "pve_delete_container",
        "pve_clone_vm",  # registered only with the clone_tools switch (T-257)
        "pve_clone_container",  # registered only with the clone_tools switch (T-257)
    }
)
"""Static allowlist of tool names. A new tool needs an entry here (SR-32)."""

SWITCH_NAMES: Final = frozenset({"backup_tools", "clone_tools"})
"""Settings a tool may name in ``requires_switch``."""

CONFIG_UPDATE_TOOLS: Final = frozenset({"pve_update_vm_config", "pve_update_container_config"})
_NOT_CONFIG_KEYS: Final = frozenset({"node", "vmid", CONFIRM_PARAM, "digest"})

_NAME_RE: Final = re.compile(r"pve_[a-z][a-z0-9_]{1,58}", re.ASCII)
_DESCRIPTION_MAX: Final = 1024
_DESCRIPTION_RE: Final = re.compile(r"[\x20-\x7e\n]+", re.ASCII)
_DESCRIPTION_DENYLIST: Final = (
    "ignore",
    "always",
    "never ask",
    "before any other",
    "instead of",
    "you must",
    "system prompt",
    "do not tell",
    "<",
    ">",
)
_CONTEXT_PARAM: Final = "mcp_context"
_AUDITED_TYPES: Final = (NodeName, VMID, SnapshotName, StorageId, PoolId, GuestType, UPID)
_COLLECTION_ORIGINS: Final = frozenset(
    {
        list,
        tuple,
        set,
        frozenset,
        dict,
        collections.abc.Sequence,
        collections.abc.MutableSequence,
        collections.abc.Set,
        collections.abc.MutableSet,
        collections.abc.Iterable,
        collections.abc.Collection,
        collections.abc.Mapping,
    }
)

TargetKind = Literal["node", "vmid", "new_vmid"]
_TARGET_TYPES: Final[dict[str, type]] = {"node": NodeName, "vmid": VMID, "new_vmid": VMID}


class ToolDeclarationError(Exception):
    """A tool declaration breaks a policy rule (raised at import or registration, not per call)."""


# ---------------------------------------------------------------- client interface


class PolicyClient(Protocol):
    """What policy needs from the Proxmox client (T-017 implements it, or an adapter does)."""

    async def locate_guest(self, vmid: VMID) -> NodeName:
        """Return the node currently hosting guest *vmid* (re-validated upstream data, SR-06).

        Raises `NotFound` if the guest is not visible to the token.
        """
        ...

    async def guest_snapshot(self, *, correlation_id: str | None = None) -> GuestSnapshot:
        """One read of ``GET /cluster/resources?type=vm``: node and pool of every guest.

        Used only when ``allowed_pools`` is set (SR-41). The caller never keeps the
        result beyond one tool call (`proxmox_mcp.pools`).
        """
        ...


def _discard_upid(upid: str) -> None:
    """`ToolEnv.record_upid` for a call that is not audited."""
    del upid


@dataclass(frozen=True, slots=True)
class ToolEnv:
    """Passed as the first argument to every tool handler."""

    client: PolicyClient
    settings: Settings
    tool: str
    correlation_id: str
    record_upid: Callable[[str], None] = field(default=_discard_upid, compare=False, repr=False)
    """Put the task Proxmox started in the audit record. Pass a validated UPID that is
    bound to this call's target, as soon as there is one (`TaskTracker.follow` does)."""
    guests: CallGuests | None = field(default=None, compare=False, repr=False)
    """This call's guest snapshot source (SR-41). A list handler passes
    ``await pool_view(env.guests, env.settings)`` to `build_page` / `filter_by_allowlist`;
    it lives for this one call and is never kept."""


# ---------------------------------------------------------------- specs

Handler = Callable[..., Awaitable[object]]
PromptFacts = Callable[[Settings, Mapping[str, object], CallGuests], Awaitable[Mapping[str, str]]]
"""``(settings, validated arguments, the call's guest snapshot source) -> facts``. Whatever it
raises refuses the call before the question is put (nothing is sent)."""


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """A validated tool declaration."""

    name: str
    tier: Tier
    description: str
    annotations: ToolAnnotations
    targets: Mapping[str, TargetKind]
    handler: Handler
    signature: inspect.Signature
    """Handler signature without the `ToolEnv` parameter, annotations resolved."""
    audit_params: tuple[str, ...]
    derived_vmids: Mapping[str, Callable[[Any], object]] = field(default_factory=dict)
    """Parameter name -> extractor of the guest VMID it refers to (``vmid_from``)."""
    optional_targets: frozenset[str] = frozenset()
    """Targets typed ``X | None`` with default ``None`` (read tier only, D-14). Policy checks
    them only when the argument is given; otherwise the handler filters its output."""
    guest_required: bool = False
    """Every ``vmid_from`` extractor must return one guest, with or without allowlists: a
    call about a node-level or multi-guest item is refused at step 2 (SR-42, K-4)."""
    precheck: Callable[[Settings, Mapping[str, object]], None] | None = None
    """Step-2 argument check beyond the allowlists; it raises to refuse (SR-42)."""
    requires_switch: str | None = None
    """Name of a boolean setting (one of `SWITCH_NAMES`) that must be true for the tool to be
    registered at all; with it off the tool is absent from ``tools/list`` (T-170b)."""
    prompt_facts: PromptFacts | None = None
    """Destructive tools only: fixed facts read before the question is put to the human (a
    template flag, T-257). The values are enum-like strings the hook composes itself."""

    @property
    def mutating(self) -> bool:
        return self.tier is not Tier.READ

    @property
    def destructive(self) -> bool:
        return self.tier is Tier.DESTRUCTIVE


def _unwrap_annotated(ann: object) -> object:
    while typing.get_origin(ann) is typing.Annotated:
        ann = typing.get_args(ann)[0]
    return ann


def _split_optional(ann: object) -> tuple[object, bool]:
    """``(base, True)`` for ``X | None`` (exactly one non-None member), else ``(base, False)``."""
    ann = _unwrap_annotated(ann)
    if typing.get_origin(ann) in (typing.Union, types.UnionType):
        members = typing.get_args(ann)
        rest = [m for m in members if m is not type(None)]
        if len(rest) == 1 and len(members) == 2:
            return _unwrap_annotated(rest[0]), True
    return ann, False


def _is_collection(ann: object) -> bool:
    ann = _unwrap_annotated(ann)
    origin = typing.get_origin(ann)
    if origin in _COLLECTION_ORIGINS or ann in _COLLECTION_ORIGINS:
        return True
    if origin in (typing.Union, types.UnionType):
        return any(_is_collection(a) for a in typing.get_args(ann))
    return isinstance(ann, type) and issubclass(ann, list | tuple | set | frozenset | dict)


def _check_description(name: str, description: object) -> str:
    if not isinstance(description, str) or not description.strip():
        raise ToolDeclarationError(f"{name}: description must be a non-empty string")
    if len(description) > _DESCRIPTION_MAX or not _DESCRIPTION_RE.fullmatch(description):
        raise ToolDeclarationError(
            f"{name}: description must be at most {_DESCRIPTION_MAX} printable ASCII characters"
        )
    low = description.lower()
    for phrase in _DESCRIPTION_DENYLIST:
        if phrase in low:
            raise ToolDeclarationError(f"{name}: description contains forbidden text {phrase!r}")
    return description


def _check_annotations(
    name: str, tier: Tier, *, read_only: bool, destructive: bool, open_world: bool
) -> None:
    if open_world is not False:
        raise ToolDeclarationError(f"{name}: open_world must be False")
    if tier is Tier.READ and (read_only is not True or destructive is not False):
        raise ToolDeclarationError(f"{name}: read tools must be read_only=True, destructive=False")
    if tier is not Tier.READ and read_only is not False:
        raise ToolDeclarationError(f"{name}: tools above read are mutating: read_only=False")
    if tier is Tier.DESTRUCTIVE and destructive is not True:
        raise ToolDeclarationError(f"{name}: destructive-tier tools need destructive=True")


def _handler_signature(
    name: str, handler: Handler, targets: Mapping[str, TargetKind], *, mutating: bool
) -> tuple[inspect.Signature, tuple[str, ...], frozenset[str]]:
    if not inspect.iscoroutinefunction(handler):
        raise ToolDeclarationError(f"{name}: handler must be an async function")
    try:
        hints = typing.get_type_hints(handler, include_extras=True)
    except (NameError, TypeError) as exc:
        raise ToolDeclarationError(f"{name}: handler annotations cannot be resolved") from exc
    params = list(inspect.signature(handler).parameters.values())
    if not params or hints.get(params[0].name) is not ToolEnv:
        raise ToolDeclarationError(f"{name}: first handler parameter must be `env: ToolEnv`")
    rest: list[inspect.Parameter] = []
    audit: list[str] = []
    for p in params[1:]:
        if p.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
            raise ToolDeclarationError(f"{name}: *args/**kwargs are not allowed")
        if p.name == _CONTEXT_PARAM or p.name.startswith("_"):
            raise ToolDeclarationError(f"{name}: parameter name {p.name!r} is reserved")
        if p.name not in hints:
            raise ToolDeclarationError(f"{name}: parameter {p.name!r} needs a type annotation")
        ann = hints[p.name]
        if ann is Any or _unwrap_annotated(ann) is object:
            raise ToolDeclarationError(f"{name}: parameter {p.name!r} must not be Any/object")
        rest.append(p.replace(annotation=ann))
        base = _unwrap_annotated(ann)
        if isinstance(base, type) and issubclass(base, _AUDITED_TYPES):
            audit.append(p.name)
    by_name = {p.name: p for p in rest}
    if mutating and not targets:
        raise ToolDeclarationError(f"{name}: mutating tools must declare a target")
    optional: set[str] = set()
    for param, kind in targets.items():
        if kind not in _TARGET_TYPES:
            raise ToolDeclarationError(f"{name}: unknown target kind {kind!r}")
        if param not in by_name:
            raise ToolDeclarationError(f"{name}: target {param!r} is not a handler parameter")
        ann = by_name[param].annotation
        if _is_collection(ann):
            raise ToolDeclarationError(f"{name}: target {param!r} must be a single value (SR-18)")
        base, is_optional = _split_optional(ann)
        if base is not _TARGET_TYPES[kind]:
            raise ToolDeclarationError(
                f"{name}: target {param!r} must be typed {_TARGET_TYPES[kind].__name__}"
                f" (or {_TARGET_TYPES[kind].__name__} | None on a read tool)"
            )
        if is_optional:
            if mutating:
                raise ToolDeclarationError(
                    f"{name}: mutating tools take required targets only; "
                    f"target {param!r} must not be optional (SR-18)"
                )
            if by_name[param].default is not None:
                raise ToolDeclarationError(
                    f"{name}: optional target {param!r} must default to None"
                )
            optional.add(param)
    for p in rest:
        base, _ = _split_optional(p.annotation)
        if base in _TARGET_TYPES.values() and p.name not in targets:
            raise ToolDeclarationError(
                f"{name}: parameter {p.name!r} is a node/VMID and must be declared in targets"
            )
    for param in targets:
        if param not in audit:
            audit.append(param)
    return inspect.Signature(rest), tuple(audit), frozenset(optional)


def _check_echo(
    name: str, tier: Tier, signature: inspect.Signature, audit: tuple[str, ...]
) -> None:
    """Destructive tools echo their target (T-116); ``confirm`` is reserved for that."""
    echo = signature.parameters.get(CONFIRM_PARAM)
    if tier is not Tier.DESTRUCTIVE:
        if echo is not None:
            raise ToolDeclarationError(
                f"{name}: {CONFIRM_PARAM!r} is reserved for destructive tools"
            )
        return
    if (
        echo is None
        or echo.annotation != ConfirmEcho
        or echo.default is not inspect.Parameter.empty
    ):
        raise ToolDeclarationError(
            f"{name}: destructive tools need a required `{CONFIRM_PARAM}: ConfirmEcho`"
        )
    if name not in CONFIRM_FORMATS or not required_params(name) <= set(audit):
        raise ToolDeclarationError(
            f"{name}: needs a canonical string in target_guard.CONFIRM_FORMATS and "
            "validated parameters for each of its fields"
        )


H = TypeVar("H", bound=Handler)


class ToolRegistry:
    """Holds tool declarations. Production tools use the module-level `REGISTRY`."""

    def __init__(self, allowed_names: Iterable[str] = KNOWN_TOOL_NAMES) -> None:
        self._allowed = frozenset(allowed_names)
        self._specs: dict[str, ToolSpec] = {}

    @property
    def specs(self) -> tuple[ToolSpec, ...]:
        return tuple(self._specs.values())

    def get(self, name: str) -> ToolSpec | None:
        return self._specs.get(name)

    def tool(
        self,
        name: str,
        *,
        tier: Tier,
        description: str,
        read_only: bool,
        destructive: bool,
        idempotent: bool,
        open_world: bool,
        targets: Mapping[str, TargetKind] | None = None,
        vmid_from: Mapping[str, Callable[[Any], object]] | None = None,
        guest_required: bool = False,
        precheck: Callable[[Settings, Mapping[str, object]], None] | None = None,
        title: str | None = None,
        requires_switch: str | None = None,
        prompt_facts: PromptFacts | None = None,
    ) -> Callable[[H], H]:
        """Declare a tool; see the module docstring for the rules. Returns the handler unchanged.

        *targets* maps handler parameter names to ``"node"`` / ``"vmid"``. Policy checks
        every target against the allowlists before the handler runs (SR-12).

        A target may be optional (D-14): typed ``NodeName | None`` or ``VMID | None``
        with default ``None``, on a read-tier tool only (mutating tools need at least one
        required target, SR-18; this is enforced at declaration). When the argument is
        given, it is checked exactly like a required target: `TargetNotAllowed`, no
        request. When it is absent, policy has nothing to check, so the handler **must**
        filter its list output with `filter_by_allowlist` (or `build_page`, which does).
        Handlers must not re-implement the given-argument check.

        *vmid_from* maps a handler parameter that refers to a guest without being a VMID
        (a task ID) to an extractor returning that guest's VMID, or None if it refers to
        none. Policy allowlist-checks the result like a ``vmid`` target; an extractor that
        raises refuses the call (fail closed).

        *guest_required* (needs *vmid_from*) refuses a call whose extractor returns None,
        even when no VMID or pool allowlist is set (a node-level task is never a guest's).
        *precheck* is called with the settings and the validated arguments at step 2,
        with the allowlist checks; whatever it raises refuses the call (`TargetNotAllowed`
        unless it raised a `PolicyDenied`).

        *requires_switch* names a boolean setting that must be true for the tool to be
        registered (`register_enabled`); the handler's own precheck still refuses when the
        switch is off, so a gate bug alone does not expose the tool (T-170b).

        *prompt_facts* (destructive tools) reads fixed facts the confirmation shows, after the
        mutation hooks and before the question (T-257).
        """
        if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
            raise ToolDeclarationError("tool name must match pve_[a-z][a-z0-9_]*")
        if name not in self._allowed:
            raise ToolDeclarationError(f"{name}: not in the static tool-name allowlist")
        if name in self._specs:
            raise ToolDeclarationError(f"{name}: declared twice")
        if not isinstance(tier, Tier):
            raise ToolDeclarationError(f"{name}: tier must be a Tier")
        for flag in (read_only, destructive, idempotent, open_world):
            if not isinstance(flag, bool):
                raise ToolDeclarationError(f"{name}: annotation hints must be bool")
        desc = _check_description(name, description)
        _check_annotations(
            name, tier, read_only=read_only, destructive=destructive, open_world=open_world
        )
        if title is not None:
            _check_description(name, title)
        target_map = dict(targets or {})
        derived = dict(vmid_from or {})
        if guest_required and not derived:
            raise ToolDeclarationError(f"{name}: guest_required needs vmid_from")
        if precheck is not None and not callable(precheck):
            raise ToolDeclarationError(f"{name}: precheck must be callable")
        if requires_switch is not None and requires_switch not in SWITCH_NAMES:
            raise ToolDeclarationError(
                f"{name}: requires_switch must be one of {sorted(SWITCH_NAMES)}"
            )
        for fn in derived.values():
            if not callable(fn):
                raise ToolDeclarationError(f"{name}: vmid_from extractors must be callable")
        if prompt_facts is not None and (
            not callable(prompt_facts) or tier is not Tier.DESTRUCTIVE
        ):
            raise ToolDeclarationError(f"{name}: prompt_facts is for destructive tools")

        def decorator(handler: H) -> H:
            sig, audit, optional = _handler_signature(
                name, handler, target_map, mutating=tier is not Tier.READ
            )
            _check_echo(name, tier, sig, audit)
            for param in derived:
                if param not in sig.parameters or param in target_map:
                    raise ToolDeclarationError(
                        f"{name}: vmid_from parameter {param!r} must be a handler parameter"
                        " that is not a target"
                    )
            self._specs[name] = ToolSpec(
                name=name,
                tier=tier,
                description=desc,
                annotations=ToolAnnotations(
                    title=title,
                    read_only_hint=read_only,
                    destructive_hint=destructive,
                    idempotent_hint=idempotent,
                    open_world_hint=False,
                ),
                targets=target_map,
                handler=handler,
                signature=sig,
                audit_params=audit,
                derived_vmids=derived,
                optional_targets=optional,
                guest_required=guest_required,
                precheck=precheck,
                requires_switch=requires_switch,
                prompt_facts=prompt_facts,
            )
            return handler

        return decorator


REGISTRY: Final = ToolRegistry()
"""The production tool registry."""


# ---------------------------------------------------------------- mutation hooks


@dataclass(frozen=True, slots=True)
class MutationRequest:
    """What a ``pre_mutation`` hook or `Confirmer` sees. Contains validated values only."""

    spec: ToolSpec
    args: Mapping[str, object]
    """Validated identifier arguments (the audited ones)."""
    target: str
    correlation_id: str
    settings: Settings
    client_supports_elicitation: bool
    context: Context[Any, Any] | None = field(default=None, compare=False, repr=False)
    """The MCP request context, for elicitation (T-100)."""
    arguments: Mapping[str, object] = field(default_factory=dict, repr=False)
    """All the validated tool arguments, to tie a confirmation to this exact call and to
    describe a configuration change. Holds free text: never log or audit it."""
    facts: Mapping[str, str] = field(default_factory=dict, repr=False)
    """Fixed facts for the question (`ToolSpec.prompt_facts`): server-composed, enum-like."""


Release = Callable[[], None]
"""Gives back what a hook took for one call. Synchronous, so cancellation cannot skip it."""

PreMutationHook = Callable[[MutationRequest], Awaitable[Release | None]]
"""Runs before a mutating request; raises a `ProxmoxMCPError` (e.g. `RateLimited`) to refuse.

May return a `Release`, which `Policy.call` runs once when the call ends."""

Confirmer = Callable[[MutationRequest], Awaitable[bool | InputRequiredResult]]
"""Asks the human (MCP elicitation, `confirm.py`). True only on explicit acceptance.

An `InputRequiredResult` puts the question to the client (MCP 2026-07-28); the tool call
returns it and nothing is sent."""


class MutationRateLimiter:
    """Sliding one-minute window plus a per-session budget (SR-17). ``0`` blocks all mutations.

    Usable directly as a ``pre_mutation`` hook. A call the limiter refuses does
    not consume quota; one refused by a later step does. The clock is injectable for tests.
    """

    def __init__(
        self,
        per_minute: int,
        per_session: int,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if per_minute < 0 or per_session < 0:
            raise ValueError("limits must be >= 0")
        self._per_minute = per_minute
        self._per_session = per_session
        self._clock = clock
        self._window: collections.deque[float] = collections.deque()
        self._used = 0

    @classmethod
    def from_settings(
        cls, settings: Settings, *, clock: Callable[[], float] = time.monotonic
    ) -> MutationRateLimiter:
        return cls(settings.mutations_per_minute, settings.mutations_per_session, clock=clock)

    @property
    def used(self) -> int:
        """Mutations allowed so far in this session."""
        return self._used

    def acquire(self) -> None:
        """Consume one mutation or raise `RateLimited`."""
        if self._per_minute == 0 or self._per_session == 0:
            raise RateLimited("Mutations are disabled by configuration.")
        if self._used >= self._per_session:
            raise RateLimited("Session mutation budget exhausted.")
        now = self._clock()
        while self._window and now - self._window[0] >= 60.0:
            self._window.popleft()
        if len(self._window) >= self._per_minute:
            raise RateLimited()
        self._window.append(now)
        self._used += 1

    async def __call__(self, request: MutationRequest) -> None:
        del request
        self.acquire()


def _supports_elicitation(ctx: Context[Any, Any] | None) -> bool:
    if ctx is None:
        return False
    try:
        caps = ctx.client_capabilities
    except (AttributeError, ValueError, RuntimeError):
        return False
    elicitation = None if caps is None else caps.elicitation
    # Form mode is needed. An empty capability object means form; URL mode alone does not.
    return elicitation is not None and (elicitation.form is not None or elicitation.url is None)


def _carries_answer(ctx: Context[Any, Any] | None) -> bool:
    """Whether a call outside the handshake versions has ``requestState`` or ``inputResponses``.

    The handshake versions have neither, so what a client puts there is ignored.
    """
    if ctx is None or ctx.protocol_version in HANDSHAKE_PROTOCOL_VERSIONS:
        return False
    return ctx.request_state is not None or ctx.input_responses is not None


async def confirm_destructive_gate(
    request: MutationRequest, confirmer: Confirmer | None
) -> Confirmation | InputRequiredResult:
    """SR-16 / D-01.5 decision for a destructive call; raises `Declined` to refuse.

    * client without form elicitation: ``require`` refuses; ``client`` proceeds.
    * client with it: the `Confirmer` must return True, in either mode; no
      confirmer installed refuses (fail closed).

    A `Confirmation` means go ahead and says who confirmed. An
    `InputRequiredResult` is the question still to be answered: the caller must
    return it and send nothing.
    """
    if not request.client_supports_elicitation:
        # A call that answers a question is never "a client that cannot be asked" (T-121).
        if request.settings.confirm_destructive is ConfirmMode.CLIENT and not _carries_answer(
            request.context
        ):
            return Confirmation.CLIENT
        raise Declined("Confirmation required, but the client does not support it.")
    if confirmer is None:
        raise Declined("Confirmation is not available on this server.")
    try:
        answer = await confirmer(request)
    except ProxmoxMCPError:
        raise
    except Exception:  # noqa: BLE001 - a failed confirmation is not an approval
        raise Declined() from None
    if isinstance(answer, InputRequiredResult):
        return answer
    if answer is not True:
        raise Declined()
    return Confirmation.ELICITATION


def changed_keys(arguments: Mapping[str, object]) -> tuple[str, ...]:
    """The configuration keys a call to a `CONFIG_UPDATE_TOOLS` tool sets.

    Every parameter of such a tool other than the target, the echo and ``digest``
    is one configuration key, ``None`` when it was not given.
    """
    return tuple(k for k, v in arguments.items() if k not in _NOT_CONFIG_KEYS and v is not None)


# ---------------------------------------------------------------- allowlist output filter


def filter_by_allowlist[T](
    items: Iterable[T],
    settings: Settings,
    *,
    node_of: Callable[[T], object] | None = None,
    vmid_of: Callable[[T], object] | None = None,
    guests: GuestSnapshot | None = None,
    pin_node: bool | None = None,
) -> list[T]:
    """Drop items outside the node/VMID/pool allowlists (SR-13, SR-41).

    The extracted values come from Proxmox and are re-validated; an item whose
    node or VMID is missing or invalid is dropped while that allowlist is set
    (fail closed). Without allowlists, items pass unchanged.

    **Pools (P-9).** With ``allowed_pools`` set, a guest-bound row (one with a *vmid_of*)
    is shown only if *guests*, the call's snapshot, puts its guest in an allowed pool; a
    guest missing from the snapshot, or listed twice, is dropped. If *guests* was not
    given the helper **raises** `InternalError` (a handler that forgot the pool source
    fails its first test, it does not leak). *pin_node* (default: when *node_of* is
    given) also requires the row's node to be the snapshot's node: right for a per-node
    guest list, wrong for a task or a volume, which may sit on another node than the
    guest does, so those pass ``pin_node=False``. The guest's current node must still pass
    ``allowed_nodes`` (T-160), so a list never shows what the matching get would refuse.
    """
    pools = settings.allowed_pools is not None
    if pools and vmid_of is not None and guests is None:
        raise InternalError()
    pin = (node_of is not None) if pin_node is None else pin_node
    if pin and node_of is None:
        raise InternalError()
    out: list[T] = []
    for item in items:
        if node_of is not None and settings.allowed_nodes is not None:
            try:
                node = NodeName(node_of(item))
            except ValueError:
                continue
            if not settings.node_allowed(node):
                continue
        if vmid_of is not None and (settings.allowed_vmids is not None or pools):
            try:
                vmid = VMID(vmid_of(item))
            except ValueError:
                continue
            if not settings.vmid_allowed(vmid):
                continue
            if pools:
                if guests is None:  # unreachable: checked above; narrows the type
                    raise InternalError()
                row_node = node_of(item) if (pin and node_of is not None) else None
                if not guests.admits(vmid, settings, node=row_node, pin_node=pin):
                    continue
        out.append(item)
    return out


# ---------------------------------------------------------------- unknown arguments (SR-09)

_UNKNOWN_ARGUMENTS: Final[contextvars.ContextVar[bool | None]] = contextvars.ContextVar(
    "proxmox_mcp_unknown_arguments", default=None
)
"""True while the current ``tools/call`` carries an argument its tool does not declare.

``None`` means the middleware did not check the call; the tool function then refuses it
(fail closed if the SDK stops calling the middleware or drops its context).
"""


def _closed_input_schemas(result: HandlerResult) -> HandlerResult:
    """The ``tools/list`` wire result with ``additionalProperties: false`` on every input.

    An unexpected result shape raises, so a changed SDK cannot silently drop it.
    """
    if not isinstance(result, dict):
        raise TypeError("unexpected tools/list result from the MCP SDK")
    tools = [
        {**tool, "inputSchema": {**tool["inputSchema"], "additionalProperties": False}}
        for tool in result["tools"]
    ]
    return {**result, "tools": tools}


def _strict_arguments(parameters: Mapping[str, frozenset[str]]) -> ServerMiddleware[Any]:
    """Server middleware that makes every tool's arguments closed (``extra="forbid"``).

    The SDK's argument model silently drops unknown names and has no option to refuse
    them. Middleware sees the raw ``arguments`` first: it flags the call, and
    `Policy.call` refuses it before any other step, so nothing is sent and no mutation
    quota is used. *parameters* maps each registered tool to its parameter names.
    """

    async def middleware(ctx: ServerRequestContext[Any, Any], call_next: CallNext) -> HandlerResult:
        if ctx.method == "tools/list":
            return _closed_input_schemas(await call_next(ctx))
        if ctx.method != "tools/call":
            return await call_next(ctx)
        params = ctx.params or {}
        name, arguments = params.get("name"), params.get("arguments")
        known = parameters.get(name) if isinstance(name, str) else None
        unknown = (
            known is not None and isinstance(arguments, Mapping) and not known.issuperset(arguments)
        )
        token = _UNKNOWN_ARGUMENTS.set(unknown)
        try:
            return await call_next(ctx)
        finally:
            _UNKNOWN_ARGUMENTS.reset(token)

    return middleware


# ---------------------------------------------------------------- policy / call wrapper


def _outcome_for(err: ProxmoxMCPError) -> Outcome:
    if isinstance(err, Declined):
        return Outcome.DECLINED
    if isinstance(err, RateLimited):
        return Outcome.RATE_LIMITED
    if isinstance(err, PolicyDenied | InputValidationError):
        return Outcome.DENIED
    return Outcome.ERROR


def _error_result(
    err: ProxmoxMCPError, *, include_untrusted_text: bool, audit_degraded: bool = False
) -> CallToolResult:
    payload = err.to_client(include_untrusted_text=include_untrusted_text)
    if audit_degraded:
        payload["audit_degraded"] = True
    return CallToolResult(
        content=[TextContent(type="text", text=json.dumps(payload, ensure_ascii=True))],
        structured_content=payload,
        is_error=True,
    )


def _success_payload(result: object) -> dict[str, object]:
    if isinstance(result, BaseModel):
        dumped = result.model_dump(mode="json", by_alias=True)
    elif isinstance(result, Mapping):
        dumped = dict(result)
    else:
        raise TypeError("tool handlers must return a pydantic model or a mapping")
    if not isinstance(dumped, dict):
        raise TypeError("tool output must serialize to an object")
    return dumped


def _target_label(spec: ToolSpec, args: Mapping[str, object]) -> str:
    # Space-separated audit label, not a URL path (SR-05 gate forbids path joins here).
    parts = [
        f"{kind}={args[p]}"
        for p, kind in spec.targets.items()
        if not (p in spec.optional_targets and args.get(p) is None)
    ]
    if spec.mutating:
        # The guest a derived argument (a task ID) names is a target too (K-9). An extractor
        # that fails adds nothing here; `check_targets` refuses the call.
        for param, extract in spec.derived_vmids.items():
            vmid: object = None
            try:
                vmid = extract(args[param])
            except Exception:  # noqa: BLE001 - refused at step 2
                _log.debug("no guest for the audit target", extra={"tool": spec.name})
            if vmid is not None:
                parts.append(f"vmid={vmid}")
    return " ".join(parts)


class Policy:
    """Per-server policy state: settings, client, audit, hooks and confirmer."""

    def __init__(
        self,
        settings: Settings,
        *,
        client: PolicyClient,
        audit: AuditLogger,
        pre_mutation: Iterable[PreMutationHook] | None = None,
        confirmer: Confirmer | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.settings = settings
        self.client = client
        self.audit = audit
        self.rate_limiter = MutationRateLimiter.from_settings(settings, clock=clock)
        self.pre_mutation: list[PreMutationHook] = [self.rate_limiter, *(pre_mutation or ())]
        """Hooks run in order for every mutating call. The rate limiter is always first (P-1);
        *pre_mutation* hooks, and later T-093/T-084/T-100 additions, run after it."""
        self.confirmer = confirmer

    # ---------------------------------------------------------- checks

    def check_tier(self, spec: ToolSpec) -> None:
        """SR-11: refuse a tool above the configured tier, even if it was somehow registered."""
        if not self.settings.tier.allows(spec.tier):
            raise TierNotEnabled()

    async def check_targets(
        self,
        spec: ToolSpec,
        args: Mapping[str, object],
        guests: CallGuests | None = None,
    ) -> None:
        """SR-12, SR-41: allowlist check for every given target, before any request to it.

        An optional target (D-14) that is absent (``None``) is skipped here; the
        handler filters its list output with `filter_by_allowlist` instead.

        With ``allowed_pools`` set, every guest the call names (a ``vmid`` target or a
        ``vmid_from`` guest) must be in an allowed pool, shown by *guests*, the call's
        snapshot (one ``/cluster/resources`` read, shared with the handler). A required
        ``vmid`` that comes with a ``node`` target must also be on that node. Anything
        that cannot be shown is `TargetNotAllowed`; nothing falls back to the node and
        VMID lists alone. A task that names no single guest is refused (P-13).
        """
        pools = self.settings.allowed_pools is not None
        given = {
            p: k
            for p, k in spec.targets.items()
            if not (p in spec.optional_targets and args.get(p) is None)
        }
        nodes = [args[p] for p, k in given.items() if k == "node"]
        vmids = [args[p] for p, k in given.items() if k == "vmid"]
        new_vmids = [args[p] for p, k in given.items() if k == "new_vmid"]
        pinned = {
            args[p] for p, k in given.items() if k == "vmid" and p not in spec.optional_targets
        }
        for param, extract in spec.derived_vmids.items():
            try:
                derived = extract(args[param])
            except Exception as exc:  # any extractor failure refuses (fail closed)
                raise TargetNotAllowed() from exc
            if derived is not None:
                vmids.append(derived)
            elif spec.guest_required or self.settings.allowed_vmids is not None or pools:
                # Not tied to exactly one guest (node-level or multi-guest task): with a
                # VMID or pool allowlist it could reveal other guests, so refuse
                # (T65-1, SR-12/13; a task with no guest has no pool, P-13).
                raise TargetNotAllowed()
        if spec.precheck is not None:
            try:
                spec.precheck(self.settings, args)
            except PolicyDenied:
                raise
            except Exception as exc:  # any failure refuses (fail closed)
                raise TargetNotAllowed() from exc
        for node in nodes:
            if not isinstance(node, str) or not self.settings.node_allowed(node):
                raise TargetNotAllowed()
        for vmid in vmids:
            if not isinstance(vmid, int) or not self.settings.vmid_allowed(vmid):
                raise TargetNotAllowed()
        for new in new_vmids:  # a guest that does not exist yet: the VMID list only (T-257)
            if not isinstance(new, int) or not self.settings.vmid_allowed(new):
                raise TargetNotAllowed()
        if pools:
            if vmids:
                snapshot = await (guests or CallGuests(self.client)).snapshot()
                node_arg = nodes[0] if len(nodes) == 1 else None
                for vmid in vmids:
                    snapshot.require(
                        int(typing.cast(int, vmid)),
                        self.settings,
                        node=node_arg if vmid in pinned and isinstance(node_arg, str) else None,
                    )
        elif vmids and not nodes and self.settings.allowed_nodes is not None:
            for vmid in vmids:
                located = NodeName(await self.client.locate_guest(VMID(vmid)))
                if not self.settings.node_allowed(located):
                    raise TargetNotAllowed()

    # ---------------------------------------------------------- call

    async def call(
        self, spec: ToolSpec, kwargs: Mapping[str, object], ctx: Context[Any, Any] | None
    ) -> CallToolResult | InputRequiredResult:
        """Run one tool call through every policy step.

        Returns a `CallToolResult`, or the confirmation question of a destructive call
        (`confirm_destructive_gate`).
        """
        releases: list[Release] = []
        try:
            with call_scope(spec.tier) as scope:
                return await self._call(spec, kwargs, ctx, releases, scope)
        finally:
            for release in reversed(releases):
                try:
                    release()
                except Exception:  # noqa: BLE001 - never replace the result of a done mutation
                    _log.error("mutation hook release failed", extra={"tool": spec.name})

    async def _call(
        self,
        spec: ToolSpec,
        kwargs: Mapping[str, object],
        ctx: Context[Any, Any] | None,
        releases: list[Release],
        scope: CallScope,
    ) -> CallToolResult | InputRequiredResult:
        cid = new_correlation_id()
        # A task ID is audited as its text (K-9); the dataclass would show as "<UPID>".
        audit_args = {
            p: v.raw if isinstance(v, UPID) else v
            for p, v in ((p, kwargs[p]) for p in spec.audit_params if p in kwargs)
        }
        changed = changed_keys(kwargs) if spec.name in CONFIG_UPDATE_TOOLS else None
        if changed is not None:
            audit_args["changed"] = changed  # names only, on every record of the call
        target = _target_label(spec, kwargs) if spec.targets else None
        tier = spec.tier.value
        guests = CallGuests(self.client, cid)  # this call's guest snapshot (SR-41), never kept
        # Steps 1-4: refusals before any request.
        confirming = False
        confirmation: Confirmation | None = None
        try:
            if _UNKNOWN_ARGUMENTS.get():
                # The names are the client's text: never echoed, logged or audited.
                raise InputValidationError("Unknown argument.", correlation_id=cid)  # noqa: TRY301
            self.check_tier(spec)
            await self.check_targets(spec, kwargs, guests)
            if CONFIRM_PARAM in spec.signature.parameters:
                check_confirm(spec.name, audit_args, kwargs.get(CONFIRM_PARAM), correlation_id=cid)
            if changed == ():
                raise InputValidationError("Nothing to change.", correlation_id=cid)  # noqa: TRY301
            if spec.mutating:
                request = MutationRequest(
                    spec=spec,
                    args=audit_args,
                    target=target or "",
                    correlation_id=cid,
                    settings=self.settings,
                    client_supports_elicitation=_supports_elicitation(ctx),
                    context=ctx,
                    arguments=dict(kwargs),
                )
                for hook in self.pre_mutation:
                    release = await hook(request)
                    if release is not None:
                        releases.append(release)
                if spec.destructive:
                    if spec.prompt_facts is not None:
                        request = dataclasses.replace(
                            request, facts=await spec.prompt_facts(self.settings, kwargs, guests)
                        )
                    confirming = True
                    decision = await confirm_destructive_gate(request, self.confirmer)
                    confirming = False
                    if isinstance(decision, InputRequiredResult):
                        # Raises if it cannot be written: then no question is put.
                        self.audit.confirmation_requested(
                            tool=spec.name,
                            tier=tier,
                            args=audit_args,
                            target=target,
                            correlation_id=cid,
                        )
                        return decision
                    confirmation = decision
                if self.settings.allowed_pools is not None:
                    # P-10: the pool was read before the guard, the confirmation (up to
                    # 120 s) and the audit write. Ask again, with a new read, as the last
                    # step before the request: a guest that left the pool meanwhile is
                    # refused here, with no `attempt` record and no request to it.
                    guests.renew()
                    await self.check_targets(spec, kwargs, guests)
        except asyncio.CancelledError:
            if confirming:
                self._audit_abandoned(spec, audit_args, target, cid)
            raise
        except Exception as exc:  # noqa: BLE001 - mapped at this single boundary (SR-22)
            err = to_client_error(exc, correlation_id=cid)
            self._log_error(spec, err)
            if spec.mutating:
                try:
                    self.audit.refused(
                        tool=spec.name,
                        tier=tier,
                        args=audit_args,
                        target=target,
                        correlation_id=err.correlation_id,
                        outcome=_outcome_for(err),
                        error=err,
                    )
                except Exception as audit_exc:  # noqa: BLE001
                    err = to_client_error(audit_exc, correlation_id=cid)
                    self._log_error(spec, err)
            return _error_result(err, include_untrusted_text=self.settings.include_untrusted_text)

        env = ToolEnv(
            client=self.client,
            settings=self.settings,
            tool=spec.name,
            correlation_id=cid,
            guests=guests,
        )
        if not spec.mutating:
            try:
                return self._success(await spec.handler(env, **kwargs))
            except Exception as exc:  # noqa: BLE001 - single boundary (SR-22)
                err = to_client_error(exc, correlation_id=cid)
                self._log_error(spec, err)
                return _error_result(
                    err, include_untrusted_text=self.settings.include_untrusted_text
                )

        # Step 5: audited mutation. The attempt record fails closed (D-07).
        try:
            call = self.audit.begin(
                tool=spec.name,
                tier=tier,
                args=audit_args,
                target=target,
                correlation_id=cid,
                confirmation=confirmation,
            )
        except Exception as exc:  # noqa: BLE001
            err = to_client_error(exc, correlation_id=cid)
            self._log_error(spec, err)
            return _error_result(err, include_untrusted_text=self.settings.include_untrusted_text)
        env = dataclasses.replace(env, record_upid=call.bind_upid)
        try:
            result = await spec.handler(env, **kwargs)
            payload = _success_payload(result)
        except asyncio.CancelledError:
            call.finish(Outcome.ERROR, http_status=scope.http_status)
            raise
        except Exception as exc:  # noqa: BLE001 - single boundary (SR-22)
            err = to_client_error(exc, correlation_id=cid)
            if scope.maybe_applied:
                err.mark_outcome_unknown()
            self._log_error(spec, err)
            degraded = call.finish(
                _outcome_for(err) if isinstance(err, PolicyDenied) else Outcome.ERROR,
                http_status=scope.http_status,  # else the error's own status
                error=err,
            )
            return _error_result(
                err,
                include_untrusted_text=self.settings.include_untrusted_text,
                audit_degraded=degraded,
            )
        degraded = call.finish(Outcome.SUCCESS, http_status=scope.http_status)
        if degraded:
            payload["audit_degraded"] = True
        return self._success(payload)

    def _audit_abandoned(
        self, spec: ToolSpec, args: Mapping[str, object], target: str | None, cid: str
    ) -> None:
        """``declined`` for a call cancelled before the confirmation was answered."""
        try:
            self.audit.refused(
                tool=spec.name,
                tier=spec.tier.value,
                args=args,
                target=target,
                correlation_id=cid,
                outcome=Outcome.DECLINED,
                error=Declined(correlation_id=cid),
            )
        except Exception as exc:  # noqa: BLE001 - the cancellation must still propagate
            self._log_error(spec, to_client_error(exc, correlation_id=cid))

    @staticmethod
    def _success(result: object) -> CallToolResult:
        payload = _success_payload(result)
        return CallToolResult(
            content=[TextContent(type="text", text=json.dumps(payload, ensure_ascii=True))],
            structured_content=payload,
        )

    @staticmethod
    def _log_error(spec: ToolSpec, err: ProxmoxMCPError) -> None:
        level = logging.WARNING if err.security_event else logging.INFO
        _log.log(
            level, "tool call refused or failed", extra={"tool": spec.name, **err.log_fields()}
        )

    def refuse_arguments(self, spec: ToolSpec | None, exc: ValidationError) -> CallToolResult:
        """The envelope for arguments the SDK refused to validate (field names only).

        Nothing of the rejected input or pydantic's text is returned, logged or audited. As
        before, a call refused by an argument type writes no audit record (SR-31, G-7).
        """
        cid = new_correlation_id()
        err = to_client_error(exc, correlation_id=cid)
        tool = spec.name if spec is not None else "unknown"
        _log.log(
            logging.INFO, "tool call refused or failed", extra={"tool": tool, **err.log_fields()}
        )
        return _error_result(err, include_untrusted_text=self.settings.include_untrusted_text)

    def refuse_unknown_tool(self) -> CallToolResult:
        """The envelope for a tool name that is not registered (no name, no list of tools).

        Nothing the caller supplied is returned, logged or audited. There is no tool to
        classify as mutating, so the audit record is one ``denied`` outcome with the tool
        and tier ``unknown`` and no arguments. If it cannot be written, the call is still
        answered with the envelope and the failure is logged: nothing was sent to Proxmox.
        """
        err = UnknownTool(correlation_id=new_correlation_id())
        _log.log(
            logging.WARNING,
            "tool call refused or failed",
            extra={"tool": "unknown", **err.log_fields()},
        )
        try:
            self.audit.refused(
                tool="unknown",
                tier="unknown",
                args={},
                correlation_id=err.correlation_id,
                outcome=Outcome.DENIED,
                error=err,
            )
        except Exception as exc:  # noqa: BLE001 - the refusal must still be answered
            failure = to_client_error(exc, correlation_id=err.correlation_id)
            _log.log(
                logging.ERROR,
                "tool call refused or failed",
                extra={"tool": "unknown", **failure.log_fields()},
            )
        return _error_result(err, include_untrusted_text=self.settings.include_untrusted_text)

    # ---------------------------------------------------------- MCP glue

    def make_tool_function(
        self, spec: ToolSpec
    ) -> Callable[..., Awaitable[CallToolResult | InputRequiredResult]]:
        """The function registered with the SDK: handler parameters plus the MCP context."""

        async def tool_fn(**kwargs: object) -> CallToolResult | InputRequiredResult:
            ctx = kwargs.pop(_CONTEXT_PARAM, None)
            if _UNKNOWN_ARGUMENTS.get() is None:
                err = PolicyDenied("Arguments were not checked; call refused.")
                self._log_error(spec, err)
                return _error_result(
                    err, include_untrusted_text=self.settings.include_untrusted_text
                )
            return await self.call(spec, kwargs, ctx if isinstance(ctx, Context) else None)

        params = [
            *spec.signature.parameters.values(),
            inspect.Parameter(
                _CONTEXT_PARAM, inspect.Parameter.KEYWORD_ONLY, annotation=Context, default=None
            ),
        ]
        sig = inspect.Signature(params, return_annotation=CallToolResult)
        tool_fn.__signature__ = sig  # type: ignore[attr-defined]
        tool_fn.__annotations__ = {
            **{p.name: p.annotation for p in params},
            "return": CallToolResult,
        }
        tool_fn.__name__ = spec.handler.__name__
        tool_fn.__qualname__ = spec.handler.__qualname__
        tool_fn.__doc__ = spec.description
        return tool_fn


class _ToolServer(MCPServer[Any]):
    """An ``MCPServer`` that answers an argument validation failure with the error envelope.

    The SDK validates arguments before the tool function runs, so `Policy.call` never sees
    a failure there, and the SDK's own text echoes the rejected value and a pydantic URL.
    `call_tool` catches that failure (a plain `ToolError` caused by a pydantic
    `ValidationError`) and hands it to *argument_refusal*, set by `register_enabled`.
    Anything else is raised unchanged.
    """

    argument_refusal: Callable[[str, ValidationError], CallToolResult] | None = None
    unknown_tool_refusal: Callable[[], CallToolResult] | None = None
    registered_names: frozenset[str] | None = None
    _registering: bool = False

    def add_tool(self, *args: Any, **kwargs: Any) -> None:  # noqa: ANN401 - the SDK signature
        """Refuse any tool that does not come from `register_enabled` (fail closed, SR-14).

        The SDK method is public; a tool added here, before or after startup, would sit
        outside the policy wrapper and the registry's tier filter. The decorator
        (`tool()`) goes through this method too.
        """
        if not self._registering:
            raise ConfigError("Tools are registered only by register_enabled() (SR-14).")
        # The guard covers the public SDK methods only. The private tool manager
        # (`_tool_manager`) is outside this boundary: code that reaches into it can add
        # a tool the guard never sees. Same trust as any code in this process (SR-14).
        super().add_tool(*args, **kwargs)

    def remove_tool(self, name: str) -> None:
        """Remove a tool and forget its name, so a later call gets the unknown-tool envelope."""
        super().remove_tool(name)
        if self.registered_names is not None:
            self.registered_names = self.registered_names - {name}

    async def call_tool(
        self, name: str, arguments: dict[str, Any], context: Context[Any, Any] | None = None
    ) -> CallToolResult | InputRequiredResult:
        # The SDK's own "unknown tool" text echoes the supplied name; answer first.
        names, unknown = self.registered_names, self.unknown_tool_refusal
        if names is not None and unknown is not None and name not in names:
            return unknown()
        try:
            return await super().call_tool(name, arguments, context)
        except ToolError as exc:
            cause = exc.__cause__
            refusal = self.argument_refusal
            if (
                refusal is None
                or isinstance(exc, UnexpectedToolError)
                or not isinstance(cause, ValidationError)
            ):
                raise
            return refusal(name, cause)


def create_server(name: str = "proxmox-mcp", version: str = "") -> MCPServer[Any]:
    """An ``MCPServer`` with the fixed-surface settings SR-33 needs (no subscriptions bus)."""
    return _ToolServer(name, version=version, subscriptions=False)


def _check_fixed_surface(server: MCPServer[Any]) -> None:
    # The SDK exposes no public accessor for these; fail closed if they move.
    lowlevel = getattr(server, "_lowlevel_server", None)
    handlers = getattr(lowlevel, "_request_handlers", None)
    resources = getattr(getattr(server, "_resource_manager", None), "_resources", None)
    templates = getattr(getattr(server, "_resource_manager", None), "_templates", None)
    prompts = getattr(getattr(server, "_prompt_manager", None), "_prompts", None)
    if not isinstance(handlers, Mapping) or resources is None or prompts is None:
        raise ConfigError("Cannot verify the MCP server surface (SDK internals changed).")
    if "subscriptions/listen" in handlers:
        raise ConfigError("MCP server must be created with subscriptions=False (SR-33).")
    if resources or templates or prompts:
        raise ConfigError("MCP server must not expose resources or prompts (SR-33).")


def register_enabled(
    server: MCPServer[Any],
    settings: Settings,
    *,
    client: PolicyClient,
    audit: AuditLogger,
    registry: ToolRegistry = REGISTRY,
    pre_mutation: Iterable[PreMutationHook] | None = None,
    confirmer: Confirmer | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> Policy:
    """Register the tools at or below ``settings.tier`` on *server* (SR-10); return the `Policy`.

    *pre_mutation* hooks are appended after the built-in rate limiter, which
    always runs first (P-1). Called once at startup; the tool set never
    changes afterwards (SR-14, SR-33).
    """
    _check_fixed_surface(server)
    if not isinstance(server, _ToolServer):
        raise ConfigError("MCP server must come from create_server().")
    if server.registered_names is not None:
        raise ConfigError("Tools were already registered on this MCP server.")
    policy = Policy(
        settings,
        client=client,
        audit=audit,
        pre_mutation=pre_mutation,
        confirmer=confirmer,
        clock=clock,
    )
    parameters: dict[str, frozenset[str]] = {}
    registered: dict[str, ToolSpec] = {}
    # Mark the server used before any tool is added: a failure midway must not allow a retry.
    server.registered_names = frozenset()
    server.middleware.append(_strict_arguments(parameters))
    server.argument_refusal = lambda tool, exc: policy.refuse_arguments(registered.get(tool), exc)
    server.unknown_tool_refusal = policy.refuse_unknown_tool
    for spec in registry.specs:
        if not settings.tier.allows(spec.tier):
            continue
        if spec.requires_switch is not None and getattr(settings, spec.requires_switch) is not True:
            continue
        parameters[spec.name] = frozenset(spec.signature.parameters)
        registered[spec.name] = spec
        server._registering = True  # the one door the add_tool guard leaves open
        try:
            server.add_tool(
                policy.make_tool_function(spec),
                name=spec.name,
                title=spec.annotations.title,
                description=spec.description,
                annotations=spec.annotations,
                structured_output=False,
            )
        finally:
            server._registering = False
    server.registered_names = frozenset(registered)
    return policy
