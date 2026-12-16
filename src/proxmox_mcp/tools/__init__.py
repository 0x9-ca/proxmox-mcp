"""The v1 tool modules and the pattern every tool follows (T-050).

The set of tool modules is fixed (`TOOL_MODULES`, the internal v1 project plan, section 4). They
are imported statically below, which runs their ``@REGISTRY.tool`` declarations;
`server.py` then registers the ones at or below the configured tier from
`REGISTRY` (SR-10). There is no dynamic discovery and no runtime registration
(SR-33). A new module needs Security review and an entry in `TOOL_MODULES`; a
test fails if the list and the files in this package disagree.

How to add a tool
-----------------
Work only in your own module (see the module list below) and its test file
``tests/tools/test_<module>_dev.py``. `cluster.py` and `server_status.py` are
the reference implementations.

1. **Name and endpoint.** The tool name must already be in
   `policy.KNOWN_TOOL_NAMES`. Every Proxmox call goes through an
   ``EndpointId`` from `endpoints.py`; if the endpoint you need is missing, stop
   and ask the manager. Do not add one: registry changes need Security sign-off
   (golden-file test). Never build a path or query string yourself; pass
   segments as keyword arguments to ``api.request``.

2. **Output model.** Declare one explicit model per tool (SR-25), built only from
   the `output.py` types. One record per Proxmox object, with defaults for
   fields that may be absent::

       class VmSummary(UntrustedRecord):          # unknown upstream fields are dropped
           vmid: int
           name: NameStr | None = None            # NameStr / ShortStr: sanitized + capped
           tags: TagList = []
           running: PveBool | None = None
           untrusted_text: VmText | None = None   # free text lives only here

       class VmText(UntrustedText):               # the only place FreeTextStr may appear
           description: FreeTextStr | None = None

       class VmList(ToolOutput):                  # top level: records, counts, flags only
           vms: Annotated[list[VmSummary], Field(max_length=LIST_ITEMS_HARD_MAX)]
           total: int
           truncated: bool
           dropped: int = 0                       # rows left out whole for an over-cap identifier

   ``ToolOutput`` adds the fixed ``_notice``. Plain ``str`` fields, extra
   validators, serializers, aliases and sensitive-looking names (``password``,
   ``token``, ``args``...) are refused when the class is defined. A bare string
   result (for example a name) goes in a record, not at the top level. Free text
   (descriptions, comments, log lines) is filled only when
   ``env.settings.include_untrusted_text`` is true; `from_upstream` and
   `_support.build_page` pass that flag, and the model must make
   ``untrusted_text`` optional so it can be absent.

3. **Declare the tool** on `REGISTRY` with every hint spelled out. The first
   parameter is ``env: ToolEnv``; ``node`` is ``NodeName`` and ``vmid`` is
   ``VMID`` and are named in ``targets`` so policy checks the allowlists before
   your handler runs (SR-12). Descriptions are static ASCII text: what the tool
   returns, and which limits apply. No instructions to the model, no runtime
   data, none of the phrases in ``policy._DESCRIPTION_DENYLIST``::

       @REGISTRY.tool(
           "pve_list_vms", tier=Tier.READ,
           description="List QEMU virtual machines with status and tags.",
           read_only=True, destructive=False, idempotent=True, open_world=False,
       )
       async def list_vms(env: ToolEnv) -> VmList:
           data = await api_client(env).request(
               EndpointId.CLUSTER_RESOURCES, params={"type": "vm"},
               correlation_id=env.correlation_id,
           )
           rows = [r for r in upstream_records(data) if r.get("type") == "qemu"]
           page = build_page(rows, VmSummary, env.settings, node_key="node", vmid_key="vmid")
           return VmList(
               vms=page.items, total=page.total, truncated=page.truncated, dropped=page.dropped
           )

4. **Lists** go through `_support.build_page`: allowlist filter first (SR-13),
   then the ``max_list_items`` cap with ``truncated``, ``total`` and ``dropped`` (SR-29), then
   a raw re-validation of every node/VMID Proxmox returned (SR-06, V-4). Do the
   same by hand for any other identifier you reuse in a later request: call
   ``revalidate_upstream(NodeName, raw_value)`` on the **raw** value, never on
   sanitized text.

5. **Errors.** Do not catch exceptions to build error results. Let
   `ProxmoxMCPError` subclasses propagate; the policy wrapper maps everything to
   a client-safe error with a correlation ID (SR-22). Never put Proxmox text in
   a message you write. Malformed upstream data is `UpstreamDataError` (the
   helpers raise it).

6. **Tests.** Use the fixtures in ``tests/tools/conftest.py``: a fake Proxmox,
   a real `ProxmoxClient` on its transport, and the production registry served
   through an MCP client. Cover the happy path, exact request paths, allowlist
   filtering, the list cap, hostile upstream strings, malformed upstream data,
   and that a refusal sends no request.

7. **Destructive tools** (``tier=Tier.DESTRUCTIVE``, ``destructive=True``).
   Confirmation, locking, rate limit and audit come from policy: the handler does
   not elicit, ask or check anything about confirmation, and it runs only after
   the human accepted (`confirm.py`, SR-16). What you add::

       from proxmox_mcp.target_guard import ConfirmEcho

       async def delete_vm(
           env: ToolEnv, node: NodeName, vmid: VMID, confirm: ConfirmEcho
       ) -> TaskStarted: ...

   * a required ``confirm: ConfirmEcho`` (declaration fails without it), with the
     expected form in the description (``target_guard.CONFIRM_FORMATS``). It is a
     wrong-target guard, **not** a security control, and must not be described as
     one. Policy checks it; the handler ignores it.
   * the parameter names ``node``, ``vmid``, ``snapname``, ``guest_type``, typed
     with their `validation` types: the question shows exactly these.
   * for the two configuration tools, every parameter other than ``node``,
     ``vmid``, ``confirm`` and ``digest`` is one config key, named as the key,
     with default ``None``. Declare each optional parameter (``digest`` too) with
     a non-Optional type, for example
     ``description: DescriptionText = None  # type: ignore[assignment]``: the SDK
     turns the text ``null`` (or JSON text) into a value for an Optional one, so
     a change is silently dropped (rule U-4). Policy refuses a call with none given, audits the
     names in ``args.changed`` and lists them in the question (values for ``int``
     and ``bool`` only); do not repeat any of that in the handler.
   * every value check belongs in the parameter types, which run before the
     question; a check left to the handler or `endpoints` runs after the human
     has approved.
   * state pre-checks in the handler: they run after the answer, so they see the
     state at the time of the change.
   * tests with an elicitation callback that approves
     (``ElicitResult(action="accept", content={"approve": True})``) and one that
     declines, in both ``Client(mode="legacy")`` and the default mode, asserting
     no request on refusal.

8. **Surface.** Update the golden ``tools/list`` snapshot and docs (TOOLS.md,
   SR-35 privileges) when your task says so; do not edit another module.
"""

from __future__ import annotations

from typing import Final

from proxmox_mcp.policy import REGISTRY as _POLICY_REGISTRY
from proxmox_mcp.policy import ToolRegistry
from proxmox_mcp.tools import (
    backup,
    clone,
    cluster,
    lxc_config,
    lxc_destroy,
    lxc_power,
    lxc_read,
    qemu_config,
    qemu_destroy,
    qemu_power,
    qemu_read,
    server_status,
    snapshots,
    storage,
    tasks,
)

__all__ = ["REGISTRY", "TOOL_MODULES"]

TOOL_MODULES: Final = (
    "server_status",
    "cluster",
    "qemu_read",
    "lxc_read",
    "storage",
    "tasks",
    "snapshots",
    "backup",
    "qemu_power",
    "lxc_power",
    "qemu_destroy",
    "lxc_destroy",
    "qemu_config",
    "lxc_config",
    "clone",
)
"""The fixed v1 tool modules. Several are empty stubs until their task."""

REGISTRY: Final[ToolRegistry] = _POLICY_REGISTRY
"""The production registry, populated by importing this package; pass it to ``register_enabled``."""

# Referenced so linters keep the import-for-effect list honest.
_IMPORTED: Final = (
    server_status,
    cluster,
    qemu_read,
    lxc_read,
    storage,
    tasks,
    snapshots,
    backup,
    qemu_power,
    lxc_power,
    qemu_destroy,
    lxc_destroy,
    qemu_config,
    lxc_config,
    clone,
)
