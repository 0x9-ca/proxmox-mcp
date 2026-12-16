"""Task read tools (T-054, T-080; SR-06, SR-07, SR-13, SR-24, SR-29, SR-30).

* ``pve_list_tasks``: tasks on one node, running ones too (``limit`` at most 500;
  with ``errors_only`` finished ones only). A running row shows ``running``. Tasks of
  guests outside the VMID allowlist are dropped before the cap; node-level
  tasks (no guest ID) are dropped too while a VMID allowlist is set. Every UPID
  Proxmox returns is re-validated raw, and its node must be the requested node.
* ``pve_get_task_status``: one task's status. The UPID is parsed before any
  request and its node must equal ``node``.
* ``pve_wait_for_task``: the same status, after waiting (bounded, see
  `task_tracker`) for the task to stop.
* ``pve_get_task_log``: a window of the task log (``limit`` at most 200 lines).
  Log lines are free text and are returned only under ``untrusted_text`` when
  ``include_untrusted_text`` is enabled; otherwise the tool returns the line
  count and a fixed notice that the text is disabled.

Exit text (``exitstatus``, and ``status`` on list rows) is classified by
`task_tracker.classify_exit_text` (T65-3): raw Proxmox text appears only under
``untrusted_text``.

Task and log tools never put Proxmox text in an error message. A malformed or
foreign-node UPID is refused before any request is sent.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Annotated, Final, Literal

from pydantic import Field, StrictBool

from proxmox_mcp.config import Settings, Tier
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.errors import PolicyDenied, UpstreamDataError
from proxmox_mcp.output import (
    LIST_ITEMS_HARD_MAX,
    NODE_ID_MAX,
    UPID_MAX,
    FreeTextStr,
    Label128Str,
    NodeIdStr,
    ShortStr,
    TaskIdStr,
    ToolOutput,
    UntrustedRecord,
    UntrustedText,
    UpidStr,
    cap_list,
)
from proxmox_mcp.policy import REGISTRY, ToolEnv, filter_by_allowlist
from proxmox_mcp.task_tracker import (
    DEFAULT_TIMEOUT_S,
    TaskHandle,
    TaskRef,
    TaskStatusRecord,
    WaitSeconds,
    classify_exit_text,
)
from proxmox_mcp.tools._support import (
    api_client,
    build_page,
    over_cap,
    pool_snapshot,
    tracker_for,
    upstream_records,
)
from proxmox_mcp.validation import (
    UPID,
    VMID,
    ListLimit,
    LogLimit,
    LogStart,
    NodeName,
    parse_upid,
    revalidate_upstream,
    upid_guest_vmid,
)

__all__ = [
    "STOPPABLE_TASK_TYPES",
    "TaskList",
    "TaskLog",
    "TaskLogLine",
    "TaskStatus",
    "TaskStatusRecord",
    "TaskStopRequested",
    "TaskSummary",
    "TaskWaitResult",
]

Count = Annotated[int, Field(ge=0)]

LOG_DISABLED_NOTICE: Final = "Task log text is disabled by server configuration."
LogDisabled = Literal["Task log text is disabled by server configuration."]


# ---------------------------------------------------------------- pve_list_tasks


class TaskSummaryText(UntrustedText):
    status: ShortStr | None = None


class TaskSummary(UntrustedRecord):
    """One entry of ``GET /nodes/{node}/tasks``."""

    upid: UpidStr
    node: NodeIdStr
    pid: Count | None = None
    pstart: Count | None = None
    starttime: Count | None = None
    endtime: Count | None = None
    type: ShortStr | None = None
    id: TaskIdStr | None = None
    user: Label128Str | None = None
    status: ShortStr | None = None
    untrusted_text: TaskSummaryText | None = None


class TaskList(ToolOutput):
    tasks: Annotated[list[TaskSummary], Field(max_length=LIST_ITEMS_HARD_MAX)]
    total: int
    truncated: bool
    dropped: int = 0
    """Rows that passed the allowlists and were left out whole for an over-cap identifier."""


def _task_vmid(record: Mapping[str, object]) -> object:
    """The guest a task belongs to, from its UPID: `upid_guest_vmid`, as in the by-ID tools.

    The decision uses the same input as the get routes (the UPID), never the row's own
    ``id``. ``None`` (no single guest), an out-of-range numeric ID and an invalid UPID
    (``ValueError``) are all invalid for `filter_by_allowlist`, so such tasks are dropped
    while a VMID allowlist is set.
    """
    return upid_guest_vmid(record.get("upid"))


def _check_id_matches_upid(record: Mapping[str, object]) -> None:
    """A row whose ``id`` differs from its UPID's task ID is invalid upstream data (SR-13).

    Rows with an unparseable UPID are left to the later UPID re-validation.
    """
    try:
        task_id = parse_upid(record.get("upid")).task_id
    except ValueError:
        return
    ident = record.get("id")
    if (task_id if ident is None else ident) != task_id:
        raise UpstreamDataError()


def _over_cap_task(record: Mapping[str, object]) -> bool:
    return over_cap(record.get("upid"), UPID_MAX) or over_cap(record.get("node"), NODE_ID_MAX)


def _guest_id_valid(record: Mapping[str, object]) -> bool:
    """False for a task whose numeric ID is no valid VMID: the by-ID tools refuse it.

    An unparseable UPID is not judged here; it fails the call in `TaskRef.from_upstream`.
    """
    try:
        upid_guest_vmid(record.get("upid"))
    except ValueError:
        try:
            parse_upid(record.get("upid"))
        except ValueError:
            return True
        return False
    return True


@REGISTRY.tool(
    "pve_list_tasks",
    tier=Tier.READ,
    description=(
        "List tasks on one node: running tasks first, then finished tasks, newest first. "
        "Optionally only finished tasks that failed, or the tasks of one guest. At most 500 "
        "tasks per call. Tasks of guests outside the server's allowlist are not returned."
    ),
    read_only=True,
    destructive=False,
    idempotent=True,
    open_world=False,
    targets={"node": "node", "vmid": "vmid"},  # vmid optional (D-14)
)
async def list_tasks(
    env: ToolEnv,
    node: NodeName,
    limit: ListLimit = 50,
    start: LogStart = 0,
    vmid: VMID | None = None,
    errors_only: StrictBool = False,
) -> TaskList:
    params: dict[str, str | int | bool] = {"limit": limit, "start": start}
    if vmid is not None:
        params["vmid"] = int(vmid)
    if errors_only:
        # No `source`: a running task has no exit status yet, so Proxmox would count it as
        # failed and return it with the finished ones (T-162).
        params["errors"] = True
    else:
        params["source"] = "all"  # running tasks too, so a hung one can be found (SR-42 7)
    data = await api_client(env).request(
        EndpointId.TASK_LIST, params=params, correlation_id=env.correlation_id, node=node
    )
    records = upstream_records(data)
    kept = filter_by_allowlist(
        records,
        env.settings,
        node_of=lambda r: r.get("node"),
        vmid_of=_task_vmid,
        guests=await pool_snapshot(env),
        # A task ran on the node it is listed on, which need not be the guest's node now, so
        # the two are not compared. Under pools the guest's current node must still pass
        # allowed_nodes (T-160): pve_get_task_status refuses such a task, so it is not listed.
        pin_node=False,
    )
    # A task the by-ID tools would refuse is not listed either, with or without an
    # allowlist: whatever the list shows can be fetched (T65-1).
    kept = [r for r in kept if _guest_id_valid(r)]
    # The id check runs only on rows in scope, on all of them (also those past the cap, which
    # paging reaches), before the cap. A row outside scope is never looked at, so it cannot
    # change the answer or the error. An over-cap row is left out below and is exempt.
    for record in kept:
        if not _over_cap_task(record):
            _check_id_matches_upid(record)
    capped = cap_list(kept, env.settings.max_list_items)
    rows: list[dict[str, object]] = []
    left_out = 0
    for record in capped["items"]:
        if _over_cap_task(record):
            # A task ID or node name over its cap cannot be one: the row is left out whole.
            # It passed the allowlists, so total still counts it.
            left_out += 1
            continue
        revalidate_upstream(NodeName, record.get("node"))
        if str(record.get("node")) != str(node):
            raise UpstreamDataError()
        ref = TaskRef.from_upstream(record.get("upid"), node=node, vmid=None)
        # A running task has no end time and no exit status (Proxmox writes "RUNNING" there).
        # The word shown is the server's own; with an end time, "RUNNING" is an error text.
        shown: str | None
        raw: str | None
        if record.get("endtime") is None and record.get("status") in (None, "RUNNING"):
            shown, raw = "running", None
        else:
            exit_text = classify_exit_text(record.get("status"))
            shown, raw = exit_text.shown, exit_text.raw
        rows.append(
            {
                **record,
                "upid": ref.upid.raw,
                "status": shown,
                # Always replaces any upstream key of this name (T65-3).
                "untrusted_text": None if raw is None else {"status": raw},
            }
        )
    page = build_page(rows, TaskSummary, env.settings, left_out_before=left_out)
    return TaskList(
        tasks=page.items,
        total=capped["total"],
        truncated=capped["truncated"],
        dropped=page.dropped,
    )


# ---------------------------------------------------------------- pve_get_task_status


class TaskStatus(ToolOutput):
    task: TaskStatusRecord


@REGISTRY.tool(
    "pve_get_task_status",
    tier=Tier.READ,
    description=(
        "Get the status of one task by its task ID: running or stopped, and the exit status "
        "when finished. The task ID must belong to the given node."
    ),
    read_only=True,
    destructive=False,
    idempotent=True,
    open_world=False,
    targets={"node": "node"},
    vmid_from={"upid": upid_guest_vmid},  # a task on a disallowed guest is refused (SR-12)
)
async def get_task_status(env: ToolEnv, node: NodeName, upid: UPID) -> TaskStatus:
    ref = TaskRef.from_argument(upid, node=node)
    return TaskStatus(task=await tracker_for(env).status(ref))


# ---------------------------------------------------------------- pve_wait_for_task


class TaskWaitResult(ToolOutput):
    task: TaskStatusRecord
    timed_out: bool
    """The task was still running when the wait ended."""


@REGISTRY.tool(
    "pve_wait_for_task",
    tier=Tier.READ,
    description=(
        "Wait until one task has stopped, for at most timeout_s seconds (default 60, maximum "
        "300), and return its status as pve_get_task_status does. A task still running at the "
        "end is returned with status running and timed_out true. The task ID must belong to "
        "the given node."
    ),
    read_only=True,
    destructive=False,
    idempotent=True,
    open_world=False,
    targets={"node": "node"},
    vmid_from={"upid": upid_guest_vmid},  # same allowlist rule as pve_get_task_status
)
async def wait_for_task(
    env: ToolEnv, node: NodeName, upid: UPID, timeout_s: WaitSeconds = DEFAULT_TIMEOUT_S
) -> TaskWaitResult:
    ref = TaskRef.from_argument(upid, node=node)
    outcome = await tracker_for(env).await_task(ref, timeout_s)
    return TaskWaitResult(task=outcome.record, timed_out=outcome.timed_out)


# ---------------------------------------------------------------- pve_get_task_log


class TaskLogText(UntrustedText):
    text: FreeTextStr


class TaskLogLine(UntrustedRecord):
    n: Count
    untrusted_text: TaskLogText | None = None


class TaskLogTask(UntrustedRecord):
    upid: UpidStr
    node: NodeIdStr


class TaskLog(ToolOutput):
    task: TaskLogTask
    start: Count
    limit: Count
    line_count: Count
    """Lines Proxmox returned in this window (at most ``limit``)."""
    truncated: bool
    """More lines came back than were asked for; the extra lines were dropped."""
    text_included: bool
    text_disabled: LogDisabled | None = None
    lines: Annotated[list[TaskLogLine], Field(max_length=200)]


@REGISTRY.tool(
    "pve_get_task_log",
    tier=Tier.READ,
    description=(
        "Get a window of one task's log: start line and a limit of at most 200 lines. The "
        "log text is returned only when free-text output is enabled; otherwise only the "
        "line count is returned. The task ID must belong to the given node."
    ),
    read_only=True,
    destructive=False,
    idempotent=True,
    open_world=False,
    targets={"node": "node"},
    vmid_from={"upid": upid_guest_vmid},  # a task on a disallowed guest is refused (SR-12)
)
async def get_task_log(
    env: ToolEnv, node: NodeName, upid: UPID, start: LogStart, limit: LogLimit
) -> TaskLog:
    parsed = TaskRef.from_argument(upid, node=node).upid
    data = await api_client(env).request(
        EndpointId.TASK_LOG,
        params={"start": start, "limit": limit},
        correlation_id=env.correlation_id,
        node=node,
        upid=parsed,
    )
    entries = upstream_records(data)
    include = env.settings.include_untrusted_text
    lines: list[TaskLogLine] = []
    for entry in entries[:limit]:
        number, text = entry.get("n"), entry.get("t")
        if isinstance(number, bool) or not isinstance(number, int) or not isinstance(text, str):
            raise UpstreamDataError()
        row = TaskLogLine.from_upstream(
            {"n": number, "untrusted_text": {"text": text}}, include_untrusted_text=include
        )
        lines.append(row)
    return TaskLog(
        task=TaskLogTask(upid=parsed.raw, node=str(node)),
        start=start,
        limit=limit,
        line_count=len(lines),
        truncated=len(entries) > limit,
        text_included=include,
        text_disabled=None if include else LOG_DISABLED_NOTICE,
        lines=lines if include else [],
    )


# ---------------------------------------------------------------- pve_stop_task

STOPPABLE_TASK_TYPES: Final = frozenset(
    {
        "qmstart",
        "qmshutdown",
        "qmreboot",
        "qmpause",
        "qmresume",
        "vzstart",
        "vzshutdown",
        "vzreboot",
    }
)
"""The only task types `pve_stop_task` aborts (K-3): an exact lookup of the UPID's raw type, no
prefix, no pattern. Everything else is refused: stop, snapshot, rollback, delete, backup,
clone, restore, migrate, HA and every node task. Widening it needs a Security review.
A suspend with ``todisk=0`` is a ``qmpause`` task; ``qmsuspend`` (the to-disk hibernate) is
never started by this server, so it is refused (T-162)."""


_NEVER_STOPPED_TASK_TYPES: Final = frozenset({"vzdump", "qmclone", "vzclone"})
"""Backups and clones (T-258, BK-15): refused with their own text, exact match. A running
backup holds the node's backup lock and a stop leaves a half-written file, so the server leaves
the decision to a person in the Proxmox web interface."""

NEVER_STOPPED_TEXT: Final = (
    "Backup and clone tasks cannot be stopped by this server. Stop the task in the Proxmox "
    "web interface, or wait for it to finish."
)


def _check_stoppable(settings: Settings, upid: UPID, node: object) -> None:
    """The step-2 rules of `pve_stop_task` on a parsed UPID: refuse with `PolicyDenied`.

    The task must be on *node* (K-6), be one of this server's own token (K-5), be of an allowed
    type (K-3). Messages never repeat the UPID. There is no length check (K-7): the argument
    schema refuses a UPID over `UPID_ARGUMENT_MAX_LEN`, which equals `UPID_MAX`, before any
    precheck or handler runs, so a UPID that gets here always fits an output string.
    """
    if upid.node != node:
        raise PolicyDenied("The task belongs to a different node.")  # noqa: TRY003
    if upid.task_id.startswith("0"):  # "0100" is not the canonical name of guest 100
        raise PolicyDenied("The task ID names no valid guest.")  # noqa: TRY003
    if upid.user != str(settings.token_id):
        raise PolicyDenied("Only tasks started by this server's own API token can be stopped.")  # noqa: TRY003
    if upid.task_type in _NEVER_STOPPED_TASK_TYPES:
        raise PolicyDenied(NEVER_STOPPED_TEXT)
    if upid.task_type not in STOPPABLE_TASK_TYPES:
        raise PolicyDenied("This type of task cannot be stopped by this server.")  # noqa: TRY003


def _precheck_stop_task(settings: Settings, args: Mapping[str, object]) -> None:
    _check_stoppable(settings, parse_upid(args["upid"]), args["node"])


class TaskStopRequested(ToolOutput):
    """Proxmox accepted the request to abort a task. The task can still be running."""

    task: TaskHandle
    stop_requested: Literal[True]


@REGISTRY.tool(
    "pve_stop_task",
    tier=Tier.LIFECYCLE,
    description=(
        "Ask Proxmox to abort one running task that this server's own API token started: a "
        "start, shutdown, reboot, suspend or resume of one guest on the given node. Tasks of "
        "other users, tasks without a single guest, and other task types (backups, deletions, "
        "rollbacks, snapshots) are refused. The task can still be running when this call "
        "returns; read its status to confirm. Returns the task ID."
    ),
    read_only=False,
    destructive=True,
    idempotent=True,
    open_world=False,
    targets={"node": "node"},
    vmid_from={"upid": upid_guest_vmid},
    guest_required=True,  # a node-level task is refused even with no allowlist (K-4)
    precheck=_precheck_stop_task,
)
async def stop_task(env: ToolEnv, node: NodeName, upid: UPID) -> TaskStopRequested:
    ref = TaskRef.from_argument(upid, node=node)  # first: a foreign node sends nothing
    _check_stoppable(env.settings, ref.upid, node)
    env.record_upid(ref.upid.raw)  # the aborted task, on every record from here on
    # One DELETE, never retried, no query or body. The answer (null) is not read: any 2xx
    # means only that Proxmox accepted the request. A failure that may have been applied is
    # marked outcome_unknown by the call scope (K-11).
    await api_client(env).request(
        EndpointId.TASK_STOP, correlation_id=env.correlation_id, node=ref.node, upid=ref.upid
    )
    return TaskStopRequested(task=TaskHandle(upid=ref.upid.raw, node=ref.node), stop_requested=True)
