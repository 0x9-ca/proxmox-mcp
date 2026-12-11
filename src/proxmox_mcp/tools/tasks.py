"""Task read tools (T-054; SR-06, SR-07, SR-13, SR-24, SR-29).

* ``pve_list_tasks``: recent tasks on one node (``limit`` at most 500). Tasks of
  guests outside the VMID allowlist are dropped before the cap; node-level
  tasks (no guest ID) are dropped too while a VMID allowlist is set. Every UPID
  Proxmox returns is re-validated raw, and its node must be the requested node.
* ``pve_get_task_status``: one task's status. The UPID is parsed before any
  request and its node must equal ``node``. ``exitstatus`` is sanitized and
  capped, not free text.
* ``pve_get_task_log``: a window of the task log (``limit`` at most 200 lines).
  Log lines are free text and are returned only under ``untrusted_text`` when
  ``include_untrusted_text`` is enabled; otherwise the tool returns the line
  count and a fixed notice that the text is disabled.

Task and log tools never put Proxmox text in an error message. A malformed or
foreign-node UPID is refused before any request is sent.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Annotated, Final, Literal

from pydantic import Field

from proxmox_mcp.config import Tier
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.errors import UpstreamDataError
from proxmox_mcp.output import (
    LIST_ITEMS_HARD_MAX,
    SHORT_TEXT_MAX,
    FreeTextStr,
    NameStr,
    ShortStr,
    ToolOutput,
    UntrustedRecord,
    UntrustedText,
    cap_list,
)
from proxmox_mcp.policy import REGISTRY, ToolEnv, filter_by_allowlist
from proxmox_mcp.tools._support import api_client, build_page, upstream_mapping, upstream_records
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
    "TaskList",
    "TaskLog",
    "TaskLogLine",
    "TaskStatus",
    "TaskStatusRecord",
    "TaskSummary",
]

Count = Annotated[int, Field(ge=0)]

LOG_DISABLED_NOTICE: Final = "Task log text is disabled by server configuration."
LogDisabled = Literal["Task log text is disabled by server configuration."]


def _checked_upid(value: object, node: NodeName) -> str:
    """The raw UPID from Proxmox, re-validated against the requested node (SR-06).

    The result must also fit `ShortStr`, so a UPID is never returned clipped
    (a clipped UPID would name a different task).
    """
    upid = revalidate_upstream(lambda v: parse_upid(v, expected_node=node), value)
    if len(upid.raw) > SHORT_TEXT_MAX:
        raise UpstreamDataError()
    return upid.raw


# ---------------------------------------------------------------- pve_list_tasks


class TaskSummary(UntrustedRecord):
    """One entry of ``GET /nodes/{node}/tasks``."""

    upid: ShortStr
    node: NameStr
    pid: Count | None = None
    pstart: Count | None = None
    starttime: Count | None = None
    endtime: Count | None = None
    type: ShortStr | None = None
    id: ShortStr | None = None
    user: ShortStr | None = None
    status: ShortStr | None = None


class TaskList(ToolOutput):
    tasks: Annotated[list[TaskSummary], Field(max_length=LIST_ITEMS_HARD_MAX)]
    total: int
    truncated: bool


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


def _guest_id_valid(record: Mapping[str, object]) -> bool:
    """False for a task whose numeric ID is no valid VMID: the by-ID tools refuse it.

    An unparseable UPID is not judged here; it fails the call in `_checked_upid`.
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
        "List recent tasks on one node, newest first, optionally only failed tasks or the "
        "tasks of one guest. At most 500 tasks per call. Tasks of guests outside the "
        "server's allowlist are not returned."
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
    errors_only: bool = False,
) -> TaskList:
    params: dict[str, str | int | bool] = {"limit": limit, "start": start}
    if vmid is not None:
        params["vmid"] = int(vmid)
    if errors_only:
        params["errors"] = True
    data = await api_client(env).request(
        EndpointId.TASK_LIST, params=params, correlation_id=env.correlation_id, node=node
    )
    records = upstream_records(data)
    for record in records:
        _check_id_matches_upid(record)
    kept = filter_by_allowlist(
        records,
        env.settings,
        node_of=lambda r: r.get("node"),
        vmid_of=_task_vmid,
    )
    # A task the by-ID tools would refuse is not listed either, with or without an
    # allowlist: whatever the list shows can be fetched (T65-1).
    kept = [r for r in kept if _guest_id_valid(r)]
    capped = cap_list(kept, env.settings.max_list_items)
    rows: list[dict[str, object]] = []
    for record in capped["items"]:
        revalidate_upstream(NodeName, record.get("node"))
        if str(record.get("node")) != str(node):
            raise UpstreamDataError()
        rows.append({**record, "upid": _checked_upid(record.get("upid"), node)})
    page = build_page(rows, TaskSummary, env.settings)
    return TaskList(tasks=page.items, total=capped["total"], truncated=capped["truncated"])


# ---------------------------------------------------------------- pve_get_task_status


class TaskStatusRecord(UntrustedRecord):
    """``GET .../tasks/{upid}/status``; ``upid`` and ``node`` come from the validated arguments."""

    upid: ShortStr
    node: NameStr
    pid: Count | None = None
    pstart: Count | None = None
    starttime: Count | None = None
    type: ShortStr | None = None
    id: ShortStr | None = None
    user: ShortStr | None = None
    status: ShortStr | None = None
    exitstatus: ShortStr | None = None


class TaskStatus(ToolOutput):
    task: TaskStatusRecord


def _parse_task_args(upid: UPID, node: NodeName) -> UPID:
    """Parse *upid* and require its node to be *node*, before any request."""
    return parse_upid(upid, expected_node=node)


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
    parsed = _parse_task_args(upid, node)
    data = await api_client(env).request(
        EndpointId.TASK_STATUS, correlation_id=env.correlation_id, node=node, upid=parsed
    )
    record = TaskStatusRecord.from_upstream(
        {**upstream_mapping(data), "upid": parsed.raw, "node": str(node)},
        include_untrusted_text=env.settings.include_untrusted_text,
    )
    return TaskStatus(task=record)


# ---------------------------------------------------------------- pve_get_task_log


class TaskLogText(UntrustedText):
    text: FreeTextStr


class TaskLogLine(UntrustedRecord):
    n: Count
    untrusted_text: TaskLogText | None = None


class TaskLogTask(UntrustedRecord):
    upid: ShortStr
    node: NameStr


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
    parsed = _parse_task_args(upid, node)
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
