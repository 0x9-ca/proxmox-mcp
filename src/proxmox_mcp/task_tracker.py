"""Proxmox tasks: references, status records and bounded waiting (T-080; SR-06, SR-24, SR-30).

Used by the task tools and by every mutating tool that starts a task. It is not a tool
module and imports nothing from ``proxmox_mcp.tools``.

Exit text (T65-3)
-----------------
`classify_exit_text` is the only place that reads Proxmox's task exit text. ``OK`` and
``WARNINGS: <n>`` are shown as they are; any other string is shown as ``error``, and the
raw text is available only under ``untrusted_text`` (with ``include_untrusted_text``).
The raw text never goes into an error message, a log record or an audit record.

Reuse by mutating tools (``wait`` optional)
-------------------------------------------
::

    api = api_client(env)
    upid = await api.start_task(
        EndpointId.QEMU_START, correlation_id=env.correlation_id, node=node, vmid=vmid
    )
    ref = TaskRef.from_upstream(upid, node=node, vmid=vmid)
    return await tracker_for(env).follow(ref, wait=wait, timeout_s=timeout_s)  # TaskStarted

with ``wait: bool = False`` and ``timeout_s: WaitSeconds = DEFAULT_TIMEOUT_S`` as tool
parameters and `TaskStarted` as the return type (`tracker_for` is in ``tools._support``).
`TaskTracker.follow` first hands the UPID to ``on_started`` (`tracker_for` passes
``env.record_upid``), so the audit record has it however the wait ends.
Once Proxmox has accepted the change, `TaskTracker.follow` does not raise: if the status
cannot be read it sets ``status_unavailable``, so that a completed mutation is not
reported as failed and repeated.

Bounds (SR-30)
--------------
A wait polls at a fixed `POLL_INTERVAL_S`, makes at most ``ceil(timeout / interval)``
status requests (a count fixed before the first one, so a stuck clock cannot extend it)
and never lasts longer than ``timeout`` plus one interval. ``timeout`` is capped at
`MAX_TIMEOUT_S`.
"""

from __future__ import annotations

import asyncio
import logging
import math
import re
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Annotated, Final, Literal

from pydantic import Field

from proxmox_mcp.client import ProxmoxClient
from proxmox_mcp.endpoints import EndpointId
from proxmox_mcp.errors import UpstreamDataError, UpstreamTimeout, to_client_error
from proxmox_mcp.output import (
    UPID_MAX,
    Label128Str,
    NodeIdStr,
    ShortStr,
    TaskIdStr,
    ToolOutput,
    UntrustedRecord,
    UntrustedText,
    UpidStr,
)
from proxmox_mcp.validation import (
    UPID,
    VMID,
    NodeName,
    parse_upid,
    revalidate_upstream,
    upid_guest_vmid,
)

__all__ = [
    "DEFAULT_TIMEOUT_S",
    "MAX_TIMEOUT_S",
    "POLL_INTERVAL_S",
    "ExitText",
    "TaskHandle",
    "TaskRef",
    "TaskStarted",
    "TaskStatusRecord",
    "TaskStatusText",
    "TaskTracker",
    "TaskWait",
    "WaitSeconds",
    "classify_exit_text",
]

_log = logging.getLogger(__name__)

DEFAULT_TIMEOUT_S: Final = 60
MAX_TIMEOUT_S: Final = 300
POLL_INTERVAL_S: Final = 2.0

WaitSeconds = Annotated[int, Field(strict=True, ge=1, le=MAX_TIMEOUT_S)]
"""A tool's ``timeout_s`` parameter."""


# ---------------------------------------------------------------- exit text (T65-3)

_WARNINGS_RE: Final = re.compile(r"WARNINGS: [0-9]{1,9}", re.ASCII)


@dataclass(frozen=True, slots=True)
class ExitText:
    """A classified exit text."""

    shown: str | None
    """``OK``, ``WARNINGS: <n>``, ``error``, or ``None`` when Proxmox sent nothing."""
    raw: str | None
    """The upstream text, only when it was classed ``error``: for ``untrusted_text`` only."""


def classify_exit_text(value: object) -> ExitText:
    """Classify the **raw** upstream exit text, before any sanitizing or normalizing.

    A value that is neither a string nor null is `UpstreamDataError`.
    """
    if value is None:
        return ExitText(shown=None, raw=None)
    if not isinstance(value, str):
        raise UpstreamDataError()
    if value == "OK" or _WARNINGS_RE.fullmatch(value) is not None:
        return ExitText(shown=value, raw=None)
    return ExitText(shown="error", raw=value)


# ---------------------------------------------------------------- references and records


@dataclass(frozen=True, slots=True)
class TaskRef:
    """A validated reference to one task; the node is the one named in its UPID."""

    upid: UPID

    def __post_init__(self) -> None:
        # Re-parsed from the raw text, so direct construction cannot skip validation.
        object.__setattr__(self, "upid", parse_upid(self.upid))

    @property
    def node(self) -> NodeName:
        return self.upid.node

    @classmethod
    def from_argument(cls, upid: object, *, node: NodeName) -> TaskRef:
        """A UPID given by the client: it must belong to *node* and be at most
        `UPID_ARGUMENT_MAX_LEN` characters (`InputValidationError`)."""
        return cls(UPID.parse_argument(upid, expected_node=node))

    @classmethod
    def from_upstream(cls, value: object, *, node: NodeName, vmid: VMID | None) -> TaskRef:
        """A UPID returned by Proxmox, re-validated before reuse (SR-06).

        It must belong to *node* and, when *vmid* is given (every guest mutation), name
        that guest, so a follow-up read cannot reach another guest's task. It must also
        fit an output string: a clipped UPID would name a different task. Any failure is
        `UpstreamDataError`.
        """
        ref = cls(revalidate_upstream(lambda v: parse_upid(v, expected_node=node), value))
        if len(ref.upid.raw) > UPID_MAX:
            raise UpstreamDataError()
        if vmid is not None and revalidate_upstream(upid_guest_vmid, ref.upid.raw) != vmid:
            raise UpstreamDataError()
        return ref


class TaskStatusText(UntrustedText):
    exitstatus: ShortStr | None = None


class TaskStatusRecord(UntrustedRecord):
    """``GET .../tasks/{upid}/status``; ``upid`` and ``node`` are never read from this answer.

    They come from the task ID the call was given, checked to belong to the call's node, or, in a
    tool that started the task, the task ID Proxmox returned, checked to belong to the call's node
    and guest.
    """

    upid: UpidStr
    node: NodeIdStr
    pid: Annotated[int, Field(ge=0)] | None = None
    pstart: Annotated[int, Field(ge=0)] | None = None
    starttime: Annotated[int, Field(ge=0)] | None = None
    type: ShortStr | None = None
    id: TaskIdStr | None = None
    user: Label128Str | None = None
    status: Literal["running", "stopped"]
    exitstatus: ShortStr | None = None
    untrusted_text: TaskStatusText | None = None


def _status_record(data: object, ref: TaskRef, *, include_untrusted_text: bool) -> TaskStatusRecord:
    """Build the record from a status response (T65-3: running has no exit status;
    stopped always has one, and its absence is ``error``, never success)."""
    if not isinstance(data, Mapping):
        raise UpstreamDataError()
    shown: str | None = None
    raw: str | None = None
    # Any other or missing `status` is refused by the record's Literal type below.
    if data.get("status") == "stopped":
        exit_text = classify_exit_text(data.get("exitstatus"))
        shown, raw = exit_text.shown or "error", exit_text.raw
    return TaskStatusRecord.from_upstream(
        {
            **data,
            "upid": ref.upid.raw,
            "node": str(ref.node),
            # The task ID of the validated UPID (at most 128 characters), never the upstream
            # value: one over its cap would fail a status read after the change was accepted.
            "id": ref.upid.task_id,
            "exitstatus": shown,
            # Always replaces any upstream key of this name.
            "untrusted_text": None if raw is None else {"exitstatus": raw},
        },
        include_untrusted_text=include_untrusted_text,
    )


# ---------------------------------------------------------------- waiting


@dataclass(frozen=True, slots=True)
class TaskWait:
    """What a wait ended with. A finished task that failed is a normal result."""

    record: TaskStatusRecord
    timed_out: bool
    """The task was still running when the time was up."""


class TaskHandle(UntrustedRecord):
    """The task a mutating tool started."""

    upid: UpidStr
    node: NodeIdStr


class TaskStarted(ToolOutput):
    """Result of a tool that starts a task."""

    task: TaskHandle
    task_status: TaskStatusRecord | None = None
    """Present when the tool waited and the status could be read."""
    timed_out: bool = False
    status_unavailable: bool = False
    """The task was started, but waiting for it failed. The change was accepted."""


def _monotonic() -> float:
    return time.monotonic()


async def _sleep(seconds: float) -> None:
    await asyncio.sleep(seconds)


def _bounded_timeout(timeout_s: float) -> float:
    if not math.isfinite(timeout_s) or timeout_s < 0:
        raise ValueError("timeout_s must be a finite number >= 0")  # noqa: TRY003
    return min(float(timeout_s), float(MAX_TIMEOUT_S))


class TaskTracker:
    """Reads and waits for tasks on behalf of one tool call.

    *clock* (monotonic seconds) and *sleep* are injectable for tests.
    """

    def __init__(
        self,
        api: ProxmoxClient,
        *,
        include_untrusted_text: bool,
        correlation_id: str,
        clock: Callable[[], float] | None = None,
        sleep: Callable[[float], Awaitable[None]] | None = None,
        on_started: Callable[[str], None] | None = None,
    ) -> None:
        self._api = api
        self._include_untrusted_text = include_untrusted_text
        self._correlation_id = correlation_id
        self._clock = clock if clock is not None else _monotonic
        self._sleep = sleep if sleep is not None else _sleep
        self._on_started = on_started

    async def status(self, ref: TaskRef) -> TaskStatusRecord:
        """One status request."""
        data = await self._api.request(
            EndpointId.TASK_STATUS,
            correlation_id=self._correlation_id,
            node=ref.node,
            upid=ref.upid,
        )
        return _status_record(data, ref, include_untrusted_text=self._include_untrusted_text)

    async def await_task(self, ref: TaskRef, timeout_s: float = DEFAULT_TIMEOUT_S) -> TaskWait:
        """Poll until the task stops or *timeout_s* is up; then return its latest status.

        Raises `UpstreamTimeout` only if no status at all arrived in time. Request
        failures propagate.
        """
        timeout = _bounded_timeout(timeout_s)
        deadline = self._clock() + timeout
        max_polls = max(1, math.ceil(timeout / POLL_INTERVAL_S))
        try:
            record = await self._poll(ref, deadline)
        except TimeoutError:
            raise UpstreamTimeout(correlation_id=self._correlation_id) from None
        for _ in range(max_polls - 1):
            if record.status == "stopped" or deadline - self._clock() <= POLL_INTERVAL_S:
                break
            await self._sleep(POLL_INTERVAL_S)
            try:
                record = await self._poll(ref, deadline)
            except TimeoutError:
                break
        return TaskWait(record=record, timed_out=record.status != "stopped")

    async def _poll(self, ref: TaskRef, deadline: float) -> TaskStatusRecord:
        """`status`, cut off at the deadline (but always given at least one interval)."""
        async with asyncio.timeout(max(deadline - self._clock(), POLL_INTERVAL_S)):
            return await self.status(ref)

    async def follow(
        self, ref: TaskRef, *, wait: bool, timeout_s: float = DEFAULT_TIMEOUT_S
    ) -> TaskStarted:
        """The result of a mutating tool, waiting for the task if *wait* is true.

        The change is already accepted when this runs, so a failed wait is reported as
        ``status_unavailable`` rather than as an error (see D-07).
        """
        if self._on_started is not None:
            self._on_started(ref.upid.raw)  # before any await (G-1)
        task = TaskHandle(upid=ref.upid.raw, node=str(ref.node))
        if not wait:
            return TaskStarted(task=task)
        try:
            outcome = await self.await_task(ref, timeout_s)
        except Exception as exc:  # noqa: BLE001 - must not turn an accepted mutation into an error
            err = to_client_error(exc, correlation_id=self._correlation_id)
            _log.warning("task status unavailable after the task started", extra=err.log_fields())
            return TaskStarted(task=task, status_unavailable=True)
        return TaskStarted(task=task, task_status=outcome.record, timed_out=outcome.timed_out)
