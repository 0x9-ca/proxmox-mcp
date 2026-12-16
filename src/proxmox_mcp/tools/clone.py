"""``pve_clone_vm`` and ``pve_clone_container`` (T-257; SR-09, SR-12, SR-16, SR-37, SR-41).

Tier ``destructive``, registered only with ``clone_tools``. Each starts one full clone of one
guest onto one listed storage, under a new VMID that the caller names. The controls, in the
order they run (the allowlists, the lock on both VMIDs and the confirmation come from policy):

* before the question is put (`_facts`): the source's row in ``/cluster/resources``: it is in
  scope, it is a guest of the tool's kind, its ``lock`` is empty, the new number has no
  unlocked row, and a container is stopped (`SourceRunning`). The question then shows the
  template flag of that row. Nothing but the one resources read has been sent;
* after the answer (the handler), the same source check again on a new read of the guest
  list (the tool renews the snapshot itself: policy does so only with ``allowed_pools``),
  then the target storage (one active row on the node that offers ``images`` for a VM or
  ``rootdir`` for a container, with readable sizes), the source config (one read: disk sizes
  and the fixed warnings), the space rule, and the running-clone check;
* the free-number read (T-267), the last request before the clone: ``GET /cluster/nextid`` with
  ``vmid`` set to the new number. Proxmox answers for a guest of any kind and for one the token
  cannot see, so a number held by a hidden guest is refused here, before anything changes. Only
  a clean "free" goes ahead; see `_number_is_free`;
* the request: ``newid``, ``storage``, ``pool`` when given, ``name`` for a VM, and the pin
  ``full=1`` that the registry adds. Nothing else can leave the server;
* with ``wait`` and a task that finished well, the read-back of the new guest (`_read_back`):
  Proxmox reports a container clone onto a storage that filled up as a success, so the task
  result alone is not proof (ruling 4.6). Nothing is cleaned up on failure; the server has no
  delete for a guest it did not just create.

Space rule (ruling 4.5): required = the larger of the source row's ``maxdisk`` and the sum
of every disk size parsed from its config, plus 5 percent of the storage total. A disk whose
size cannot be read, or a status without size fields, refuses. The disk parser here is local
to this module (the T-263 parser reads the same config text for another purpose).

The task type is ``qmclone`` or ``vzclone`` and its ID is the **source** VMID, so a task view
shows the clone under the source guest. The new VMID in the result is the validated argument,
never a value from Proxmox. The task cannot be stopped through this server
(`tasks.NEVER_STOPPED_TEXT`).
"""

from __future__ import annotations

import contextlib
import math
import re
from collections.abc import Callable, Mapping
from typing import Annotated, Final, Literal

from pydantic import Field, StrictBool

from proxmox_mcp.client import REASON_KEY
from proxmox_mcp.config import Settings, Tier
from proxmox_mcp.endpoints import EndpointId, ParamValue
from proxmox_mcp.errors import (
    CloneBusy,
    CloneUnverified,
    InternalError,
    NewNumberTaken,
    NotFound,
    ProxmoxMCPError,
    SourceRunning,
    StorageNotUsable,
    TargetNotAllowed,
    UpstreamDataError,
    UpstreamError,
)
from proxmox_mcp.output import NameStr, PoolIdStr, ToolOutput, ToolWarning
from proxmox_mcp.policy import REGISTRY, ToolEnv
from proxmox_mcp.pools import CallGuests, GuestSnapshot
from proxmox_mcp.storage_content import storage_active, storage_offers, storage_space
from proxmox_mcp.target_guard import ConfirmEcho
from proxmox_mcp.task_tracker import DEFAULT_TIMEOUT_S, TaskHandle, TaskRef, WaitSeconds
from proxmox_mcp.tools._config import VmName
from proxmox_mcp.tools._support import (
    api_client,
    node_audit_visible,
    tracker_for,
    upstream_mapping,
    upstream_records,
)
from proxmox_mcp.validation import VMID, NodeName, PoolId, StorageId, parse_upid

__all__ = ["CloneHandle", "CloneStarted"]

_NOT_USABLE_TEXT: Final = (
    "The storage cannot take this clone: it is not active, does not offer the content type the "
    "guest needs, or has too little free space."
)
_RUNNING_LIST_LIMIT: Final = 500
_RESERVE_PERCENT: Final = 5
_EXHAUSTED_PERCENT: Final = 1
_CLONE_TYPES: Final = {"qemu": "qmclone", "lxc": "vzclone"}
_CONTENT: Final = {"qemu": "images", "lxc": "rootdir"}
_CONFIG_ENDPOINT: Final = {"qemu": EndpointId.QEMU_CONFIG, "lxc": EndpointId.LXC_CONFIG}
_CLONE_ENDPOINT: Final = {"qemu": EndpointId.QEMU_CLONE, "lxc": EndpointId.LXC_CLONE}

GuestKind = Literal["qemu", "lxc"]


class CloneHandle(TaskHandle):
    """The task a clone call started, with the validated guests, pool and storage it is for.

    The result (``node``, ``source_vmid``, ``new_vmid``, ``guest_type``, ``pool``, ``storage``,
    ``upid``) is kept in this one record, because the top level of a tool's output holds only
    records, counts, flags and fixed words. Every value except ``upid`` is a validated argument
    of the call; ``upid`` is the task ID Proxmox returned, checked to belong to the call's node
    and source guest. ``new_vmid`` is never read from Proxmox.
    """

    source_vmid: Annotated[int, Field(ge=100, le=999_999_999)]
    new_vmid: Annotated[int, Field(ge=100, le=999_999_999)]
    guest_type: GuestKind
    pool: PoolIdStr | None = None
    storage: NameStr


class CloneStarted(ToolOutput):
    """Result of a clone call."""

    ok: bool
    """False only if the task was waited for and ended with an error."""
    task: CloneHandle
    status: Literal["running", "stopped"] | None = None
    """``None``: not waited for. ``running``: the wait ended before the task did."""
    exitstatus: Literal["OK", "WARNINGS", "error"] | None = None
    status_unavailable: bool = False
    """The task was started, but waiting for it failed. The change was accepted."""
    warnings: Annotated[list[ToolWarning], Field(max_length=8)] = Field(default_factory=list)


# ---------------------------------------------------------------- the pre-checks


def _precheck(settings: Settings, args: Mapping[str, object]) -> None:
    """Refuse before any request (SR-37, SR-41, ruling 4.2 item 3).

    The switch is on, a storage list and a guest list exist and the storage is on the list,
    the new number is not the source, and with ``allowed_pools`` the pool is given and
    listed; without ``allowed_pools`` no pool is given. Not `_precheck_storage`:
    ``storage_allowed`` is true for every storage when no list is set, which must never be the
    answer here.
    """
    if (
        not settings.clone_tools
        or settings.allowed_storages is None
        or (settings.allowed_vmids is None and settings.allowed_pools is None)
        or not settings.storage_allowed(args.get("storage"))
    ):
        raise TargetNotAllowed()
    vmid, new = args.get("vmid"), args.get("new_vmid")
    if not isinstance(vmid, int) or not isinstance(new, int) or vmid == new:
        raise TargetNotAllowed()
    if settings.allowed_pools is not None and not settings.pool_allowed(args.get("pool")):
        raise TargetNotAllowed()
    if settings.allowed_pools is None and args.get("pool") is not None:
        # No pool list: `pool` is checked against nothing, and a value that Proxmox refuses
        # would make the clone request fail for a free number but not for a held one (the
        # read refuses that first). The refusal is the one text of every unusable number.
        raise TargetNotAllowed()


def _source_row(
    snapshot: GuestSnapshot, settings: Settings, args: Mapping[str, object], kind: GuestKind
) -> Mapping[object, object]:
    """The source's resources row, after every check that needs only that read (ruling 4.2, 4.4).

    In order: scope and node (`TargetNotAllowed`), the tool's guest kind, a lock on the source,
    the new number (a locked row that the allowlists admit is busy, any other row is "not
    available", the same text as for an allowlist refusal), and for a container that it is stopped.
    """
    vmid, new, node = int(args["vmid"]), int(args["new_vmid"]), str(args["node"])  # type: ignore[call-overload]
    snapshot.require(vmid, settings, node=node)
    row = snapshot.row(vmid)
    if row.get("type") != kind:
        raise TargetNotAllowed()
    if snapshot.is_locked(vmid):
        raise CloneBusy()
    if snapshot.has_row(new):
        # A lock is told only for a guest the allowlists admit; for any other the answer is the
        # one for "not available", so the refusal shows no more than the lists already do.
        if snapshot.admits(new, settings) and snapshot.holds_lock(new):
            raise CloneBusy()
        raise TargetNotAllowed()
    if kind == "lxc" and row.get("status") != "stopped":
        raise SourceRunning()
    return row


def _is_template(row: Mapping[object, object]) -> bool:
    return row.get("template") not in (None, 0, False, "0", "")


def _facts(kind: GuestKind) -> Callable[..., object]:
    async def facts(
        settings: Settings, args: Mapping[str, object], guests: CallGuests
    ) -> Mapping[str, str]:
        row = _source_row(await guests.snapshot(), settings, args, kind)
        return {"template": "yes" if _is_template(row) else "no"}

    return facts


# ---------------------------------------------------------------- storage (ruling 4.5)


def _storage_row(rows: list[Mapping[str, object]], storage: str) -> Mapping[str, object]:
    """The one row of *storage* on the node; no row, or more than one, is not usable."""
    found = [r for r in rows if r.get("storage") == storage]
    if len(found) != 1:
        raise StorageNotUsable(_NOT_USABLE_TEXT)
    return found[0]


def _usable_space(row: Mapping[str, object], kind: GuestKind) -> tuple[int, int]:
    """``(total, avail)`` of a storage that offers this tool's content kind and is active."""
    if not storage_offers(row, _CONTENT[kind]) or not storage_active(row):
        raise StorageNotUsable(_NOT_USABLE_TEXT)
    space = storage_space(row)
    if space is None:
        raise StorageNotUsable(_NOT_USABLE_TEXT)
    return space


# ---------------------------------------------------------------- disk sizes (ruling 4.5)

_QEMU_DISK_KEY: Final = re.compile(
    r"(?:(?:scsi|virtio|sata|ide)[0-9]{1,2}|efidisk[0-9]|tpmstate[0-9])"
)
_LXC_DISK_KEY: Final = re.compile(r"(?:rootfs|mp[0-9]{1,3})")
_SIZE_RE: Final = re.compile(r"([0-9]{1,15}(?:\.[0-9]{1,6})?)([KMGT]?)", re.ASCII)
_UNITS: Final = {"": 1, "K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}
_VOLUME_RE: Final = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]{0,39}):[^,:\s]{1,200}", re.ASCII)


def _disk_items(value: str) -> tuple[str, dict[str, str]] | None:
    """Split ``volume,key=value,...``; ``None`` if an item is malformed or a key repeats."""
    head, *rest = value.split(",")
    options: dict[str, str] = {}
    for item in rest:
        key, eq, val = item.partition("=")
        if not eq or not key or key in options:
            return None
        options[key] = val
    return head, options


def _disk_size(text: str) -> int | None:
    m = _SIZE_RE.fullmatch(text)
    if m is None:
        return None
    return math.ceil(float(m[1]) * _UNITS[m[2]])


def guest_volumes(
    config: Mapping[str, object], kind: GuestKind
) -> list[tuple[str, str, int | None]] | None:
    """The disks a full clone copies: ``(key, storage, size in bytes or None)`` each.

    QEMU: ``scsi``, ``virtio``, ``sata`` and ``ide`` disks, EFI and TPM state; a CD-ROM is
    skipped. LXC: ``rootfs`` and mount points; a bind mount (a path) is skipped. ``None`` if
    any disk cannot be read as ``storage:volume`` with options (fail closed). A size is
    ``None`` for a disk that has none (the caller decides).
    """
    pattern = _QEMU_DISK_KEY if kind == "qemu" else _LXC_DISK_KEY
    found: list[tuple[str, str, int | None]] = []
    for key, value in config.items():
        if not isinstance(key, str) or not pattern.fullmatch(key):
            continue
        if not isinstance(value, str):
            return None
        parsed = _disk_items(value)
        if parsed is None:
            return None
        head, options = parsed
        if options.get("media") == "cdrom":
            continue
        if kind == "lxc" and head.startswith("/"):
            continue
        m = _VOLUME_RE.fullmatch(head)
        if m is None:
            return None
        size = _disk_size(options["size"]) if "size" in options else None
        if "size" in options and size is None:
            return None
        found.append((key, m[1], size))
    return found


def _required_bytes(
    row: Mapping[object, object], config: Mapping[str, object], kind: GuestKind
) -> int:
    """The larger of ``maxdisk`` and the sum of the disk sizes, or `StorageNotUsable`."""
    maxdisk = row.get("maxdisk")
    volumes = guest_volumes(config, kind)
    if type(maxdisk) is not int or maxdisk < 0 or volumes is None:
        raise StorageNotUsable(_NOT_USABLE_TEXT)
    sizes = [size for _, _, size in volumes]
    if any(size is None for size in sizes):
        raise StorageNotUsable(_NOT_USABLE_TEXT)
    return max(maxdisk, sum(s for s in sizes if s is not None))


def _enough_space(required: int, total: int, avail: int) -> bool:
    """``avail`` is at least the required size plus 5 percent of the total."""
    return avail * 100 >= required * 100 + total * _RESERVE_PERCENT


# ---------------------------------------------------------------- warnings (ruling 4.3)


def _is_set(value: object) -> bool:
    """Fail closed for a warning: anything but an absent, zero or empty value counts as set."""
    return value not in (None, 0, False, "0", "")


def _config_warnings(config: Mapping[str, object], kind: GuestKind) -> list[ToolWarning]:
    warnings: list[ToolWarning] = []
    if _is_set(config.get("onboot")):
        warnings.append(ToolWarning.ONBOOT_COPIED)
    if _is_set(config.get("protection")):
        warnings.append(ToolWarning.PROTECTED_COPY)
    if kind == "lxc":
        warnings.append(ToolWarning.DUPLICATE_HOSTNAME)
    if any(isinstance(k, str) and re.fullmatch(r"net[0-9]{1,2}", k) for k in config):
        warnings.append(ToolWarning.NETWORK_COPIED)
    return warnings


# ---------------------------------------------------------------- a taken number (live check)

_TAKEN_PHRASE: Final = "already exists"


def _holds_number(text: str, number: int) -> bool:
    """True if *text* holds *number* as a whole number (digits not next to other digits)."""
    return re.search(rf"(?<![0-9]){int(number)}(?![0-9])", text, re.ASCII) is not None


def _refused_as_taken(exc: UpstreamError, new_vmid: int) -> bool:
    """True only for Proxmox's own immediate refusal of a number that exists.

    All of: the HTTP status is exactly 500; the sanitized reason phrase (never the body, never
    another key) holds the literal lowercase phrase ``already exists``; and it holds the
    caller's own *new_vmid* as a whole number, built from the validated integer (digits not
    next to other digits). No other wording is read: a refusal about another number, or no
    number, or another condition, stays an upstream error.
    """
    reason = exc.upstream_errors.get(REASON_KEY, "")
    return exc.http_status == 500 and _TAKEN_PHRASE in reason and _holds_number(reason, new_vmid)


# ---------------------------------------------------------------- the free-number read (T-267)

# The live answer for a number that is not free (PVE 8.4 and 9.3, T-267.1): status 400 and one
# `vmid` error whose text differs by version. The same answer also has the reason phrase
# ``Parameter verification failed.`` and a body ``message`` with that sentence; neither is read,
# because a hop in front of the API may rewrite the status text (it was measured on a direct
# connection and through a hop that copies it, not through one that rewrites it). The status
# code and the `errors` key survive such a hop. The error texts are not read either.
_NEXTID_TAKEN_STATUS: Final = 400
_NEXTID_TAKEN_KEY: Final = "vmid"


def _says_taken(exc: UpstreamError) -> bool:
    """True only for the answer Proxmox gives for a number that is not free (not a failed read).

    Status 400 and a ``vmid`` error, whatever the status text says. The read sends the one
    validated ``vmid`` and nothing else, so a 400 that blames ``vmid`` can only mean the number
    is not usable: taken, or (as live) outside the schema, which is just as unusable. Any other
    status (another 4xx, a 5xx, 595, none) or another key is a failed read and keeps its own
    error; a 500 that names the number is not a taken answer (Proxmox does not give one here).
    """
    return exc.http_status == _NEXTID_TAKEN_STATUS and _NEXTID_TAKEN_KEY in exc.upstream_errors


def _is_the_number(data: object, new_vmid: int) -> bool:
    """True only for the number itself as its plain decimal text, the live answer on 8.4 and 9.3.

    An integer is not the known answer either: the caller (`_number_is_free`) refuses anything
    else as invalid upstream data, so the clone fails closed (availability, not safety, is lost).
    """
    return type(data) is str and data == str(int(new_vmid))


async def _number_is_free(env: ToolEnv, new_vmid: int) -> None:
    """Refuse unless Proxmox says, for this one number, that no guest of any kind holds it.

    One read, ``vmid`` always set (without it Proxmox picks a number itself): a clean answer is
    the number back as text; the taken shape is `NewNumberTaken` (the one text for every unusable
    number, no Proxmox words); a success answer that is anything else, an integer included, is
    `UpstreamDataError` (the class text, nothing of the answer kept); a failed read (any other
    status, timeout, 401, 403, 404) is the error of that read. The client itself retries a GET
    on a connect error (not a TLS one) at most `GET_RETRIES` times, inside the one read; there is
    no retry of the read here and no other path to the clone.
    """
    try:
        data = await api_client(env).request(
            EndpointId.CLUSTER_NEXTID,
            params={"vmid": int(new_vmid)},
            correlation_id=env.correlation_id,
        )
    except UpstreamError as exc:
        if _says_taken(exc):
            raise NewNumberTaken(correlation_id=env.correlation_id) from None
        raise
    if not _is_the_number(data, int(new_vmid)):
        raise UpstreamDataError(correlation_id=env.correlation_id)


# ---------------------------------------------------------------- running clone (ruling 4.2)


def _running_clone_of(row: Mapping[str, object], kind: GuestKind, source: int) -> bool:
    """True for a running clone task of this kind whose task ID is *source*.

    Running means no ``endtime`` and a status that is absent or ``RUNNING``. Type and ID are
    read from the UPID, and from the row's own fields too, so a row that says so is never
    skipped because its UPID does not parse.
    """
    if row.get("endtime") is not None or row.get("status") not in (None, "RUNNING"):
        return False
    types = {row.get("type")}
    ids = {str(row.get("id"))}
    with contextlib.suppress(ValueError):
        upid = parse_upid(row.get("upid"))
        types.add(upid.task_type)
        ids.add(upid.task_id)
    return _CLONE_TYPES[kind] in types and str(source) in ids


async def _clone_running(env: ToolEnv, node: NodeName, kind: GuestKind, source: int) -> bool | None:
    """True if a clone of *source* runs on *node*; ``None`` if the task list cannot be read."""
    try:
        data = await api_client(env).request(
            EndpointId.TASK_LIST,
            params={"vmid": source, "source": "all", "limit": _RUNNING_LIST_LIMIT, "start": 0},
            correlation_id=env.correlation_id,
            node=node,
        )
    except ProxmoxMCPError:
        return None  # fail open, deliberately and with the warning (ruling 4.2 item 1)
    if not isinstance(data, list):
        return None
    unreadable = False
    for row in data:
        if not isinstance(row, Mapping):
            unreadable = True
        elif _running_clone_of(row, kind, source):
            return True
    return None if unreadable else False


# ---------------------------------------------------------------- read-back (ruling 4.6)


async def _read_back(
    env: ToolEnv,
    *,
    kind: GuestKind,
    node: NodeName,
    new_vmid: int,
    pool: str | None,
    storage: str,
    upid: str,
) -> None:
    """Check the new guest after a task that finished well; `CloneUnverified` if not.

    Reasons, in this order: the guest has no (single) row; it is on another node; it is not
    in the requested pool; it holds a lock; a disk volume of its config is on another
    storage; the storage is full (``avail`` zero or under 1 percent of the total). Nothing
    from Proxmox is in the error. A read that fails otherwise (not a missing guest) is the
    ordinary error of that read. No request is sent to change anything.
    """

    def fail(reason: str) -> CloneUnverified:
        return CloneUnverified(
            reason, new_vmid=new_vmid, upid=upid, correlation_id=env.correlation_id
        )

    if env.guests is None:
        raise InternalError()
    env.guests.renew()
    snapshot = await env.guests.snapshot()
    try:
        entry = snapshot.lookup(new_vmid)
        locked = snapshot.is_locked(new_vmid) if entry is not None else False
    except UpstreamDataError:
        raise fail("missing") from None  # more than one row is not a guest to trust
    if entry is None:
        raise fail("missing")
    if entry.node != node:
        raise fail("wrong_node")
    if pool is not None and entry.pool != pool:
        raise fail("wrong_pool")
    if locked:
        raise fail("locked")
    api = api_client(env)
    try:
        config = upstream_mapping(
            await api.request(
                _CONFIG_ENDPOINT[kind],
                correlation_id=env.correlation_id,
                node=node,
                vmid=VMID(new_vmid),
            )
        )
    except NotFound:
        raise fail("missing") from None
    volumes = guest_volumes(config, kind)
    if volumes is None or any(where != storage for _, where, _ in volumes):
        raise fail("wrong_storage")
    rows = upstream_records(
        await api.request(EndpointId.STORAGE_LIST, correlation_id=env.correlation_id, node=node)
    )
    space = storage_space(_storage_row(rows, storage))
    if space is None:
        raise UpstreamDataError()
    total, avail = space
    if avail == 0 or avail * 100 < total * _EXHAUSTED_PERCENT:
        raise fail("storage_exhausted")


# ---------------------------------------------------------------- the tools

_COMMON: Final = (
    "Start a full clone (never linked) of one {what} to new_vmid on the same node, onto one "
    "listed storage. new_vmid must be free and allowed; pool: required with a pool "
    "list, refused without. The copy keeps start-at-boot, tags, protection, description and "
    "network settings of the source. A protected source gives a protected copy that this server's "
    "delete tools and config tool cannot change; remove protection in the Proxmox web "
    "interface first. {specific}A guest with a network device can be cloned only if the token "
    "holds SDN.Use on its bridge; Proxmox refuses the clone before anything is created "
    "otherwise. Once started, the task cannot be stopped through this server; wait only limits "
    "how long this call waits. The task is listed under the source guest. Reusing a VMID can "
    "expose older backups made under that number. confirm repeats the target as: clone {form}"
)
_VM_TEXT: Final = _COMMON.format(
    what="QEMU virtual machine or template",
    specific="A running VM is copied live; the copy is crash-consistent. ",
    form="qemu VMID on NODE to NEWID",
)
_CT_TEXT: Final = _COMMON.format(
    what="LXC container or template",
    specific=(
        "A running container is refused: stop it first. The copy keeps the source host name "
        "and addresses; do not start both on one network. "
    ),
    form="lxc VMID on NODE to NEWID",
)


async def _clone(
    env: ToolEnv,
    kind: GuestKind,
    node: NodeName,
    vmid: VMID,
    new_vmid: VMID,
    storage: StorageId,
    pool: PoolId | None,
    name: str | None,
    wait: bool,
    timeout_s: int,
) -> CloneStarted:
    api = api_client(env)
    args: dict[str, object] = {"node": str(node), "vmid": int(vmid), "new_vmid": int(new_vmid)}
    # 1. The source and the new number, on a fresh read of the guest list. Policy renews the
    #    snapshot after the answer only when `allowed_pools` is set, and a client that waits
    #    inside the call can take up to 120 s to answer: a container may have started, the
    #    source locked or the new number taken. So this read is the tool's own.
    if env.guests is None:
        raise InternalError()
    env.guests.renew()
    row = _source_row(await env.guests.snapshot(), env.settings, args, kind)
    # 2. The storage on this node: content kind, active, readable sizes.
    rows = upstream_records(
        await api.request(EndpointId.STORAGE_LIST, correlation_id=env.correlation_id, node=node)
    )
    total, avail = _usable_space(_storage_row(rows, str(storage)), kind)
    # 3. The source config, read once: disk sizes for the space rule, the fixed warnings.
    config = upstream_mapping(
        await api.request(
            _CONFIG_ENDPOINT[kind], correlation_id=env.correlation_id, node=node, vmid=vmid
        )
    )
    if not _enough_space(_required_bytes(row, config, kind), total, avail):
        raise StorageNotUsable(_NOT_USABLE_TEXT)
    warnings = _config_warnings(config, kind)
    # 4. A clone of this source that is already running. The check is advisory (Proxmox's lock
    #    rows and its atomic refusal of a taken number are the controls), so a token that cannot
    #    see other users' tasks on the node (the probe, as for the backup) is not refused: the
    #    call goes ahead with the warning, and only a successful probe lets "none" stand.
    visible = await node_audit_visible(env, node)
    running = await _clone_running(env, node, kind, int(vmid))
    if running:
        raise CloneBusy()
    if running is None or visible is not True:
        warnings.insert(0, ToolWarning.BUSY_CHECK_UNAVAILABLE)
    # 5. The new number, on every kind and for guests the token cannot see. Last read before the
    #    request, so the answer is as fresh as it can be.
    await _number_is_free(env, int(new_vmid))
    body: dict[str, ParamValue] = {"newid": int(new_vmid), "storage": str(storage)}
    if pool is not None:
        body["pool"] = str(pool)
    if name is not None:
        body["name"] = name
    try:
        upid = await api.start_task(
            _CLONE_ENDPOINT[kind],
            params=body,
            correlation_id=env.correlation_id,
            node=node,
            vmid=vmid,
        )
    except UpstreamError as exc:
        if _refused_as_taken(exc, int(new_vmid)):
            # A guest the token cannot see holds the number (the guest list hides it, so the
            # pre-check passed). Nothing was changed: the answer for every unusable number,
            # with no Proxmox text anywhere in the chain.
            raise NewNumberTaken(correlation_id=env.correlation_id) from None
        raise
    ref = TaskRef.from_upstream(upid, node=node, vmid=vmid)
    started = await tracker_for(env).follow(ref, wait=wait, timeout_s=timeout_s)
    status = started.task_status
    exit_word: Literal["OK", "WARNINGS", "error"] | None = None
    if status is not None and status.status == "stopped":
        text = status.exitstatus or "error"
        exit_word = "OK" if text == "OK" else "WARNINGS" if text.startswith("WARNINGS") else "error"
        if exit_word != "error":
            await _read_back(
                env,
                kind=kind,
                node=node,
                new_vmid=int(new_vmid),
                pool=None if pool is None else str(pool),
                storage=str(storage),
                upid=ref.upid.raw,
            )
    return CloneStarted(
        ok=exit_word != "error",
        task=CloneHandle(
            upid=ref.upid.raw,
            node=str(ref.node),
            source_vmid=int(vmid),
            new_vmid=int(new_vmid),
            guest_type=kind,
            pool=None if pool is None else str(pool),
            storage=str(storage),
        ),
        status=None if status is None else status.status,
        exitstatus=exit_word,
        status_unavailable=started.status_unavailable,
        warnings=warnings,
    )


@REGISTRY.tool(
    "pve_clone_vm",
    tier=Tier.DESTRUCTIVE,
    description=_VM_TEXT,
    read_only=False,
    destructive=True,
    idempotent=False,
    open_world=False,
    targets={"node": "node", "vmid": "vmid", "new_vmid": "new_vmid"},
    precheck=_precheck,
    requires_switch="clone_tools",
    prompt_facts=_facts("qemu"),  # type: ignore[arg-type]
)
async def clone_vm(
    env: ToolEnv,
    node: NodeName,
    vmid: VMID,
    new_vmid: VMID,
    storage: StorageId,
    confirm: ConfirmEcho,
    # Not `| None`: see `tools._config`.
    pool: PoolId = None,  # type: ignore[assignment]
    name: VmName = None,  # type: ignore[assignment]
    wait: StrictBool = False,
    timeout_s: WaitSeconds = DEFAULT_TIMEOUT_S,
) -> CloneStarted:
    return await _clone(env, "qemu", node, vmid, new_vmid, storage, pool, name, wait, timeout_s)


@REGISTRY.tool(
    "pve_clone_container",
    tier=Tier.DESTRUCTIVE,
    description=_CT_TEXT,
    read_only=False,
    destructive=True,
    idempotent=False,
    open_world=False,
    targets={"node": "node", "vmid": "vmid", "new_vmid": "new_vmid"},
    precheck=_precheck,
    requires_switch="clone_tools",
    prompt_facts=_facts("lxc"),  # type: ignore[arg-type]
)
async def clone_container(
    env: ToolEnv,
    node: NodeName,
    vmid: VMID,
    new_vmid: VMID,
    storage: StorageId,
    confirm: ConfirmEcho,
    # Not `| None`: see `tools._config`.
    pool: PoolId = None,  # type: ignore[assignment]
    wait: StrictBool = False,
    timeout_s: WaitSeconds = DEFAULT_TIMEOUT_S,
) -> CloneStarted:
    return await _clone(env, "lxc", node, vmid, new_vmid, storage, pool, None, wait, timeout_s)
