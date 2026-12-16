"""Fake Proxmox VE API on ``httpx2.MockTransport`` (T-005).

No network and no extra dependency: an async handler gets each request,
records it, applies any injected faults, then dispatches on a route table
matched by HTTP method and path template.

Response shapes follow PVE 8.x (``{"data": ...}`` envelopes, the same field
names and types, and errors carried in the HTTP reason phrase plus an
optional ``errors`` map). The fake is a test double, not a PVE emulator.
It covers the endpoints in the internal v1 project plan, section 3 plus ``/version``,
``/cluster/resources`` and ``/access/permissions``.

Typical use::

    async def test_x(fake_pve: FakePVE, pve_client: httpx2.AsyncClient) -> None:
        fake_pve.inject(Status(403, "Permission check failed"), path="/nodes")
        resp = await pve_client.get("/nodes")
        assert resp.status_code == 403
        fake_pve.assert_requested("GET", "/nodes")

Notes:
- The handler is async, so the transport only works with
  ``httpx2.AsyncClient``. The project's client is async-only.
- ``MockTransport`` bypasses httpx2's own timeout machinery. Use
  ``Timeout(...)`` to raise the exception the real transport would raise.
  ``Delay``/``Hang`` really sleep, which tests deadlines enforced by the
  caller (``asyncio.timeout``, wait loops, and so on).
- Paths are matched on the *raw*, percent-encoded path. ``/nodes/a%2Fb/qemu``
  matches ``/nodes/{node}/qemu`` with ``node == "a/b"``, so tests can check
  what really went on the wire.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import re
import urllib.parse
from collections.abc import AsyncIterator, Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

import httpx2

from tests.fixtures import nextid_live

BASE_URL = "https://pve.test:8006/api2/json"
API_PREFIX = "/api2/json"
BASE_TIME = 1733800000  # fixed epoch so fixtures are deterministic
JSON_CONTENT_TYPE = "application/json;charset=UTF-8"
SERVER_HEADER = "pve-api-daemon/3.0"

GuestKind = Literal["qemu", "lxc"]
TimeoutKind = Literal["connect", "read", "write", "pool"]

_PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")
_PVE_NODE_RE = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?", re.ASCII)
_UPID_RE = re.compile(
    r"UPID:([a-zA-Z0-9][a-zA-Z0-9-]*):([0-9A-F]{8}):([0-9A-F]{8,9}):([0-9A-F]{8}):"
    r"([a-z0-9_.-]+):([^:\s]*):([^:\s]+):",
    re.ASCII,
)


# --------------------------------------------------------------------------- helpers


def make_upid(
    node: str,
    task_type: str,
    task_id: str = "",
    user: str = "root@pam",
    *,
    pid: int = 0x1A2B3C,
    pstart: int = 0x00ABCDEF,
    starttime: int = BASE_TIME,
) -> str:
    """Build a UPID in PVE's format: ``UPID:node:pid:pstart:starttime:type:id:user:``."""
    return f"UPID:{node}:{pid:08X}:{pstart:08X}:{starttime:08X}:{task_type}:{task_id}:{user}:"


def pve_response(
    data: Any = None,
    *,
    status: int = 200,
    reason: str | None = None,
    errors: Mapping[str, str] | None = None,
    extra: Mapping[str, Any] | None = None,
    headers: Mapping[str, str] | None = None,
) -> httpx2.Response:
    """Build a PVE-style JSON response.

    PVE puts the human error message in the HTTP reason phrase (for example
    ``500 Configuration file ... does not exist``), with body ``{"data": null}``
    and, for parameter errors, an ``errors`` map.
    """
    body: dict[str, Any] = {"data": data}
    if errors is not None:
        body["errors"] = dict(errors)
    if extra:
        body.update(extra)
    hdrs = {"Content-Type": JSON_CONTENT_TYPE, "Server": SERVER_HEADER, **(headers or {})}
    extensions: dict[str, Any] = {}
    if reason is not None:
        extensions["reason_phrase"] = reason.encode("ascii", errors="replace")
    return httpx2.Response(
        status, content=json.dumps(body).encode(), headers=hdrs, extensions=extensions
    )


def _param_error(name: str, message: str) -> httpx2.Response:
    return pve_response(status=400, reason="Parameter verification failed.", errors={name: message})


def _nextid_refusal(text: str) -> httpx2.Response:
    """The live answer of ``GET /cluster/nextid`` for a number that is taken or not valid: status
    line, body ``message`` and the ``vmid`` error (``tests/fixtures/nextid_live.py``)."""
    return pve_response(
        status=nextid_live.TAKEN_STATUS,
        reason=nextid_live.TAKEN_REASON,
        errors={nextid_live.TAKEN_KEY: text},
        extra={"message": nextid_live.TAKEN_MESSAGE},
    )


def _error(status: int, reason: str) -> httpx2.Response:
    return pve_response(status=status, reason=reason)


# --------------------------------------------------------------------------- routing


@dataclass(frozen=True)
class PathTemplate:
    """A path template such as ``/nodes/{node}/qemu/{vmid}``, matched per raw segment."""

    template: str
    segments: tuple[str, ...]

    @classmethod
    def parse(cls, template: str) -> PathTemplate:
        if not template.startswith("/"):
            msg = f"path template must start with '/': {template!r}"
            raise ValueError(msg)
        return cls(template, tuple(template.split("/")[1:]))

    def match(self, raw_path: str) -> dict[str, str] | None:
        """Return decoded placeholder values, or ``None`` if no match.

        ``raw_path`` is relative to the API prefix and still percent-encoded.
        Literal segments must match exactly. A placeholder matches one non-empty
        raw segment, and its value is percent-decoded once.
        """
        raw_segments = raw_path.split("/")[1:]
        if len(raw_segments) != len(self.segments):
            return None
        params: dict[str, str] = {}
        for tseg, rseg in zip(self.segments, raw_segments, strict=True):
            m = _PLACEHOLDER.fullmatch(tseg)
            if m is not None:
                if not rseg:
                    return None
                params[m.group(1)] = urllib.parse.unquote(rseg)
            elif tseg != rseg:
                return None
        return params


RouteHandler = Callable[[httpx2.Request, dict[str, str]], httpx2.Response]


@dataclass(frozen=True)
class Route:
    method: str
    template: PathTemplate
    handler: RouteHandler


@dataclass(frozen=True)
class RecordedRequest:
    """One request as received by the fake (what went on the wire)."""

    method: str
    url: httpx2.URL
    raw_path: str  # full raw path, percent-encoded, without query
    path: str  # raw path relative to the API prefix, e.g. "/nodes/pve1/qemu"
    headers: httpx2.Headers
    body: bytes
    timeout: Mapping[str, float | None] | None  # request.extensions["timeout"]
    route: str | None  # matched route template, if any

    @property
    def query(self) -> list[tuple[str, str]]:
        return list(self.url.params.multi_items())

    @property
    def params(self) -> dict[str, str]:
        return dict(self.url.params)

    def json(self) -> Any:
        return json.loads(self.body)

    def form(self) -> dict[str, list[str]]:
        return urllib.parse.parse_qs(self.body.decode(), keep_blank_values=True)


# --------------------------------------------------------------------------- faults


class Behaviour(Protocol):
    """A fault or override. Returning ``None`` falls through to the next layer."""

    async def respond(self, request: httpx2.Request) -> httpx2.Response | None: ...


@dataclass
class Json:
    """Respond with a fixed PVE envelope (``data`` plus optional top-level keys)."""

    data: Any
    status: int = 200
    reason: str | None = None
    extra: Mapping[str, Any] | None = None

    async def respond(self, request: httpx2.Request) -> httpx2.Response | None:
        return pve_response(
            copy.deepcopy(self.data), status=self.status, reason=self.reason, extra=self.extra
        )


@dataclass
class Status:
    """Error status with a PVE-style reason phrase, ``{"data": null}`` body and optional
    ``errors``. Common ones: 401 auth, 403 permission, 500 generic, 595 node unreachable."""

    status: int
    reason: str | None = None
    errors: Mapping[str, str] | None = None
    headers: Mapping[str, str] | None = None
    extra: Mapping[str, Any] | None = None

    async def respond(self, request: httpx2.Request) -> httpx2.Response | None:
        return pve_response(
            status=self.status,
            reason=self.reason,
            errors=self.errors,
            headers=self.headers,
            extra=self.extra,
        )


@dataclass
class NextidFree:
    """Answer ``GET /cluster/nextid?vmid=N`` as for a free number, whatever holds it (T-267).

    For a test of the second control: the clone request still has to be refused by Proxmox when
    the free-number read is blind. A read without ``vmid`` falls through to the route.
    """

    async def respond(self, request: httpx2.Request) -> httpx2.Response | None:
        raw = request.url.params.get("vmid")
        if raw is None or not raw.isdigit():
            return None
        return pve_response(raw)


def unauthorized() -> Status:
    return Status(401, "authentication failure")


def forbidden(path: str = "/vms/100", priv: str = "VM.Audit") -> Status:
    return Status(403, f"Permission check failed ({path}, {priv})")


def server_error(message: str = "internal error") -> Status:
    return Status(500, message)


def node_unreachable(message: str = "No route to host") -> Status:
    return Status(595, message)


@dataclass
class Redirect:
    location: str = "https://evil.example/api2/json/nodes"
    status: int = 302

    async def respond(self, request: httpx2.Request) -> httpx2.Response | None:
        return httpx2.Response(
            self.status, headers={"Location": self.location, "Server": SERVER_HEADER}
        )


@dataclass
class RawBody:
    """Arbitrary body bytes: non-JSON, malformed JSON, HTML error pages and so on."""

    content: bytes | str
    content_type: str | None = "text/html"
    status: int = 200
    headers: Mapping[str, str] | None = None

    async def respond(self, request: httpx2.Request) -> httpx2.Response | None:
        body = self.content.encode() if isinstance(self.content, str) else self.content
        hdrs = dict(self.headers or {})
        if self.content_type is not None:
            hdrs["Content-Type"] = self.content_type
        return httpx2.Response(self.status, content=body, headers=hdrs)


@dataclass
class Stream:
    """A streamed body from an iterable of chunks.

    ``bytes_sent`` counts the bytes the consumer actually pulled, so SR-29
    tests can check that a capped reader stopped early. ``content_length`` sets
    the Content-Length header, which can be a lie. ``chunk_delay`` sleeps between
    chunks (slow-drip upstream).
    """

    chunks: Iterable[bytes]
    status: int = 200
    content_type: str | None = JSON_CONTENT_TYPE
    content_length: int | None = None
    chunk_delay: float = 0.0
    bytes_sent: int = 0
    chunks_sent: int = 0

    async def _body(self) -> AsyncIterator[bytes]:
        for chunk in self.chunks:
            if self.chunk_delay:
                await asyncio.sleep(self.chunk_delay)
            self.bytes_sent += len(chunk)
            self.chunks_sent += 1
            yield chunk

    async def respond(self, request: httpx2.Request) -> httpx2.Response | None:
        hdrs: dict[str, str] = {"Server": SERVER_HEADER}
        if self.content_type is not None:
            hdrs["Content-Type"] = self.content_type
        if self.content_length is not None:
            hdrs["Content-Length"] = str(self.content_length)
        return httpx2.Response(self.status, content=self._body(), headers=hdrs)


def _oversized_chunks(size: int, chunk_size: int, prefix: bytes, suffix: bytes) -> Iterable[bytes]:
    yield prefix
    remaining = max(size - len(prefix) - len(suffix), 0)
    block = b"A" * chunk_size
    while remaining > 0:
        n = min(chunk_size, remaining)
        yield block[:n]
        remaining -= n
    yield suffix


def oversized(
    size: int = 10 * 1024 * 1024,
    *,
    chunk_size: int = 64 * 1024,
    content_length: int | Literal["true"] | None = None,
    valid_json: bool = True,
) -> Stream:
    """A streamed body of ``size`` bytes, generated lazily and never held in memory.

    With ``valid_json`` the body is ``{"data":"AAAA..."}``, so only a size cap
    stops it. ``content_length="true"`` declares the real length, an int
    declares that (possibly false) value, and ``None`` sends no header.
    """
    prefix, suffix = (b'{"data":"', b'"}') if valid_json else (b"", b"")
    declared = size if content_length == "true" else content_length
    return Stream(
        _oversized_chunks(size, chunk_size, prefix, suffix),
        content_length=declared if isinstance(declared, int) else None,
    )


@dataclass
class Delay:
    """Sleep, then fall through to the next behaviour or the route."""

    seconds: float

    async def respond(self, request: httpx2.Request) -> httpx2.Response | None:
        await asyncio.sleep(self.seconds)
        return None


@dataclass
class Hang:
    """Never respond. Use it with a caller-side deadline. Cancelling it is safe."""

    async def respond(self, request: httpx2.Request) -> httpx2.Response | None:
        await asyncio.Event().wait()
        msg = "unreachable"  # pragma: no cover
        raise AssertionError(msg)  # pragma: no cover


_TIMEOUT_EXC: dict[str, type[httpx2.TimeoutException]] = {
    "connect": httpx2.ConnectTimeout,
    "read": httpx2.ReadTimeout,
    "write": httpx2.WriteTimeout,
    "pool": httpx2.PoolTimeout,
}


@dataclass
class Timeout:
    """Raise the httpx2 timeout exception the real transport would raise."""

    kind: TimeoutKind = "read"

    async def respond(self, request: httpx2.Request) -> httpx2.Response | None:
        message = f"simulated {self.kind} timeout"
        raise _TIMEOUT_EXC[self.kind](message, request=request)


@dataclass
class Raise:
    """Raise an arbitrary exception from the transport (ConnectError, RuntimeError and so on)."""

    exc: BaseException

    async def respond(self, request: httpx2.Request) -> httpx2.Response | None:
        raise self.exc


@dataclass
class _Injection:
    behaviour: Behaviour
    method: str | None
    template: PathTemplate | None
    remaining: int | None
    hits: int = 0

    def matches(self, method: str, path: str) -> bool:
        if self.remaining is not None and self.remaining <= 0:
            return False
        if self.method is not None and self.method != method:
            return False
        return self.template is None or self.template.match(path) is not None

    def shadows(self, later: _Injection) -> bool:
        """True if ``later`` could never fire because this one answers all its requests.

        An injection limited by ``times`` runs out and a ``Delay`` falls through, so
        neither shadows. A literal template segment does not cover a placeholder.
        """
        if self.remaining is not None or isinstance(self.behaviour, Delay):
            return False
        if self.method is not None and self.method != later.method:
            return False
        if self.template is None:
            return True
        return (
            later.template is not None and self.template.match(later.template.template) is not None
        )


# --------------------------------------------------------------------------- state


def _digest(config: Mapping[str, Any]) -> str:
    return hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest()[:40]


@dataclass
class Guest:
    """A QEMU VM or LXC container. ``config`` is the source of truth for name/tags."""

    vmid: int
    node: str
    kind: GuestKind
    status: str = "stopped"
    config: dict[str, Any] = field(default_factory=dict)
    snapshots: list[dict[str, Any]] = field(default_factory=list)
    runtime: dict[str, Any] = field(default_factory=dict)
    pool: str | None = None
    """The resource pool of the guest (T-154): the ``pool`` of its ``/cluster/resources`` row."""

    @property
    def name(self) -> str:
        key = "name" if self.kind == "qemu" else "hostname"
        return str(self.config.get(key, f"{'VM' if self.kind == 'qemu' else 'CT'} {self.vmid}"))

    def set(self, **fields: Any) -> Guest:
        """Update config fields, e.g. ``guest.set(name=..., description=..., tags=...)``.

        For LXC, ``name`` is stored as ``hostname``.
        """
        for key, value in fields.items():
            k = "hostname" if key == "name" and self.kind == "lxc" else key
            self.config[k] = value
        return self

    def _maxmem(self) -> int:
        mem = self.config.get("memory", 512)
        mem_mib = int(str(mem).split(",")[0].removeprefix("current="))
        return mem_mib * 1024 * 1024

    def list_record(self) -> dict[str, Any]:
        running = self.status == "running"
        rec: dict[str, Any] = {
            "vmid": self.vmid,
            "name": self.name,
            "status": self.status,
            "cpus": int(self.config.get("cores", 1)) * int(self.config.get("sockets", 1)),
            "maxmem": self._maxmem(),
            "mem": self.runtime.get("mem", 0) if running else 0,
            "maxdisk": self.runtime.get("maxdisk", 8 * 1024**3),
            "disk": 0,
            "cpu": self.runtime.get("cpu", 0.0) if running else 0,
            "uptime": self.runtime.get("uptime", 0) if running else 0,
            "netin": self.runtime.get("netin", 0),
            "netout": self.runtime.get("netout", 0),
            "diskread": self.runtime.get("diskread", 0),
            "diskwrite": self.runtime.get("diskwrite", 0),
        }
        if running:
            rec["pid"] = self.runtime.get("pid", 4000 + self.vmid)
        if "tags" in self.config:
            rec["tags"] = self.config["tags"]
        if self.config.get("template"):
            rec["template"] = 1
        if self.kind == "lxc":
            rec["type"] = "lxc"
            rec["maxswap"] = int(self.config.get("swap", 512)) * 1024 * 1024
            rec["swap"] = 0
        return rec

    def status_record(self) -> dict[str, Any]:
        rec = self.list_record()
        rec["ha"] = {"managed": 0}
        if self.kind == "qemu":
            rec["qmpstatus"] = self.status
            rec["agent"] = 1 if "agent" in self.config else 0
            if self.status == "running":
                rec["running-machine"] = "pc-i440fx-8.1+pve0"
                rec["running-qemu"] = "8.1.5"
                rec["balloon"] = rec["maxmem"]
                rec["freemem"] = rec["maxmem"] - rec["mem"]
        if "lock" in self.config:
            rec["lock"] = self.config["lock"]
        return rec

    def config_record(self) -> dict[str, Any]:
        rec = copy.deepcopy(self.config)
        rec["digest"] = _digest(self.config)
        return rec

    def rrddata_records(self, points: int = 70) -> list[dict[str, Any]]:
        """Metrics points, oldest first, as ``rrddata`` returns them (a gap has no keys)."""
        maxmem = self._maxmem()
        return [
            {
                "time": 1_700_000_000 + 60 * i,
                "cpu": 0.01 * (i % 10),
                "maxcpu": int(self.config.get("cores", 1)),
                "mem": maxmem // 2,
                "maxmem": maxmem,
                "disk": 0,
                "maxdisk": self.runtime.get("maxdisk", 8 * 1024**3),
                "diskread": 1000.0 * i,
                "diskwrite": 500.0 * i,
                "netin": 2000.0 * i,
                "netout": 100.0 * i,
            }
            for i in range(points)
        ]

    def pending_records(self) -> list[dict[str, Any]]:
        """``/pending`` rows: one per config key, plus the entries of ``pending_changes``.

        ``runtime["pending"]`` maps a key to its pending value; ``runtime["pending_delete"]``
        lists keys with a queued delete (marker ``1``).
        """
        pend: dict[str, Any] = self.runtime.get("pending", {})
        gone: list[str] = self.runtime.get("pending_delete", [])
        rows: list[dict[str, Any]] = []
        for key in sorted({*self.config, *pend, *gone}):
            row: dict[str, Any] = {"key": key}
            if key in self.config:
                row["value"] = copy.deepcopy(self.config[key])
            if key in pend:
                row["pending"] = copy.deepcopy(pend[key])
            if key in gone:
                row["delete"] = 1
            rows.append(row)
        return rows

    def snapshot_records(self) -> list[dict[str, Any]]:
        recs = copy.deepcopy(self.snapshots)
        current: dict[str, Any] = {"name": "current", "description": "You are here!"}
        if self.snapshots:
            current["parent"] = self.snapshots[-1]["name"]
        if self.status == "running":
            current["running"] = 1
        current["digest"] = _digest(self.config)
        recs.append(current)
        return recs


@dataclass
class Task:
    upid: str
    node: str
    type: str
    id: str
    user: str
    starttime: int
    pid: int
    pstart: int
    exitstatus: str = "OK"
    log: list[str] = field(default_factory=lambda: ["TASK OK"])
    polls_until_done: int = 0

    @property
    def running(self) -> bool:
        return self.polls_until_done > 0

    def status_record(self) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "upid": self.upid,
            "node": self.node,
            "pid": self.pid,
            "pstart": self.pstart,
            "starttime": self.starttime,
            "type": self.type,
            "id": self.id,
            "user": self.user,
            "status": "running" if self.running else "stopped",
        }
        if "!" in self.user:
            rec["tokenid"] = self.user.split("!", 1)[1]
            rec["user"] = self.user.split("!", 1)[0]
        if not self.running:
            rec["exitstatus"] = self.exitstatus
        return rec

    def list_record(self) -> dict[str, Any]:
        rec = {k: v for k, v in self.status_record().items() if k not in {"exitstatus"}}
        rec["user"] = self.user
        if self.running:
            rec["status"] = "RUNNING"  # what Proxmox writes for an active task (Tasks.pm)
        else:
            rec["endtime"] = self.starttime + 3
            rec["status"] = self.exitstatus
        return rec


@dataclass
class PVEState:
    """Mutable cluster state behind the fake. Tests may edit it directly."""

    version: dict[str, Any]
    nodes: dict[str, dict[str, Any]]
    guests: dict[int, Guest]
    storage: dict[str, list[dict[str, Any]]]
    storage_content: dict[tuple[str, str], list[dict[str, Any]]]
    tasks: dict[str, Task]
    cluster_name: str = "lab"
    permissions: dict[str, dict[str, int]] = field(default_factory=dict)

    @classmethod
    def default(cls) -> PVEState:
        """A two-node lab cluster (pve1, pve2) plus pve3, which is offline (595).

        QEMU: 100 web01 (running, pve1), 101 db01 (stopped, pve1, carries
        sensitive config keys), 102 build01 (running, pve2).
        LXC: 200 dns01 (running, pve1), 201 cache01 (stopped, pve2).
        """
        gib = 1024**3
        nodes = {
            name: {
                "node": name,
                "status": status,
                "id": f"node/{name}",
                "type": "node",
                "level": "",
                "ssl_fingerprint": ":".join(["AB"] * 32),
                **(
                    {
                        "cpu": 0.0342,
                        "maxcpu": 16,
                        "mem": 12 * gib,
                        "maxmem": 64 * gib,
                        "disk": 9 * gib,
                        "maxdisk": 94 * gib,
                        "uptime": 864000 + i,
                    }
                    if status == "online"
                    else {}
                ),
            }
            for i, (name, status) in enumerate(
                [("pve1", "online"), ("pve2", "online"), ("pve3", "offline")]
            )
        }
        guests: dict[int, Guest] = {}

        def qemu(vmid: int, node: str, status: str, **cfg: Any) -> None:
            base: dict[str, Any] = {
                "boot": "order=scsi0;ide2;net0",
                "cores": 2,
                "cpu": "x86-64-v2-AES",
                "memory": "4096",
                "meta": "creation-qemu=8.1.5,ctime=1700000000",
                "net0": f"virtio=BC:24:11:00:00:{vmid % 100:02X},bridge=vmbr0,firewall=1",
                "numa": 0,
                "ostype": "l26",
                "scsi0": f"local-lvm:vm-{vmid}-disk-0,iothread=1,size=32G",
                "scsihw": "virtio-scsi-single",
                "smbios1": f"uuid=6f1c7e5a-0000-4000-8000-{vmid:012d}",
                "sockets": 1,
                "vmgenid": f"0b6c2f4e-0000-4000-8000-{vmid:012d}",
            }
            base.update(cfg)
            guests[vmid] = Guest(
                vmid,
                node,
                "qemu",
                status,
                base,
                runtime={"mem": 1536 * 1024**2, "cpu": 0.0123, "uptime": 3600, "maxdisk": 32 * gib},
            )

        def lxc(vmid: int, node: str, status: str, **cfg: Any) -> None:
            base: dict[str, Any] = {
                "arch": "amd64",
                "cores": 1,
                "memory": 512,
                "swap": 512,
                "net0": (
                    f"name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:01:{vmid % 100:02X},"
                    "ip=dhcp,type=veth"
                ),
                "ostype": "debian",
                "rootfs": f"local-lvm:vm-{vmid}-disk-0,size=8G",
                "unprivileged": 1,
                "features": "nesting=1",
            }
            base.update(cfg)
            guests[vmid] = Guest(
                vmid,
                node,
                "lxc",
                status,
                base,
                runtime={"mem": 64 * 1024**2, "cpu": 0.0011, "uptime": 7200, "maxdisk": 8 * gib},
            )

        qemu(
            100,
            "pve1",
            "running",
            name="web01",
            tags="prod;web",
            onboot=1,
            description="Production web server\n",
            agent="1",
        )
        qemu(
            101,
            "pve1",
            "stopped",
            name="db01",
            tags="prod;db",
            description="Database. Ask ops before touching.\n",
            ciuser="admin",
            cipassword="**********",
            sshkeys="ssh-ed25519%20AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnly%20ops%40example",
            args="-cpu host",
            hookscript="local:snippets/hook.pl",
        )
        qemu(102, "pve2", "running", name="build01", tags="ci")
        lxc(200, "pve1", "running", hostname="dns01", tags="infra", description="Internal DNS\n")
        lxc(201, "pve2", "stopped", hostname="cache01")
        guests[100].snapshots.append(
            {
                "name": "pre_upgrade",
                "description": "before apt dist-upgrade",
                "snaptime": BASE_TIME - 86400,
                "vmstate": 0,
            }
        )
        guests[200].snapshots.append(
            {"name": "clean", "description": "fresh install", "snaptime": BASE_TIME - 3600}
        )

        storage: dict[str, list[dict[str, Any]]] = {}
        for node in ("pve1", "pve2"):
            storage[node] = [
                {
                    "storage": "local",
                    "type": "dir",
                    "content": "iso,vztmpl,backup",
                    "active": 1,
                    "enabled": 1,
                    "shared": 0,
                    "total": 94 * gib,
                    "used": 9 * gib,
                    "avail": 85 * gib,
                    "used_fraction": 0.0957,
                },
                {
                    "storage": "local-lvm",
                    "type": "lvmthin",
                    "content": "images,rootdir",
                    "active": 1,
                    "enabled": 1,
                    "shared": 0,
                    "total": 800 * gib,
                    "used": 120 * gib,
                    "avail": 680 * gib,
                    "used_fraction": 0.15,
                },
            ]
        content: dict[tuple[str, str], list[dict[str, Any]]] = {
            ("pve1", "local-lvm"): [
                {
                    "volid": f"local-lvm:vm-{g.vmid}-disk-0",
                    "format": "raw",
                    "size": 32 * gib if g.kind == "qemu" else 8 * gib,
                    "vmid": g.vmid,
                    "content": "images" if g.kind == "qemu" else "rootdir",
                    "ctime": BASE_TIME - 100000,
                }
                for g in guests.values()
                if g.node == "pve1"
            ],
            ("pve1", "local"): [
                {
                    "volid": "local:iso/debian-12.8.0-amd64-netinst.iso",
                    "format": "iso",
                    "size": 661651456,
                    "content": "iso",
                    "ctime": BASE_TIME - 500000,
                },
                {
                    "volid": "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst",
                    "format": "tzst",
                    "size": 126727895,
                    "content": "vztmpl",
                    "ctime": BASE_TIME - 400000,
                },
            ],
        }
        tasks: dict[str, Task] = {}
        for i, (ttype, tid) in enumerate(
            [("qmstart", "100"), ("vzstart", "200"), ("aptupdate", "")]
        ):
            upid = make_upid("pve1", ttype, tid, starttime=BASE_TIME - 1000 + i, pid=0x1000 + i)
            tasks[upid] = Task(
                upid,
                "pve1",
                ttype,
                tid,
                "root@pam",
                BASE_TIME - 1000 + i,
                0x1000 + i,
                0x00ABCDEF,
                log=[f"starting {ttype} {tid}".strip(), "TASK OK"],
            )
        return cls(
            version={"release": "8.3", "repoid": "c1689ccb1065a83b", "version": "8.3.1"},
            nodes=nodes,
            guests=guests,
            storage=storage,
            storage_content=content,
            tasks=tasks,
            permissions={
                "/vms": {"VM.Audit": 1},
                "/storage": {"Datastore.Audit": 1},
                "/nodes/pve1": {"Sys.Audit": 1},
            },
        )


# --------------------------------------------------------------------------- the fake


class FakePVE:
    """Fake PVE API with a route table, fault injection and a request recorder.

    Attributes:
        state: the mutable cluster state (``PVEState``).
        requests: every request received, in order (``RecordedRequest``).
        unmatched: requests no route matched (answered with PVE's 501).
    """

    def __init__(
        self,
        base_url: str = BASE_URL,
        *,
        state: PVEState | None = None,
        expected_auth: str | None = None,
        task_polls_until_done: int = 0,
        strict: bool = False,
    ) -> None:
        """Create the fake.

        Args:
            base_url: origin plus API prefix the fake answers for.
            state: initial cluster state (default ``PVEState.default()``).
            expected_auth: if set, the exact ``Authorization`` header value
                required. Anything else gets 401, as PVE does.
            task_polls_until_done: status polls a newly created task reports
                ``running`` before it finishes.
            strict: if true, an unmatched route raises ``AssertionError``
                instead of returning 501, which catches typos in tests.
        """
        self.base_url = httpx2.URL(base_url)
        self.prefix = self.base_url.raw_path.decode("ascii").split("?")[0].rstrip("/")
        self.state = state if state is not None else PVEState.default()
        self.expected_auth = expected_auth
        self.task_polls_until_done = task_polls_until_done
        self.strict = strict
        self.requests: list[RecordedRequest] = []
        self.unmatched: list[RecordedRequest] = []
        self._routes: list[Route] = []
        self._injections: list[_Injection] = []
        self._task_seq = 0
        self.clone_exitstatus = "OK"
        """The exit status the next clone tasks finish with (T-257). Anything but ``OK`` leaves no
        new guest, as the lab showed for a stopped or a failed clone."""
        self.clone_refusal: tuple[int, str] | None = None
        """``(status, reason)``: a clone POST is refused with it, before anything is created."""
        self.require_sdn_use = False
        """If true, cloning a guest that has a network device is refused with the 403 Proxmox
        gives without ``SDN.Use`` on the bridge path (T-257, ruling 1)."""
        self.after_clone: Callable[[Guest], None] | None = None
        """Called with the new guest after a successful clone, to spoil it for a read-back test."""
        self.vzdump_exitstatus = "OK"
        """The exit status the next ``POST /nodes/{node}/vzdump`` tasks finish with (T-258)."""
        self.blind_nodes: set[str] = set()
        """Nodes on which the token holds no ``Sys.Audit`` (live check, 2026-12). There the node
        status read is refused with 403 and the task list shows only the caller's own tasks,
        as Proxmox does; another user's running task is hidden. Empty: the token sees all."""
        self.transport = httpx2.MockTransport(self._handle)
        self._install_default_routes()

    # ------------------------------------------------------------ public API

    def client(self, **kwargs: Any) -> httpx2.AsyncClient:
        """An ``AsyncClient`` wired to this fake (base_url set, ``trust_env=False``)."""
        kwargs.setdefault("base_url", str(self.base_url))
        kwargs.setdefault("trust_env", False)
        return httpx2.AsyncClient(transport=self.transport, **kwargs)

    def url(self, path: str) -> str:
        """Absolute URL for an API path, e.g. ``url("/nodes")``."""
        return str(self.base_url).rstrip("/") + path

    def add_route(self, method: str, template: str, handler: RouteHandler) -> None:
        """Add or replace (same method and template) a route. New routes win."""
        tpl = PathTemplate.parse(template)
        self._routes = [
            r for r in self._routes if not (r.method == method.upper() and r.template == tpl)
        ]
        self._routes.insert(0, Route(method.upper(), tpl, handler))

    def route(self, method: str, template: str) -> Callable[[RouteHandler], RouteHandler]:
        """Decorator form of ``add_route``."""

        def deco(fn: RouteHandler) -> RouteHandler:
            self.add_route(method, template, fn)
            return fn

        return deco

    def inject(
        self,
        behaviour: Behaviour,
        *,
        method: str | None = None,
        path: str | None = None,
        times: int | None = None,
        stack: bool = False,
    ) -> Behaviour:
        """Apply ``behaviour`` to matching requests before routing.

        ``path`` is a template (``/nodes/{node}/qemu``) or a concrete path.
        ``None`` matches everything. ``times`` limits how often the injection
        fires, for example a 500 once and then normal responses. Injections are
        checked in insertion order. A behaviour that returns ``None`` (``Delay``)
        falls through to the next one. Returns the behaviour so tests can read
        counters such as ``Stream.bytes_sent``.

        An injection that an earlier one would always pre-empt raises
        ``AssertionError``: a test that re-plants without ``clear_injections()``
        would silently keep testing its first plant. ``stack=True`` allows it, for a
        custom behaviour that returns ``None`` to fall through.
        """
        tpl = PathTemplate.parse(path) if path is not None else None
        new = _Injection(behaviour, method.upper() if method else None, tpl, times)
        if not stack and any(earlier.shadows(new) for earlier in self._injections):
            msg = (
                f"fake PVE: injection for {new.method or '*'} {path or '*'} is shadowed by an"
                " earlier one and would never fire; call clear_injections(), limit the earlier"
                " one with times=, or pass stack=True"
            )
            raise AssertionError(msg)
        self._injections.append(new)
        return behaviour

    def set_json(self, method: str, path: str, data: Any, **extra: Any) -> None:
        """Make ``method path`` return ``{"data": data, **extra}`` (hostile or odd shapes)."""
        self.inject(Json(data, extra=extra or None), method=method, path=path)

    def clear_injections(self) -> None:
        self._injections.clear()

    def reset_requests(self) -> None:
        self.requests.clear()
        self.unmatched.clear()

    def guest(self, vmid: int) -> Guest:
        return self.state.guests[vmid]

    def add_task(
        self,
        node: str,
        task_type: str,
        task_id: str = "",
        *,
        user: str = "root@pam",
        exitstatus: str = "OK",
        log: list[str] | None = None,
        polls_until_done: int | None = None,
    ) -> Task:
        """Create a task and return it. Its UPID is ``task.upid``."""
        self._task_seq += 1
        start = BASE_TIME + self._task_seq
        pid = 0x5000 + self._task_seq
        upid = make_upid(node, task_type, task_id, user, pid=pid, starttime=start)
        task = Task(
            upid,
            node,
            task_type,
            task_id,
            user,
            start,
            pid,
            0x00ABCDEF,
            exitstatus=exitstatus,
            log=log
            if log is not None
            else [f"{task_type} {task_id}".strip(), f"TASK {exitstatus}"],
            polls_until_done=(
                self.task_polls_until_done if polls_until_done is None else polls_until_done
            ),
        )
        self.state.tasks[upid] = task
        return task

    def adopt_task(self, upid: str, *, running: bool = True) -> Task:
        """Register a task under this exact *upid* (a `make_upid` string), running by default."""
        parts = upid.split(":")
        assert parts[0] == "UPID", upid
        assert len(parts) == 9, upid
        task = Task(
            upid,
            parts[1],
            parts[5],
            parts[6],
            parts[7],
            int(parts[4], 16),
            int(parts[2], 16),
            int(parts[3], 16),
            polls_until_done=10**6 if running else 0,
        )
        self.state.tasks[upid] = task
        return task

    # ------------------------------------------------------------ assertions

    @property
    def request_paths(self) -> list[str]:
        return [r.path for r in self.requests]

    def calls(self, method: str | None = None, path: str | None = None) -> list[RecordedRequest]:
        """Recorded requests filtered by method and path (template or concrete)."""
        tpl = PathTemplate.parse(path) if path is not None else None
        return [
            r
            for r in self.requests
            if (method is None or r.method == method.upper())
            and (tpl is None or tpl.match(r.path) is not None)
        ]

    def assert_no_requests(self) -> None:
        assert not self.requests, f"expected no HTTP requests, got: {self._summary()}"

    def assert_requested(self, method: str, path: str, *, times: int | None = None) -> None:
        found = self.calls(method, path)
        if times is None:
            assert found, f"expected {method} {path}; got: {self._summary()}"
        else:
            assert len(found) == times, (
                f"expected {method} {path} x{times}, got x{len(found)}; all: {self._summary()}"
            )

    def assert_not_requested(self, method: str | None = None, path: str | None = None) -> None:
        found = self.calls(method, path)
        assert not found, f"unexpected {method or '*'} {path or '*'}: {self._summary()}"

    def assert_same_origin(self) -> None:
        """SR-04: every request went to the configured scheme, host and port."""
        for r in self.requests:
            got = (r.url.scheme, r.url.host, r.url.port)
            want = (self.base_url.scheme, self.base_url.host, self.base_url.port)
            assert got == want, f"request left the configured origin: {got} != {want}"
            assert r.raw_path.startswith(self.prefix + "/"), f"outside API prefix: {r.raw_path}"

    def _summary(self) -> str:
        return ", ".join(f"{r.method} {r.raw_path}" for r in self.requests) or "(none)"

    # ------------------------------------------------------------ dispatch

    async def _handle(self, request: httpx2.Request) -> httpx2.Response:
        raw_full = request.url.raw_path.decode("ascii").split("?", 1)[0]
        in_api = raw_full == self.prefix or raw_full.startswith(self.prefix + "/")
        rel = raw_full[len(self.prefix) :] if in_api else raw_full
        route = self._match_route(request.method, rel) if in_api else None
        timeout = request.extensions.get("timeout")
        rec = RecordedRequest(
            method=request.method,
            url=request.url,
            raw_path=raw_full,
            path=rel,
            headers=request.headers,
            body=request.content,
            timeout=dict(timeout) if isinstance(timeout, Mapping) else None,
            route=route[0].template.template if route else None,
        )
        self.requests.append(rec)

        for inj in self._injections:
            if inj.matches(request.method, rel):
                inj.hits += 1
                if inj.remaining is not None:
                    inj.remaining -= 1
                response = await inj.behaviour.respond(request)
                if response is not None:
                    return response

        if self.expected_auth is not None:
            auth = request.headers.get("Authorization")
            if auth is None:
                return _error(401, "No ticket")
            if auth != self.expected_auth:
                return _error(401, "authentication failure")

        if route is None:
            self.unmatched.append(rec)
            if self.strict:
                msg = f"fake PVE: no route for {request.method} {raw_full}"
                raise AssertionError(msg)
            return _error(501, f"Method '{request.method} {raw_full}' not implemented")
        return route[0].handler(request, route[1])

    def _match_route(self, method: str, path: str) -> tuple[Route, dict[str, str]] | None:
        for r in self._routes:
            if r.method == method:
                params = r.template.match(path)
                if params is not None:
                    return r, params
        return None

    # ------------------------------------------------------------ PVE-like validation

    def _pool_visible(self, pool: object) -> bool:
        """Whether the token has ``Pool.Audit`` on ``/pool/<pool>`` (``state.permissions``).

        Without it Proxmox deletes ``pool`` from the guest's ``/cluster/resources`` row
        (``PVE/API2/Cluster.pm``, T-162). An ACL entry on the path itself decides; else the
        nearest parent entry counts, if it propagates.
        """
        path = f"/pool/{pool}"
        entry = self.state.permissions.get(path)
        if entry is not None:
            return "Pool.Audit" in entry
        while path != "/":
            path = path.rsplit("/", 1)[0] or "/"
            entry = self.state.permissions.get(path)
            if entry is not None:
                return bool(entry.get("Pool.Audit"))
        return False

    def _guest_visible(self, guest: Guest) -> bool:
        """Whether the token has ``VM.Audit`` on *guest* (``state.permissions``).

        ``/cluster/resources`` has no row for a guest without it (``PVE/API2/Cluster.pm``,
        T-162; RA-09). An entry for ``/vms/<id>`` or for the guest's ``/pool/<pool>``
        grants it; else the nearest parent entry counts, if it propagates.
        """
        acl = self.state.permissions
        own = [f"/vms/{guest.vmid}", *([f"/pool/{guest.pool}"] if guest.pool else [])]
        if any("VM.Audit" in acl.get(path, {}) for path in own):
            return True
        if f"/vms/{guest.vmid}" in acl:  # an entry on the path replaces what is inherited
            return False
        return bool(acl.get("/vms", acl.get("/", {})).get("VM.Audit"))

    def _check_node(self, node: str) -> httpx2.Response | None:
        if not _PVE_NODE_RE.fullmatch(node):
            return _param_error(
                "node", "invalid format - value does not look like a valid node name"
            )
        info = self.state.nodes.get(node)
        if info is None:
            return _error(
                500,
                f"hostname lookup '{node}' failed - failed to get address info for: "
                f"{node}: Name or service not known",
            )
        if info.get("status") != "online":
            return _error(595, "No route to host")
        return None

    def _lookup_guest(
        self, kind: GuestKind, params: dict[str, str]
    ) -> tuple[Guest | None, httpx2.Response | None]:
        err = self._check_node(params["node"])
        if err is not None:
            return None, err
        raw = params["vmid"]
        if not raw.isascii() or not raw.isdigit():
            return None, _param_error("vmid", f"type check ('integer') failed - got '{raw}'")
        vmid = int(raw)
        if not 100 <= vmid <= 999999999:
            return None, _param_error("vmid", "value must have a minimum value of 100")
        guest = self.state.guests.get(vmid)
        if guest is None or guest.kind != kind or guest.node != params["node"]:
            conf_dir = "qemu-server" if kind == "qemu" else "lxc"
            conf = f"nodes/{params['node']}/{conf_dir}/{vmid}.conf"
            return None, _error(500, f"Configuration file '{conf}' does not exist")
        return guest, None

    def _body_params(self, request: httpx2.Request) -> dict[str, str]:
        raw = request.content
        ctype = request.headers.get("Content-Type", "")
        if not raw:
            return {}
        if "json" in ctype:
            parsed = json.loads(raw)
            return {str(k): str(v) for k, v in parsed.items()}
        return {
            k: v[-1] for k, v in urllib.parse.parse_qs(raw.decode(), keep_blank_values=True).items()
        }

    @staticmethod
    def _request_user(request: httpx2.Request) -> str:
        """The user of the request: the API token ID, or ``root@pam`` without one."""
        auth = request.headers.get("Authorization", "")
        if auth.startswith("PVEAPIToken="):
            return auth.removeprefix("PVEAPIToken=").split("=", 1)[0]
        return "root@pam"

    def _new_task(
        self, node: str, ttype: str, tid: str, request: httpx2.Request
    ) -> httpx2.Response:
        task = self.add_task(node, ttype, tid, user=self._request_user(request))
        return pve_response(task.upid)

    # ------------------------------------------------------------ default routes

    def _install_default_routes(self) -> None:
        s = self.state
        add = self.add_route

        add("GET", "/version", lambda rq, p: pve_response(dict(s.version)))
        add(
            "GET",
            "/nodes",
            lambda rq, p: pve_response([copy.deepcopy(n) for n in s.nodes.values()]),
        )

        def node_status(rq: httpx2.Request, p: dict[str, str]) -> httpx2.Response:
            if (err := self._check_node(p["node"])) is not None:
                return err
            if p["node"] in self.blind_nodes:
                return _error(403, f"Permission check failed (/nodes/{p['node']}, Sys.Audit)")
            n = s.nodes[p["node"]]
            return pve_response(
                {
                    "cpu": n.get("cpu", 0),
                    "uptime": n.get("uptime", 0),
                    "loadavg": ["0.42", "0.37", "0.30"],
                    "kversion": "Linux 6.8.12-4-pve #1 SMP PREEMPT_DYNAMIC PMX 6.8.12-4",
                    "pveversion": f"pve-manager/{s.version['version']}/{s.version['repoid']}",
                    "cpuinfo": {
                        "cpus": n.get("maxcpu", 0),
                        "sockets": 1,
                        "cores": 8,
                        "model": "AMD EPYC 7302P 16-Core Processor",
                        "mhz": "3000.000",
                    },
                    "memory": {
                        "total": n.get("maxmem", 0),
                        "used": n.get("mem", 0),
                        "free": n.get("maxmem", 0) - n.get("mem", 0),
                    },
                    "rootfs": {
                        "total": n.get("maxdisk", 0),
                        "used": n.get("disk", 0),
                        "avail": n.get("maxdisk", 0) - n.get("disk", 0),
                    },
                    "swap": {"total": 0, "used": 0, "free": 0},
                }
            )

        add("GET", "/nodes/{node}/status", node_status)

        def cluster_status(rq: httpx2.Request, p: dict[str, str]) -> httpx2.Response:
            out: list[dict[str, Any]] = [
                {
                    "type": "cluster",
                    "id": "cluster",
                    "name": s.cluster_name,
                    "nodes": len(s.nodes),
                    "quorate": 1,
                    "version": 4,
                }
            ]
            for i, (name, n) in enumerate(s.nodes.items(), start=1):
                out.append(
                    {
                        "type": "node",
                        "id": f"node/{name}",
                        "name": name,
                        "nodeid": i,
                        "ip": f"192.0.2.{10 + i}",
                        "online": int(n.get("status") == "online"),
                        "local": int(i == 1),
                        "level": "",
                    }
                )
            return pve_response(out)

        add("GET", "/cluster/status", cluster_status)

        def cluster_resources(rq: httpx2.Request, p: dict[str, str]) -> httpx2.Response:
            rtype = rq.url.params.get("type")
            out: list[dict[str, Any]] = []
            if rtype in (None, "vm"):
                for g in filter(self._guest_visible, s.guests.values()):
                    rec = g.list_record()
                    rec.update({"id": f"{g.kind}/{g.vmid}", "type": g.kind, "node": g.node})
                    if g.pool is not None and self._pool_visible(g.pool):
                        rec["pool"] = g.pool
                    if "lock" in g.config:  # Proxmox shows a held lock in the resources row
                        rec["lock"] = g.config["lock"]
                    rec.pop("pid", None)
                    out.append(rec)
            if rtype in (None, "node"):
                out.extend(copy.deepcopy(n) for n in s.nodes.values())
            if rtype in (None, "storage"):
                for node, stores in s.storage.items():
                    for st in stores:
                        out.append(
                            {
                                "id": f"storage/{node}/{st['storage']}",
                                "type": "storage",
                                "storage": st["storage"],
                                "node": node,
                                "status": "available",
                                "plugintype": st["type"],
                                "content": st["content"],
                                "disk": st["used"],
                                "maxdisk": st["total"],
                                "shared": st["shared"],
                            }
                        )
            if rtype not in (None, "vm", "node", "storage", "sdn", "pool"):
                return _param_error(
                    "type", f"value '{rtype}' does not have a value in the enumeration"
                )
            return pve_response(out)

        add("GET", "/cluster/resources", cluster_resources)

        def cluster_nextid(rq: httpx2.Request, p: dict[str, str]) -> httpx2.Response:
            """``GET /cluster/nextid`` (T-267). With ``vmid``: the number if no guest of ANY kind
            holds it, whether or not the token can see the guest (the check is cluster wide and
            needs no guest privilege); a taken number is refused. Without ``vmid`` Proxmox picks
            a number itself. Every answer is built from ``tests/fixtures/nextid_live.py``, which
            holds the live answers of PVE 8.4 and 9.3 (T-267.1)."""
            raw = rq.url.params.get("vmid")
            if raw is None:
                free = next(n for n in range(100, 1_000_000) if n not in s.guests)
                return pve_response(str(free))
            if not raw.isascii() or not raw.isdigit():
                text = nextid_live.NOT_A_NUMBER_TEXT.format(raw=raw)
                return _nextid_refusal(text)
            vmid = int(raw)
            if not 100 <= vmid <= 999999999:
                return _nextid_refusal(nextid_live.OUT_OF_RANGE_TEXT)
            if vmid in s.guests:
                return _nextid_refusal(
                    nextid_live.TAKEN_TEXT[nextid_live.SERVED_VERSION].format(n=vmid)
                )
            return pve_response(str(vmid))

        add("GET", "/cluster/nextid", cluster_nextid)

        for kind in ("qemu", "lxc"):
            self._install_guest_routes(kind)

        def storage_list(rq: httpx2.Request, p: dict[str, str]) -> httpx2.Response:
            if (err := self._check_node(p["node"])) is not None:
                return err
            return pve_response(copy.deepcopy(s.storage.get(p["node"], [])))

        add("GET", "/nodes/{node}/storage", storage_list)

        def storage_content(rq: httpx2.Request, p: dict[str, str]) -> httpx2.Response:
            if (err := self._check_node(p["node"])) is not None:
                return err
            if not any(st["storage"] == p["storage"] for st in s.storage.get(p["node"], [])):
                return _error(500, f"storage '{p['storage']}' does not exist")
            items = copy.deepcopy(s.storage_content.get((p["node"], p["storage"]), []))
            if (ctype := rq.url.params.get("content")) is not None:
                items = [i for i in items if i.get("content") == ctype]
            return pve_response(items)

        add("GET", "/nodes/{node}/storage/{storage}/content", storage_content)

        def task_list(rq: httpx2.Request, p: dict[str, str]) -> httpx2.Response:
            if (err := self._check_node(p["node"])) is not None:
                return err
            q = rq.url.params
            if (source := q.get("source", "archive")) not in ("archive", "active", "all"):
                return _param_error("source", f"value '{source}' is not allowed")
            tasks = [t for t in s.tasks.values() if t.node == p["node"]]
            if p["node"] in self.blind_nodes:  # no Sys.Audit: the caller's own tasks only
                tasks = [t for t in tasks if t.user == self._request_user(rq)]
            if (vmid := q.get("vmid")) is not None:
                tasks = [t for t in tasks if t.id == vmid]
            if q.get("errors") in ("1", "true"):
                # A running task has no status at filter time, so it counts as not OK.
                tasks = [t for t in tasks if t.running or t.exitstatus != "OK"]
            # Running tasks first, in no promised order; then finished ones, newest first.
            running = [t for t in tasks if t.running] if source != "archive" else []
            done = [t for t in tasks if not t.running] if source != "active" else []
            done.sort(key=lambda t: t.starttime, reverse=True)
            tasks = running + done
            start, limit = int(q.get("start", "0")), int(q.get("limit", "50"))
            return pve_response([t.list_record() for t in tasks[start : start + limit]])

        add("GET", "/nodes/{node}/tasks", task_list)

        def find_task(p: dict[str, str]) -> tuple[Task | None, httpx2.Response | None]:
            if (err := self._check_node(p["node"])) is not None:
                return None, err
            if not _UPID_RE.fullmatch(p["upid"]):
                return None, _param_error("upid", f"unable to parse worker upid '{p['upid']}'")
            task = s.tasks.get(p["upid"])
            if task is None or task.node != p["node"]:
                return None, _error(500, "no such task")
            return task, None

        def task_status(rq: httpx2.Request, p: dict[str, str]) -> httpx2.Response:
            task, err = find_task(p)
            if task is None:
                assert err is not None
                return err
            rec = task.status_record()
            if task.polls_until_done > 0:
                task.polls_until_done -= 1
            return pve_response(rec)

        add("GET", "/nodes/{node}/tasks/{upid}/status", task_status)

        def task_log(rq: httpx2.Request, p: dict[str, str]) -> httpx2.Response:
            task, err = find_task(p)
            if task is None:
                assert err is not None
                return err
            start, limit = (
                int(rq.url.params.get("start", "0")),
                int(rq.url.params.get("limit", "50")),
            )
            lines = [{"n": i + 1, "t": t} for i, t in enumerate(task.log)][start : start + limit]
            return pve_response(lines, extra={"total": len(task.log)})

        add("GET", "/nodes/{node}/tasks/{upid}/log", task_log)

        def task_stop(rq: httpx2.Request, p: dict[str, str]) -> httpx2.Response:
            """``DELETE /nodes/{node}/tasks/{upid}`` (T-156): abort a running task.

            PVE answers ``{"data": null}``. A task that is not running (finished, or never
            existed) is a 500 ``no such task`` / ``not running``, as the real one is."""
            task, err = find_task(p)
            if task is None:
                assert err is not None
                return err
            if rq.url.query or rq.content:
                return _error(400, "parameter verification failed")
            if not task.running:
                return _error(500, "task not running")
            task.polls_until_done = 0
            task.exitstatus = "unexpected status"
            task.log.append("TASK ERROR: aborted")
            return pve_response(None)

        add("DELETE", "/nodes/{node}/tasks/{upid}", task_stop)

        add("GET", "/access/permissions", lambda rq, p: pve_response(copy.deepcopy(s.permissions)))

        def vzdump(rq: httpx2.Request, p: dict[str, str]) -> httpx2.Response:
            """``POST /nodes/{node}/vzdump`` (T-258). Like Proxmox it takes a list of guest IDs,
            ``all`` or a pool (that is why the server never sends them), and starts one task: the
            ID is the guest ID for one guest and empty for a list or a pool, as the lab showed."""
            if (err := self._check_node(p["node"])) is not None:
                return err
            body = self._body_params(rq)
            if "storage" not in body:
                return _param_error("storage", "property is missing and it is not optional")
            if not any(st["storage"] == body["storage"] for st in s.storage.get(p["node"], [])):
                return _error(403, "Permission check failed (storage)")
            vmid = body.get("vmid", "")
            if vmid and not re.fullmatch(r"[0-9]+(,[0-9]+)*", vmid) and body.get("all") != "1":
                return _param_error("vmid", "type check ('integer-list') failed")
            single = re.fullmatch(r"[0-9]+", vmid) is not None
            task = self.add_task(
                p["node"],
                "vzdump",
                vmid if single else "",
                user=self._request_user(rq),
                exitstatus=self.vzdump_exitstatus,
            )
            return pve_response(task.upid)

        add("POST", "/nodes/{node}/vzdump", vzdump)

    @staticmethod
    def _cloned(source: Guest, newid: int, body: dict[str, str]) -> Guest:
        """The guest a full clone makes: the source's config, a new MAC, disks on the target
        storage, no template flag, no lock; a QEMU copy is named ``Copy-of-VM-<name>``."""
        config = copy.deepcopy(source.config)
        config.pop("template", None)
        config.pop("lock", None)
        config.pop("digest", None)
        if source.kind == "qemu":
            config["name"] = body.get("name") or f"Copy-of-VM-{source.name}"
        for key, value in list(config.items()):
            if not isinstance(value, str):
                continue
            if key.startswith("net"):
                config[key] = re.sub(
                    r"(?i)(hwaddr|virtio|e1000|rtl8139|vmxnet3)=[0-9A-F:]{17}",
                    lambda m: f"{m.group(1)}=BC:24:11:FF:{newid % 100:02X}:{newid % 97:02X}",
                    value,
                )
            elif re.fullmatch(r"(?:scsi|virtio|sata|ide|mp)[0-9]+|rootfs|efidisk0|tpmstate0", key):
                head, _, rest = value.partition(",")
                if ":" in head and "media=cdrom" not in rest:
                    target = body.get("storage") or head.split(":", 1)[0]
                    config[key] = f"{target}:vm-{newid}-disk-0" + (f",{rest}" if rest else "")
        return Guest(
            newid,
            source.node,
            source.kind,
            "stopped",
            config,
            runtime={"maxdisk": source.runtime.get("maxdisk", 8 * 1024**3)},
            pool=body.get("pool"),
        )

    def _install_guest_routes(self, kind: GuestKind) -> None:
        s = self.state
        add = self.add_route
        base = f"/nodes/{{node}}/{kind}"
        task_prefix = "qm" if kind == "qemu" else "vz"

        def list_guests(rq: httpx2.Request, p: dict[str, str]) -> httpx2.Response:
            if (err := self._check_node(p["node"])) is not None:
                return err
            return pve_response(
                [
                    g.list_record()
                    for g in s.guests.values()
                    if g.kind == kind and g.node == p["node"]
                ]
            )

        add("GET", base, list_guests)

        def getter(attr: str) -> RouteHandler:
            def handler(rq: httpx2.Request, p: dict[str, str]) -> httpx2.Response:
                guest, err = self._lookup_guest(kind, p)
                if guest is None:
                    assert err is not None
                    return err
                record: Callable[[], Any] = getattr(guest, attr)
                return pve_response(record())

            return handler

        add("GET", f"{base}/{{vmid}}/status/current", getter("status_record"))
        add("GET", f"{base}/{{vmid}}/config", getter("config_record"))
        add("GET", f"{base}/{{vmid}}/snapshot", getter("snapshot_records"))
        add("GET", f"{base}/{{vmid}}/rrddata", getter("rrddata_records"))
        add("GET", f"{base}/{{vmid}}/pending", getter("pending_records"))

        def power(action: str) -> RouteHandler:
            def handler(rq: httpx2.Request, p: dict[str, str]) -> httpx2.Response:
                guest, err = self._lookup_guest(kind, p)
                if guest is None:
                    assert err is not None
                    return err
                label = "VM" if kind == "qemu" else "CT"
                if action == "start" and guest.status == "running":
                    return _error(500, f"{label} {guest.vmid} already running")
                if action in ("shutdown", "reboot", "stop") and guest.status != "running":
                    return _error(500, f"{label} {guest.vmid} not running")
                guest.status = "stopped" if action in ("stop", "shutdown") else "running"
                return self._new_task(guest.node, f"{task_prefix}{action}", str(guest.vmid), rq)

            return handler

        for action in ("start", "stop", "shutdown", "reboot"):
            add("POST", f"{base}/{{vmid}}/status/{action}", power(action))

        def pause(action: str) -> RouteHandler:
            """QEMU suspend (RAM only) and resume (T-155). Like PVE's schema, it refuses any
            parameter but ``todisk=0`` on suspend and every parameter on resume."""

            def handler(rq: httpx2.Request, p: dict[str, str]) -> httpx2.Response:
                guest, err = self._lookup_guest(kind, p)
                if guest is None:
                    assert err is not None
                    return err
                body = {**self._body_params(rq), **dict(rq.url.params)}
                allowed = {"todisk": "0"} if action == "suspend" else {}
                if body != allowed:
                    return _error(400, f"parameter verification failed: {sorted(body)}")
                if "lock" in guest.config:
                    return _error(500, f"VM is locked ({guest.config['lock']})")
                # PVE's `cont` is a no-op on a running guest; only a stopped one is refused.
                ok = ("running",) if action == "suspend" else ("paused", "running")
                if guest.status not in ok:
                    return _error(500, f"VM {guest.vmid} not running")
                guest.status = "paused" if action == "suspend" else "running"
                # Qemu.pm: `$todisk ? 'qmsuspend' : 'qmpause'`; only todisk=0 is accepted here.
                ttype = "qmpause" if action == "suspend" else "qmresume"
                return self._new_task(guest.node, ttype, str(guest.vmid), rq)

            return handler

        if kind == "qemu":
            for action in ("suspend", "resume"):
                add("POST", f"{base}/{{vmid}}/status/{action}", pause(action))

        def snap_create(rq: httpx2.Request, p: dict[str, str]) -> httpx2.Response:
            guest, err = self._lookup_guest(kind, p)
            if guest is None:
                assert err is not None
                return err
            body = self._body_params(rq)
            name = body.get("snapname", "")
            if not name:
                return _param_error("snapname", "property is missing and it is not optional")
            if any(sn["name"] == name for sn in guest.snapshots) or name == "current":
                return _error(500, f"snapshot name '{name}' already used")
            snap: dict[str, Any] = {"name": name, "snaptime": BASE_TIME + len(guest.snapshots)}
            if guest.snapshots:
                snap["parent"] = guest.snapshots[-1]["name"]
            if "description" in body:
                snap["description"] = body["description"]
            if kind == "qemu":
                snap["vmstate"] = int(body.get("vmstate", "0"))
            guest.snapshots.append(snap)
            return self._new_task(guest.node, f"{task_prefix}snapshot", str(guest.vmid), rq)

        add("POST", f"{base}/{{vmid}}/snapshot", snap_create)

        def find_snap(
            rq: httpx2.Request, p: dict[str, str]
        ) -> tuple[Guest | None, httpx2.Response | None]:
            guest, err = self._lookup_guest(kind, p)
            if guest is None:
                return None, err
            if not any(sn["name"] == p["snapname"] for sn in guest.snapshots):
                return None, _error(500, f"snapshot '{p['snapname']}' does not exist")
            return guest, None

        def snap_delete(rq: httpx2.Request, p: dict[str, str]) -> httpx2.Response:
            guest, err = find_snap(rq, p)
            if guest is None:
                assert err is not None
                return err
            guest.snapshots = [sn for sn in guest.snapshots if sn["name"] != p["snapname"]]
            return self._new_task(guest.node, f"{task_prefix}delsnapshot", str(guest.vmid), rq)

        def snap_rollback(rq: httpx2.Request, p: dict[str, str]) -> httpx2.Response:
            guest, err = find_snap(rq, p)
            if guest is None:
                assert err is not None
                return err
            return self._new_task(guest.node, f"{task_prefix}rollback", str(guest.vmid), rq)

        add("DELETE", f"{base}/{{vmid}}/snapshot/{{snapname}}", snap_delete)
        add("POST", f"{base}/{{vmid}}/snapshot/{{snapname}}/rollback", snap_rollback)

        def config_put(rq: httpx2.Request, p: dict[str, str]) -> httpx2.Response:
            guest, err = self._lookup_guest(kind, p)
            if guest is None:
                assert err is not None
                return err
            body = self._body_params(rq)
            digest = body.pop("digest", None)
            if digest is not None and digest != _digest(guest.config):
                return _error(
                    500, "detected modified configuration - file changed by other user? Try again."
                )
            for key in body.pop("delete", "").split(","):
                if key:
                    guest.config.pop(key.strip(), None)
            guest.config.update(body)
            return pve_response(None)

        add("PUT", f"{base}/{{vmid}}/config", config_put)

        def destroy(rq: httpx2.Request, p: dict[str, str]) -> httpx2.Response:
            guest, err = self._lookup_guest(kind, p)
            if guest is None:
                assert err is not None
                return err
            label = "VM" if kind == "qemu" else "CT"
            if guest.config.get("protection"):
                return _error(500, f"{label} is protected")
            if guest.status == "running":
                return _error(500, f"{label} {guest.vmid} is running - destroy failed")
            del s.guests[guest.vmid]
            return self._new_task(guest.node, f"{task_prefix}destroy", str(guest.vmid), rq)

        add("DELETE", f"{base}/{{vmid}}", destroy)

        clone_keys = {"newid", "storage", "pool", "full"} | ({"name"} if kind == "qemu" else set())

        def clone(rq: httpx2.Request, p: dict[str, str]) -> httpx2.Response:
            """``POST .../clone`` (T-257), as the lab showed it. The task is ``qmclone`` or
            ``vzclone`` and its ID is the **source** VMID; the new VMID is in no task field."""
            guest, err = self._lookup_guest(kind, p)
            if guest is None:
                assert err is not None
                return err
            body = self._body_params(rq)
            for key in body:
                if key not in clone_keys:
                    return _param_error(
                        key,
                        "property is not defined in schema and the schema does not allow "
                        "additional properties",
                    )
            if self.clone_refusal is not None:
                return _error(*self.clone_refusal)
            newid = body.get("newid", "")
            if not newid.isascii() or not newid.isdigit() or not 100 <= int(newid) <= 999999999:
                return _param_error("newid", "type check ('integer') failed")
            if body.get("storage") and not any(
                st["storage"] == body["storage"] for st in s.storage.get(guest.node, [])
            ):
                return _error(
                    403,
                    f"Permission check failed (/storage/{body['storage']}, "
                    "Datastore.AllocateSpace)",
                )
            if guest.config.get("template") and body.get("storage") and body.get("full") != "1":
                return _param_error(
                    "storage", "clone target storage is not allowed for linked clones"
                )
            if kind == "lxc" and guest.status == "running":
                return _error(500, "unable to clone a running container")
            if (
                self.require_sdn_use
                and any(k.startswith("net") for k in guest.config)
                and not any("SDN.Use" in privs for privs in s.permissions.values())
            ):
                return _error(
                    403, "Permission check failed (/sdn/zones/localnetwork/vmbr0, SDN.Use)"
                )
            if int(newid) in s.guests:
                # The status-line text of the live check on PVE 8.4 and 9.3 (a VM; the lab did
                # not record the container form).
                return _error(500, f"unable to create VM {newid}: config file already exists")
            task = self.add_task(
                guest.node,
                f"{task_prefix}clone",
                str(guest.vmid),
                user=self._request_user(rq),
                exitstatus=self.clone_exitstatus,
            )
            if self.clone_exitstatus == "OK" or self.clone_exitstatus.startswith("WARNINGS"):
                new = self._cloned(guest, int(newid), body)
                s.guests[new.vmid] = new
                if self.after_clone is not None:
                    self.after_clone(new)
            return pve_response(task.upid)

        add("POST", f"{base}/{{vmid}}/clone", clone)
