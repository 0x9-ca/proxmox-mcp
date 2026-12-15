"""Async Proxmox VE API client (T-017; SR-04, SR-05, SR-06, SR-08, SR-22, SR-26, SR-29, SR-30).

`ProxmoxClient` is the only code that talks to Proxmox, and the only place
the server creates an ``httpx2.AsyncClient`` (D-03: ``httpx2`` is the only
HTTP stack).

Requests come only from the endpoint registry
---------------------------------------------
`ProxmoxClient.send` takes only a `PreparedRequest` built by
``endpoint(EndpointId.X).prepare(params, **segments)``; `ProxmoxClient.request`
is shorthand for that. A path, a template or an `Endpoint` object is never
accepted (V-1). At send time the client re-checks ``type(req) is
PreparedRequest`` and ``is_registered(req.endpoint)`` and rebuilds the path,
because ``object.__new__`` can skip the constructor's checks (D-11).

The path comes from `Endpoint.path`, which calls `validation.build_path`.
Every segment is re-validated and percent-encoded there. The client checks
that the result really is a `SafePath` (V-2).
Query and body keys must be in the endpoint's ``params`` allowlist (SR-09),
and values must be ``str``, ``int`` or ``bool``. A ``bool`` is sent as
``1``/``0``.

Fixed origin, exact path
------------------------
The URL is the configured ``api_url`` (``https://host:port/api2/json``,
validated by `config`) with the encoded path appended as **raw bytes**. It is
never decoded or re-parsed, so a ``%3A`` in a UPID or a ``%2F`` goes on the
wire exactly as built, and the scheme, host and port never change (SR-04).
``GET``/``DELETE`` parameters go in the query string; ``POST``/``PUT``
parameters go in a form body.

Transport settings (SR-26, SR-30)
---------------------------------
One ``httpx2.AsyncClient`` is built with:

* ``verify=`` the `tls.build_ssl_context` context;
* ``trust_env=False``, so ``HTTP(S)_PROXY``, ``SSL_CERT_FILE`` and ``.netrc``
  are ignored;
* ``follow_redirects=False``;
* HTTP/1.1 only;
* explicit connect, read, write and pool timeouts from config;
* ``max_concurrent_requests`` as the connection limit, plus a semaphore of
  the same size around each request;
* the ``proxy`` setting only when it is configured, and only ``http://``
  (T-3, D-09). The CONNECT tunnel carries TLS to Proxmox end-to-end with
  our context.

Default headers are ``Accept: application/json`` and
``Accept-Encoding: identity`` (no compression, so the byte cap counts real
bytes and a decompression bomb can't get past it).

The ``Authorization`` header is **not** a default header. It is built for
each request by `auth.authorization_header_value` and attached only to that
request. Redirects are never followed, so it can't go to another host. The
client never logs headers, request objects or URLs with query strings.

Responses (SR-29, SR-22)
------------------------
* Any 3xx is an error. The ``Location`` header is never read.
* The body is streamed with a hard cap of ``max_response_bytes``. Reading
  stops after the cap plus at most one chunk, and `ResponseTooLarge` is
  raised. A ``Content-Length`` above the cap is refused before any body is
  read. A ``Content-Encoding`` other than identity is refused.
* A 2xx response must have an ``application/json`` content type and a
  UTF-8 JSON object with a ``data`` key; `request` returns that ``data``.
* Bounded JSON (`parse_json_bounded`): nesting depth at most
  `JSON_MAX_DEPTH`, integer literals at most `JSON_MAX_INT_DIGITS` digits, and
  only finite numbers (no ``NaN``/``Infinity``, and no ``1e999``, CL-2).
  Parsing is ``json.loads`` alone, which is linear-time. ``RecursionError``
  and ``MemoryError`` from it are caught, and depth is checked afterwards by
  an iterative walk (CL-1; there is no regex pre-pass). A repeated object key is
  refused, so a document has one meaning (T65-4). A limit violation or a
  repeated key is `UpstreamDataError` (a security event); malformed JSON is
  `UpstreamError`. The same parser reads error bodies.
* Status mapping. Upstream text (the reason phrase and PVE's ``errors``
  map) is passed only to `UpstreamError`, which sanitizes it and puts it
  under ``untrusted_text``. It never becomes part of a message.

  - 401 → `AuthError`
  - 403 → `PermissionDenied` (category ``forbidden``, code ``permission_denied``)
  - 404 → `NotFound`
  - 595 → `UpstreamError` "node unreachable"
  - any other 4xx/5xx → `UpstreamError`
  - timeouts → `UpstreamTimeout`
  - certificate or handshake failures → `TLSError`, never retried
  - other transport failures → `UpstreamError`

* httpx2 exceptions are never chained into our errors. The errors are
  raised outside the ``except`` block, so neither ``__cause__`` nor
  ``__context__`` holds a request object with its headers (D-06, A-1). The
  failure type goes to the log instead.
* Retries: only ``GET`` requests, only on a non-TLS ``ConnectError``, at
  most `GET_RETRIES` times.

Tool call scope (SR-11, SR-31)
------------------------------
`call_scope` is entered by `policy.Policy.call` for the duration of one tool
call. Inside it, `send` refuses an endpoint whose tier is above the tool's;
always, also outside any scope, it refuses one above ``settings.tier``
(`TierNotEnabled`, before any I/O, G-4). The scope also records what the call's
mutating requests came to: the last HTTP status, for the audit record, and
whether Proxmox may have applied a change (`CallScope.maybe_applied`, G-6).
That is true from the moment such a request is sent, unless it certainly had no
effect: it never reached Proxmox (connect, pool or proxy failure, TLS
handshake) or was answered with 400, 401, 403 or 404.

UPIDs returned by mutating calls are re-validated before use (`start_task`,
SR-06). A bad one raises `UpstreamDataError`, which is a security event.
"""

# Errors here take short server-authored messages by design (errors.py); TRY003 does not apply.
# ruff: noqa: TRY003

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import math
import re
import ssl
import time
from collections.abc import Iterable, Iterator, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from types import TracebackType
from typing import Final, Self

import httpx2

from proxmox_mcp import __version__
from proxmox_mcp.auth import ApiToken, authorization_header_value
from proxmox_mcp.config import Settings, Tier
from proxmox_mcp.endpoints import (
    REGISTRY,
    Endpoint,
    EndpointId,
    Method,
    ParamValue,
    PreparedRequest,
    endpoint,
    is_registered,
)
from proxmox_mcp.errors import (
    AuthError,
    ConfigError,
    NotFound,
    PermissionDenied,
    ProxmoxMCPError,
    ResponseTooLarge,
    TierNotEnabled,
    TLSError,
    UpstreamDataError,
    UpstreamError,
    UpstreamTimeout,
)
from proxmox_mcp.tls import build_ssl_context
from proxmox_mcp.validation import UPID, PathValue, SafePath, parse_upid

__all__ = [
    "GET_RETRIES",
    "JSON_MAX_DEPTH",
    "JSON_MAX_INT_DIGITS",
    "REASON_KEY",
    "CallScope",
    "JSONLimitError",
    "ProxmoxClient",
    "call_scope",
    "parse_json_bounded",
]

logger = logging.getLogger(__name__)

GET_RETRIES: Final = 2
"""Extra attempts for a GET that failed to connect (never for TLS failures)."""
JSON_MAX_DEPTH: Final = 32
JSON_MAX_INT_DIGITS: Final = 32
_RETRY_DELAY: Final = 0.25
REASON_KEY: Final = "_reason"
"""The key under which the sanitized HTTP reason phrase sits in `UpstreamError.upstream_errors`."""
_USER_AGENT: Final = f"proxmox-mcp/{__version__}"
_JSON_CT_RE: Final = re.compile(r"application/json\s*(;.*)?", re.IGNORECASE | re.ASCII)
_REJECTED_STATUSES: Final = frozenset({400, 401, 403, 404})
"""Answers that mean Proxmox did nothing."""
_NEVER_SENT: Final = (
    httpx2.ConnectError,  # includes the TLS handshake
    httpx2.ConnectTimeout,
    httpx2.PoolTimeout,
    httpx2.ProxyError,
)


# ---------------------------------------------------------------- tool call scope


@dataclass(slots=True)
class CallScope:
    """One tool call: the tier it may use and what its mutating requests came to."""

    tier: Tier
    http_status: int | None = None
    """HTTP status of the last mutating request that was answered."""
    maybe_applied: bool = False
    """Proxmox may have applied a change (see the module docstring)."""


_SCOPE: ContextVar[CallScope | None] = ContextVar("proxmox_mcp_call_scope", default=None)


@contextlib.contextmanager
def call_scope(tier: Tier) -> Iterator[CallScope]:
    """Limit requests made in this context to *tier* and record their results."""
    scope = CallScope(tier)
    reset = _SCOPE.set(scope)
    try:
        yield scope
    finally:
        _SCOPE.reset(reset)


# ---------------------------------------------------------------- bounded JSON


class JSONLimitError(ValueError):
    """The JSON document breaks a parser limit (depth, integer size, non-finite number)
    or repeats an object key.
    """


def _parse_int(text: str) -> int:
    if len(text.lstrip("-")) > JSON_MAX_INT_DIGITS:
        raise JSONLimitError
    return int(text)


def _parse_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):  # CL-2: e.g. 1e999 -> inf
        raise JSONLimitError
    return value


def _parse_constant(_text: str) -> object:
    raise JSONLimitError  # NaN, Infinity, -Infinity


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj = dict(pairs)
    if len(obj) != len(pairs):  # T65-4: no "last one wins"
        raise JSONLimitError
    return obj


def _depth_exceeds(value: object, max_depth: int) -> bool:
    """Iterative walk of a parsed document; True if containers nest deeper than *max_depth*."""
    stack: list[tuple[object, int]] = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict):
            children: Iterable[object] = node.values()
        elif isinstance(node, list):
            children = node
        else:
            continue
        if depth > max_depth:
            return True
        stack.extend((child, depth + 1) for child in children)
    return False


def parse_json_bounded(raw: bytes) -> object:
    """Parse UTF-8 JSON with depth, integer-size, finite-number and unique-key checks.

    ``json.loads`` runs in linear time; nesting deeper than the interpreter's
    recursion limit raises `RecursionError` inside it, which is caught (CL-1).
    The depth limit is then checked by an iterative walk of the result.

    Raises:
        JSONLimitError: a limit is exceeded, including `RecursionError` and
            `MemoryError` while parsing, or an object repeats a key.
        ValueError: malformed JSON or invalid UTF-8.
    """
    text = raw.decode("utf-8")  # strict; raises UnicodeDecodeError (a ValueError)
    try:
        value = json.loads(
            text,
            parse_int=_parse_int,
            parse_float=_parse_float,
            parse_constant=_parse_constant,
            object_pairs_hook=_unique_object,
        )
    except (RecursionError, MemoryError):
        raise JSONLimitError from None
    if _depth_exceeds(value, JSON_MAX_DEPTH):
        raise JSONLimitError
    return value


# ---------------------------------------------------------------- client


class ProxmoxClient:
    """The async Proxmox API client. Use as ``async with ProxmoxClient(...) as c``.

    Args:
        settings: validated, frozen settings (origin, TLS, timeouts, limits).
        token: the API token. The header is built per request.
        transport: test hook only (a ``MockTransport``). It replaces the
            network transport, so ``verify`` does not apply to it. With ``proxy``
            set it is not used at all: ``httpx2`` mounts the proxy over it and
            the request goes to the proxy address (T-232).
        retry_delay: seconds between GET connect retries.
    """

    def __init__(
        self,
        settings: Settings,
        token: ApiToken,
        *,
        transport: httpx2.AsyncBaseTransport | None = None,
        retry_delay: float = _RETRY_DELAY,
    ) -> None:
        self._token = token
        self._tier = settings.tier
        self._max_bytes = settings.max_response_bytes
        self._retry_delay = retry_delay
        self._prefix = httpx2.URL(settings.api_url)
        self._prefix_raw = self._prefix.raw_path.rstrip(b"/")
        self._sem = asyncio.Semaphore(settings.max_concurrent_requests)
        if settings.proxy is not None and not settings.proxy.startswith("http://"):
            # T-3 / D-09: a CONNECT tunnel through an http:// proxy keeps TLS to
            # Proxmox end-to-end with our context; an https:// proxy would need
            # a second TLS context that httpx2 builds from the environment.
            raise ConfigError("proxy must be an http:// URL.")
        ssl_context = build_ssl_context(settings.ca_bundle, settings.tls_insecure_skip_verify)
        self._http = httpx2.AsyncClient(
            verify=ssl_context,
            trust_env=False,
            follow_redirects=False,
            http1=True,
            http2=False,
            proxy=settings.proxy,
            timeout=httpx2.Timeout(
                connect=settings.timeout_connect,
                read=settings.timeout_read,
                write=settings.timeout_write,
                pool=settings.timeout_pool,
            ),
            limits=httpx2.Limits(
                max_connections=settings.max_concurrent_requests,
                max_keepalive_connections=settings.max_concurrent_requests,
                keepalive_expiry=30.0,
            ),
            headers={
                "Accept": "application/json",
                "Accept-Encoding": "identity",
                "User-Agent": _USER_AGENT,
            },
            transport=transport,
        )

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._http.aclose()

    def __repr__(self) -> str:
        return f"ProxmoxClient(api_url={str(self._prefix)!r})"

    # -------------------------------------------------- public API

    async def send(self, req: PreparedRequest, /, *, correlation_id: str | None = None) -> object:
        """Send a `PreparedRequest` and return the ``data`` of the response envelope.

        The request is re-checked here, at send time (D-11), because
        ``object.__new__`` can create a `PreparedRequest` without running its
        constructor checks:

        * ``type(req) is PreparedRequest`` (no subclasses);
        * ``endpoints.is_registered(req.endpoint)`` (identity with a registry entry);
        * the path is **rebuilt** from ``req.segments`` by `Endpoint.path`
          (re-validated by `build_path`), must be a `SafePath` (V-2) and must equal
          ``req.path``;
        * parameter keys and value types are checked again (SR-09).

        A request that fails these checks raises `TypeError`, is logged as a
        security event, and sends nothing.

        Raises:
            TierNotEnabled: the endpoint is above the tool's or the server's tier.
            TypeError: *req* is not a genuine, registry-built `PreparedRequest`.
            ValueError, InputValidationError: from re-validating segments/params.
            ProxmoxMCPError: the mapped upstream failure (see the module doc).
        """
        spec, path, query, form = self._recheck(req)
        self._check_tier(spec, correlation_id)
        url = self._prefix.copy_with(raw_path=self._prefix_raw + str.__str__(path).encode("ascii"))
        return await self._send(spec, url, query, form, correlation_id)

    async def request(
        self,
        endpoint_id: EndpointId,
        /,
        *,
        params: Mapping[str, ParamValue] | None = None,
        correlation_id: str | None = None,
        **segments: PathValue,
    ) -> object:
        """Shorthand for ``send(endpoint(endpoint_id).prepare(params, **segments))``."""
        req = endpoint(endpoint_id).prepare(params, **segments)  # TypeError if not an EndpointId
        return await self.send(req, correlation_id=correlation_id)

    async def send_task(
        self, req: PreparedRequest, /, *, correlation_id: str | None = None
    ) -> UPID:
        """Send a mutating request that returns a task UPID and re-validate it (SR-06).

        The UPID must parse and, if the call had a ``node`` segment, belong to
        that node. Otherwise `UpstreamDataError` (a security event) is raised.
        """
        data = await self.send(req, correlation_id=correlation_id)
        expected_node = dict(req.segments).get("node")
        try:
            return parse_upid(data, expected_node=expected_node)
        except ProxmoxMCPError:
            err = UpstreamDataError(correlation_id=correlation_id)
        logger.warning(
            "Proxmox returned an invalid task ID",
            extra={"endpoint": _endpoint_name(req.endpoint), **err.log_fields()},
        )
        raise err

    async def start_task(
        self,
        endpoint_id: EndpointId,
        /,
        *,
        params: Mapping[str, ParamValue] | None = None,
        correlation_id: str | None = None,
        **segments: PathValue,
    ) -> UPID:
        """Shorthand for ``send_task(endpoint(endpoint_id).prepare(params, **segments))``."""
        req = endpoint(endpoint_id).prepare(params, **segments)
        return await self.send_task(req, correlation_id=correlation_id)

    async def get_version(self, *, correlation_id: str | None = None) -> Mapping[str, object]:
        """``GET /version``: the startup connectivity check. Returns the ``data`` object."""
        data = await self.request(EndpointId.VERSION, correlation_id=correlation_id)
        return self._require_mapping(data, correlation_id)

    async def get_permissions(self, *, correlation_id: str | None = None) -> Mapping[str, object]:
        """``GET /access/permissions`` for the SR-37 startup privilege check (T-044)."""
        data = await self.request(EndpointId.ACCESS_PERMISSIONS, correlation_id=correlation_id)
        return self._require_mapping(data, correlation_id)

    # -------------------------------------------------- internals

    def _check_tier(self, spec: Endpoint, correlation_id: str | None) -> None:
        """G-4: the server's tier and, inside a tool call, the tool's."""
        needed = Tier(spec.tier)
        scope = _SCOPE.get()
        if self._tier.allows(needed) and (scope is None or scope.tier.allows(needed)):
            return
        logger.warning(
            "Refused a request above the caller's tier",
            extra={"endpoint": _endpoint_name(spec), "security_event": True},
        )
        raise TierNotEnabled(correlation_id=correlation_id)

    @staticmethod
    def _require_mapping(data: object, correlation_id: str | None) -> Mapping[str, object]:
        if not isinstance(data, dict):
            raise UpstreamError(
                "Proxmox returned an unexpected response shape.", correlation_id=correlation_id
            )
        return data

    def _recheck(self, req: object) -> tuple[Endpoint, SafePath, dict[str, str], dict[str, str]]:
        if type(req) is not PreparedRequest:
            raise _refuse("not a PreparedRequest")
        try:
            spec = req.endpoint
            segments = dict(req.segments)
            params = dict(req.params or {})
            stored = req.path
        except (AttributeError, TypeError, ValueError):
            raise _refuse("incomplete PreparedRequest") from None
        if not is_registered(spec):
            raise _refuse("endpoint is not a registry entry")
        path = spec.path(**segments)  # re-validates every segment
        if (
            type(path) is not SafePath
            or type(stored) is not SafePath
            or str.__str__(path) != str.__str__(stored)
        ):
            raise _refuse("path does not match its endpoint and segments")
        query, form = self._split_params(spec, params)
        return spec, path, query, form

    @staticmethod
    def _split_params(
        spec: Endpoint, params: Mapping[str, ParamValue]
    ) -> tuple[dict[str, str], dict[str, str]]:
        # Full re-validation at send time (SR-09, E-1, E-2, D-11): allowlist, pinned
        # values and per-key rules. A PreparedRequest forged via ``object.__new__`` must not
        # be able to carry unchecked values such as purge=1 or delete=protection.
        params = spec.validate_params(params)
        encoded: dict[str, str] = {}
        for key, value in params.items():
            if isinstance(value, bool):
                encoded[key] = "1" if value else "0"
            elif isinstance(value, int):
                encoded[key] = int.__repr__(value)
            elif isinstance(value, str):
                encoded[key] = str.__str__(value)
            else:
                raise TypeError("parameter values must be str, int or bool")
        if spec.method in (Method.GET, Method.DELETE):
            return encoded, {}
        return {}, encoded

    async def _send(
        self,
        spec: Endpoint,
        url: httpx2.URL,
        query: dict[str, str],
        form: dict[str, str],
        correlation_id: str | None,
    ) -> object:
        attempts = 1 + (GET_RETRIES if spec.method is Method.GET else 0)
        started = time.monotonic()
        for attempt in range(attempts):
            failure = await self._attempt(spec, url, query, form, correlation_id)
            if not isinstance(failure, _Retryable):
                break
            if attempt + 1 < attempts:
                await asyncio.sleep(self._retry_delay * (attempt + 1))
        result = failure
        if isinstance(result, _Retryable):
            result = result.error
        status = result.http_status if isinstance(result, ProxmoxMCPError) else None
        logger.debug(
            "proxmox request",
            extra={
                "endpoint": _endpoint_name(spec),
                "method": spec.method.value,
                "attempts": attempt + 1,
                "duration_ms": round((time.monotonic() - started) * 1000),
                "ok": not isinstance(result, ProxmoxMCPError),
                "http_status": status,
            },
        )
        if isinstance(result, ProxmoxMCPError):
            raise result
        return result.data

    async def _attempt(
        self,
        spec: Endpoint,
        url: httpx2.URL,
        query: dict[str, str],
        form: dict[str, str],
        correlation_id: str | None,
    ) -> _Ok | _Retryable | ProxmoxMCPError:
        """One request; returns the outcome instead of raising, so no httpx2 error is chained."""
        request = self._http.build_request(
            spec.method.value,
            url,
            params=query or None,
            data=form or None,
            headers={"Authorization": authorization_header_value(self._token)},
        )
        failure: _Retryable | ProxmoxMCPError
        scope = _SCOPE.get() if spec.mutating else None
        async with self._sem:
            applied_before = False
            if scope is not None:
                # Set before sending, so cancellation in flight leaves it set.
                applied_before, scope.maybe_applied = scope.maybe_applied, True
            try:
                response = await self._http.send(request, stream=True)
            except httpx2.TimeoutException as exc:
                failure = UpstreamTimeout(correlation_id=correlation_id)
                kind = type(exc).__name__
                never_sent = isinstance(exc, _NEVER_SENT)
            except httpx2.ConnectError as exc:
                kind = type(exc).__name__
                never_sent = True
                if _is_tls_failure(exc):
                    failure = TLSError(correlation_id=correlation_id)
                else:
                    failure = _Retryable(
                        UpstreamError(
                            "Could not connect to Proxmox.", correlation_id=correlation_id
                        )
                    )
            except httpx2.HTTPError as exc:
                kind = type(exc).__name__
                never_sent = isinstance(exc, _NEVER_SENT)
                failure = (
                    TLSError(correlation_id=correlation_id)
                    if _is_tls_failure(exc)
                    else UpstreamError(
                        "Connection to Proxmox failed.", correlation_id=correlation_id
                    )
                )
            else:
                if scope is not None:
                    scope.http_status = response.status_code
                    if response.status_code in _REJECTED_STATUSES:
                        scope.maybe_applied = applied_before
                try:
                    return await self._handle_response(response, correlation_id)
                finally:
                    await response.aclose()
        if scope is not None and never_sent:
            scope.maybe_applied = applied_before
        err = failure.error if isinstance(failure, _Retryable) else failure
        logger.warning(
            "proxmox transport failure",
            extra={"failure_type": kind, **err.log_fields()},
        )
        return failure

    async def _handle_response(
        self, response: httpx2.Response, correlation_id: str | None
    ) -> _Ok | ProxmoxMCPError:
        status = response.status_code
        if 300 <= status < 400:
            return UpstreamError(
                "Proxmox returned a redirect; redirects are not followed.",
                status=status,
                correlation_id=correlation_id,
            )
        encoding = response.headers.get("Content-Encoding", "identity").strip().lower()
        if encoding not in ("", "identity"):
            return UpstreamError(
                "Proxmox returned a compressed response.",
                status=status,
                correlation_id=correlation_id,
            )
        body = await self._read_capped(response, correlation_id)
        if isinstance(body, ProxmoxMCPError):
            return body
        if status >= 400 or status < 200:
            return _map_status(response, body, correlation_id)
        if not _JSON_CT_RE.fullmatch(response.headers.get("Content-Type", "").strip()):
            return UpstreamError(
                "Proxmox returned an unexpected content type.",
                status=status,
                correlation_id=correlation_id,
            )
        try:
            parsed = parse_json_bounded(body)
        except JSONLimitError:
            return UpstreamDataError(
                "Proxmox returned a JSON document that the parser refuses.",
                status=status,
                correlation_id=correlation_id,
            )
        except ValueError:
            return UpstreamError(
                "Proxmox returned an invalid JSON document.",
                status=status,
                correlation_id=correlation_id,
            )
        if not isinstance(parsed, dict) or "data" not in parsed:
            return UpstreamError(
                "Proxmox returned an unexpected response shape.",
                status=status,
                correlation_id=correlation_id,
            )
        return _Ok(parsed["data"])

    async def _read_capped(
        self, response: httpx2.Response, correlation_id: str | None
    ) -> bytes | ProxmoxMCPError:
        cap = self._max_bytes
        declared = response.headers.get("Content-Length")
        # ASCII digits only: str.isdigit() also accepts digits that int() refuses.
        size = declared.strip() if declared is not None and declared.isascii() else ""
        if size.isdigit() and int(size) > cap:
            return ResponseTooLarge(status=response.status_code, correlation_id=correlation_id)
        if response.is_stream_consumed:
            # Body already in memory (only for in-process transports in tests);
            # the cap still applies.
            content = response.content
            if len(content) > cap:
                return ResponseTooLarge(status=response.status_code, correlation_id=correlation_id)
            return content
        chunks: list[bytes] = []
        total = 0
        try:
            async for chunk in response.aiter_raw():
                total += len(chunk)
                if total > cap:
                    return ResponseTooLarge(
                        status=response.status_code, correlation_id=correlation_id
                    )
                chunks.append(chunk)
        except httpx2.TimeoutException:
            return UpstreamTimeout(correlation_id=correlation_id)
        except httpx2.HTTPError:
            return UpstreamError(
                "Connection to Proxmox failed while reading the response.",
                correlation_id=correlation_id,
            )
        return b"".join(chunks)


def _endpoint_name(spec: object) -> str:
    for endpoint_id, registered in REGISTRY.items():
        if registered is spec:
            return endpoint_id.value
    return "<unregistered>"


def _refuse(reason: str) -> TypeError:
    """A tampered or hand-built request (D-11); logged as a security event."""
    logger.warning(
        "Refused a request that did not come from the endpoint registry",
        extra={"reason": reason, "security_event": True},
    )
    return TypeError(f"refused request: {reason}")


class _Ok:
    __slots__ = ("data",)

    def __init__(self, data: object) -> None:
        self.data = data


class _Retryable:
    __slots__ = ("error",)

    def __init__(self, error: ProxmoxMCPError) -> None:
        self.error = error


def _is_tls_failure(exc: BaseException) -> bool:
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        if isinstance(current, ssl.SSLError | ssl.CertificateError):
            return True
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return False


SDN_USE_DENIED_TEXT: Final = (
    "Proxmox denied permission: a guest with a network device can be cloned only if the "
    "token holds SDN.Use on its bridge. See the setup guide, clone network role."
)


_SDN_REFUSAL_RE: Final = re.compile(r"\(/sdn/[A-Za-z0-9._/-]*, ([A-Za-z0-9._|&, ]*)\)", re.ASCII)
_SDN_PRIVILEGE_SPLIT_RE: Final = re.compile(r"[|&, ]+", re.ASCII)


def _is_sdn_use_refusal(reason: str) -> bool:
    """Proxmox's own form: ``(/sdn/<path>, <privileges>)`` with ``SDN.Use`` among the privileges.

    A path that does not start with ``/sdn/`` (a pool, storage or guest, whose name an
    operator or a caller may choose) can never select the hint (review F-5).
    """
    found = _SDN_REFUSAL_RE.search(reason)
    return found is not None and "SDN.Use" in _SDN_PRIVILEGE_SPLIT_RE.split(found.group(1))


def _map_status(
    response: httpx2.Response, body: bytes, correlation_id: str | None
) -> ProxmoxMCPError:
    status = response.status_code
    if status == 401:
        return AuthError(http_status=401, correlation_id=correlation_id)
    if status == 403:
        reason = response.reason_phrase
        if isinstance(reason, str) and _is_sdn_use_refusal(reason):
            # Fixed text and no Proxmox wording: cloning a guest with a network device needs
            # SDN.Use on its bridge (T-257, ruling 1). The permission names no secret.
            return PermissionDenied(
                SDN_USE_DENIED_TEXT, http_status=403, correlation_id=correlation_id
            )
        return PermissionDenied(
            "Proxmox denied permission for this operation (check the token's privileges).",
            http_status=403,
            correlation_id=correlation_id,
        )
    if status == 404:
        return NotFound(http_status=404, correlation_id=correlation_id)
    details: dict[str, str] = {}
    reason = response.reason_phrase
    if isinstance(reason, str) and reason:
        details[REASON_KEY] = reason
    try:
        parsed = parse_json_bounded(body) if body else None
    except ValueError:
        parsed = None
    if isinstance(parsed, dict) and isinstance(parsed.get("errors"), dict):
        for key, value in parsed["errors"].items():
            if isinstance(key, str) and isinstance(value, str) and key != REASON_KEY:
                details[key] = value
    if status == 595:
        message = "Proxmox could not reach the target node."
    elif status >= 500:
        message = "Proxmox returned a server error."
    elif status >= 400:
        message = "Proxmox rejected the request."
    else:
        message = "Proxmox returned an unexpected status."
    # UpstreamError sanitizes and caps every value and returns it only under untrusted_text.
    return UpstreamError(
        message, status=status, upstream_errors=details, correlation_id=correlation_id
    )
