"""Logging configuration and secret redaction (T-040; SR-21, SR-34).

`configure_logging` sets up the process's logging:

* **stderr only** (SR-34). The root logger gets one `logging.StreamHandler`
  on ``sys.stderr``. Any root handler that writes to stdout is removed,
  because stdout carries the MCP protocol. `warnings` are routed into
  logging (`logging.captureWarnings`), so they reach stderr as well.
* **Library loggers capped at WARNING** (SR-21). ``httpx2``, ``httpcore2``,
  ``httpx``, ``httpcore`` and ``mcp`` are set to WARNING. A handler filter
  also drops their records below WARNING, so a child logger given a lower
  level is still capped. These libraries log request and response headers
  at DEBUG.
* **Redaction everywhere** (SR-21). The redaction runs in two places. It is
  wrapped around the `logging` record factory, so every record from every
  logger is redacted when it is created, before any handler (ours, a
  library's or pytest's) sees it. A `RedactingFilter` on our handler also
  redacts ``extra=`` fields, which are attached after the factory runs.
  Redaction replaces the following with ``***``:

  - every literal registered with `register_redaction_literal` (verbatim, case-insensitive,
    also without dashes, and each dash-separated part of 8 or more characters,
    so a clipped UUID secret is caught too);
  - any ``PVEAPIToken=...`` or ``PVEAuthCookie=...`` value, including the
    marker itself;
  - the value of any ``Authorization`` or ``Proxy-Authorization`` header, in
    ``Name: value``, ``name=value``, JSON or ``(b'name', b'value')`` form.

  The message is formatted (``msg % args``) before it is redacted, so a secret
  passed as an argument is caught. Stack info is redacted too.
* **No exception text by default** (team decision D-06, finding A-1). An
  exception's message and its chained causes can carry raw Proxmox data or
  library text, such as a pydantic ``input_value=`` or a URL, that no
  redaction pattern recognises. So ``exc_info`` is never rendered as a
  traceback by default:

  - a `ProxmoxMCPError` is shown as its `ProxmoxMCPError.log_fields` (code,
    category, correlation ID, cause *type*), never its chain;
  - any other exception is shown as the type names of the exception and its
    causes and contexts only, e.g. ``RuntimeError <- ValidationError``.

  Full tracebacks are rendered only when ``configure_logging(...,
  debug_tracebacks=True)`` is set, an explicit operator debug switch, and
  even then they go through redaction. In every case ``exc_info`` is
  removed from the record, so no handler can render the raw exception later.
* **Correlation ID** (SR-22). A record that carries a ``correlation_id`` in ``extra`` (a
  UUID the server made, checked by pattern) gets ``[correlation_id=...]`` appended. No
  other ``extra`` field is printed.
* **No log injection.** The formatter escapes control characters in the
  message (``\\n`` becomes ``\\x0a``), so one log call is always one line. It
  also caps the message at `MESSAGE_MAX` characters. Tracebacks keep their
  line breaks, after redaction.

* **Uncaught exceptions** (L-1). `configure_logging` installs
  ``sys.excepthook`` and ``threading.excepthook``. They log through the
  ``proxmox_mcp.uncaught`` logger at CRITICAL, so the redaction and the
  no-traceback rule above apply. The asyncio loop's default exception handler
  already logs through the ``asyncio`` logger.
* **Bounded work** (L-2). Text is cut to `REDACT_INPUT_MAX` characters
  (tracebacks and stack info to `TRACEBACK_MAX`) *before* redaction. The
  patterns are linear-time. The formatter then caps the message again at
  `MESSAGE_MAX`.
* **Re-check at start-up** (L-3). `ensure_redaction`, called by the server
  after all imports, re-installs the factory if another component replaced
  it. It also attaches `RedactingFilter` to every existing handler, which
  covers records built with ``logging.makeLogRecord``.

`register_redaction_literal` is called by ``auth.py`` from inside its single
secret-unwrap function (team decision D-05; SR-20), as soon as the token secret is
loaded and before anything that could log it runs. This module never unwraps
a pydantic secret itself.
"""

from __future__ import annotations

import logging
import re
import sys
import threading
import traceback
from collections.abc import Iterable
from types import TracebackType
from typing import Any, Final, TextIO

from proxmox_mcp.errors import ProxmoxMCPError

__all__ = [
    "CAPPED_LOGGERS",
    "MESSAGE_MAX",
    "REDACTED",
    "RedactingFilter",
    "cap_library_loggers",
    "configure_logging",
    "ensure_redaction",
    "redact_cut_tail",
    "redact_text",
    "redact_whole_literals",
    "register_redaction_literal",
]

REDACTED: Final = "***"
MESSAGE_MAX: Final = 8192
"""Maximum length of one formatted log message (before the traceback)."""
MIN_SECRET_LEN: Final = 8
"""Shorter secrets are refused: redacting them would mangle ordinary text."""
_FRAGMENT_MIN: Final = 8
REDACT_INPUT_MAX: Final = 4 * MESSAGE_MAX
"""Text is cut to this length *before* redaction, so the work per record is bounded (L-2)."""
TRACEBACK_MAX: Final = 64 * 1024
_CUT_MARKER: Final = "...[truncated]"

CAPPED_LOGGERS: Final = ("httpx2", "httpcore2", "httpx", "httpcore", "mcp")
"""Library loggers that never emit below WARNING (SR-21)."""

LOG_FORMAT: Final = "%(asctime)s %(levelname)s %(name)s: %(message)s"

# ---------------------------------------------------------------- redaction

_STATIC_PATTERNS: Final = (
    # Authorization header values; the name and separator are kept.
    re.compile(
        # L-2: each run of blanks can be matched in only one way (no adjacent
        # optional-whitespace quantifiers), so matching is linear.
        r"""((?:proxy-)?authorization["']?[ \t]*[:=,][ \t]*b?["']?)[^"'\r\n]*""",
        re.IGNORECASE,
    ),
    # API token header values and PVE ticket cookies, marker included.
    re.compile(r"PVE(?:APIToken|AuthCookie)[ \t]*[=:][ \t]*[^\s\"',;]*", re.IGNORECASE),
)

_lock = threading.Lock()
_secret_fragments: set[str] = set()
_secret_literals: set[str] = set()
_literal_re: re.Pattern[str] | None = None
_secret_re: re.Pattern[str] | None = None


def register_redaction_literal(value: str) -> None:
    """Redact the literal *value* from every log record from now on.

    Called by ``auth.py`` from inside its single secret-unwrap function (D-05),
    so this module never unwraps a pydantic secret itself. The value is kept only
    in the redaction pattern; it is never logged.

    Raises:
        TypeError: *value* is not a `str`.
        ValueError: *value* is shorter than `MIN_SECRET_LEN` characters.
    """
    if not isinstance(value, str):
        raise TypeError("register_redaction_literal() expects str")  # noqa: TRY003
    if len(value) < MIN_SECRET_LEN:
        raise ValueError("secret too short to redact safely")  # noqa: TRY003
    fragments = {value, value.replace("-", "")}
    fragments.update(p for p in value.split("-") if len(p) >= _FRAGMENT_MIN)
    new = {f for f in fragments if f} - _secret_fragments
    if not new:  # already registered: the common, per-request case
        return
    with _lock:
        _secret_fragments.update(new)
        _secret_literals.update(f for f in (value, value.replace("-", "")) if f)
        _rebuild_secret_re()


def _rebuild_secret_re() -> None:
    global _secret_re, _literal_re
    literals = sorted(_secret_literals, key=len, reverse=True)
    _literal_re = (
        re.compile("|".join(re.escape(a) for a in literals), re.IGNORECASE) if literals else None
    )
    # Longest first, so the whole secret is replaced before any fragment of it.
    alternatives = sorted(_secret_fragments, key=len, reverse=True)
    _secret_re = (
        re.compile("|".join(re.escape(a) for a in alternatives), re.IGNORECASE)
        if alternatives
        else None
    )


def _clear_registered_secrets() -> None:
    """Forget all registered secrets and reset debug_tracebacks. For test isolation only."""
    global _secret_re, _literal_re, _debug_tracebacks
    with _lock:
        _secret_fragments.clear()
        _secret_literals.clear()
        _literal_re = None
        _secret_re = None
    _debug_tracebacks = False


def redact_text(text: str) -> str:
    """Return *text* with registered secrets, token headers and Authorization values masked."""
    secret_re = _secret_re
    if secret_re is not None:
        text = secret_re.sub(REDACTED, text)
    text = _STATIC_PATTERNS[0].sub(lambda m: m.group(1) + REDACTED, text)
    return _STATIC_PATTERNS[1].sub(REDACTED, text)


def redact_whole_literals(text: str) -> str:
    """Mask whole registered literals only (not the short group forms) in *text*."""
    literal_re = _literal_re
    return literal_re.sub(REDACTED, text) if literal_re is not None else text


def redact_cut_tail(text: str) -> str:
    """Mask the longest tail of *text* that begins a registered secret.

    For text that was cut by length before it reached the redactor: a secret split by the
    cut is no whole literal, so `redact_text` cannot see it. Anything at the end that is the
    start of a registered literal is replaced; a literal inside the text is left to
    `redact_text`.
    """
    with _lock:
        fragments = tuple(_secret_fragments)
    lowered = text.lower()
    longest = 0
    for fragment in fragments:
        head = fragment.lower()
        for size in range(min(len(head), len(text)), longest, -1):
            if lowered.endswith(head[:size]):
                longest = size
                break
    return text[:-longest] + REDACTED if longest else text


# ---------------------------------------------------------------- records

_EXC_SAFE_MARK: Final = "_proxmox_mcp_exc_rendered"
"""Set on a record whose ``exc_text`` was produced by `_render_exception`."""

_STD_RECORD_ATTRS: Final = frozenset(
    vars(logging.LogRecord("x", logging.INFO, "x", 0, "x", None, None)).keys()
) | {"message", "asctime", _EXC_SAFE_MARK}


_TRACEBACK_SUPPRESSED: Final = "<traceback suppressed; enable debug_tracebacks to show it>"
_CHAIN_MAX: Final = 8
_debug_tracebacks = False


def _type_chain(exc: BaseException) -> str:
    names: list[str] = []
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen and len(names) < _CHAIN_MAX:
        seen.add(id(current))
        names.append(type(current).__name__)
        current = current.__cause__ or current.__context__
    return " <- ".join(names)


def _render_exception(exc: BaseException) -> str:
    """Text for an exception; never its message or chain unless debug is on (A-1)."""
    if isinstance(exc, ProxmoxMCPError):
        fields = " ".join(f"{k}={v}" for k, v in exc.log_fields().items())
        return f"{type(exc).__name__}: {fields}"
    if _debug_tracebacks:
        return "".join(traceback.format_exception(exc)).rstrip("\n")
    return f"Exception: {_type_chain(exc)} ({_TRACEBACK_SUPPRESSED})"


def _cut_redact(text: str, limit: int = REDACT_INPUT_MAX) -> str:
    """Cap *text*, then redact it (L-2: the redaction work is bounded)."""
    if len(text) > limit:
        text = text[:limit] + _CUT_MARKER
    return redact_text(text)


def _redact_core(record: logging.LogRecord) -> None:
    """Redact message, exception and stack of *record* in place."""
    try:
        message = record.getMessage()
    except Exception as exc:  # noqa: BLE001 - a bad %-format must not crash or leak
        message = f"<unformattable log message: {type(exc).__name__}>"
    record.msg = _cut_redact(message)
    record.args = None
    if record.exc_info is not None and record.exc_info[1] is not None:
        record.exc_text = _cut_redact(_render_exception(record.exc_info[1]), TRACEBACK_MAX)
        record.exc_info = None
        setattr(record, _EXC_SAFE_MARK, True)
    elif record.exc_text:
        if _debug_tracebacks or getattr(record, _EXC_SAFE_MARK, False):
            record.exc_text = _cut_redact(record.exc_text, TRACEBACK_MAX)
        else:
            # exc_text set by someone else (e.g. a formatter): its origin is unknown.
            record.exc_text = _TRACEBACK_SUPPRESSED
    if record.stack_info:
        record.stack_info = _cut_redact(record.stack_info, TRACEBACK_MAX)


def _redact_extras(record: logging.LogRecord) -> None:
    for key, value in list(vars(record).items()):
        if key in _STD_RECORD_ATTRS:
            continue
        if isinstance(value, str):
            setattr(record, key, _cut_redact(value))
            continue
        try:
            shown = repr(value)
        except Exception:  # noqa: BLE001 - a broken __repr__ must not hide a leak
            setattr(record, key, "<unrepresentable>")
            continue
        cleaned = _cut_redact(shown)
        if cleaned != shown:
            setattr(record, key, cleaned)


class RedactingFilter(logging.Filter):
    """Handler filter: redacts the record in place (message, exception, stack, extras)."""

    def filter(self, record: logging.LogRecord) -> bool:
        _redact_core(record)
        _redact_extras(record)
        return True


class _LibraryLevelFilter(logging.Filter):
    """Drop records below WARNING from the capped library loggers and their children."""

    def __init__(self, names: Iterable[str]) -> None:
        super().__init__()
        self._names = tuple(names)

    def filter(self, record: logging.LogRecord) -> bool:
        if record.levelno >= logging.WARNING:
            return True
        name = record.name
        return not any(name == n or name.startswith(n + ".") for n in self._names)


_UUID_RE: Final = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.ASCII
)
_CONTROL_RE: Final = re.compile("[\\x00-\\x08\\x0a-\\x1f\\x7f-\\x9f\\u2028\\u2029]")


class _SafeFormatter(logging.Formatter):
    """Escape control characters and cap the length of the message part."""

    def formatMessage(self, record: logging.LogRecord) -> str:  # noqa: N802 - stdlib name
        message = _CONTROL_RE.sub(lambda m: f"\\x{ord(m.group()):02x}", record.message)
        if len(message) > MESSAGE_MAX:
            message = message[:MESSAGE_MAX] + "...[truncated]"
        record.message = message
        line = super().formatMessage(record)
        # SR-22: the ID in a client error is also in the log, so an operator can match
        # them. Only this one field of ``extra`` is printed, and only a UUID in the form
        # `new_correlation_id` makes; any other value is dropped, never shown.
        cid = getattr(record, "correlation_id", None)
        if isinstance(cid, str) and _UUID_RE.fullmatch(cid):
            line += f" [correlation_id={cid}]"
        return line


# ---------------------------------------------------------------- setup

_FACTORY_MARK: Final = "_proxmox_mcp_redacting"


def _install_record_factory() -> None:
    current = logging.getLogRecordFactory()
    if getattr(current, _FACTORY_MARK, False):
        return

    def factory(*args: Any, **kwargs: Any) -> logging.LogRecord:  # noqa: ANN401
        record = current(*args, **kwargs)
        _redact_core(record)
        return record

    setattr(factory, _FACTORY_MARK, True)
    logging.setLogRecordFactory(factory)


def _writes_to_stdout(handler: logging.Handler) -> bool:
    if not isinstance(handler, logging.StreamHandler):
        return False
    stream: TextIO | None = handler.stream
    if stream is None:
        return False
    if stream is sys.stdout or stream is sys.__stdout__:
        return True
    try:
        return bool(stream.fileno() == 1)
    except (AttributeError, OSError, ValueError):
        return False


class _StderrHandler(logging.StreamHandler[TextIO]):
    """Stream handler that writes to whatever ``sys.stderr`` is at emit time."""

    def __init__(self) -> None:
        super().__init__(sys.stderr)

    @property
    def stream(self) -> TextIO:
        return sys.stderr

    @stream.setter
    def stream(self, value: TextIO) -> None:
        del value  # always sys.stderr


_uncaught_logger = logging.getLogger("proxmox_mcp.uncaught")


def _sys_excepthook(
    exc_type: type[BaseException], exc: BaseException, tb: TracebackType | None
) -> None:
    """L-1: uncaught exceptions go through logging (redaction, D-06 rendering)."""
    _uncaught_logger.critical("Uncaught exception", exc_info=(exc_type, exc, tb))


def _thread_excepthook(args: threading.ExceptHookArgs) -> None:
    if args.exc_type is SystemExit or args.exc_value is None:
        return  # same as the default hook
    _uncaught_logger.critical(
        "Uncaught exception in a thread",
        exc_info=(args.exc_type, args.exc_value, args.exc_traceback),
    )


def _install_excepthooks() -> None:
    sys.excepthook = _sys_excepthook
    threading.excepthook = _thread_excepthook


def ensure_redaction() -> bool:
    """Re-check the redaction set-up; call it at server start after all imports (L-3).

    * Re-installs the redacting record factory if something replaced it, and
      logs a WARNING.
    * Adds a `RedactingFilter` to every handler on the root logger and on
      every existing logger. This also covers records built with
      ``logging.makeLogRecord`` and ``extra=`` fields, which skip the factory.
    * Re-installs the L-1 exception hooks.

    Returns True if the factory had been replaced.
    """
    replaced = not getattr(logging.getLogRecordFactory(), _FACTORY_MARK, False)
    _install_record_factory()
    _install_excepthooks()
    for handler in _all_handlers():
        if not any(isinstance(f, RedactingFilter) for f in handler.filters):
            handler.addFilter(RedactingFilter())
    if replaced:
        logging.getLogger(__name__).warning(
            "The logging record factory was replaced by another component; "
            "the redacting factory has been re-installed."
        )
    return replaced


def _all_handlers() -> list[logging.Handler]:
    loggers: list[logging.Logger] = [logging.getLogger()]
    loggers.extend(
        lg
        for lg in list(logging.Logger.manager.loggerDict.values())
        if isinstance(lg, logging.Logger)
    )
    seen: dict[int, logging.Handler] = {}
    for lg in loggers:
        for handler in lg.handlers:
            seen.setdefault(id(handler), handler)
    return list(seen.values())


def cap_library_loggers() -> None:
    """Cap the `CAPPED_LOGGERS` at WARNING unless already at WARNING or above (SR-21)."""
    for name in CAPPED_LOGGERS:
        lib = logging.getLogger(name)
        if lib.level < logging.WARNING:  # NOTSET (0) included
            lib.setLevel(logging.WARNING)


def configure_logging(
    level: int | str = logging.INFO, *, debug_tracebacks: bool = False
) -> logging.Handler:
    """Configure root logging to stderr with redaction and library caps. Idempotent.

    Args:
        level: root log level.
        debug_tracebacks: render full (redacted) tracebacks for exceptions
            other than `ProxmoxMCPError`. Off by default (D-06, A-1): only the
            exception type names are logged.

    Returns the installed stderr handler.
    """
    global _debug_tracebacks
    _debug_tracebacks = bool(debug_tracebacks)
    _install_record_factory()
    root = logging.getLogger()
    for handler in list(root.handlers):
        if isinstance(handler, _StderrHandler) or _writes_to_stdout(handler):
            root.removeHandler(handler)
    handler = _StderrHandler()
    handler.setFormatter(_SafeFormatter(LOG_FORMAT))
    handler.addFilter(_LibraryLevelFilter(CAPPED_LOGGERS))
    handler.addFilter(RedactingFilter())
    root.addHandler(handler)
    root.setLevel(level)
    cap_library_loggers()
    logging.captureWarnings(True)
    _install_excepthooks()
    return handler
