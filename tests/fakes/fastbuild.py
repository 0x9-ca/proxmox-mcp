"""Cheaper server building for tests that make one server per test (T-204).

Two costs made up most of a tool test's run time, and neither depends on anything such a
test changes:

* for every tool, the SDK builds a pydantic model and a JSON schema (``Tool.from_function``);
* every ``ProxmoxClient`` loads the system CA store, although the fake transport never
  opens a TLS connection.

Inside ``fast_build()`` both results are reused within the process. The SDK result is
keyed on everything ``from_function`` reads, and each server still gets its own handler
function, bound to its own policy, client and audit log. The SSL context is reused only
for the default settings (no CA bundle, verification on) and only while nothing has
patched ``build_ssl_context``. Outside the block the production code runs unchanged.
``tests/harness/test_fastbuild.py`` holds the shortcut to an uncached build.
"""

from __future__ import annotations

import inspect
import ssl
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from mcp.server.mcpserver.tools.base import Tool

from proxmox_mcp import client as client_module
from proxmox_mcp import tls

_TOOLS: dict[tuple[Any, ...], Tool] = {}
_SSL: list[ssl.SSLContext] = []


def _key(fn: Callable[..., Any], options: dict[str, Any]) -> tuple[Any, ...]:
    # Annotations by identity: the cached Tool keeps its ``fn``, and so them, alive.
    signature = inspect.signature(fn)
    return (
        fn.__name__,
        fn.__doc__,
        inspect.iscoroutinefunction(fn),
        tuple(
            (p.name, p.kind, id(p.annotation), repr(p.default))
            for p in signature.parameters.values()
        ),
        id(signature.return_annotation),
        tuple((name, id(value)) for name, value in fn.__annotations__.items()),
        tuple((name, repr(value)) for name, value in sorted(options.items())),
    )


@contextmanager
def fast_build() -> Iterator[None]:
    """Reuse tool metadata and the default SSL context while building a server."""
    original_from_function = Tool.__dict__["from_function"]
    client_names = vars(client_module)
    original_build_ssl = client_names["build_ssl_context"]

    def from_function(cls: type[Tool], /, fn: Callable[..., Any], **options: Any) -> Tool:
        key = _key(fn, options)
        cached = _TOOLS.get(key)
        if cached is None:
            tool: Tool = original_from_function.__func__(cls, fn, **options)
            _TOOLS[key] = tool
            return tool
        return cached.model_copy(update={"fn": fn})

    def build_ssl_context(ca_bundle: Any, insecure: bool) -> ssl.SSLContext:
        if ca_bundle is not None or insecure or original_build_ssl is not tls.build_ssl_context:
            return original_build_ssl(ca_bundle, insecure)  # type: ignore[no-any-return]
        if not _SSL:
            _SSL.append(original_build_ssl(ca_bundle, insecure))
        return _SSL[0]

    Tool.from_function = classmethod(from_function)  # type: ignore[method-assign, assignment]
    client_names["build_ssl_context"] = build_ssl_context
    try:
        yield
    finally:
        Tool.from_function = original_from_function  # type: ignore[method-assign]
        client_names["build_ssl_context"] = original_build_ssl
