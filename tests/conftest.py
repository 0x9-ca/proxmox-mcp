"""Shared pytest fixtures for proxmox-mcp (T-005).

Fixtures:
    fake_pve        FakePVE: route table, fault injection, request recorder.
    pve_client      httpx2.AsyncClient wired to ``fake_pve`` (closed after the test).
    secret_canary   SecretCanary: a unique token secret for this test.
    leak_check      LeakChecker: ``leak_check.check(*results, files=[...])`` asserts the
                    canary is absent from stdout, stderr, logs, results and files.
    harness         factory for a `ToolHarness` (production tools on ``fake_pve``);
                    see ``tests/fakes/harness.py``.

Suite-wide safety nets (T-047), both autouse:
    _egress_net     every request recorded by any FakePVE created during the test must
                    have the configured scheme, host and port (SR-04). Checked at
                    teardown. Opt out: ``@pytest.mark.allow_other_origin``.
    _canary_net     every test runs with a registered secret canary; captured stdout,
                    stderr and log output of each phase is scanned for it and for the
                    ``PVEAPIToken=`` marker (SR-20, SR-21). A hit fails the test.
                    Opt out: ``@pytest.mark.allow_secret_output``.

Logging isolation (T-080), autouse: ``_logging_isolation`` gives every test the
production starting state for library loggers (httpx2, httpcore2, httpx, httpcore, mcp
capped at WARNING, SR-21, as ``main()`` does first of all) and restores all logging
state afterwards (root and named loggers, record factory, exception hooks, warnings
capture, registered redaction literals). No test depends on what an earlier test left.

Server-path isolation (T-201), autouse: ``_server_path_isolation`` clears the mark that
``server.startup`` leaves on the process (SR-34). While it is set, ``cli.emit`` refuses,
so a command test run by the same worker after a server test would exit 70.

Audit files (T-233), autouse: ``_audit_files_closed`` closes every `AuditLogger` a test made,
so a test worker does not collect one descriptor per test (``select()`` fails from 1024 up).

Safety net: an autouse fixture blocks outbound IP connections, so no test can
reach a real Proxmox host by accident. Mark a test ``@pytest.mark.allow_network``
to opt out (only the opt-in live suite, T-063, should need that).
"""

from __future__ import annotations

import errno
import fcntl
import logging
import os
import pwd
import socket
import sys
import threading
import warnings
from collections.abc import AsyncIterator, Generator, Iterator
from pathlib import Path
from typing import Any

import httpx2
import pluggy
import pytest
from pydantic import SecretStr

from proxmox_mcp import capath, logsetup
from proxmox_mcp import server as server_mod
from proxmox_mcp.audit import AuditLogger
from proxmox_mcp.auth import ApiToken, TokenId
from proxmox_mcp.client import ProxmoxClient
from proxmox_mcp.config import Settings
from proxmox_mcp.policy import create_server, register_enabled
from proxmox_mcp.server import ServerClient
from proxmox_mcp.tools import REGISTRY
from tests.fakes.canary import AUTH_MARKER, LeakChecker, SecretCanary, find_leaks
from tests.fakes.fastbuild import fast_build
from tests.fakes.harness import HarnessFactory, ToolHarness
from tests.fakes.pve import FakePVE


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers", "allow_network: allow real outbound IP connections (live PVE tests only)"
    )
    config.addinivalue_line(
        "markers",
        "allow_other_origin: test deliberately sends requests to an origin other than the"
        " configured base URL (opts out of the SR-04 egress net)",
    )
    config.addinivalue_line(
        "markers",
        "allow_secret_output: test deliberately writes the secret canary or the"
        " PVEAPIToken marker to captured output (opts out of the canary net)",
    )


def origin_violations(fake: FakePVE) -> list[str]:
    """Recorded requests whose scheme, host or port differ from the fake's base URL."""
    want = (fake.base_url.scheme, fake.base_url.host, fake.base_url.port)
    return [
        f"{r.method} {r.url} -> {(r.url.scheme, r.url.host, r.url.port)}"
        for r in fake.requests
        if (r.url.scheme, r.url.host, r.url.port) != want
    ]


@pytest.fixture(autouse=True)
def _egress_net(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """SR-04: fail at teardown if any FakePVE saw a request to another origin."""
    fakes: list[FakePVE] = []
    real_init = FakePVE.__init__

    def tracking_init(self: FakePVE, *args: Any, **kwargs: Any) -> None:
        real_init(self, *args, **kwargs)
        fakes.append(self)

    monkeypatch.setattr(FakePVE, "__init__", tracking_init)
    yield
    if request.node.get_closest_marker("allow_other_origin"):
        return
    bad = [v for fake in fakes for v in origin_violations(fake)]
    assert not bad, "SR-04: request left the configured origin:\n  " + "\n  ".join(bad)


@pytest.fixture(autouse=True)
def _ca_under_tmp(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """T198-1: the temporary directory's own parents are not judged for test CA files.

    pytest writes below the world-writable /tmp, which `cli.files.ca_exposure`
    rightly reports. Everything from pytest's base directory down is still judged.
    """
    base = tmp_path_factory.getbasetemp().resolve()
    real = capath._directories_above
    monkeypatch.setattr(
        capath,
        "_directories_above",
        lambda path: [d for d in real(path) if d == base or base in d.parents],
    )


@pytest.fixture(autouse=True)
def _umask_022() -> Iterator[None]:
    """T-245: a CA file made by a test is not group-writable on a developer's umask 002.

    The server refuses such a file at start, so the tests do not depend on the
    umask of whoever runs them.
    """
    old = os.umask(0o022)
    try:
        yield
    finally:
        os.umask(old)


def _is_pytest_handler(handler: logging.Handler) -> bool:
    return type(handler).__module__.startswith("_pytest")


def _all_loggers() -> dict[str, logging.Logger]:
    loggers = {"": logging.getLogger()}
    for name, lg in list(logging.Logger.manager.loggerDict.items()):
        if isinstance(lg, logging.Logger):
            loggers[name] = lg
    return loggers


@pytest.fixture(autouse=True)
def _logging_isolation() -> Iterator[None]:
    """Start from the production logging state for libraries; undo whatever the test changed.

    Production caps the library loggers at WARNING before anything can log (SR-21;
    ``server.main`` calls ``configure_logging`` first). Tests that call ``startup()``
    directly skip that call, so without the cap here a DEBUG-level caplog would record
    httpx2's INFO request line, which echoes the response reason phrase.
    """
    saved = {
        name: (lg.level, lg.propagate, lg.disabled, list(lg.handlers), list(lg.filters))
        for name, lg in _all_loggers().items()
    }
    handler_filters = {
        id(h): (h, list(h.filters)) for lg in _all_loggers().values() for h in lg.handlers
    }
    factory = logging.getLogRecordFactory()
    excepthook, thread_hook = sys.excepthook, threading.excepthook
    showwarning = warnings.showwarning
    logsetup.cap_library_loggers()
    yield
    for name, lg in _all_loggers().items():
        level, propagate, disabled, handlers, filters = saved.get(
            name, (logging.NOTSET, True, False, [], [])
        )
        lg.setLevel(level)
        lg.propagate = propagate
        lg.disabled = disabled
        lg.filters[:] = filters
        # pytest adds and removes its own capture handlers per phase: leave those alone.
        for h in [h for h in lg.handlers if not _is_pytest_handler(h) and h not in handlers]:
            lg.removeHandler(h)
        for h in handlers:
            if not _is_pytest_handler(h) and h not in lg.handlers:
                lg.addHandler(h)
    for h, filters in handler_filters.values():
        h.filters[:] = filters
    logging.setLogRecordFactory(factory)
    logging.captureWarnings(False)
    warnings.showwarning = showwarning
    sys.excepthook, threading.excepthook = excepthook, thread_hook
    logsetup._clear_registered_secrets()


_REAL_GETPWUID = pwd.getpwuid
REAL_HOME = _REAL_GETPWUID(os.geteuid()).pw_dir


@pytest.fixture(autouse=True)
def _home_isolation(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """The account's home, as the password database gives it, is a temporary directory.

    ``init`` and ``token import`` take their default directory from it, so no test depends
    on, or writes to, the real default configuration location. A test that needs another
    home patches ``pwd.getpwuid`` itself, which wins over this.
    """
    home = tmp_path_factory.mktemp("home")

    def getpwuid(uid: int) -> pwd.struct_passwd:
        real = _REAL_GETPWUID(uid)
        fields = list(real)
        fields[5] = str(home)
        return pwd.struct_passwd(fields)

    monkeypatch.setattr(pwd, "getpwuid", getpwuid)


@pytest.fixture(autouse=True)
def _server_path_isolation() -> Iterator[None]:
    """A test starts, and leaves, the process not marked as a server (SR-34, SR-43)."""
    server_mod._SERVER_PATH.clear()
    yield
    server_mod._SERVER_PATH.clear()


@pytest.fixture(autouse=True)
def _audit_files_closed(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Close every `AuditLogger` a test made, at its end (T-233).

    A logger holds its file open until `close()`, and the tests (the `harness` fixture and
    some forty direct uses) never called it: a test worker gained one descriptor per test
    that built a server, hundreds by the end of a run, and `select()` refuses numbers from
    1024 up. Set up first, so it is torn down last, after the fixtures that use a logger.
    """
    opened: list[AuditLogger] = []
    original = AuditLogger.__init__

    def tracking(self: AuditLogger, *args: Any, **kwargs: Any) -> None:
        original(self, *args, **kwargs)
        opened.append(self)

    monkeypatch.setattr(AuditLogger, "__init__", tracking)
    yield
    for audit in opened:
        audit.close()


_CANARY_KEY = pytest.StashKey[SecretCanary]()


@pytest.fixture(autouse=True)
def _canary_net(request: pytest.FixtureRequest, secret_canary: SecretCanary) -> None:
    request.node.stash[_CANARY_KEY] = secret_canary


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(
    item: pytest.Item, call: pytest.CallInfo[None]
) -> Generator[None, pluggy.Result[pytest.TestReport], None]:
    """Fail a phase whose captured output contains the canary or the auth marker."""
    outcome = yield
    report = outcome.get_result()
    _scan_for_canary(item, report)
    _make_report_serializable(report)


def _make_report_serializable(report: pytest.TestReport) -> None:
    """Escape lone surrogates in captured sections so xdist (execnet) can ship the report.

    Hostile-input tests log strings holding lone surrogates. execnet refuses to encode
    them, which crashes the worker. The canary scan has already run on the raw text;
    this only changes how the report text is transported (T-078).
    """

    def clean(text: str) -> str:
        return text.encode("utf-8", "backslashreplace").decode("utf-8")

    report.sections = [(clean(name), clean(text)) for name, text in report.sections]


def _scan_for_canary(item: pytest.Item, report: pytest.TestReport) -> None:
    canary = item.stash.get(_CANARY_KEY, None)
    if canary is None or report.outcome != "passed":
        return
    if item.get_closest_marker("allow_secret_output"):
        return
    phase = {name: [text] for name, text in report.sections if name.endswith(f" {report.when}")}
    leaks = find_leaks(canary, phase)
    if leaks:
        report.outcome = "failed"
        report.longrepr = (
            f"secret canary net ({AUTH_MARKER} / canary) found in captured output "
            "(SR-20/SR-21); mark with allow_secret_output only if deliberate:\n  "
            + "\n  ".join(leaks)
        )


@pytest.fixture(autouse=True)
def _block_network(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    if request.node.get_closest_marker("allow_network"):
        return
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex

    def _guard(sock: socket.socket) -> None:
        if sock.family in (socket.AF_INET, socket.AF_INET6):
            msg = "network access is blocked in tests (use the fake PVE)"
            raise RuntimeError(msg)

    def connect(self: socket.socket, address: Any) -> None:
        _guard(self)
        real_connect(self, address)

    def connect_ex(self: socket.socket, address: Any) -> int:
        _guard(self)
        return real_connect_ex(self, address)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)


@pytest.fixture
def fake_pve() -> FakePVE:
    return FakePVE()


@pytest.fixture
async def pve_client(fake_pve: FakePVE) -> AsyncIterator[httpx2.AsyncClient]:
    async with fake_pve.client() as client:
        yield client


@pytest.fixture
def secret_canary() -> SecretCanary:
    return SecretCanary.new()


@pytest.fixture
def leak_check(
    secret_canary: SecretCanary,
    capfd: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> LeakChecker:
    return LeakChecker(secret_canary, capfd, caplog)


@pytest.fixture
async def harness(
    fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path
) -> AsyncIterator[HarnessFactory]:
    clients: list[ProxmoxClient] = []

    def build(*, pve_version: str | None = None, **overrides: Any) -> ToolHarness:
        settings = Settings.model_validate(
            {"base_url": "https://pve.test:8006", "token_id": secret_canary.token_id, **overrides}
        )
        token = ApiToken(
            token_id=TokenId(secret_canary.token_id), secret=SecretStr(secret_canary.secret)
        )
        if settings.allowed_pools is not None:  # see tests/fakes/harness.py
            fake_pve.state.permissions.setdefault("/pool", {})["Pool.Audit"] = 1
        with fast_build():
            api = ProxmoxClient(settings, token, transport=fake_pve.transport)
            clients.append(api)
            server = create_server()
            policy = register_enabled(
                server,
                settings,
                client=ServerClient(api, pve_version=pve_version),
                audit=AuditLogger(
                    tls_verify=settings.tls_verify,
                    token_id=secret_canary.token_id,
                    path=tmp_path / "audit.jsonl",
                    to_stderr=False,
                ),
                registry=REGISTRY,
            )
        return ToolHarness(fake_pve, settings, server, policy)

    yield build
    for api in clients:
        await api.aclose()


def _register_hypothesis_profiles() -> None:
    """The three Hypothesis profiles, written down instead of inherited (QS-TEST-7).

    ``ci``       GitHub Actions. Hypothesis loads the profile of this name by itself when
                 it sees ``CI`` or ``GITHUB_ACTIONS``. Derandomized: the examples of a test
                 depend on the test alone, so a red build is a change in the code, never
                 a new draw, and a rerun shows the same. It explores nothing new.
    ``default``  a local ``make check``: new random examples on every run (this is where
                 the suite explores), the failing one kept in ``.hypothesis/`` and printed
                 as a ``@reproduce_failure`` line. No deadline: the built-in 200 ms per
                 example fails at random on a machine that is busy with other suites.
    ``fuzz``     ``make fuzz`` (T-132): tens of thousands of examples a test.

    ``tests/harness/test_hypothesis_profiles.py`` pins all three.
    """
    from hypothesis import HealthCheck, settings

    settings.register_profile(
        "ci",
        settings.get_profile("ci"),
        derandomize=True,
        database=None,
        deadline=None,
        print_blob=True,
        suppress_health_check=[HealthCheck.too_slow],
    )
    settings.register_profile(
        "default", settings.get_profile("default"), deadline=None, print_blob=True
    )
    settings.register_profile(
        "fuzz",
        max_examples=int(os.environ.get("FUZZ_EXAMPLES", "20000")),
        deadline=None,
        print_blob=True,
        suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
    )


_register_hypothesis_profiles()


def _fsync_without_the_disk(fd: Any) -> None:
    """``os.fsync`` for the test process: still fails on a bad descriptor, never waits.

    No test can see durability, and the fault sweep alone made thousands of real
    syncs that queued behind the other workers' writes (T-229). Tests that make
    fsync fail or watch it patch ``os.fsync`` themselves.

    It refuses what the kernel refuses: a closed descriptor, and one opened with
    ``O_PATH`` (``fstat`` accepts that one, ``fsync`` answers ``EBADF``; QS-TEST-6).
    ``tests/harness/test_fsync_stand_in.py`` compares the two and runs the secret
    writer on the real call.
    """
    os.fstat(fd)
    if fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_PATH:
        raise OSError(errno.EBADF, os.strerror(errno.EBADF))


os.fsync = _fsync_without_the_disk
