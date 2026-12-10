"""Shared pytest fixtures for proxmox-mcp (T-005).

Fixtures:
    fake_pve        FakePVE: route table, fault injection, request recorder.
    pve_client      httpx2.AsyncClient wired to ``fake_pve`` (closed after the test).
    secret_canary   SecretCanary: a unique token secret for this test.
    leak_check      LeakChecker: ``leak_check.check(*results, files=[...])`` asserts the
                    canary is absent from stdout, stderr, logs, results and files.

Suite-wide safety nets (T-047), both autouse:
    _egress_net     every request recorded by any FakePVE created during the test must
                    have the configured scheme, host and port (SR-04). Checked at
                    teardown. Opt out: ``@pytest.mark.allow_other_origin``.
    _canary_net     every test runs with a registered secret canary; captured stdout,
                    stderr and log output of each phase is scanned for it and for the
                    ``PVEAPIToken=`` marker (SR-20, SR-21). A hit fails the test.
                    Opt out: ``@pytest.mark.allow_secret_output``.

Safety net: an autouse fixture blocks outbound IP connections, so no test can
reach a real Proxmox host by accident. Mark a test ``@pytest.mark.allow_network``
to opt out (only the opt-in live suite, T-063, should need that).
"""

from __future__ import annotations

import socket
from collections.abc import AsyncIterator, Generator, Iterator
from typing import Any

import httpx2
import pluggy
import pytest

from tests.fakes.canary import AUTH_MARKER, LeakChecker, SecretCanary, find_leaks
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
