"""Shared pytest fixtures for proxmox-mcp (T-005).

Fixtures:
    fake_pve        FakePVE: route table, fault injection, request recorder.
    pve_client      httpx2.AsyncClient wired to ``fake_pve`` (closed after the test).
    secret_canary   SecretCanary: a unique token secret for this test.
    leak_check      LeakChecker: ``leak_check.check(*results, files=[...])`` asserts the
                    canary is absent from stdout, stderr, logs, results and files.

Safety net: an autouse fixture blocks outbound IP connections, so no test can
reach a real Proxmox host by accident. Mark a test ``@pytest.mark.allow_network``
to opt out (only the opt-in live suite, T-063, should need that).
"""

from __future__ import annotations

import socket
from collections.abc import AsyncIterator
from typing import Any

import httpx2
import pytest

from tests.fakes.canary import LeakChecker, SecretCanary
from tests.fakes.pve import FakePVE


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers", "allow_network: allow real outbound IP connections (live PVE tests only)"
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
