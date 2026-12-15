"""Self-tests for the suite-wide egress and canary nets (T-047) and server-path isolation.

Each net is proven by a planted violation in a nested pytest session that reuses
the real conftest. All the plants share one session, a file each, because a session
costs seconds to start (T-229); every test below reads the result of its own file.
"""

from __future__ import annotations

import subprocess
import sys
import textwrap
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

# The nested runs echo the planted marker/canary into this test's captured stdout.
pytestmark = pytest.mark.allow_secret_output

_CONFTEST = Path(__file__).resolve().parents[1] / "conftest.py"

_NESTED_CONFTEST = (
    f"import sys\nsys.path.insert(0, {str(_CONFTEST.parents[1])!r})\n"
    "from tests.conftest import *  # noqa: F401,F403\n"
    "from tests.conftest import _canary_net, _egress_net, _block_network  # noqa: F401\n"
    "from tests.conftest import _server_path_isolation, _audit_files_closed  # noqa: F401\n"
    "from tests.conftest import pytest_configure, pytest_runtest_makereport  # noqa: F401\n"
)

EGRESS = """
    import httpx2, pytest
    from tests.fakes.pve import FakePVE

    {marker}
    async def test_x():
        fake = FakePVE()
        async with httpx2.AsyncClient(transport=httpx2.MockTransport(fake._handle)) as c:
            await c.get("{origin}/api2/json/version")
"""

CANARY = """
    import sys, pytest

    {marker}
    def test_x(secret_canary):
        print({expr})
"""

SERVER_PATH = """
    from proxmox_mcp import server

    def test_a_marks_the_process_as_a_server():
        server._SERVER_PATH.set()

    def test_b_runs_next():
        assert not server.server_path_entered()
"""


AUDIT_FDS = """
    import os
    from proxmox_mcp.audit import AuditLogger

    PATHS = []

    def _open_files():
        return [os.readlink(f"/proc/self/fd/{n}") for n in os.listdir("/proc/self/fd")
                if os.path.exists(f"/proc/self/fd/{n}")]

    def test_a_opens_the_audit_file(tmp_path):
        path = tmp_path / "audit.jsonl"
        AuditLogger(tls_verify=True, path=path, to_stderr=False)
        assert str(path) in _open_files()
        PATHS.append(str(path))

    def test_b_runs_next():
        assert PATHS
        assert PATHS[0] not in _open_files()
"""


def _egress(origin: str = "https://evil.test:8006", marker: str = "") -> str:
    return EGRESS.format(origin=origin, marker=marker)


def _canary(expr: str, marker: str = "") -> str:
    return CANARY.format(expr=expr, marker=marker)


PLANTS = {
    "egress_host": _egress(),
    "egress_port": _egress("https://pve.test:9999"),
    "egress_scheme": _egress("http://pve.test:8006"),
    "egress_opt_out": _egress(marker="@pytest.mark.allow_other_origin"),
    "egress_origin": _egress("https://pve.test:8006"),
    "canary_stdout": _canary("secret_canary.secret"),
    "canary_marker": _canary("'PVEAPIToken=x'"),
    "canary_stderr": """
        import sys

        def test_x(secret_canary):
            print(secret_canary.secret, file=sys.stderr)
    """,
    "canary_log": """
        import logging

        def test_x(secret_canary):
            logging.getLogger("x").warning("leak %s", secret_canary.secret)
    """,
    "canary_opt_out": _canary("secret_canary.secret", "@pytest.mark.allow_secret_output"),
    "canary_clean": _canary("'hello'"),
    "server_path": SERVER_PATH,
    "audit_fds": AUDIT_FDS,
}

Outcomes = dict[str, list[tuple[str, str]]]
"""Per planted file: (test name plus result, failure text) for every test case."""


@pytest.fixture(scope="module")
def planted(tmp_path_factory: pytest.TempPathFactory) -> Outcomes:
    root = tmp_path_factory.mktemp("planted")
    (root / "pytest.ini").write_text(
        "[pytest]\nasyncio_mode = auto\naddopts = -p no:cacheprovider\n"
    )
    (root / "conftest.py").write_text(_NESTED_CONFTEST)
    for name, src in PLANTS.items():
        (root / f"test_{name}.py").write_text(textwrap.dedent(src))
    report = root / "report.xml"
    argv = [sys.executable, "-m", "pytest", "-p", "no:cov", "-W", "ignore"]
    subprocess.run(  # noqa: S603 - this interpreter, our own files
        [*argv, f"--junitxml={report}"], cwd=root, capture_output=True, check=False, timeout=120
    )
    found: Outcomes = {name: [] for name in PLANTS}
    for case in ET.parse(report).getroot().iter("testcase"):  # noqa: S314 - our own file
        bad = [c for c in case if c.tag in ("failure", "error", "skipped")]
        result = bad[0].tag if bad else "passed"
        text = "".join(f"{c.get('message')} {c.text}" for c in bad)
        found[case.attrib["classname"].removeprefix("test_")].append(
            (f"{case.attrib['name']} {result}", text)
        )
    return found


def _results(planted: Outcomes, name: str) -> list[str]:
    return [result for result, _ in planted[name]]


def _assert_egress_caught(planted: Outcomes, name: str) -> None:
    # The request itself passes; the net reports at teardown.
    assert _results(planted, name) == ["test_x error"]
    text = planted[name][0][1]
    assert "teardown" in text
    assert "SR-04: request left the configured origin" in text


def _assert_canary_caught(planted: Outcomes, name: str) -> None:
    assert _results(planted, name) == ["test_x failure"]
    assert "secret canary net" in planted[name][0][1]


def test_egress_net_catches_other_host(planted: Outcomes) -> None:
    _assert_egress_caught(planted, "egress_host")


def test_egress_net_catches_other_port_and_scheme(planted: Outcomes) -> None:
    _assert_egress_caught(planted, "egress_port")
    _assert_egress_caught(planted, "egress_scheme")


def test_egress_net_opt_out(planted: Outcomes) -> None:
    assert _results(planted, "egress_opt_out") == ["test_x passed"]


def test_egress_net_accepts_configured_origin(planted: Outcomes) -> None:
    assert _results(planted, "egress_origin") == ["test_x passed"]


def test_canary_net_catches_secret_on_stdout(planted: Outcomes) -> None:
    _assert_canary_caught(planted, "canary_stdout")


def test_canary_net_catches_auth_marker(planted: Outcomes) -> None:
    _assert_canary_caught(planted, "canary_marker")


def test_canary_net_catches_stderr_and_logs(planted: Outcomes) -> None:
    _assert_canary_caught(planted, "canary_stderr")
    _assert_canary_caught(planted, "canary_log")


def test_canary_net_opt_out_and_clean(planted: Outcomes) -> None:
    assert _results(planted, "canary_opt_out") == ["test_x passed"]
    assert _results(planted, "canary_clean") == ["test_x passed"]


def test_the_server_path_mark_does_not_reach_the_next_test(planted: Outcomes) -> None:
    """Left set, `cli.emit` refuses and a later command test exits 70 (T-201)."""
    assert _results(planted, "server_path") == [
        "test_a_marks_the_process_as_a_server passed",
        "test_b_runs_next passed",
    ]


def test_a_test_does_not_leave_the_audit_file_open_for_the_next(planted: Outcomes) -> None:
    """An open audit file per test grew a worker past 1023 descriptors (T-233)."""
    assert _results(planted, "audit_fds") == [
        "test_a_opens_the_audit_file passed",
        "test_b_runs_next passed",
    ]
