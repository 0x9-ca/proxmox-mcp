"""Self-tests for the suite-wide egress and canary nets (T-047) and server-path isolation.

Each net is proven by running a planted violation in a nested pytest session
(``pytester``) that reuses the real conftest, and checking it fails.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

pytest_plugins = ["pytester"]

# The nested runs echo the planted marker/canary into this test's captured stdout.
pytestmark = pytest.mark.allow_secret_output

_CONFTEST = Path(__file__).resolve().parents[1] / "conftest.py"


@pytest.fixture
def nested(pytester: pytest.Pytester) -> pytest.Pytester:
    pytester.makeini("[pytest]\nasyncio_mode = auto\naddopts = -p no:cacheprovider\n")
    pytester.makeconftest(
        f"import sys\nsys.path.insert(0, {str(_CONFTEST.parents[1])!r})\n"
        + "from tests.conftest import *  # noqa: F401,F403\n"
        "from tests.conftest import _canary_net, _egress_net, _block_network  # noqa: F401\n"
        "from tests.conftest import _server_path_isolation  # noqa: F401\n"
        "from tests.conftest import pytest_configure, pytest_runtest_makereport  # noqa: F401\n"
    )
    return pytester


def _run(nested: pytest.Pytester, src: str) -> pytest.RunResult:
    nested.makepyfile(test_planted=textwrap.dedent(src))
    return nested.runpytest_subprocess("-p", "no:cov", "-W", "ignore")


EGRESS = """
    import httpx2, pytest
    from tests.fakes.pve import FakePVE

    {marker}
    async def test_x():
        fake = FakePVE()
        async with httpx2.AsyncClient(transport=httpx2.MockTransport(fake._handle)) as c:
            await c.get("https://evil.test:8006/api2/json/version")
"""


def test_egress_net_catches_other_host(nested: pytest.Pytester) -> None:
    res = _run(nested, EGRESS.format(marker=""))
    res.assert_outcomes(passed=1, errors=1)
    res.stdout.fnmatch_lines(["*SR-04: request left the configured origin*"])


def test_egress_net_catches_other_port_and_scheme(nested: pytest.Pytester) -> None:
    src = EGRESS.replace("https://evil.test:8006", "http://pve.test:8006")
    res = _run(nested, src.format(marker=""))
    res.assert_outcomes(passed=1, errors=1)
    src2 = EGRESS.replace("evil.test:8006", "pve.test:9999")
    res = _run(nested, src2.format(marker=""))
    res.assert_outcomes(passed=1, errors=1)


def test_egress_net_opt_out(nested: pytest.Pytester) -> None:
    res = _run(nested, EGRESS.format(marker="@pytest.mark.allow_other_origin"))
    res.assert_outcomes(passed=1)


def test_egress_net_accepts_configured_origin(nested: pytest.Pytester) -> None:
    src = EGRESS.replace("evil.test", "pve.test")
    res = _run(nested, src.format(marker=""))
    res.assert_outcomes(passed=1)


CANARY = """
    import sys, pytest

    {marker}
    def test_x(secret_canary):
        print({expr})
"""


def test_canary_net_catches_secret_on_stdout(nested: pytest.Pytester) -> None:
    res = _run(nested, CANARY.format(marker="", expr="secret_canary.secret"))
    res.assert_outcomes(failed=1)
    res.stdout.fnmatch_lines(["*secret canary net*"])


def test_canary_net_catches_auth_marker(nested: pytest.Pytester) -> None:
    res = _run(nested, CANARY.format(marker="", expr="'PVEAPIToken=x'"))
    res.assert_outcomes(failed=1)


def test_canary_net_catches_stderr_and_logs(nested: pytest.Pytester) -> None:
    src = """
        import logging, sys

        def test_err(secret_canary):
            print(secret_canary.secret, file=sys.stderr)

        def test_log(secret_canary):
            logging.getLogger("x").warning("leak %s", secret_canary.secret)
    """
    res = _run(nested, src)
    res.assert_outcomes(failed=2)


def test_canary_net_opt_out_and_clean(nested: pytest.Pytester) -> None:
    res = _run(
        nested,
        CANARY.format(marker="@pytest.mark.allow_secret_output", expr="secret_canary.secret"),
    )
    res.assert_outcomes(passed=1)
    res = _run(nested, CANARY.format(marker="", expr="'hello'"))
    res.assert_outcomes(passed=1)


SERVER_PATH = """
    from proxmox_mcp import server

    def test_a_marks_the_process_as_a_server():
        server._SERVER_PATH.set()

    def test_b_runs_next():
        assert not server.server_path_entered()
"""


def test_the_server_path_mark_does_not_reach_the_next_test(nested: pytest.Pytester) -> None:
    """Left set, `cli.emit` refuses and a later command test exits 70 (T-201)."""
    _run(nested, SERVER_PATH).assert_outcomes(passed=2)
