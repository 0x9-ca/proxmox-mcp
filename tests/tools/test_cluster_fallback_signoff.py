"""T-139 (release sign-off): the 403 fallback of ``pve_get_cluster_status`` keeps the truth.

The fallback builds ``online`` from the ``status`` of ``GET /nodes`` and applies the node
allowlist. A mutation that reported every node as online survived the T-143 tests.
"""

from __future__ import annotations

from tests.fakes.pve import FakePVE, forbidden
from tests.tools.conftest import HarnessFactory


async def test_fallback_reports_an_offline_node_as_offline(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.inject(forbidden("/", "Sys.Audit"), path="/cluster/status")
    hn = harness()
    out = hn.ok(await hn.call("pve_get_cluster_status"))
    assert {n["name"]: n["online"] for n in out["nodes"]} == {
        "pve1": True,
        "pve2": True,
        "pve3": False,
    }


async def test_fallback_applies_the_node_allowlist(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.inject(forbidden("/", "Sys.Audit"), path="/cluster/status")
    hn = harness(allowed_nodes=["pve3"])
    out = hn.ok(await hn.call("pve_get_cluster_status"))
    assert [n["name"] for n in out["nodes"]] == ["pve3"]
    assert out["total"] == 1
