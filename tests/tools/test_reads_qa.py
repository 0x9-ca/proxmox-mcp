"""QA (T-160): the two test gaps left open by the T-157/T-158 review (F-1, F-2)."""

from __future__ import annotations

from typing import Any

import pytest
from tests.fakes.pve import FakePVE
from tests.tools.conftest import HarnessFactory

from proxmox_mcp.config import Settings
from proxmox_mcp.errors import UpstreamDataError
from proxmox_mcp.tools.qemu_read import metrics_output
from proxmox_mcp.validation import VMID, NodeName


@pytest.mark.parametrize(
    ("tool", "kind", "vmid"),
    [("pve_get_vm_pending", "qemu", 100), ("pve_get_container_pending", "lxc", 200)],
)
async def test_an_explicit_null_pending_or_value_is_no_change_and_no_value(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, kind: str, vmid: int
) -> None:
    """T-157 review F-1: ``"pending": null`` must not be read as a queued change."""
    rows: list[dict[str, Any]] = [
        {"key": "cores", "value": 2, "pending": None},
        {"key": "memory", "value": None, "pending": 2048},
        # a setting the tools never show: with nothing queued it is not a "hidden change"
        {"key": "cipassword", "value": "x", "pending": None},
    ]
    fake_pve.set_json("GET", f"/nodes/pve1/{kind}/{vmid}/pending", rows)
    h = harness()
    out = h.ok(await h.call(tool, {"node": "pve1", "vmid": vmid}))
    assert (out["current"]["cores"], out["pending"]["cores"]) == (2, None)
    assert (out["current"]["memory"], out["pending"]["memory"]) == (None, 2048)
    assert (out["pending_delete"]["settings"], out["other_pending_changes"]) == ([], 0)


@pytest.mark.parametrize("bad", [float("inf"), float("-inf"), float("nan")], ids=repr)
def test_a_non_finite_number_is_refused_even_if_the_parser_let_it_through(bad: float) -> None:
    """T-157 review F-2: the second line of defence, which no wire test can reach."""
    settings = Settings.model_validate(
        {"base_url": "https://pve.test:8006", "token_id": "mcp@pve!read"}
    )
    with pytest.raises(UpstreamDataError):
        metrics_output(
            [{"time": 1, "cpu": bad}],
            node=NodeName("pve1"),
            vmid=VMID(100),
            timeframe="hour",
            cf="AVERAGE",
            settings=settings,
        )
