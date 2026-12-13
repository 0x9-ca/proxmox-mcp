"""Developer tests for tools/_support.py (T-050): the helpers later tool modules reuse."""

from __future__ import annotations

from typing import Any

import pytest

from proxmox_mcp.config import Settings
from proxmox_mcp.errors import InternalError, UpstreamDataError
from proxmox_mcp.output import NameStr, UntrustedRecord
from proxmox_mcp.policy import ToolEnv
from proxmox_mcp.pools import GuestSnapshot
from proxmox_mcp.tools._support import api_client, build_page, cached_pve_version


class Guest(UntrustedRecord):
    vmid: int
    node: NameStr
    name: NameStr | None = None


def settings(**overrides: Any) -> Settings:
    return Settings.model_validate(
        {"base_url": "https://pve.test:8006", "token_id": "mcp@pve!qa", **overrides}
    )


class NoApi:
    async def guest_snapshot(self, *, correlation_id: str | None = None) -> GuestSnapshot:
        raise NotImplementedError

    async def locate_guest(self, vmid: Any) -> Any:  # pragma: no cover - never called
        raise NotImplementedError


def env(**overrides: Any) -> ToolEnv:
    return ToolEnv(client=NoApi(), settings=settings(**overrides), tool="t", correlation_id="c")


def test_api_client_requires_a_proxmox_client() -> None:
    with pytest.raises(InternalError):
        api_client(env())


def test_cached_pve_version_absent_or_not_a_string() -> None:
    assert cached_pve_version(env()) is None
    e = env()
    e.client.pve_version = 8  # type: ignore[attr-defined]
    assert cached_pve_version(e) is None


ROWS: list[dict[str, Any]] = [
    {"vmid": 100, "node": "pve1", "name": "a"},
    {"vmid": 101, "node": "pve2", "name": "b"},
    {"vmid": 300, "node": "pve1", "name": "c"},
]


def test_build_page_filters_by_node_and_vmid_then_caps() -> None:
    s = settings(allowed_nodes=["pve1"], allowed_vmids=["100-199"], max_list_items=5)
    page = build_page(ROWS, Guest, s, node_key="node", vmid_key="vmid")
    assert [g.vmid for g in page.items] == [100]
    assert (page.total, page.truncated) == (1, False)


def test_build_page_cap() -> None:
    page = build_page(ROWS, Guest, settings(max_list_items=2), node_key="node", vmid_key="vmid")
    assert [g.vmid for g in page.items] == [100, 101]
    assert (page.total, page.truncated) == (3, True)


@pytest.mark.parametrize("bad", [True, "100", 99, 1.5, None])
def test_build_page_revalidates_vmid_raw(bad: object) -> None:
    with pytest.raises(UpstreamDataError):
        build_page([{"vmid": bad, "node": "pve1"}], Guest, settings(), vmid_key="vmid")


def test_build_page_without_keys_only_shapes() -> None:
    page = build_page([{"vmid": 100, "node": "x/y"}], Guest, settings())
    assert page.items[0].node == "x/y"  # no key named, so no identifier check is implied
