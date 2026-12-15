"""``allowed_storages`` narrows the two storage read tools (T-170a; SR-35, SR-13).

The key is mandatory with ``backup_tools``; set alone it is an allowlist like the others:
an unlisted storage is refused before any request, and a list of storages shows only the
listed ones. Unset, nothing changes.
"""

from __future__ import annotations

from tests.fakes.pve import FakePVE
from tests.tools.conftest import HarnessFactory

NODE = "pve1"


def _content_path(storage: str) -> str:
    return f"/nodes/{NODE}/storage/{storage}/content"


async def test_unset_shows_every_storage(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    h = harness()
    out = h.ok(await h.call("pve_list_storage", {"node": NODE}))
    assert {s["storage"] for s in out["storages"]} == {"local", "local-lvm"}
    h.ok(await h.call("pve_list_storage_content", {"node": NODE, "storage": "local"}))


async def test_the_list_shows_only_the_listed_storages(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutation: skip the filter in ``list_storage`` -> ``local`` leaks."""
    h = harness(allowed_storages=["local-lvm"])
    out = h.ok(await h.call("pve_list_storage", {"node": NODE}))
    assert [s["storage"] for s in out["storages"]] == ["local-lvm"]
    assert out["total"] == 1


async def test_nothing_listed_is_an_empty_list_not_an_error(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = harness(allowed_storages=["elsewhere"])
    out = h.ok(await h.call("pve_list_storage", {"node": NODE}))
    assert (out["storages"], out["total"]) == ([], 0)


async def test_content_of_a_listed_storage_is_read(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = harness(allowed_storages=["local-lvm"])
    out = h.ok(await h.call("pve_list_storage_content", {"node": NODE, "storage": "local-lvm"}))
    assert out["total"] == 3
    assert fake_pve.request_paths == [_content_path("local-lvm")]


async def test_content_of_an_unlisted_storage_is_refused_before_any_request(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutation: drop the precheck -> a request for ``local`` goes out."""
    h = harness(allowed_storages=["local-lvm"])
    result = await h.call("pve_list_storage_content", {"node": NODE, "storage": "local"})
    assert h.error_code(result) == "target_not_allowed"
    fake_pve.assert_no_requests()


async def test_the_match_is_exact(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    h = harness(allowed_storages=["local"])
    result = await h.call("pve_list_storage_content", {"node": NODE, "storage": "local-lvm"})
    assert h.error_code(result) == "target_not_allowed"
    fake_pve.assert_no_requests()


async def test_backup_rows_are_not_listed_by_the_content_tool_even_with_the_switch(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """One door for backups: ``pve_list_backups``; the old tool drops them (T-170b)."""
    fake_pve.set_json(
        "GET",
        _content_path("local-lvm"),
        [
            {
                "volid": "local-lvm:backup/vzdump-qemu-100-2026_12_01-03_00_00.vma.zst",
                "content": "backup",
                "vmid": 100,
                "size": 1024,
                "notes": "keep this one",
            },
            {"volid": "local-lvm:iso/a.iso", "content": "iso"},
        ],
    )
    h = harness(backup_tools=True, allowed_storages=["local-lvm"], allowed_vmids=[100])
    out = h.ok(await h.call("pve_list_storage_content", {"node": NODE, "storage": "local-lvm"}))
    assert [v["volid"] for v in out["volumes"]] == ["local-lvm:iso/a.iso"]  # not guest-owned
    assert "keep this one" not in str(out)


async def test_the_cluster_resources_tool_applies_the_storage_list(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutation: skip the filter in the ``storage`` branch -> ``local`` leaks (T-170a F2)."""
    plain = harness().ok(await harness().call("pve_list_cluster_resources", {"type": "storage"}))
    assert {r["storage"] for r in plain["resources"]} >= {"local", "local-lvm"}
    h = harness(allowed_storages=["local-lvm"])
    out = h.ok(await h.call("pve_list_cluster_resources", {"type": "storage"}))
    assert {r["storage"] for r in out["resources"]} == {"local-lvm"}
    assert out["total"] == len(out["resources"])
