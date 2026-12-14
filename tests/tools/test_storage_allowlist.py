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


async def test_backup_rows_are_listed_under_the_switch_with_the_old_filters_only(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """With the backup roles granted Proxmox lists backups, and this tool returns them.

    Pinned so the documents stay true (T-170a F1): metadata only, filtered by the VMID and
    storage allowlists. The strict volume-ID and owner checks belong to the backup tool.
    """
    fake_pve.set_json(
        "GET",
        _content_path("local-lvm"),
        [
            {
                "volid": "local-lvm:backup/vzdump-qemu-100-2026_12_01-03_00_00.vma.zst",
                "content": "backup",
                "vmid": 100,
                "size": 1024,
                "ctime": 1764558000,
                "notes": "keep this one",
            },
            {
                "volid": "local-lvm:backup/vzdump-qemu-101-x.vma.zst",
                "content": "backup",
                "vmid": 101,
            },
        ],
    )
    h = harness(backup_tools=True, allowed_storages=["local-lvm"], allowed_vmids=[100])
    out = h.ok(await h.call("pve_list_storage_content", {"node": NODE, "storage": "local-lvm"}))
    assert [v["vmid"] for v in out["volumes"]] == [100]
    assert out["volumes"][0]["content"] == "backup"
    assert out["volumes"][0].get("untrusted_text") is None  # notes stay off by default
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
