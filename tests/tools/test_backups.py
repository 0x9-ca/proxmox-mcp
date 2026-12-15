"""``pve_list_backups`` (T-170b; SR-13, SR-35, SR-37, SR-41).

The tool exists only with ``backup_tools``; it refuses before any request unless the
storage is on ``allowed_storages``; every row is parsed from a strict volume ID and dropped,
not refused, when anything is off. Each mutant named in a docstring must fail a test here.
"""

from __future__ import annotations

from typing import Any

import pytest
from tests.fakes.pve import FakePVE
from tests.tools.conftest import HarnessFactory

from proxmox_mcp.config import Settings
from proxmox_mcp.tools.storage import _backup_rows, _parse_volid

NODE = "pve1"
STORE = "bk"
PATH = f"/nodes/{NODE}/storage/{STORE}/content"
RES = "/cluster/resources"
TOOL = "pve_list_backups"
STAMP = "2026_12_01-03_00_00"


def vol(vmid: int = 100, kind: str = "qemu", ext: str = "vma.zst", storage: str = STORE) -> str:
    return f"{storage}:backup/vzdump-{kind}-{vmid}-{STAMP}.{ext}"


def row(vmid: int = 100, **extra: Any) -> dict[str, Any]:
    return {"volid": vol(vmid), "content": "backup", "vmid": vmid, **extra}


def switch_on(**extra: Any) -> dict[str, Any]:
    return {"backup_tools": True, "allowed_storages": [STORE], **extra}


def settings(**extra: Any) -> Settings:
    return Settings.model_validate(
        {"base_url": "https://pve.test:8006", "token_id": "mcp@pve!tok", **extra}
    )


def serve(fake: FakePVE, rows: list[dict[str, Any]]) -> None:
    fake.set_json("GET", PATH, rows)


# ---------------------------------------------------------------- pattern corpus

GOOD_EXTENSIONS = [
    "vma", "vma.gz", "vma.lzo", "vma.zst", "vma.bz2",
    "tar", "tar.gz", "tar.lzo", "tar.zst", "tar.bz2", "tgz",
]  # fmt: skip


@pytest.mark.parametrize("ext", GOOD_EXTENSIONS)
@pytest.mark.parametrize("kind", ["qemu", "lxc"])
def test_every_extension_of_both_guest_types_parses(kind: str, ext: str) -> None:
    parsed = _parse_volid(vol(105, kind, ext), STORE)
    assert parsed is not None
    assert (parsed["guest_type"], parsed["format"], parsed["vmid"]) == (kind, ext, 105)
    assert parsed["volid"] == vol(105, kind, ext)
    assert parsed["time"] == "2026-12-01T03:00:00"


BAD_VOLIDS = [
    vol(storage="other"),
    f"{STORE}x:backup/vzdump-qemu-100-{STAMP}.vma",
    f"x{STORE}:backup/vzdump-qemu-100-{STAMP}.vma",
    vol(ext="vma.xz"),
    vol(ext="zip"),
    vol(ext="VMA"),
    vol(ext="vma.zst\n"),
    vol(ext="vma.zst.log"),
    vol(ext="vma.zst.notes"),
    vol(ext="vma.zst.protected"),
    vol(ext="log"),
    vol(ext="notes"),
    vol(ext="protected"),
    vol(ext="tar.gz.log"),
    f"{STORE}:backup/vzdump-qemu-100-{STAMP}.log",
    f"{STORE}:backup/vzdump-qemu-100-{STAMP}.vma.zst.protected",
    f"{STORE}:backup/vzdump-qemu-100-{STAMP}.vma.zst.notes",
    f"{STORE}:backup/vzdump-openvz-100-{STAMP}.tar",
    f"{STORE}:backup/vzdump-qemu-100-{STAMP}.vma\n",
    f"{STORE}:backup/../vzdump-qemu-100-{STAMP}.vma",
    f"{STORE}:backup/sub/vzdump-qemu-100-{STAMP}.vma",
    f"{STORE}:backup/vzdump-qemu-0100-{STAMP}.vma",
    f"{STORE}:backup/vzdump-qemu-99-{STAMP}.vma",
    f"{STORE}:backup/vzdump-qemu-1000000000-{STAMP}.vma",
    f"{STORE}:backup/vzdump-qemu-\u0661\u0660\u0660-{STAMP}.vma",
    f"{STORE}:backup/vzdump-qemu-1\u0660\u0660-{STAMP}.vma",
    f"{STORE}:backup/vzdump-qemu-100-2026_13_01-03_00_00.vma",
    f"{STORE}:backup/vzdump-qemu-100-2026_02_30-03_00_00.vma",
    f"{STORE}:backup/vzdump-qemu-100-2026_12_01-25_00_00.vma",
    f"{STORE}:backup/vzdump-qemu-100-2026_12_01-03_00_00.vma‮",
    f"{STORE}:backup/vzdump-qemu-100-2026_12_01-03_00_00\x00.vma",
    f"{STORE}:backup/vzdump-qemu-100-{STAMP}.vma" + "a" * 200,
    f"{STORE}:backup/vm/100/2026-12-01T03:00:00Z",  # PBS form: dropped until seen live
    f"{STORE}:iso/vzdump-qemu-100-{STAMP}.vma",
    "garbage",
    "",
]


@pytest.mark.parametrize("volid", BAD_VOLIDS, ids=lambda v: repr(v)[:50])
def test_other_volume_ids_are_not_backups(volid: str) -> None:
    """Mutants: loosen to re.search, drop the anchor or the storage check, use \\d."""
    assert _parse_volid(volid, STORE) is None


@pytest.mark.parametrize("volid", [None, 100, True, ["x"], {"a": 1}, b"x"])
def test_a_volume_id_that_is_not_a_string_is_not_a_backup(volid: object) -> None:
    assert _parse_volid(volid, STORE) is None


# ------------------------------------------------------------ the pure row builder


def test_row_vmid_field_must_be_the_parsed_plain_int() -> None:
    """Mutant C4: bool, string, float or a different number all drop the row."""
    s = settings()
    good = row(100)
    assert len(_backup_rows([good], s, None, STORE, None)) == 1
    for bad in (101, True, "100", 100.0, None, [100]):
        assert _backup_rows([{**good, "vmid": bad}], s, None, STORE, None) == [], bad
    no_field = {"volid": vol(100), "content": "backup"}
    assert len(_backup_rows([no_field], s, None, STORE, None)) == 1


def test_content_must_be_backup() -> None:
    s = settings()
    for content in ("iso", "Backup", None, True):
        assert _backup_rows([{**row(), "content": content}], s, None, STORE, None) == []
    no_content = row()
    del no_content["content"]
    assert _backup_rows([no_content], s, None, STORE, None) == []


def test_the_vmid_argument_filters_locally() -> None:
    """Mutant C3: trusting Proxmox's own filter lets a row of another guest through."""
    rows = [row(100), row(101)]
    got = _backup_rows(rows, settings(), None, STORE, 101)
    assert [r["vmid"] for r in got] == [101]


def test_size_and_ctime_are_range_checked_and_bool_refused() -> None:
    s = settings()
    ok = _backup_rows([row(size=5, ctime=1_764_558_000)], s, None, STORE, None)[0]
    assert (ok["size"], ok["ctime"]) == (5, 1_764_558_000)
    for bad in (True, -1, "5", 5.0, 2**61):
        out = _backup_rows([row(size=bad, ctime=bad)], s, None, STORE, None)[0]
        assert "size" not in out
        assert "ctime" not in out
    assert "ctime" not in _backup_rows([row(ctime=5)], s, None, STORE, None)[0]


# ---------------------------------------------------------------- registration and refusal


async def test_absent_without_the_switch(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    """Mutant: registration gate dropped -> the tool is listed with the switch off."""
    h = harness(allowed_storages=[STORE])
    assert TOOL not in await h.tool_names()
    h2 = harness()
    assert TOOL not in await h2.tool_names()
    assert TOOL in await harness(**switch_on()).tool_names()


async def test_unknown_tool_when_the_switch_is_off(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = harness(allowed_storages=[STORE])
    result = await h.call(TOOL, {"node": NODE, "storage": STORE})
    assert result.is_error
    assert "Unknown tool" in str(result.content)
    fake_pve.assert_no_requests()


@pytest.mark.parametrize("tier", ["read", "lifecycle", "destructive"])
async def test_present_at_every_tier_with_the_switch(
    harness: HarnessFactory, fake_pve: FakePVE, tier: str
) -> None:
    assert TOOL in await harness(tier=tier, **switch_on()).tool_names()


async def test_precheck_refuses_when_the_switch_is_off(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant C1a: no switch check in the precheck (call the handler past a gate bug)."""
    h = harness(allowed_storages=[STORE])
    from proxmox_mcp.errors import TargetNotAllowed
    from proxmox_mcp.tools.storage import _precheck_backups

    with pytest.raises(TargetNotAllowed):
        _precheck_backups(h.settings, {"storage": STORE})


async def test_precheck_refuses_when_no_storage_list_is_set() -> None:
    """Mutant C1b: ``storage_allowed`` alone is True when the list is None."""
    from proxmox_mcp.errors import TargetNotAllowed
    from proxmox_mcp.tools.storage import _precheck_backups

    s = settings().model_copy(update={"backup_tools": True, "allowed_storages": None})
    with pytest.raises(TargetNotAllowed):
        _precheck_backups(s, {"storage": STORE})


async def test_unlisted_storage_is_refused_before_any_request(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant C1c: precheck dropped -> a request goes out."""
    h = harness(**switch_on())
    result = await h.call(TOOL, {"node": NODE, "storage": "local"})
    assert h.error_code(result) == "target_not_allowed"
    fake_pve.assert_no_requests()


async def test_precheck_accepts_a_listed_storage() -> None:
    from proxmox_mcp.tools.storage import _precheck_backups

    _precheck_backups(settings(**switch_on()), {"storage": STORE})


async def test_unknown_arguments_are_refused(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    h = harness(**switch_on())
    for extra in ({"content": "iso"}, {"volid": "x"}, {"limit": 1}):
        result = await h.call(TOOL, {"node": NODE, "storage": STORE, **extra})
        assert result.is_error
    fake_pve.assert_no_requests()


async def test_node_not_allowed_is_refused_before_any_request(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = harness(**switch_on(allowed_nodes=["pve2"]))
    result = await h.call(TOOL, {"node": NODE, "storage": STORE})
    assert h.error_code(result) == "target_not_allowed"
    fake_pve.assert_no_requests()


async def test_vmid_not_allowed_is_refused_before_any_request(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = harness(**switch_on(allowed_vmids=[100]))
    result = await h.call(TOOL, {"node": NODE, "storage": STORE, "vmid": 101})
    assert h.error_code(result) == "target_not_allowed"
    fake_pve.assert_no_requests()


# ---------------------------------------------------------------- the request and the output


async def test_the_request_pins_content_backup_and_nothing_else(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant: ``content=backup`` not pinned; extra requests."""
    h = harness(**switch_on())
    serve(fake_pve, [row(100)])
    h.ok(await h.call(TOOL, {"node": NODE, "storage": STORE}))
    assert fake_pve.request_paths == [PATH]
    assert fake_pve.calls("GET")[0].params == {"content": "backup"}
    fake_pve.reset_requests()
    h.ok(await h.call(TOOL, {"node": NODE, "storage": STORE, "vmid": 100}))
    assert fake_pve.request_paths == [PATH]
    assert fake_pve.calls("GET")[0].params == {"content": "backup", "vmid": "100"}


async def test_output_fields(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    h = harness(**switch_on())
    serve(
        fake_pve,
        [row(100, size=1024, ctime=1_764_558_000, protected=1, subtype="qemu", used=5, parent="x",
             verification={"state": "ok"}, encrypted=1)],
    )  # fmt: skip
    out = h.ok(await h.call(TOOL, {"node": NODE, "storage": STORE}))
    assert out["total"] == 1
    assert out["truncated"] is False
    (b,) = out["backups"]
    assert b.pop("untrusted_text") is None
    assert b == {
        "volid": vol(100),
        "storage": STORE,
        "vmid": 100,
        "guest_type": "qemu",
        "time": "2026-12-01T03:00:00",
        "format": "vma.zst",
        "size": 1024,
        "ctime": 1_764_558_000,
        "protected": True,
    }


async def test_guest_type_and_format_come_from_the_volid_not_the_row(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = harness(**switch_on())
    serve(fake_pve, [row(100, subtype="lxc", format="tar.gz", guest_type="lxc")])
    out = h.ok(await h.call(TOOL, {"node": NODE, "storage": STORE}))
    assert (out["backups"][0]["guest_type"], out["backups"][0]["format"]) == ("qemu", "vma.zst")


async def test_notes_only_under_untrusted_text_and_off_by_default(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    serve(fake_pve, [row(100, notes="hello note")])
    off = harness(**switch_on()).ok(
        await harness(**switch_on()).call(TOOL, {"node": NODE, "storage": STORE})
    )
    assert "hello note" not in str(off)
    h = harness(**switch_on(include_untrusted_text=True))
    on = h.ok(await h.call(TOOL, {"node": NODE, "storage": STORE}))
    assert on["backups"][0]["untrusted_text"] == {"notes": "hello note"}
    assert "notes" not in on["backups"][0]


async def test_cap_applies_after_the_filter_and_total_counts_kept_rows(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant: cap before filter -> an early dropped row eats a slot."""
    h = harness(**switch_on(max_list_items=2))
    junk = [{"volid": "x", "content": "backup"}] * 3
    serve(fake_pve, [*junk, row(100), row(101), row(102)])
    out = h.ok(await h.call(TOOL, {"node": NODE, "storage": STORE}))
    assert [b["vmid"] for b in out["backups"]] == [100, 101]
    assert (out["total"], out["truncated"]) == (3, True)


async def test_non_list_answer_is_an_upstream_error(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = harness(**switch_on())
    fake_pve.set_json("GET", PATH, {"a": 1})
    result = await h.call(TOOL, {"node": NODE, "storage": STORE})
    assert result.is_error


async def test_a_row_for_another_guest_is_dropped_when_vmid_is_given(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = harness(**switch_on())
    serve(fake_pve, [row(100), row(101)])
    out = h.ok(await h.call(TOOL, {"node": NODE, "storage": STORE, "vmid": 100}))
    assert [b["vmid"] for b in out["backups"]] == [100]


# ---------------------------------------------------------------- scope matrix


def _reads(fake: FakePVE) -> int:
    return len(fake.calls("GET", RES))


async def test_no_guest_list_means_no_snapshot_read(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = harness(**switch_on(allowed_nodes=["pve1"]))
    serve(fake_pve, [row(100), row(9999)])  # a deleted guest's backup is shown without a list
    out = h.ok(await h.call(TOOL, {"node": NODE, "storage": STORE}))
    assert [b["vmid"] for b in out["backups"]] == [100, 9999]
    assert _reads(fake_pve) == 0


async def test_vmid_list_uses_one_snapshot_and_hides_deleted_guests(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutants: vmid allowlist skipped; deleted-guest rule dropped."""
    h = harness(**switch_on(allowed_vmids=[100, 101, 9999]))
    serve(fake_pve, [row(100), row(101), row(102), row(9999)])  # 102 not allowed; 9999 deleted
    out = h.ok(await h.call(TOOL, {"node": NODE, "storage": STORE}))
    assert [b["vmid"] for b in out["backups"]] == [100, 101]
    assert _reads(fake_pve) == 1


async def test_pool_list_hides_other_pools_and_deleted_guests(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutants: pool check skipped; deleted-guest rule dropped."""
    fake_pve.guest(100).pool = "prod"
    fake_pve.guest(101).pool = "dev"
    h = harness(**switch_on(allowed_pools=["prod"]))
    serve(fake_pve, [row(100), row(101), row(9999)])
    out = h.ok(await h.call(TOOL, {"node": NODE, "storage": STORE}))
    assert [b["vmid"] for b in out["backups"]] == [100]
    assert _reads(fake_pve) == 1


async def test_both_lists_must_pass(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    fake_pve.guest(100).pool = "prod"
    fake_pve.guest(101).pool = "prod"
    h = harness(**switch_on(allowed_pools=["prod"], allowed_vmids=[101]))
    serve(fake_pve, [row(100), row(101)])
    out = h.ok(await h.call(TOOL, {"node": NODE, "storage": STORE}))
    assert [b["vmid"] for b in out["backups"]] == [101]


async def test_the_guests_node_must_pass_allowed_nodes_when_a_list_is_set(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """102 lives on pve2: with a VMID list and allowed_nodes pve1 its backup is hidden."""
    h = harness(**switch_on(allowed_vmids=[100, 102], allowed_nodes=["pve1"]))
    serve(fake_pve, [row(100), row(102)])
    out = h.ok(await h.call(TOOL, {"node": NODE, "storage": STORE}))
    assert [b["vmid"] for b in out["backups"]] == [100]


async def test_snapshot_failure_fails_the_whole_call(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    h = harness(**switch_on(allowed_vmids=[100]))
    serve(fake_pve, [row(100)])
    fake_pve.set_json("GET", RES, {"not": "a list"})
    result = await h.call(TOOL, {"node": NODE, "storage": STORE})
    assert result.is_error
    assert "backups" not in (result.structured_content or {})


# ---------------------------------------------------------------- the old tool (one door)


async def test_old_tool_with_content_backup_is_empty_and_sends_no_request(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant C6: no early return -> a request goes out / rows come back."""
    h = harness(**switch_on())
    serve(fake_pve, [row(100)])
    out = h.ok(
        await h.call(
            "pve_list_storage_content", {"node": NODE, "storage": STORE, "content": "backup"}
        )
    )
    assert (out["volumes"], out["total"], out["truncated"]) == ([], 0, False)
    fake_pve.assert_no_requests()


async def test_old_tool_unfiltered_drops_backups_by_content_and_by_path(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutants: content signal dropped; second signal (volid path) dropped."""
    h = harness(**switch_on())
    serve(
        fake_pve,
        [
            {"volid": f"{STORE}:backup/a", "content": "backup"},
            {"volid": f"{STORE}:backup/b", "content": "iso"},  # path signal only
            {"volid": f"{STORE}:iso/c.iso", "content": "backup"},  # content signal only
            {"volid": f"{STORE}:iso/d.iso", "content": "iso"},
        ],
    )
    out = h.ok(await h.call("pve_list_storage_content", {"node": NODE, "storage": STORE}))
    assert [v["volid"] for v in out["volumes"]] == [f"{STORE}:iso/d.iso"]


async def test_old_tool_never_returns_notes(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    h = harness(include_untrusted_text=True)
    serve(fake_pve, [{"volid": f"{STORE}:iso/d.iso", "content": "iso", "notes": "secretish"}])
    fake_pve.state.storage.setdefault(NODE, [])
    out = h.ok(await h.call("pve_list_storage_content", {"node": NODE, "storage": STORE}))
    assert "secretish" not in str(out)


# ---------------------------------------------------------------- precheck wiring, odd values


def test_the_registered_precheck_is_the_backup_one() -> None:
    """Mutant: ``precheck=_precheck_storage`` (true for every storage when no list is set)."""
    from proxmox_mcp.tools import REGISTRY
    from proxmox_mcp.tools.storage import _precheck_backups

    spec = REGISTRY.get(TOOL)
    assert spec is not None
    assert spec.precheck is _precheck_backups
    assert spec.requires_switch == "backup_tools"


async def test_a_call_with_the_switch_on_and_no_storage_list_is_refused_unsent(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Through the policy, settings forced past the loader's own rule (defence in depth)."""
    h = harness(**switch_on())
    forced = h.settings.model_copy(update={"allowed_storages": None})
    assert forced.backup_tools is True
    assert forced.storage_allowed(STORE) is True  # why `_precheck_storage` would not do
    object.__setattr__(h.policy, "settings", forced)
    serve(fake_pve, [row(100)])
    result = await h.call(TOOL, {"node": NODE, "storage": STORE})
    assert h.error_code(result) == "target_not_allowed"
    fake_pve.assert_no_requests()


async def test_an_upstream_untrusted_text_key_is_not_copied(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Mutant: copy the row's own ``untrusted_text`` into the output."""
    h = harness(**switch_on(include_untrusted_text=True))
    serve(fake_pve, [row(100, untrusted_text={"notes": "PLANTED", "x": "PLANTED"})])
    out = h.ok(await h.call(TOOL, {"node": NODE, "storage": STORE}))
    assert "PLANTED" not in str(out)
    fake_pve.clear_injections()
    serve(fake_pve, [row(100, notes="own", untrusted_text={"notes": "PLANTED"})])
    out = h.ok(await h.call(TOOL, {"node": NODE, "storage": STORE}))
    assert out["backups"][0]["untrusted_text"] == {"notes": "own"}
    assert "PLANTED" not in str(out)


@pytest.mark.parametrize("bad", [2, -1, "1", "yes", 1.0, None, [1], {"a": 1}])
async def test_an_odd_protected_value_is_omitted_and_the_row_kept(
    harness: HarnessFactory, fake_pve: FakePVE, bad: object
) -> None:
    h = harness(**switch_on())
    serve(fake_pve, [row(100, protected=bad)])
    out = h.ok(await h.call(TOOL, {"node": NODE, "storage": STORE}))
    assert out["total"] == 1
    assert out["backups"][0]["protected"] is None


@pytest.mark.parametrize(("raw", "want"), [(1, True), (True, True), (0, False), (False, False)])
async def test_a_plain_protected_value_is_returned(
    harness: HarnessFactory, fake_pve: FakePVE, raw: object, want: bool
) -> None:
    h = harness(**switch_on())
    serve(fake_pve, [row(100, protected=raw)])
    out = h.ok(await h.call(TOOL, {"node": NODE, "storage": STORE}))
    assert out["backups"][0]["protected"] is want


@pytest.mark.parametrize("bad", [1, True, ["x"], {"a": "b"}, 1.5])
async def test_notes_that_are_not_a_string_are_omitted_and_the_row_kept(
    harness: HarnessFactory, fake_pve: FakePVE, bad: object
) -> None:
    h = harness(**switch_on(include_untrusted_text=True))
    serve(fake_pve, [row(100, notes=bad)])
    out = h.ok(await h.call(TOOL, {"node": NODE, "storage": STORE}))
    assert out["total"] == 1
    assert out["backups"][0]["untrusted_text"] is None
