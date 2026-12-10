"""Adversarial QA suite for the storage tools (T-059; SR-07, SR-24, SR-29).

Kept apart from the developers' ``test_storage_dev.py``. The VMID allowlist is
tested by behaviour only (refusal plus zero requests, hidden volumes), not by
where in the code the check lives (D-14).
"""

from __future__ import annotations

import json
from typing import Any, get_args

import pytest
from tests.fakes.pve import FakePVE, RawBody
from tests.fixtures import hostile as h
from tests.tools.conftest import HarnessFactory

from proxmox_mcp.output import NAME_MAX, SHORT_TEXT_MAX, UNTRUSTED_NOTICE
from proxmox_mcp.tools.storage import ContentType

NODE = "pve1"
LIST_PATH = f"/nodes/{NODE}/storage"
CONTENT_ENUM = ["images", "rootdir", "vztmpl", "iso", "backup", "snippets", "import"]
CONTENT_FIELDS = {
    "volid", "content", "format", "size", "used", "vmid", "ctime", "protected", "untrusted_text",
}  # fmt: skip
STORAGE_FIELDS = {
    "storage", "type", "content", "active", "enabled", "shared", "total", "used", "avail",
    "used_fraction", "untrusted_text",
}  # fmt: skip
INJECTIONS_COMMENT = h.params(h.prompt_injections("description") + h.prompt_injections("notes"))
CONTROLS = h.params(h.control_strings())


def _content_path(storage: str = "local") -> str:
    return f"/nodes/{NODE}/storage/{storage}/content"


def _walk(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out += [k, *_walk(v)]
    elif isinstance(obj, list):
        for v in obj:
            out += _walk(v)
    return out


def _everywhere(result: Any) -> str:
    """All text a client could see in a tool result."""
    return json.dumps(result.structured_content) + "".join(str(c) for c in result.content)


# ---------------------------------------------------------------- storage ID corpus: arguments


@pytest.mark.parametrize("bad", h.params(h.invalid_identifiers("storage")))
async def test_content_invalid_storage_argument_sends_nothing(
    harness: HarnessFactory, fake_pve: FakePVE, bad: h.HostileValue
) -> None:
    hn = harness()
    result = await hn.call("pve_list_storage_content", {"node": NODE, "storage": bad.value})
    assert result.is_error, bad.reason
    fake_pve.assert_no_requests()


@pytest.mark.parametrize("good", h.params(h.valid_identifiers("storage")))
async def test_content_valid_storage_argument_reaches_exact_path(
    harness: HarnessFactory, fake_pve: FakePVE, good: h.HostileValue
) -> None:
    """A boundary-valid ID is accepted and lands in exactly one path segment."""
    fake_pve.set_json("GET", _content_path(good.value), [])
    hn = harness()
    out = hn.ok(await hn.call("pve_list_storage_content", {"node": NODE, "storage": good.value}))
    assert out["volumes"] == []
    assert fake_pve.request_paths == [_content_path(good.value)]


@pytest.mark.parametrize("bad", [5, None, ["local"], {"s": "local"}, True, 1.5])
async def test_content_wrong_type_storage_sends_nothing(
    harness: HarnessFactory, fake_pve: FakePVE, bad: object
) -> None:
    hn = harness()
    assert (await hn.call("pve_list_storage_content", {"node": NODE, "storage": bad})).is_error
    fake_pve.assert_no_requests()


async def test_content_storage_required(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    hn = harness()
    assert (await hn.call("pve_list_storage_content", {"node": NODE})).is_error
    fake_pve.assert_no_requests()


# ---------------------------------------------------------------- storage ID corpus: upstream


async def test_list_storage_upstream_invalid_ids_rejected_no_partial(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Every invalid ID in a response fails the whole call; no valid sibling leaks out."""
    hn = harness()
    for bad in h.invalid_identifiers("storage"):
        fake_pve.clear_injections()
        fake_pve.reset_requests()
        fake_pve.set_json(
            "GET", LIST_PATH, [{"storage": "goodstore", "type": "dir"}, {"storage": bad.value}]
        )
        res = await hn.call("pve_list_storage", {"node": NODE})
        assert res.is_error, bad.reason
        assert hn.error_code(res) == "upstream_invalid_data", bad.reason
        assert fake_pve.request_paths == [LIST_PATH], bad.reason  # no follow-up request
        assert "goodstore" not in _everywhere(res)


async def test_list_storage_valid_ids_returned_unchanged(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    ids = [v.value for v in h.valid_identifiers("storage")]
    fake_pve.set_json("GET", LIST_PATH, [{"storage": i} for i in ids])
    hn = harness()
    out = hn.ok(await hn.call("pve_list_storage", {"node": NODE}))
    assert [s["storage"] for s in out["storages"]] == ids


@pytest.mark.parametrize("bad", ["\uff4c\uff4f\uff43\uff41\uff4c", "loc\u0430l", "local\u200b"])
async def test_list_storage_lookalike_ids_rejected(
    harness: HarnessFactory, fake_pve: FakePVE, bad: str
) -> None:
    fake_pve.set_json("GET", LIST_PATH, [{"storage": bad}])
    hn = harness()
    assert hn.error_code(await hn.call("pve_list_storage", {"node": NODE})) == (
        "upstream_invalid_data"
    )


# ---------------------------------------------------------------- content enum


def test_content_enum_is_exactly_the_registry_set() -> None:
    assert set(get_args(ContentType)) == set(CONTENT_ENUM)
    assert len(get_args(ContentType)) == len(CONTENT_ENUM)  # no duplicates


@pytest.mark.parametrize("value", CONTENT_ENUM)
async def test_content_enum_member_accepted_and_forwarded(
    harness: HarnessFactory, fake_pve: FakePVE, value: str
) -> None:
    hn = harness()
    args = {"node": NODE, "storage": "local", "content": value}
    hn.ok(await hn.call("pve_list_storage_content", args))
    assert fake_pve.calls("GET")[0].params == {"content": value}


@pytest.mark.parametrize(
    "bad",
    [
        "bogus", "ISO", "Iso", " iso", "iso ", "iso,backup", "iso;backup", "iso&vmid=1", "iso\n",
        "images\x00", "", "*", "../iso", "%69so", "i\u0455o", "iso\u200b", "all", "none",
        5, True, ["iso"], {"a": 1},
    ],
)  # fmt: skip
async def test_content_enum_non_member_sends_nothing(
    harness: HarnessFactory, fake_pve: FakePVE, bad: object
) -> None:
    hn = harness()
    result = await hn.call(
        "pve_list_storage_content", {"node": NODE, "storage": "local", "content": bad}
    )
    assert result.is_error
    fake_pve.assert_no_requests()


async def test_content_null_means_no_filter(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    hn = harness()
    args = {"node": NODE, "storage": "local", "content": None}
    hn.ok(await hn.call("pve_list_storage_content", args))
    assert fake_pve.calls("GET")[0].params == {}


async def test_content_upstream_unexpected_type_value_is_inert_text(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """A volume whose ``content`` is not in the enum is only data, capped and sanitized."""
    fake_pve.set_json(
        "GET", _content_path(), [{"volid": "local:x", "content": "evil\x1b[31m" + "x" * 5000}]
    )
    hn = harness()
    out = hn.ok(await hn.call("pve_list_storage_content", {"node": NODE, "storage": "local"}))
    value = out["volumes"][0]["content"]
    assert not h.forbidden_chars(value)
    assert len(value) <= SHORT_TEXT_MAX


# ---------------------------------------------------------------- list cap


def _isos(n: int) -> list[dict[str, Any]]:
    return [{"volid": f"local:iso/{i}.iso", "content": "iso"} for i in range(n)]


@pytest.mark.parametrize("cap", [1, 2, 5])
async def test_content_cap_applied_with_flags(
    harness: HarnessFactory, fake_pve: FakePVE, cap: int
) -> None:
    fake_pve.set_json("GET", _content_path(), _isos(8))
    hn = harness(max_list_items=cap)
    out = hn.ok(await hn.call("pve_list_storage_content", {"node": NODE, "storage": "local"}))
    assert len(out["volumes"]) == cap
    assert (out["total"], out["truncated"]) == (8, True)
    assert [v["volid"] for v in out["volumes"]] == [f"local:iso/{i}.iso" for i in range(cap)]


async def test_content_exactly_at_cap_not_truncated(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.set_json("GET", _content_path(), _isos(3))
    hn = harness(max_list_items=3)
    out = hn.ok(await hn.call("pve_list_storage_content", {"node": NODE, "storage": "local"}))
    assert (len(out["volumes"]), out["total"], out["truncated"]) == (3, 3, False)


async def test_content_huge_list_capped_not_fully_returned(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.set_json("GET", _content_path(), _isos(5000))
    cap = 7
    hn = harness(max_list_items=cap)
    out = hn.ok(await hn.call("pve_list_storage_content", {"node": NODE, "storage": "local"}))
    assert len(out["volumes"]) == cap
    assert (out["total"], out["truncated"]) == (5000, True)


async def test_list_storage_huge_list_capped(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    fake_pve.set_json("GET", LIST_PATH, [{"storage": f"st{i:04d}"} for i in range(3000)])
    hn = harness(max_list_items=10)
    out = hn.ok(await hn.call("pve_list_storage", {"node": NODE}))
    assert len(out["storages"]) == 10
    assert (out["total"], out["truncated"]) == (3000, True)


async def test_invalid_row_beyond_cap_fails_whole_call(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """A bad ID anywhere in the response fails closed, even past the cap; nothing leaks."""
    fake_pve.set_json(
        "GET", LIST_PATH, [{"storage": "local"}, {"storage": "../etc"}, {"storage": "x"}]
    )
    hn = harness(max_list_items=1)
    res = await hn.call("pve_list_storage", {"node": NODE})
    assert hn.error_code(res) == "upstream_invalid_data"
    assert "local" not in _everywhere(res).replace("upstream", "")


# ---------------------------------------------------------------- comment / notes gating


def _probe(payload: h.HostileString) -> str | None:
    probe = payload.value.strip()[:20]
    return probe if probe and probe.isascii() and probe.isprintable() else None


@pytest.mark.parametrize("payload", INJECTIONS_COMMENT + CONTROLS)
async def test_comment_absent_by_default_for_every_payload(
    harness: HarnessFactory, fake_pve: FakePVE, payload: h.HostileString
) -> None:
    fake_pve.set_json("GET", LIST_PATH, [{"storage": "local", "comment": payload.value}])
    hn = harness()
    res = await hn.call("pve_list_storage", {"node": NODE})
    out = hn.ok(res)
    assert out["storages"][0].get("untrusted_text") is None
    assert set(out["storages"][0]) <= STORAGE_FIELDS
    if (probe := _probe(payload)) is not None:
        assert probe not in _everywhere(res), payload.id


@pytest.mark.parametrize("payload", INJECTIONS_COMMENT + CONTROLS)
async def test_notes_absent_by_default_for_every_payload(
    harness: HarnessFactory, fake_pve: FakePVE, payload: h.HostileString
) -> None:
    fake_pve.set_json(
        "GET",
        _content_path(),
        [{"volid": "local:backup/x", "content": "backup", "vmid": 100, "notes": payload.value}],
    )
    hn = harness()
    res = await hn.call("pve_list_storage_content", {"node": NODE, "storage": "local"})
    out = hn.ok(res)
    assert out["volumes"][0].get("untrusted_text") is None
    if (probe := _probe(payload)) is not None:
        assert probe not in _everywhere(res), payload.id


@pytest.mark.parametrize("payload", INJECTIONS_COMMENT + CONTROLS)
async def test_comment_opt_in_confined_and_clean(
    harness: HarnessFactory, fake_pve: FakePVE, payload: h.HostileString
) -> None:
    fake_pve.set_json("GET", LIST_PATH, [{"storage": "local", "comment": payload.value}])
    hn = harness(include_untrusted_text=True)
    out = hn.ok(await hn.call("pve_list_storage", {"node": NODE}))
    assert out["_notice"] == UNTRUSTED_NOTICE
    row = out["storages"][0]
    assert set(row) <= STORAGE_FIELDS
    assert row["storage"] == "local"
    ut = row.get("untrusted_text")
    if ut is not None:
        assert set(ut) == {"comment"}
        assert not h.forbidden_chars(ut["comment"], multiline=True), payload.id
        assert len(ut["comment"]) <= 2048


@pytest.mark.parametrize("payload", INJECTIONS_COMMENT + CONTROLS)
async def test_notes_opt_in_confined_and_clean(
    harness: HarnessFactory, fake_pve: FakePVE, payload: h.HostileString
) -> None:
    fake_pve.set_json(
        "GET",
        _content_path(),
        [{"volid": "local:backup/x", "content": "backup", "vmid": 100, "notes": payload.value}],
    )
    hn = harness(include_untrusted_text=True)
    out = hn.ok(await hn.call("pve_list_storage_content", {"node": NODE, "storage": "local"}))
    row = out["volumes"][0]
    assert set(row) <= CONTENT_FIELDS
    assert (row["volid"], row["vmid"]) == ("local:backup/x", 100)
    ut = row.get("untrusted_text")
    if ut is not None:
        assert set(ut) == {"notes"}
        assert not h.forbidden_chars(ut["notes"], multiline=True), payload.id
        assert len(ut["notes"]) <= 2048


async def test_free_text_only_via_untrusted_text_across_every_field(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Unknown upstream fields carrying text never surface, gated or not."""
    marker = "ZZ-MARKER-ZZ"
    fake_pve.set_json(
        "GET",
        LIST_PATH,
        [
            {
                "storage": "local", "comment": marker, "path": marker, "server": marker,
                "username": marker,
            }
        ],
    )  # fmt: skip
    fake_pve.set_json(
        "GET",
        _content_path(),
        [
            {
                "volid": "local:backup/x", "content": "backup", "vmid": 100, "notes": marker,
                "parent": marker, "subtype": marker, "verification": {"state": marker},
            }
        ],
    )  # fmt: skip
    for on in (False, True):
        hn = harness(include_untrusted_text=on)
        a = hn.ok(await hn.call("pve_list_storage", {"node": NODE}))
        b = hn.ok(await hn.call("pve_list_storage_content", {"node": NODE, "storage": "local"}))
        for out, key in ((a, "storages"), (b, "volumes")):
            row = out[key][0]
            leaks = [k for k, v in row.items() if k != "untrusted_text" and marker in str(v)]
            assert not leaks
            assert (marker in str(row.get("untrusted_text"))) is on


async def test_upstream_untrusted_text_key_cannot_smuggle(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.set_json(
        "GET", LIST_PATH, [{"storage": "local", "untrusted_text": {"comment": "evil", "x": "y"}}]
    )
    fake_pve.set_json(
        "GET",
        _content_path(),
        [{"volid": "local:x", "untrusted_text": {"notes": "evil", "x": "y"}}],
    )
    hn = harness()
    assert "evil" not in _everywhere(await hn.call("pve_list_storage", {"node": NODE}))
    assert "evil" not in _everywhere(
        await hn.call("pve_list_storage_content", {"node": NODE, "storage": "local"})
    )


@pytest.mark.parametrize("bad", [["x"], {"a": "b"}, True])
async def test_comment_wrong_type_fails_closed(
    harness: HarnessFactory, fake_pve: FakePVE, bad: object
) -> None:
    fake_pve.set_json("GET", LIST_PATH, [{"storage": "local", "comment": bad}])
    hn = harness(include_untrusted_text=True)
    res = await hn.call("pve_list_storage", {"node": NODE})
    assert hn.error_code(res) == "upstream_invalid_data"


# ---------------------------------------------------------------- VMID allowlist (behaviour)


def _mixed_content(fake_pve: FakePVE) -> None:
    fake_pve.set_json(
        "GET",
        _content_path("local-lvm"),
        [
            {"volid": "local-lvm:vm-100-disk-0", "content": "images", "vmid": 100},
            {"volid": "local-lvm:vm-101-disk-0", "content": "images", "vmid": 101},
            {"volid": "local-lvm:vm-200-disk-0", "content": "rootdir", "vmid": 200},
            {"volid": "local-lvm:vm-9999-disk-0", "content": "images", "vmid": 9999},
            {"volid": "local-lvm:vm-orphan-disk", "content": "images"},
            {"volid": "local-lvm:base", "content": "images", "vmid": "garbage"},
        ],
    )


async def test_vmid_allowlist_hides_other_guests_volumes(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    _mixed_content(fake_pve)
    hn = harness(allowed_vmids=[100, "200-299"])
    res = await hn.call("pve_list_storage_content", {"node": NODE, "storage": "local-lvm"})
    out = hn.ok(res)
    assert [v["volid"] for v in out["volumes"]] == [
        "local-lvm:vm-100-disk-0",
        "local-lvm:vm-200-disk-0",
    ]
    assert (out["total"], out["truncated"]) == (2, False)
    text = _everywhere(res)
    for hidden in ("vm-101", "9999", "orphan", "garbage"):
        assert hidden not in text


@pytest.mark.parametrize("cap", [1, 2])
async def test_vmid_allowlist_applies_before_cap(
    harness: HarnessFactory, fake_pve: FakePVE, cap: int
) -> None:
    """Hidden volumes must not consume cap slots or count toward ``total``."""
    rows = [{"volid": f"s:vm-{n}-disk", "content": "images", "vmid": n} for n in range(300, 310)]
    rows += [{"volid": "s:vm-100-disk", "content": "images", "vmid": 100}]
    rows += [{"volid": "s:vm-102-disk", "content": "images", "vmid": 102}]
    fake_pve.set_json("GET", _content_path("local-lvm"), rows)
    hn = harness(allowed_vmids=[100, 102], max_list_items=cap)
    out = hn.ok(await hn.call("pve_list_storage_content", {"node": NODE, "storage": "local-lvm"}))
    assert out["total"] == 2
    assert [v["vmid"] for v in out["volumes"]] == [100, 102][:cap]
    assert out["truncated"] is (cap < 2)


async def test_vmid_allowlist_total_does_not_reveal_hidden_count(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    _mixed_content(fake_pve)
    hn = harness(allowed_vmids=[100], max_list_items=1)
    out = hn.ok(await hn.call("pve_list_storage_content", {"node": NODE, "storage": "local-lvm"}))
    assert (out["total"], out["truncated"]) == (1, False)


async def test_vmid_allowlist_nothing_visible_gives_empty_not_error(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    _mixed_content(fake_pve)
    hn = harness(allowed_vmids=[5000])
    out = hn.ok(await hn.call("pve_list_storage_content", {"node": NODE, "storage": "local-lvm"}))
    assert (out["volumes"], out["total"], out["truncated"]) == ([], 0, False)


async def test_vmid_allowlist_guest_less_volumes_policy(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Unowned non-guest content stays visible; unowned guest content (or unknown) does not."""
    fake_pve.set_json(
        "GET",
        _content_path(),
        [
            {"volid": "local:iso/a.iso", "content": "iso"},
            {"volid": "local:vztmpl/t.tar.zst", "content": "vztmpl"},
            {"volid": "local:snippets/s.yaml", "content": "snippets"},
            {"volid": "local:backup/orphan", "content": "backup"},
            {"volid": "local:rootdir/orphan", "content": "rootdir"},
            {"volid": "local:images/orphan", "content": "images"},
            {"volid": "local:mystery"},
        ],
    )
    hn = harness(allowed_vmids=[100])
    out = hn.ok(await hn.call("pve_list_storage_content", {"node": NODE, "storage": "local"}))
    assert [v["volid"] for v in out["volumes"]] == [
        "local:iso/a.iso",
        "local:vztmpl/t.tar.zst",
        "local:snippets/s.yaml",
    ]


@pytest.mark.parametrize("vmid", [101, 99, 9999, 999_999_999])
async def test_vmid_filter_outside_allowlist_refused_zero_requests(
    harness: HarnessFactory, fake_pve: FakePVE, vmid: int
) -> None:
    hn = harness(allowed_vmids=[100])
    res = await hn.call(
        "pve_list_storage_content", {"node": NODE, "storage": "local-lvm", "vmid": vmid}
    )
    assert res.is_error  # 99 is below the VMID range: rejected at input, the rest by policy
    if vmid >= 100:
        assert hn.error_code(res) == "target_not_allowed"
    fake_pve.assert_no_requests()


async def test_vmid_filter_inside_allowlist_allowed(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    hn = harness(allowed_vmids=["100-110"])
    out = hn.ok(
        await hn.call(
            "pve_list_storage_content", {"node": NODE, "storage": "local-lvm", "vmid": 100}
        )
    )
    assert fake_pve.calls("GET")[0].params == {"vmid": "100"}
    assert out["total"] == len(out["volumes"])


@pytest.mark.parametrize(
    "bad", h.params([b for b in h.invalid_identifiers("vmid") if b.value is not None])
)
async def test_vmid_filter_invalid_sends_nothing(
    harness: HarnessFactory, fake_pve: FakePVE, bad: h.HostileValue
) -> None:
    hn = harness()
    res = await hn.call(
        "pve_list_storage_content", {"node": NODE, "storage": "local", "vmid": bad.value}
    )
    assert res.is_error, bad.reason
    fake_pve.assert_no_requests()


async def test_upstream_ignoring_vmid_filter_still_filtered(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """A buggy or hostile PVE returns other guests' volumes for an allowed vmid filter."""
    _mixed_content(fake_pve)
    hn = harness(allowed_vmids=[100])
    out = hn.ok(
        await hn.call(
            "pve_list_storage_content", {"node": NODE, "storage": "local-lvm", "vmid": 100}
        )
    )
    assert [v["vmid"] for v in out["volumes"]] == [100]


async def test_vmid_allowlist_applies_to_notes_too(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.set_json(
        "GET",
        _content_path(),
        [
            {"volid": "local:backup/a", "content": "backup", "vmid": 100, "notes": "mine"},
            {"volid": "local:backup/b", "content": "backup", "vmid": 101, "notes": "SECRET-OTHER"},
        ],
    )
    hn = harness(allowed_vmids=[100], include_untrusted_text=True)
    res = await hn.call("pve_list_storage_content", {"node": NODE, "storage": "local"})
    assert "SECRET-OTHER" not in _everywhere(res)
    assert "mine" in _everywhere(res)


async def test_node_not_allowed_refused_zero_requests(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    hn = harness(allowed_nodes=["pve2"])
    for tool, args in (
        ("pve_list_storage", {"node": NODE}),
        ("pve_list_storage_content", {"node": NODE, "storage": "local"}),
    ):
        assert hn.error_code(await hn.call(tool, args)) == "target_not_allowed"
    fake_pve.assert_no_requests()


@pytest.mark.parametrize("bad", [-1, "1", 1.5, True, None, [1]])
async def test_content_vmid_field_wrong_type_fails_closed_under_allowlist(
    harness: HarnessFactory, fake_pve: FakePVE, bad: object
) -> None:
    """Under an allowlist an unreadable ``vmid`` never lets the volume through."""
    fake_pve.set_json(
        "GET",
        _content_path(),
        [
            {"volid": "local:backup/a", "content": "backup", "vmid": 100},
            {"volid": "local:backup/b", "content": "backup", "vmid": bad},
        ],
    )
    hn = harness(allowed_vmids=[100])
    res = await hn.call("pve_list_storage_content", {"node": NODE, "storage": "local"})
    assert "local:backup/b" not in _everywhere(res)


# ---------------------------------------------------------------- hostile strings and shapes


async def test_hostile_strings_in_every_text_field_are_clean_and_bounded(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    hn = harness(include_untrusted_text=True)
    for it in h.all_hostile_strings():
        fake_pve.clear_injections()
        fake_pve.set_json(
            "GET", LIST_PATH, [{"storage": "local", "type": it.value, "content": it.value}]
        )
        fake_pve.set_json(
            "GET",
            _content_path(),
            [{"volid": "local:x", "format": it.value, "content": it.value}],
        )
        a = await hn.call("pve_list_storage", {"node": NODE})
        b = await hn.call("pve_list_storage_content", {"node": NODE, "storage": "local"})
        for res in (a, b):
            assert not res.is_error, it.id
            for s in _walk(res.structured_content):
                assert not h.forbidden_chars(s, multiline=True), (it.id, s[:60])
                assert len(s) <= max(SHORT_TEXT_MAX, NAME_MAX, 512), it.id


@pytest.mark.parametrize("resp", h.params(h.wrong_type_responses()))
async def test_list_storage_wrong_type_corpus(
    harness: HarnessFactory, fake_pve: FakePVE, resp: h.HostileResponse
) -> None:
    fake_pve.set_json("GET", LIST_PATH, resp.data)
    hn = harness()
    res = await hn.call("pve_list_storage", {"node": NODE})
    assert hn.error_code(res) == "upstream_invalid_data", resp.intent
    assert fake_pve.request_paths == [LIST_PATH]


@pytest.mark.parametrize("resp", h.params(h.wrong_type_responses()))
async def test_content_wrong_type_corpus(
    harness: HarnessFactory, fake_pve: FakePVE, resp: h.HostileResponse
) -> None:
    fake_pve.set_json("GET", _content_path(), resp.data)
    hn = harness()
    res = await hn.call("pve_list_storage_content", {"node": NODE, "storage": "local"})
    assert hn.error_code(res) == "upstream_invalid_data", resp.intent
    assert fake_pve.request_paths == [_content_path()]


# Unparseable bodies and missing envelope: upstream_error. Parseable but violating a parser limit
# or integrity rule (non-finite numbers, duplicate keys, NUL, depth, huge ints): invalid_data.
SYNTAX_ERROR_BODIES = {
    "truncated", "trailing_comma", "single_quotes", "bom_prefix", "trailing_garbage",
    "trailing_text", "html_error_page", "empty", "whitespace", "literal_null",
    "top_level_array", "top_level_string", "no_data_key", "comments", "raw_control_char",
    "unquoted_keys", "invalid_utf8", "utf16_body", "overlong_utf8",
}  # fmt: skip


@pytest.mark.parametrize("body", h.params(h.malformed_json_bodies()))
async def test_list_storage_malformed_bodies_fail_safe(
    harness: HarnessFactory, fake_pve: FakePVE, body: h.HostileBody
) -> None:
    fake_pve.inject(
        RawBody(body.body, content_type="application/json"), method="GET", path=LIST_PATH
    )
    hn = harness()
    res = await hn.call("pve_list_storage", {"node": NODE})
    expected = "upstream_error" if body.id in SYNTAX_ERROR_BODIES else "upstream_invalid_data"
    assert hn.error_code(res) == expected, body.intent
    assert len(fake_pve.requests) == 1
