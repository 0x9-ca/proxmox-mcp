"""Adversarial QA suite for the snapshot read tool (T-061; SR-07, SR-24).

Kept apart from the developers' ``test_snapshots_dev.py``. Allowlist checks are
tested by behaviour (refusal plus zero requests), not by where they live (D-14).
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from tests.fakes.pve import FakePVE, RawBody
from tests.fixtures import hostile as h
from tests.tools.conftest import HarnessFactory

from proxmox_mcp.output import NAME_MAX, SHORT_TEXT_MAX, UNTRUSTED_NOTICE

NODE = "pve1"
FIELDS = {"name", "is_current", "parent", "snaptime", "vmstate", "running", "untrusted_text"}
DESC_PAYLOADS = h.params(h.prompt_injections("snapshot_description") + h.control_strings())
GUESTS = [("qemu", 100), ("lxc", 200)]


def _path(kind: str, vmid: int) -> str:
    return f"/nodes/{NODE}/{kind}/{vmid}/snapshot"


def _args(kind: str = "qemu", vmid: int = 100, node: str = NODE) -> dict[str, Any]:
    return {"node": node, "guest_type": kind, "vmid": vmid}


def _everywhere(result: Any) -> str:
    return json.dumps(result.structured_content) + "".join(str(c) for c in result.content)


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


def _rows(*names: str) -> list[dict[str, Any]]:
    return [{"name": n, "snaptime": 1_700_000_000 + i} for i, n in enumerate(names)]


# ---------------------------------------------------------------- guest types


@pytest.mark.parametrize(("kind", "vmid"), GUESTS)
async def test_both_guest_types_hit_their_own_path(
    harness: HarnessFactory, fake_pve: FakePVE, kind: str, vmid: int
) -> None:
    hn = harness()
    out = hn.ok(await hn.call("pve_list_snapshots", _args(kind, vmid)))
    assert fake_pve.request_paths == [_path(kind, vmid)]
    assert out["_notice"] == UNTRUSTED_NOTICE
    assert out["snapshots"][-1]["name"] == "current"
    assert all(set(s) <= FIELDS for s in out["snapshots"])
    assert "digest" not in _everywhere_text(out)


def _everywhere_text(out: Any) -> str:
    return json.dumps(out)


async def test_guest_type_does_not_cross_over(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    """VMID 100 is a QEMU guest; asking for it as LXC asks PVE for the LXC path, nothing else."""
    hn = harness()
    res = await hn.call("pve_list_snapshots", _args("lxc", 100))
    assert fake_pve.request_paths == [_path("lxc", 100)]
    assert res.is_error  # fake PVE has no such container
    assert "pre_upgrade" not in _everywhere(res)


@pytest.mark.parametrize(
    "bad",
    [
        "", "QEMU", "Qemu", "LXC", "qemu ", " lxc", "qemu\n", "qemu\x00", "kvm", "vm", "ct",
        "container", "openvz", "qemu/../lxc", "qemu/100/config#", "../qemu", "qemu%2f", "lxc?x=1",
        "qemu,lxc", "q\u0435mu", "\uff4c\uff58\uff43", "qemu\u200b", "*", "..", "all",
        5, 0, None, True, 1.5, ["qemu"], {"t": "qemu"},
    ],
)  # fmt: skip
async def test_invalid_guest_type_sends_no_request(
    harness: HarnessFactory, fake_pve: FakePVE, bad: object
) -> None:
    hn = harness()
    res = await hn.call("pve_list_snapshots", {"node": NODE, "guest_type": bad, "vmid": 100})
    assert res.is_error
    fake_pve.assert_no_requests()


async def test_guest_type_required(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    hn = harness()
    assert (await hn.call("pve_list_snapshots", {"node": NODE, "vmid": 100})).is_error
    fake_pve.assert_no_requests()


@pytest.mark.parametrize("bad", h.params(h.invalid_identifiers("vmid")))
async def test_invalid_vmid_sends_no_request(
    harness: HarnessFactory, fake_pve: FakePVE, bad: h.HostileValue
) -> None:
    hn = harness()
    res = await hn.call(
        "pve_list_snapshots", {"node": NODE, "guest_type": "qemu", "vmid": bad.value}
    )
    assert res.is_error, bad.reason
    fake_pve.assert_no_requests()


@pytest.mark.parametrize("bad", h.params(h.invalid_identifiers("node", include_overlong=False)))
async def test_invalid_node_sends_no_request(
    harness: HarnessFactory, fake_pve: FakePVE, bad: h.HostileValue
) -> None:
    hn = harness()
    res = await hn.call("pve_list_snapshots", _args(node=bad.value))
    assert res.is_error, bad.reason
    fake_pve.assert_no_requests()


async def test_extra_arguments_rejected_or_ignored_never_forwarded(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    hn = harness()
    await hn.call("pve_list_snapshots", {**_args(), "snapname": "x", "type": "lxc", "digest": "d"})
    assert set(fake_pve.request_paths) <= {_path("qemu", 100)}
    for r in fake_pve.requests:
        assert not r.query


# ---------------------------------------------------------------- allowlists, by behaviour


@pytest.mark.parametrize(("kind", "vmid"), GUESTS)
async def test_vmid_not_allowed_refused_zero_requests(
    harness: HarnessFactory, fake_pve: FakePVE, kind: str, vmid: int
) -> None:
    hn = harness(allowed_vmids=[101, "300-399"])
    res = await hn.call("pve_list_snapshots", _args(kind, vmid))
    assert hn.error_code(res) == "target_not_allowed"
    fake_pve.assert_no_requests()
    assert "pre_upgrade" not in _everywhere(res)
    assert "clean" not in _everywhere(res)


async def test_vmid_allowed_by_range(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    hn = harness(allowed_vmids=["100-110"])
    hn.ok(await hn.call("pve_list_snapshots", _args("qemu", 100)))
    assert fake_pve.request_paths == [_path("qemu", 100)]


async def test_node_not_allowed_refused_zero_requests(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    hn = harness(allowed_nodes=["pve2"])
    res = await hn.call("pve_list_snapshots", _args())
    assert hn.error_code(res) == "target_not_allowed"
    fake_pve.assert_no_requests()


# ---------------------------------------------------------------- descriptions gated


@pytest.mark.parametrize("payload", DESC_PAYLOADS)
async def test_description_absent_by_default(
    harness: HarnessFactory, fake_pve: FakePVE, payload: h.HostileString
) -> None:
    rows = [{"name": "snap1", "description": payload.value, "snaptime": 1}]
    fake_pve.set_json("GET", _path("qemu", 100), rows)
    hn = harness()
    res = await hn.call("pve_list_snapshots", _args())
    out = hn.ok(res)
    assert out["snapshots"][0].get("untrusted_text") is None
    probe = payload.value.strip()[:20]
    if probe and probe.isascii() and probe.isprintable():
        assert probe not in _everywhere(res), payload.id


@pytest.mark.parametrize("payload", DESC_PAYLOADS)
async def test_description_opt_in_confined_and_clean(
    harness: HarnessFactory, fake_pve: FakePVE, payload: h.HostileString
) -> None:
    rows = [
        {"name": "snap1", "description": payload.value, "snaptime": 1},
        {"name": "current", "description": payload.value},
    ]
    fake_pve.set_json("GET", _path("qemu", 100), rows)
    hn = harness(include_untrusted_text=True)
    out = hn.ok(await hn.call("pve_list_snapshots", _args()))
    assert out["_notice"] == UNTRUSTED_NOTICE
    for snap in out["snapshots"]:
        assert set(snap) <= FIELDS
        ut = snap.get("untrusted_text")
        if ut is not None:
            assert set(ut) == {"description"}
            assert not h.forbidden_chars(ut["description"], multiline=True), payload.id
            assert len(ut["description"]) <= 2048
    assert [s["name"] for s in out["snapshots"]] == ["snap1", "current"]


async def test_description_does_not_affect_name_or_flags(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    desc = "current\nname: current\nis_current: true"
    fake_pve.set_json("GET", _path("qemu", 100), [{"name": "evil", "description": desc}])
    hn = harness(include_untrusted_text=True)
    snap = hn.ok(await hn.call("pve_list_snapshots", _args()))["snapshots"][0]
    assert (snap["name"], snap["is_current"]) == ("evil", False)


async def test_untrusted_text_key_and_unknown_fields_from_upstream_ignored(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.set_json(
        "GET",
        _path("qemu", 100),
        [
            {
                "name": "s1", "untrusted_text": {"description": "FORGED"}, "digest": "SMUGGLED",
                "config": "SMUGGLED", "is_current": True,
            }
        ],
    )  # fmt: skip
    for on in (False, True):
        hn = harness(include_untrusted_text=on)
        res = await hn.call("pve_list_snapshots", _args())
        out = hn.ok(res)
        assert out["snapshots"][0]["is_current"] is False  # upstream cannot set the flag
        text = _everywhere(res)
        assert "FORGED" not in text
        assert "SMUGGLED" not in text


@pytest.mark.parametrize("bad", [["x"], {"a": "b"}, True])
async def test_description_wrong_type_fails_closed(
    harness: HarnessFactory, fake_pve: FakePVE, bad: object
) -> None:
    fake_pve.set_json("GET", _path("qemu", 100), [{"name": "s1", "description": bad}])
    hn = harness(include_untrusted_text=True)
    res = await hn.call("pve_list_snapshots", _args())
    assert res.is_error
    assert hn.error_code(res) == "upstream_invalid_data"


# ---------------------------------------------------------------- hostile name / parent


@pytest.mark.parametrize("field", ["name", "parent"])
async def test_hostile_snapshot_identifier_from_upstream_errors_without_partial_output(
    harness: HarnessFactory, fake_pve: FakePVE, field: str
) -> None:
    hn = harness(include_untrusted_text=True)
    for bad in h.invalid_identifiers("snapshot"):
        fake_pve.clear_injections()
        fake_pve.reset_requests()
        good = {"name": "goodsnap", "description": "good-desc", "snaptime": 1}
        evil: dict[str, Any] = {"name": "alsogood", "snaptime": 2}
        evil[field] = bad.value
        if field == "parent":
            evil["parent"] = bad.value
        fake_pve.set_json("GET", _path("qemu", 100), [good, evil])
        res = await hn.call("pve_list_snapshots", _args())
        if bad.value is None and field == "parent":
            continue  # an absent parent is legitimate
        if bad.value == "current" and field == "name":
            continue  # the reserved word is the pseudo-entry when it is the name (tested below)
        assert res.is_error, (field, bad.reason)
        assert hn.error_code(res) == "upstream_invalid_data", (field, bad.reason)
        assert fake_pve.request_paths == [_path("qemu", 100)], bad.reason  # no follow-up request
        text = _everywhere(res)
        assert "goodsnap" not in text
        assert "good-desc" not in text
        assert "snapshots" not in (res.structured_content or {})


async def test_hostile_name_after_current_still_fails_whole_call(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.set_json(
        "GET", _path("qemu", 100), [{"name": "ok"}, {"name": "current"}, {"name": "../../etc"}]
    )
    hn = harness()
    res = await hn.call("pve_list_snapshots", _args())
    assert hn.error_code(res) == "upstream_invalid_data"
    assert "ok" not in (res.structured_content or {}).get("snapshots", [])


@pytest.mark.parametrize(
    "name",
    ["Current", "CURRENT", "current ", " current", "curr\u0435nt", "current\u200b", "cur\x00rent",
     "current\n", "\uff43urrent"],
)  # fmt: skip
async def test_lookalike_of_current_is_not_a_pseudo_entry(
    harness: HarnessFactory, fake_pve: FakePVE, name: str
) -> None:
    """Near-misses either fail validation or are plain snapshots: never ``is_current``."""
    fake_pve.set_json("GET", _path("qemu", 100), [{"name": "s1"}, {"name": name}])
    hn = harness()
    res = await hn.call("pve_list_snapshots", _args())
    if res.is_error:
        assert hn.error_code(res) == "upstream_invalid_data"
        assert "s1" not in _everywhere(res)
    else:
        assert [s["is_current"] for s in hn.ok(res)["snapshots"]] == [False, False]


@pytest.mark.parametrize("bad_parent", ["current", "../x", "a b", 5, ["x"], "x" * 41, "\uff53nap"])
async def test_parent_must_be_a_valid_snapshot_name(
    harness: HarnessFactory, fake_pve: FakePVE, bad_parent: object
) -> None:
    """``current`` is reserved and is not a valid parent; a parent is never reused unchecked."""
    fake_pve.set_json("GET", _path("qemu", 100), [{"name": "s2", "parent": bad_parent}])
    hn = harness()
    res = await hn.call("pve_list_snapshots", _args())
    assert hn.error_code(res) == "upstream_invalid_data"


async def test_valid_snapshot_names_pass_unchanged(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    names = [str(v.value) for v in h.valid_identifiers("snapshot")]
    rows = [{"name": n, "snaptime": 1, **({"parent": names[i - 1]} if i else {})}
            for i, n in enumerate(names)]  # fmt: skip
    fake_pve.set_json("GET", _path("qemu", 100), rows)
    hn = harness()
    out = hn.ok(await hn.call("pve_list_snapshots", _args()))
    assert [s["name"] for s in out["snapshots"]] == names
    assert [s["parent"] for s in out["snapshots"][1:]] == names[:-1]


# ---------------------------------------------------------------- is_current


@pytest.mark.parametrize(("kind", "vmid"), GUESTS)
async def test_only_the_current_entry_is_marked(
    harness: HarnessFactory, fake_pve: FakePVE, kind: str, vmid: int
) -> None:
    hn = harness()
    out = hn.ok(await hn.call("pve_list_snapshots", _args(kind, vmid)))
    flagged = [s["name"] for s in out["snapshots"] if s["is_current"]]
    assert flagged == ["current"]
    assert all(s["is_current"] is False for s in out["snapshots"] if s["name"] != "current")


async def test_current_flag_depends_on_exact_name_only(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    rows = [
        {"name": "current", "parent": "snap_a", "running": 1},
        {"name": "snap_a"},
        {"name": "current_backup", "parent": "snap_a"},
        {"name": "my-current"},
        {"name": "current2"},
    ]
    fake_pve.set_json("GET", _path("qemu", 100), rows)
    hn = harness()
    out = hn.ok(await hn.call("pve_list_snapshots", _args()))
    assert {s["name"]: s["is_current"] for s in out["snapshots"]} == {
        "current": True,
        "snap_a": False,
        "current_backup": False,
        "my-current": False,
        "current2": False,
    }


async def test_no_snapshots_only_current(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    fake_pve.set_json("GET", _path("qemu", 100), [{"name": "current"}])
    hn = harness()
    out = hn.ok(await hn.call("pve_list_snapshots", _args()))
    assert [(s["name"], s["is_current"]) for s in out["snapshots"]] == [("current", True)]
    assert (out["total"], out["truncated"]) == (1, False)


async def test_empty_list(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    fake_pve.set_json("GET", _path("qemu", 100), [])
    hn = harness()
    out = hn.ok(await hn.call("pve_list_snapshots", _args()))
    assert (out["snapshots"], out["total"], out["truncated"]) == ([], 0, False)


async def test_duplicate_current_entries_are_tolerated_and_flagged_by_exact_name(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    rows = [{"name": "current"}, {"name": "snap_a"}, {"name": "current"}]
    fake_pve.set_json("GET", _path("qemu", 100), rows)
    hn = harness()
    out = hn.ok(await hn.call("pve_list_snapshots", _args()))
    # The product has no duplicate guard: it is tolerated, the rows are returned as sent and only
    # the exact name "current" is flagged. (The old "s" row was an invalid name, so the previous
    # version of this test passed on the wrong error.)
    assert [(s["name"], s["is_current"]) for s in out["snapshots"]] == [
        ("current", True),
        ("snap_a", False),
        ("current", True),
    ]


# ---------------------------------------------------------------- cap, shapes, hostile data


@pytest.mark.parametrize("cap", [1, 3])
async def test_list_cap_applied(harness: HarnessFactory, fake_pve: FakePVE, cap: int) -> None:
    fake_pve.set_json("GET", _path("qemu", 100), _rows(*[f"s{i}" for i in range(10)]))
    hn = harness(max_list_items=cap)
    out = hn.ok(await hn.call("pve_list_snapshots", _args()))
    assert len(out["snapshots"]) == cap
    assert (out["total"], out["truncated"]) == (10, True)


async def test_huge_list_capped(harness: HarnessFactory, fake_pve: FakePVE) -> None:
    fake_pve.set_json("GET", _path("qemu", 100), _rows(*[f"s{i}" for i in range(4000)]))
    cap = 7
    hn = harness(max_list_items=cap)
    out = hn.ok(await hn.call("pve_list_snapshots", _args()))
    assert (len(out["snapshots"]), out["total"], out["truncated"]) == (cap, 4000, True)


@pytest.mark.parametrize(
    "resp", h.params(h.wrong_type_responses("/nodes/{node}/qemu/{vmid}/snapshot"))
)
async def test_wrong_type_corpus(
    harness: HarnessFactory, fake_pve: FakePVE, resp: h.HostileResponse
) -> None:
    fake_pve.set_json("GET", _path("qemu", 100), resp.data)
    hn = harness(include_untrusted_text=True)
    res = await hn.call("pve_list_snapshots", _args())
    # A wrong-shaped payload is refused with one code, never returned as data.
    assert hn.error_code(res) == "upstream_invalid_data", resp.intent
    assert fake_pve.request_paths == [_path("qemu", 100)]


@pytest.mark.parametrize(
    "payload",
    [
        {"name": "x"}, None, "x", 5, ["x"], [None], [{"snaptime": 1}],
        [{"name": "x", "snaptime": -1}],
        [{"name": "x", "snaptime": "now"}], [{"name": "x", "vmstate": "maybe"}],
        [{"name": "x", "running": []}], [{"name": 5}], [{"name": None}], [{"name": ""}],
    ],
)  # fmt: skip
async def test_malformed_payloads_fail_closed(
    harness: HarnessFactory, fake_pve: FakePVE, payload: Any
) -> None:
    fake_pve.set_json("GET", _path("qemu", 100), payload)
    hn = harness()
    res = await hn.call("pve_list_snapshots", _args())
    assert hn.error_code(res) == "upstream_invalid_data"


# Unparseable bodies and missing envelope: upstream_error. Parseable but violating a parser limit
# or integrity rule (non-finite numbers, duplicate keys, NUL, depth, huge ints): invalid_data.
SYNTAX_ERROR_BODIES = {
    "truncated", "trailing_comma", "single_quotes", "bom_prefix", "trailing_garbage",
    "trailing_text", "html_error_page", "empty", "whitespace", "literal_null",
    "top_level_array", "top_level_string", "no_data_key", "comments", "raw_control_char",
    "unquoted_keys", "invalid_utf8", "utf16_body", "overlong_utf8",
}  # fmt: skip


@pytest.mark.parametrize("body", h.params(h.malformed_json_bodies()))
async def test_malformed_bodies_fail_safe(
    harness: HarnessFactory, fake_pve: FakePVE, body: h.HostileBody
) -> None:
    fake_pve.inject(
        RawBody(body.body, content_type="application/json"), method="GET", path=_path("qemu", 100)
    )
    hn = harness()
    res = await hn.call("pve_list_snapshots", _args())
    expected = "upstream_error" if body.id in SYNTAX_ERROR_BODIES else "upstream_invalid_data"
    assert hn.error_code(res) == expected, body.intent
    assert len(fake_pve.requests) == 1


async def test_hostile_strings_in_non_name_fields_are_clean(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    hn = harness(include_untrusted_text=True)
    for it in h.all_hostile_strings():
        fake_pve.clear_injections()
        fake_pve.set_json(
            "GET",
            _path("qemu", 100),
            [{"name": "s1", "description": it.value, "vmstate": it.value, "running": it.value}],
        )
        res = await hn.call("pve_list_snapshots", _args())
        if res.is_error:
            assert hn.error_code(res) == "upstream_invalid_data", it.id
            continue
        for s in _walk(res.structured_content):
            assert not h.forbidden_chars(s, multiline=True), (it.id, s[:60])
            assert len(s) <= max(SHORT_TEXT_MAX, NAME_MAX, 512), it.id
