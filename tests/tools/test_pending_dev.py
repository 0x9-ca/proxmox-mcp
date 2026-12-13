"""Developer tests for pve_get_vm_pending and pve_get_container_pending (T-158; SR-23..25).

T-152 R-3, R-4, R-9, R-10 and the read-tool mutation list of 6.2 (line 3): the output is the
config tool's own ``config_input`` run on the current and on the pending values.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from tests.fakes.pve import FakePVE, forbidden, pve_response
from tests.tools.conftest import HarnessFactory

from proxmox_mcp.output import UNTRUSTED_NOTICE
from proxmox_mcp.tools import lxc_read, qemu_read

TOOLS = (
    ("pve_get_vm_pending", "pve_get_vm_config", "qemu", 100, 101),
    ("pve_get_container_pending", "pve_get_container_config", "lxc", 200, 200),
)
BY_TOOL = pytest.mark.parametrize(
    ("tool", "config_tool", "kind", "vmid", "rich_vmid"), TOOLS, ids=[t[0] for t in TOOLS]
)
CANARY = "SECRET-CANARY-58213"
# Keys the config tools never show (any of them, in value, in pending or as a delete marker).
HIDDEN = (
    "cipassword", "sshkeys", "args", "hookscript", "ciuser", "smbios1", "vmgenid", "meta",
    "cicustom", "nameserver", "searchdomain", "env", "lxc.cgroup2.devices.allow", "lxc.mount.entry",
    "lxc.apparmor.profile", "environment", "future_key", "ssh-public-keys", "password", "unused0",
    "hostpci0", "usb0", "serial0", "audio0", "rng0", "tpmstate1", "efidisk1", "parent", "snaptime",
)  # fmt: skip
FORBIDDEN_NAMES = {"key", "keys", "token", "password", "sshkeys", "cipassword", "hwaddr", "macaddr"}


def _args(vmid: int) -> dict[str, Any]:
    return {"node": "pve1", "vmid": vmid}


def _path(kind: str, vmid: int) -> str:
    return f"/nodes/pve1/{kind}/{vmid}/pending"


def _names(value: Any) -> set[str]:
    if isinstance(value, dict):
        return set(value) | {n for v in value.values() for n in _names(v)}
    if isinstance(value, list):
        return {n for v in value for n in _names(v)}
    return set()


def _set(fake: FakePVE, kind: str, vmid: int, rows: Any) -> None:
    fake.add_route("GET", _path(kind, vmid), lambda rq, p: pve_response(rows))


@BY_TOOL
async def test_pending_request_and_shape(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    config_tool: str,
    kind: str,
    vmid: int,
    rich_vmid: int,
) -> None:
    fake_pve.state.guests[vmid].runtime["pending"] = {"cores": 8, "memory": "8192"}
    h = harness()
    out = h.ok(await h.call(tool, _args(vmid)))
    (req,) = fake_pve.requests
    assert (req.method, req.path, req.query, req.body) == ("GET", _path(kind, vmid), [], b"")
    assert out["_notice"] == UNTRUSTED_NOTICE
    assert out["current"]["cores"] == fake_pve.state.guests[vmid].config["cores"]
    assert out["pending"]["cores"] == 8
    assert out["pending"]["memory"] == 8192
    assert out["current"]["vmid"] == out["pending"]["vmid"] == vmid
    # fields without a pending value are absent from "pending", not copied from "current"
    assert out["pending"]["name" if kind == "qemu" else "hostname"] is None
    assert out["pending"]["networks"] == []
    assert out["pending"]["disks"] == []
    assert out["pending_delete"] == {"settings": []}
    assert out["other_pending_changes"] == 0
    assert "untrusted_text" not in out


@BY_TOOL
async def test_pending_matches_the_config_tool_for_current_values(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    config_tool: str,
    kind: str,
    vmid: int,
    rich_vmid: int,
) -> None:
    h = harness(include_untrusted_text=True)
    cfg = h.ok(await h.call(config_tool, _args(rich_vmid)))["config"]
    cur = h.ok(await h.call(tool, _args(rich_vmid)))["current"]
    cfg.pop("digest", None)
    cur.pop("digest", None)
    assert cur == cfg


@BY_TOOL
async def test_pending_description_only_under_untrusted_text_and_only_when_enabled(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    config_tool: str,
    kind: str,
    vmid: int,
    rich_vmid: int,
) -> None:
    fake_pve.state.guests[vmid].runtime["pending"] = {"description": "NEW-DESC-777"}
    off = harness()
    out = off.ok(await off.call(tool, _args(vmid)))
    assert "NEW-DESC-777" not in json.dumps(out)
    assert "description" not in _names(out)
    assert out["current"]["untrusted_text"] is None
    assert out["pending"]["untrusted_text"] is None
    on = harness(include_untrusted_text=True)
    out = on.ok(await on.call(tool, _args(vmid)))
    assert out["pending"]["untrusted_text"] == {"description": "NEW-DESC-777"}
    assert out["current"]["untrusted_text"]["description"].strip()
    assert "NEW-DESC-777" not in json.dumps(out["current"])
    for section in ("current", "pending"):
        rest = {k: v for k, v in out[section].items() if k != "untrusted_text"}
        assert "description" not in _names(rest)


@BY_TOOL
@pytest.mark.parametrize("where", ["value", "pending", "both", "delete"])
@pytest.mark.parametrize("key", HIDDEN)
async def test_hidden_keys_never_reach_the_output(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    config_tool: str,
    kind: str,
    vmid: int,
    rich_vmid: int,
    key: str,
    where: str,
) -> None:
    row: dict[str, Any] = {"key": key}
    if where in ("value", "both"):
        row["value"] = CANARY
    if where in ("pending", "both"):
        row["pending"] = CANARY
    if where == "delete":
        row["delete"] = 1
        row["value"] = CANARY
    _set(fake_pve, kind, vmid, [row, {"key": "cores", "value": 2, "pending": 4}])
    h = harness(include_untrusted_text=True)
    out = h.ok(await h.call(tool, _args(vmid)))
    assert CANARY not in json.dumps(out)
    assert key not in json.dumps(out)
    assert out["pending_delete"] == {"settings": []}
    assert out["other_pending_changes"] == (0 if where == "value" else 1)
    assert out["pending"]["cores"] == 4


@BY_TOOL
async def test_a_key_the_config_tool_drops_is_dropped_by_pending_and_the_reverse(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    config_tool: str,
    kind: str,
    vmid: int,
    rich_vmid: int,
) -> None:
    """R-10 loop: the same key set decides what is shown, in both tools, both directions."""
    mod = qemu_read if kind == "qemu" else lxc_read
    shown_by_config = {
        *mod._CONFIG_PLAIN,
        *mod._CONFIG_TEXT,
        "description",
        "net0",
        "ipconfig0",
        "scsi0",
        "virtio1",
        "rootfs",
        "mp0",
    }
    candidates = [*HIDDEN, *shown_by_config]
    value = {
        "tags": "a;b", "numa": 0, "onboot": 1, "protection": 0, "template": 0, "memory": "2048",
        "cores": 2, "sockets": 1, "vcpus": 1, "cpuunits": 100, "balloon": 0, "swap": 512,
        "unprivileged": 1, "lock": "backup", "digest": "d" * 40,
    }  # fmt: skip
    for key in candidates:
        v = value.get(key, "x")
        guest = fake_pve.state.guests[vmid]
        saved = dict(guest.config)
        guest.config.clear()
        guest.config[key] = v
        h = harness(include_untrusted_text=True)
        cfg = h.ok(await h.call(config_tool, _args(vmid)))["config"]
        cfg.pop("digest", None)
        fake_pve.state.guests[vmid].runtime["pending"] = {}
        _set(fake_pve, kind, vmid, [{"key": key, "value": v, "pending": v}])
        out = h.ok(await h.call(tool, _args(vmid)))
        for side in ("current", "pending"):
            got = out[side]
            got.pop("digest", None)
            assert got == cfg, (key, side)
        guest.config.clear()
        guest.config.update(saved)


@BY_TOOL
async def test_mac_addresses_are_dropped_in_current_and_pending_nics(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    config_tool: str,
    kind: str,
    vmid: int,
    rich_vmid: int,
) -> None:
    old = (
        "virtio=AA:BB:CC:00:00:01,bridge=vmbr0"
        if kind == "qemu"
        else "name=eth0,hwaddr=AA:BB:CC:00:00:01,bridge=vmbr0"
    )
    new = (
        "virtio=DE:AD:BE:EF:00:02,bridge=vmbr1,tag=5"
        if kind == "qemu"
        else "name=eth0,hwaddr=DE:AD:BE:EF:00:02,bridge=vmbr1,tag=5"
    )
    _set(fake_pve, kind, vmid, [{"key": "net0", "value": old, "pending": new}])
    h = harness()
    out = h.ok(await h.call(tool, _args(vmid)))
    text = json.dumps(out)
    assert "AA:BB" not in text
    assert "DE:AD" not in text
    assert "hwaddr" not in text
    assert out["current"]["networks"][0]["bridge"] == "vmbr0"
    assert out["pending"]["networks"][0]["bridge"] == "vmbr1"
    assert out["pending"]["networks"][0]["tag"] == "5"


@BY_TOOL
async def test_delete_markers_become_allowlisted_names_only(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    config_tool: str,
    kind: str,
    vmid: int,
    rich_vmid: int,
) -> None:
    rows = [
        {"key": "tags", "value": "a", "delete": 1},
        {"key": "net1", "value": "virtio=AA:BB:CC:00:00:09,bridge=vmbr0", "delete": 2},
        {"key": "description", "value": "d", "delete": 1},
        {"key": "cipassword", "value": CANARY, "delete": 1},
        {"key": "lxc.net.0.hwaddr", "value": CANARY, "delete": 1},
        {"key": "cores", "value": 2, "delete": 0},
        {"key": "sockets", "value": 1, "delete": CANARY},
        {"key": "onboot", "value": 1, "delete": True},
    ]
    _set(fake_pve, kind, vmid, rows)
    h = harness()
    out = h.ok(await h.call(tool, _args(vmid)))
    assert out["pending_delete"] == {"settings": ["description", "net1", "tags"]}
    assert out["other_pending_changes"] == 2
    text = json.dumps(out)
    assert CANARY not in text
    assert "cipassword" not in text
    assert "lxc." not in text
    assert out["current"]["cores"] == 2  # delete 0 is not a delete
    assert "AA:BB" not in text


@BY_TOOL
async def test_other_changes_are_a_count_without_names(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    config_tool: str,
    kind: str,
    vmid: int,
    rich_vmid: int,
) -> None:
    rows = [
        {"key": "cipassword", "pending": CANARY},
        {"key": "sshkeys", "pending": CANARY},
        {"key": "args", "pending": CANARY, "delete": 1},
        {"key": "lxc.cap.drop", "pending": CANARY},
        {"key": "future-key-x", "pending": 1},
        {"key": "cores", "value": 2, "pending": 3},
    ]
    _set(fake_pve, kind, vmid, rows)
    h = harness()
    out = h.ok(await h.call(tool, _args(vmid)))
    assert out["other_pending_changes"] == 5
    assert out["pending_delete"] == {"settings": []}
    text = json.dumps(out)
    for name in ("cipassword", "sshkeys", "args", "lxc.cap", "future-key", CANARY):
        assert name not in text


@BY_TOOL
async def test_no_field_is_named_key_or_a_secret_name(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    config_tool: str,
    kind: str,
    vmid: int,
    rich_vmid: int,
) -> None:
    h = harness(include_untrusted_text=True)
    out = h.ok(await h.call(tool, _args(rich_vmid)))
    assert not ({n.lower() for n in _names(out)} & FORBIDDEN_NAMES)


@BY_TOOL
async def test_a_pending_value_of_the_wrong_type_is_upstream_invalid(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    config_tool: str,
    kind: str,
    vmid: int,
    rich_vmid: int,
) -> None:
    for rows in (
        [{"key": "cores", "value": 2, "pending": "many"}],
        [{"key": "cores", "value": "many", "pending": 2}],
        [{"key": "net0", "pending": 5}],
        [{"key": "memory", "pending": {"a": 1}}],
        [{"key": "tags", "pending": 5}],
    ):
        _set(fake_pve, kind, vmid, rows)
        h = harness()
        assert h.error_code(await h.call(tool, _args(vmid))) == "upstream_invalid_data", rows


@BY_TOOL
@pytest.mark.parametrize(
    "payload",
    [None, "x", {"key": "cores"}, ["x"], [{"value": 1}], [{"key": 5}], [{"key": ["a"]}], 5],
)
async def test_malformed_pending_answer_is_upstream_invalid(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    config_tool: str,
    kind: str,
    vmid: int,
    rich_vmid: int,
    payload: Any,
) -> None:
    _set(fake_pve, kind, vmid, payload)
    h = harness()
    assert h.error_code(await h.call(tool, _args(vmid))) == "upstream_invalid_data"


@BY_TOOL
async def test_pending_with_no_changes(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    config_tool: str,
    kind: str,
    vmid: int,
    rich_vmid: int,
) -> None:
    _set(fake_pve, kind, vmid, [])
    h = harness()
    out = h.ok(await h.call(tool, _args(vmid)))
    assert out["pending_delete"] == {"settings": []}
    assert out["other_pending_changes"] == 0
    assert out["pending"]["networks"] == out["current"]["networks"] == []


@BY_TOOL
@pytest.mark.parametrize(
    "settings",
    [{"allowed_nodes": ["pve2"]}, {"allowed_vmids": ["300-310"]}],
)
async def test_pending_outside_the_allowlists_sends_no_request(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    config_tool: str,
    kind: str,
    vmid: int,
    rich_vmid: int,
    settings: dict[str, Any],
) -> None:
    h = harness(**settings)
    assert h.error_code(await h.call(tool, _args(vmid))) == "target_not_allowed"
    fake_pve.assert_no_requests()


@BY_TOOL
@pytest.mark.parametrize(
    "args",
    [
        {"node": "pve1"},
        {"vmid": 100},
        {"node": "pve1", "vmid": "100"},
        {"node": "pve1", "vmid": 100, "key": "cores"},
        {"node": "pve1", "vmid": 100, "digest": "x"},
    ],
)
async def test_pending_bad_arguments_send_no_request(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    config_tool: str,
    kind: str,
    vmid: int,
    rich_vmid: int,
    args: dict[str, Any],
) -> None:
    h = harness()
    assert (await h.call(tool, args)).is_error
    fake_pve.assert_no_requests()


@BY_TOOL
async def test_pending_forbidden_is_permission_denied(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    config_tool: str,
    kind: str,
    vmid: int,
    rich_vmid: int,
) -> None:
    fake_pve.inject(forbidden(), method="GET", path=_path(kind, vmid))
    h = harness()
    assert h.error_code(await h.call(tool, _args(vmid))) == "permission_denied"


@BY_TOOL
async def test_a_null_pending_value_is_not_a_change(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tool: str,
    config_tool: str,
    kind: str,
    vmid: int,
    rich_vmid: int,
) -> None:
    """A row whose ``pending`` is null has no pending value, for a shown and a hidden key."""
    _set(
        fake_pve,
        kind,
        vmid,
        [
            {"key": "cores", "value": 2, "pending": None},
            {"key": "future_key", "value": "a", "pending": None},
        ],
    )
    h = harness(include_untrusted_text=True)
    out = h.ok(await h.call(tool, _args(vmid)))
    assert out["pending"]["cores"] is None
    assert out["other_pending_changes"] == 0
