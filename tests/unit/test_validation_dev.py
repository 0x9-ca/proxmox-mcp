"""Developer unit tests for proxmox_mcp.validation (T-013, SR-05/06/07)."""

import string
import unicodedata
from collections.abc import Callable

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import BaseModel, ConfigDict, ValidationError

from proxmox_mcp.errors import InputValidationError, UpstreamDataError
from proxmox_mcp.validation import (
    DESCRIPTION_MAX,
    UPID,
    VMID,
    DescriptionText,
    GuestType,
    ListLimit,
    NodeName,
    PoolId,
    SafePath,
    SnapshotName,
    StorageId,
    TimeoutSeconds,
    build_path,
    parse_upid,
    revalidate_upstream,
    sanitize_description,
)

GOOD_UPID = "UPID:pve1:000A1B2C:0123ABCD:65A1B2C3:qmstart:100:root@pam!tok:"

# Hostile corpus shared by the string identifiers (SR-07 "Verify").
HOSTILE_STRINGS = [
    "",
    ".",
    "..",
    "a/b",
    "a\\b",
    "%2e%2e",
    "a%2Fb",
    "pve1\n",
    "pve1 ",
    " pve1",
    "pve\x001",
    "pve1‮",
    "pve​1",
    "\uff11\uff10\uff10",
    "pvé1",
    "a" * 300,
    "a?b",
    "a#b",
    "a:b",
]


# ---------------------------------------------------------------- NodeName


@pytest.mark.parametrize("value", ["pve", "pve1", "a", "1", "PVE-node-01", "a" * 63, "0node9"])
def test_node_valid(value: str) -> None:
    assert NodeName(value) == value


@pytest.mark.parametrize("value", [*HOSTILE_STRINGS, "-pve", "pve-", "a" * 64, "pve_1", "pve.lan"])
def test_node_invalid(value: str) -> None:
    with pytest.raises(InputValidationError) as info:
        NodeName(value)
    assert info.value.field == "node"
    assert value not in info.value.safe_message() or value in ("", ".", "a", "1")


@pytest.mark.parametrize("value", [1, None, b"pve1", ["pve1"], True])
def test_node_rejects_non_str(value: object) -> None:
    with pytest.raises(InputValidationError):
        NodeName(value)


# ---------------------------------------------------------------- VMID


@pytest.mark.parametrize("value", [100, 101, 999_999_999, 123456])
def test_vmid_valid(value: int) -> None:
    v = VMID(value)
    assert v == value
    assert str(v) == str(value)
    assert repr(v) == f"VMID({value})"


@pytest.mark.parametrize(
    "value", [99, 0, -1, 1_000_000_000, True, False, "100", 100.0, None, "\uff11\uff10\uff10"]
)
def test_vmid_invalid(value: object) -> None:
    with pytest.raises(InputValidationError) as info:
        VMID(value)
    assert info.value.field == "vmid"


# ---------------------------------------------------------------- StorageId / Snapshot / Pool


@pytest.mark.parametrize("value", ["local", "local-lvm", "ceph.pool_1", "ab", "a" * 100])
def test_storage_valid(value: str) -> None:
    assert StorageId(value) == value


@pytest.mark.parametrize(
    "value", [*HOSTILE_STRINGS, "a", "1local", "local-", "local.", "a" + "b" * 100, "a..b"]
)
def test_storage_invalid(value: str) -> None:
    with pytest.raises(InputValidationError):
        StorageId(value)


@pytest.mark.parametrize("value", ["s1", "before-upgrade", "Snap_2026", "a" * 40])
def test_snapshot_valid(value: str) -> None:
    assert SnapshotName(value) == value


@pytest.mark.parametrize(
    "value",
    [*HOSTILE_STRINGS, "s", "1snap", "a" * 41, "current", "Current", "CURRENT", "snap.1"],
)
def test_snapshot_invalid(value: str) -> None:
    with pytest.raises(InputValidationError):
        SnapshotName(value)


@pytest.mark.parametrize("value", ["prod", "1team", "a", "pool.dev_1-x", "a" * 64])
def test_pool_valid(value: str) -> None:
    assert PoolId(value) == value


@pytest.mark.parametrize("value", [*HOSTILE_STRINGS[:-3], "-a", "parent/child", "a" * 65, "a..b"])
def test_pool_invalid(value: str) -> None:
    with pytest.raises(InputValidationError):
        PoolId(value)


# ---------------------------------------------------------------- GuestType


def test_guest_type() -> None:
    assert GuestType("qemu") is GuestType.QEMU
    assert {g.value for g in GuestType} == {"qemu", "lxc"}


# ---------------------------------------------------------------- UPID


def test_upid_parse_fields() -> None:
    upid = parse_upid(GOOD_UPID)
    assert upid.node == "pve1"
    assert isinstance(upid.node, NodeName)
    assert upid.pid == 0x000A1B2C
    assert upid.pstart == 0x0123ABCD
    assert upid.starttime == 0x65A1B2C3
    assert upid.task_type == "qmstart"
    assert upid.task_id == "100"
    assert upid.user == "root@pam!tok"
    assert str(upid) == GOOD_UPID


def test_upid_empty_id_and_9_digit_pstart() -> None:
    upid = parse_upid("UPID:node-a:00001234:123456789:65A1B2C3:aptupdate::root@pam:")
    assert upid.task_id == ""
    assert upid.pstart == 0x123456789


def test_upid_expected_node() -> None:
    assert parse_upid(GOOD_UPID, expected_node="pve1").node == "pve1"
    with pytest.raises(InputValidationError, match="different node"):
        parse_upid(GOOD_UPID, expected_node="pve2")


@pytest.mark.parametrize(
    "value",
    [
        "",
        GOOD_UPID[:-1],  # missing trailing colon
        GOOD_UPID.replace("000A1B2C", "000a1b2c"),  # lowercase hex
        GOOD_UPID.replace("pve1", "pve1/../x"),
        GOOD_UPID.replace("qmstart", "QMSTART"),
        GOOD_UPID.replace(":100:", ":1/00:"),
        GOOD_UPID.replace(":100:", ":1%2F:"),
        GOOD_UPID.replace(":100:", ":1 0:"),
        GOOD_UPID.replace(":100:", ":..:"),
        GOOD_UPID.replace(":100:", ":1\x000:"),
        GOOD_UPID.replace(":100:", ":1‮0:"),
        GOOD_UPID.replace("root@pam!tok", ""),
        GOOD_UPID + "extra:",
        "upid:pve1:000A1B2C:0123ABCD:65A1B2C3:qmstart:100:root@pam:",
        GOOD_UPID.replace(":100:", ":" + "1" * 600 + ":"),
    ],
)
def test_upid_invalid(value: str) -> None:
    with pytest.raises(InputValidationError):
        parse_upid(value)


def test_upid_instance_is_reparsed_from_raw() -> None:
    forged = UPID(
        node=NodeName("pve1"),
        pid=1,
        pstart=1,
        starttime=1,
        task_type="x",
        task_id="x",
        user="x",
        raw="../../access",
    )
    with pytest.raises(InputValidationError):
        parse_upid(forged)
    with pytest.raises(InputValidationError):
        build_path("/nodes/{node}/tasks/{upid}/status", node="pve1", upid=forged)


# ---------------------------------------------------------------- pydantic integration


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    node: NodeName
    vmid: VMID
    storage: StorageId | None = None
    snapname: SnapshotName | None = None
    upid: UPID | None = None
    guest_type: GuestType = GuestType.QEMU
    limit: ListLimit = 50
    timeout_s: TimeoutSeconds = 60
    description: DescriptionText = ""


def test_pydantic_accepts_and_types_values() -> None:
    args = _Args.model_validate(
        {"node": "pve1", "vmid": 100, "upid": GOOD_UPID, "description": "a‮b\nc"}
    )
    assert isinstance(args.node, NodeName)
    assert isinstance(args.vmid, VMID)
    assert isinstance(args.upid, UPID)
    assert args.description == "ab\nc"
    assert args.model_dump(mode="json")["upid"] == GOOD_UPID
    assert args.model_dump(mode="json")["vmid"] == 100


def test_pydantic_json_mode() -> None:
    args = _Args.model_validate_json('{"node": "pve1", "vmid": 100}')
    assert args.vmid == 100


@pytest.mark.parametrize(
    "patch",
    [
        {"vmid": "100"},
        {"vmid": True},
        {"vmid": 100.0},
        {"vmid": 99},
        {"node": "pve1/.."},
        {"node": 5},
        {"snapname": "current"},
        {"limit": 501},
        {"limit": 0},
        {"timeout_s": 301},
        {"guest_type": "kvm"},
        {"description": "x" * 1025},
        {"skiplock": 1},
    ],
)
def test_pydantic_rejects(patch: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        _Args.model_validate({"node": "pve1", "vmid": 100, **patch})


# ---------------------------------------------------------------- description


def test_sanitize_description() -> None:
    assert sanitize_description("line1\nline2\tx\x07​") == "line1\nline2\tx"
    with pytest.raises(InputValidationError):
        sanitize_description("x" * 1025)
    with pytest.raises(InputValidationError):
        sanitize_description(5)


# ---------------------------------------------------------------- build_path


def test_build_path_basic() -> None:
    path = build_path("/nodes/{node}/qemu/{vmid}/status/current", node="pve1", vmid=100)
    assert path == "/nodes/pve1/qemu/100/status/current"
    assert type(path) is SafePath


def test_build_path_all_placeholders() -> None:
    path = build_path(
        "/nodes/{node}/{type}/{vmid}/snapshot/{snapname}",
        node=NodeName("pve1"),
        type=GuestType.LXC,
        vmid=VMID(200),
        snapname="pre-upgrade",
    )
    assert path == "/nodes/pve1/lxc/200/snapshot/pre-upgrade"
    assert build_path("/pools/{poolid}", poolid="team.a") == "/pools/team.a"
    assert (
        build_path("/nodes/{node}/storage/{storage}/content", node="n", storage="local-lvm")
        == "/nodes/n/storage/local-lvm/content"
    )
    assert build_path("/nodes/{node}/{type}", node="n", type="qemu") == "/nodes/n/qemu"


def test_build_path_encodes_upid() -> None:
    path = build_path("/nodes/{node}/tasks/{upid}/status", node="pve1", upid=GOOD_UPID)
    assert path == (
        "/nodes/pve1/tasks/UPID%3Apve1%3A000A1B2C%3A0123ABCD%3A65A1B2C3"
        "%3Aqmstart%3A100%3Aroot%40pam%21tok%3A/status"
    )


def test_build_path_upid_node_must_match() -> None:
    with pytest.raises(InputValidationError):
        build_path("/nodes/{node}/tasks/{upid}/status", node="pve2", upid=GOOD_UPID)


def test_build_path_revalidates_plain_values() -> None:
    with pytest.raises(InputValidationError):
        build_path("/nodes/{node}", node="pve1/../../access")
    with pytest.raises(InputValidationError):
        build_path("/nodes/{node}/qemu/{vmid}", node="pve1", vmid=True)
    with pytest.raises(InputValidationError):
        build_path("/nodes/{node}/{type}", node="pve1", type="openvz")


@pytest.mark.parametrize("value", HOSTILE_STRINGS)
def test_build_path_rejects_hostile_node(value: str) -> None:
    with pytest.raises(InputValidationError):
        build_path("/nodes/{node}", node=value)


@pytest.mark.parametrize(
    "template",
    [
        "nodes/{node}",
        "/nodes/{node}/",
        "/nodes/../{node}",
        "/nodes/{node}?x=1",
        "/nodes/{Node}",
        "/nodes/{node}/{node}",
        "/nodes/{evil}",
        "/Nodes/{node}",
        "/nodes//{node}",
        "/nodes/{node}%2F",
        "",
    ],
)
def test_build_path_rejects_bad_templates(template: str) -> None:
    with pytest.raises(ValueError, match="template"):
        build_path(template, node="pve1")


def test_build_path_requires_exact_segments() -> None:
    with pytest.raises(ValueError, match="placeholders"):
        build_path("/nodes/{node}/qemu/{vmid}", node="pve1")
    with pytest.raises(ValueError, match="placeholders"):
        build_path("/nodes/{node}", node="pve1", vmid=100)


def test_safe_path_not_constructible_directly() -> None:
    with pytest.raises(TypeError):
        SafePath("/access/users")


@given(st.text(max_size=80))
def test_build_path_property_never_escapes_segment(value: str) -> None:
    try:
        path = build_path("/nodes/{node}/status", node=value)
    except InputValidationError:
        return
    segment = path.removeprefix("/nodes/").removesuffix("/status")
    assert segment == value
    assert set(segment) <= set(string.ascii_letters + string.digits + "-")


@given(st.integers())
def test_vmid_property(value: int) -> None:
    if 100 <= value <= 999_999_999:
        assert build_path("/nodes/{node}/qemu/{vmid}", node="n", vmid=value).endswith(f"/{value}")
    else:
        with pytest.raises(InputValidationError):
            VMID(value)


@given(st.text(max_size=120))
def test_upid_property_parsed_upids_are_path_safe(value: str) -> None:
    try:
        upid = parse_upid(value)
    except InputValidationError:
        return
    assert upid.raw.isascii()
    assert not any(c in upid.raw for c in "/%\\ \x00")


# ---------------------------------------------------------------- revalidate_upstream


def test_revalidate_upstream_ok() -> None:
    assert revalidate_upstream(NodeName, "pve1") == "pve1"
    assert revalidate_upstream(parse_upid, GOOD_UPID).node == "pve1"


@pytest.mark.parametrize("value", ["pve1/../../access", None, 7, "pve1\n"])
def test_revalidate_upstream_rejects_as_security_event(value: object) -> None:
    with pytest.raises(UpstreamDataError) as info:
        revalidate_upstream(NodeName, value)
    err = info.value
    assert err.security_event
    assert err.to_client()["error"]["category"] == "upstream_error"  # type: ignore[index]
    assert "access" not in str(err.to_client())


# ---------------------------------------------------------------- V-3 regression


def _fullwidth(text: str) -> str:
    """ASCII letters/digits -> their fullwidth forms (U+FF01..U+FF5E)."""
    return "".join(chr(ord(c) + 0xFEE0) for c in text)


def test_v3_description_not_nfkc_expanded() -> None:
    # U+FDFA expands to 18 characters under NFKC; we send it unchanged.
    text = chr(0xFDFA) * DESCRIPTION_MAX
    assert sanitize_description(text) == text
    assert sanitize_description(_fullwidth("100")) == _fullwidth("100")


def test_v3_description_length_checked_on_final_value() -> None:
    assert len(sanitize_description("x" * DESCRIPTION_MAX)) == DESCRIPTION_MAX
    with pytest.raises(InputValidationError):
        sanitize_description("x" * (DESCRIPTION_MAX + 1))


# ---------------------------------------------------------------- V-4 regression


@pytest.mark.parametrize(
    ("parse", "raw"),
    [
        (NodeName, _fullwidth("pve1")),
        (NodeName, _fullwidth("pve") + "1"),
        (StorageId, _fullwidth("local")),
        (SnapshotName, _fullwidth("snap")),
    ],
)
def test_v4_upstream_fullwidth_rejected_raw(parse: Callable[[object], object], raw: str) -> None:
    # The NFKC form would be valid, so validating it would be a bypass...
    parse(unicodedata.normalize("NFKC", raw))
    # ...but the raw upstream value must be rejected.
    with pytest.raises(UpstreamDataError):
        revalidate_upstream(parse, raw)
