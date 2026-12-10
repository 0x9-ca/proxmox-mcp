"""QA tests for proxmox_mcp.validation (T-022; SR-05, SR-06, SR-07, SR-09).

The full hostile identifier corpus (tests/fixtures/hostile) runs against every
validator and against ``build_path``. Hypothesis properties check that:

* the validators are exactly as strict as the SR-07 reference rules, and
* any path ``build_path`` accepts survives httpx2 URL handling unchanged: the
  same segment count, no ``.``/``..`` segment, and each segment decoding to
  the validated value. httpx2 collapses unencoded ``..`` before sending (see
  tests/harness/test_fake_pve.py). That must never matter, because
  ``build_path`` rejects it first.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from typing import Any

import httpx2
import pytest
from hypothesis import HealthCheck, event, given, settings
from hypothesis import strategies as st
from pydantic import BaseModel, ConfigDict, ValidationError
from tests.fakes.pve import BASE_URL
from tests.fixtures import hostile as h

from proxmox_mcp import validation as v
from proxmox_mcp.errors import InputValidationError, UpstreamDataError

MARKER = "ZQXJ7MARK"

CTORS: dict[str, Any] = {
    "node": v.NodeName,
    "vmid": v.VMID,
    "storage": v.StorageId,
    "snapshot": v.SnapshotName,
    "pool": v.PoolId,
}

SR07 = {
    "node": r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?",
    "storage": r"[A-Za-z][A-Za-z0-9._-]{0,98}[A-Za-z0-9]",
    "snapshot": r"[A-Za-z][A-Za-z0-9_-]{1,39}",
    "pool": r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}",
}

PROPS = settings(
    max_examples=400,
    deadline=None,
    database=None,
    suppress_health_check=[HealthCheck.too_slow],
)


def _corpus_strings() -> list[str]:
    return [i.value for i in h.invalid_identifiers("node", include_overlong=False)] + [
        i.value for i in h.control_strings()
    ]


CORPUS_STRINGS = [s for s in _corpus_strings() if isinstance(s, str)]


# --------------------------------------------------------------------------- corpus


@pytest.mark.parametrize("kind", list(CTORS))
def test_corpus_invalid_rejected(kind: h.IdentifierKind) -> None:
    accepted = []
    for item in h.invalid_identifiers(kind):
        try:
            CTORS[kind](item.value)
        except InputValidationError:
            continue
        accepted.append(item.reason)
    assert not accepted, f"{kind} accepted: {accepted}"


@pytest.mark.parametrize("kind", list(CTORS))
def test_corpus_valid_accepted(kind: h.IdentifierKind) -> None:
    for item in h.valid_identifiers(kind):
        value = CTORS[kind](item.value)
        assert value == item.value
        assert type(value) is CTORS[kind]


@pytest.mark.parametrize("item", h.params(h.invalid_identifiers("upid")))
def test_upid_corpus_invalid(item: h.HostileValue) -> None:
    with pytest.raises(InputValidationError):
        v.parse_upid(item.value, expected_node=item.node)


@pytest.mark.parametrize("item", h.params(h.valid_identifiers("upid")))
def test_upid_corpus_valid(item: h.HostileValue) -> None:
    upid = v.parse_upid(item.value, expected_node=item.node)
    assert upid.node == item.node
    assert str(upid) == item.value
    assert v.parse_upid(upid).raw == item.value  # re-parse of an instance


def test_upid_node_mismatch_rejected_in_build_path() -> None:
    upid = "UPID:pve2:00001234:00ABCDEF:6757A2C0:qmstart:100:root@pam:"
    with pytest.raises(InputValidationError, match="different node"):
        v.build_path("/nodes/{node}/tasks/{upid}/status", node="pve1", upid=upid)
    with pytest.raises(InputValidationError):
        v.parse_upid(upid, expected_node="../pve2")


def test_upid_fields_parsed() -> None:
    u = v.parse_upid("UPID:pve2:0003F1A2:10123ABCD:6757A2C0:vzdump::mcp@pve!read:")
    assert (u.pid, u.pstart, u.task_type, u.task_id, u.user) == (
        0x3F1A2,
        0x10123ABCD,
        "vzdump",
        "",
        "mcp@pve!read",
    )


@pytest.mark.parametrize("kind", ["node", "storage", "snapshot", "pool"])
def test_errors_never_echo_the_rejected_value(kind: h.IdentifierKind) -> None:
    for item in h.invalid_identifiers(kind, include_overlong=False):
        if not isinstance(item.value, str):
            continue
        hostile = f"{item.value}/{MARKER}"
        with pytest.raises(InputValidationError) as ei:
            CTORS[kind](hostile)
        exc = ei.value
        for text in (str(exc), repr(exc), json.dumps(exc.to_client()), exc.safe_message()):
            assert MARKER not in text
        assert exc.args == (exc.safe_message(),)


def test_vmid_error_does_not_echo_value() -> None:
    with pytest.raises(InputValidationError) as ei:
        v.VMID(123456789012345)
    assert "123456789012345" not in json.dumps(ei.value.to_client())


# --------------------------------------------------------------------------- SR-07 equivalence


@pytest.mark.parametrize("kind", ["node", "storage", "snapshot", "pool"])
@PROPS
@given(data=st.data())
def test_validator_matches_sr07_reference(kind: str, data: st.DataObject) -> None:
    value = data.draw(
        st.one_of(
            st.from_regex(re.compile(SR07[kind], re.ASCII), fullmatch=True),
            st.text(max_size=120),
            st.sampled_from(CORPUS_STRINGS),
        )
    )
    reference = re.fullmatch(SR07[kind], value, re.ASCII) is not None
    if kind == "snapshot" and value.lower() == "current":
        reference = False  # stricter than SR-07: 'Current' is also refused
    if kind in ("storage", "pool") and ".." in value:
        reference = False  # stricter than SR-07: '..' refused as defence in depth
    try:
        CTORS[kind](value)
        accepted = True
    except InputValidationError:
        accepted = False
    assert accepted == reference, (kind, value)


@PROPS
@given(st.one_of(st.integers(), st.booleans(), st.floats(), st.text(max_size=12), st.none()))
def test_vmid_property(value: object) -> None:
    ok = type(value) is int and 100 <= value <= 999_999_999
    try:
        got = v.VMID(value)
    except InputValidationError:
        assert not ok
    else:
        assert ok
        assert int(got) == value
        assert str(got) == str(value)


# --------------------------------------------------------------------------- build_path


ADVERSARIAL = st.one_of(
    st.text(max_size=40),
    st.sampled_from(CORPUS_STRINGS),
    st.sampled_from(["..", ".", "%2e%2e", "a/../b", "a%2Fb", "?", "#", "%", "a\\b"]),
)


VALID: dict[str, st.SearchStrategy[Any]] = {
    **{k: st.from_regex(re.compile(SR07[k], re.ASCII), fullmatch=True) for k in SR07},
    "vmid": st.integers(min_value=100, max_value=999_999_999),
    "type": st.sampled_from(["qemu", "lxc"]),
}
HOSTILE: dict[str, st.SearchStrategy[Any]] = {
    **dict.fromkeys(SR07, ADVERSARIAL),
    "vmid": st.one_of(st.integers(), st.text(max_size=5), st.booleans()),
    "type": st.sampled_from(["QEMU", "../qemu", "", "qemu/..", "vm"]),
}
KIND_OF = {"node": "node", "storage": "storage", "snapname": "snapshot", "poolid": "pool"}
UPID_FIELD = re.compile(r"[!-$&-.0-9;-\[\]-~]{0,20}", re.ASCII)

TEMPLATES: dict[str, tuple[str, ...]] = {
    "/nodes/{node}/storage/{storage}/content": ("node", "storage"),
    "/nodes/{node}/{type}/{vmid}/snapshot/{snapname}/rollback": (
        "node",
        "type",
        "vmid",
        "snapname",
    ),
    "/pools/{poolid}": ("poolid",),
    "/nodes/{node}/tasks/{upid}/log": ("node", "upid"),
}


def _wire_segments(path: str) -> list[str]:
    url = httpx2.URL(BASE_URL + path)
    raw = url.raw_path.decode("ascii")
    prefix = httpx2.URL(BASE_URL).raw_path.decode("ascii")
    assert raw.startswith(prefix + "/")
    assert url.host == httpx2.URL(BASE_URL).host
    return raw[len(prefix) :].split("/")[1:]


def _draw_segment(data: st.DataObject, name: str, kwargs: dict[str, Any]) -> Any:
    hostile = data.draw(st.integers(0, 3)) == 0  # ~25% hostile per segment
    if name == "upid":
        node = kwargs.get("node", "pve1") if not hostile else data.draw(ADVERSARIAL)
        field = data.draw(st.from_regex(UPID_FIELD, fullmatch=True))
        return f"UPID:{node}:00001234:00ABCDEF:6757A2C0:qmstart:{field}:root@pam:"
    kind = KIND_OF.get(name, name)
    return data.draw((HOSTILE if hostile else VALID)[kind])


@PROPS
@given(template=st.sampled_from(list(TEMPLATES)), data=st.data())
def test_accepted_paths_survive_httpx2_unchanged(template: str, data: st.DataObject) -> None:
    kwargs: dict[str, Any] = {}
    for name in TEMPLATES[template]:
        kwargs[name] = _draw_segment(data, name, kwargs)
    try:
        path = v.build_path(template, **kwargs)
    except InputValidationError:
        event("rejected")
        return
    event(f"accepted {template}")
    template_segments = template.split("/")[1:]
    wire = _wire_segments(path)
    assert len(wire) == len(template_segments), (path, wire)
    assert path == "/" + "/".join(wire), "httpx2 rewrote an accepted path"
    for tseg, wseg in zip(template_segments, wire, strict=True):
        decoded = urllib.parse.unquote(wseg)
        assert decoded not in (".", ".."), path
        assert ".." not in decoded
        if tseg.startswith("{"):
            assert decoded == str(kwargs[tseg[1:-1]])
        else:
            assert wseg == tseg


@pytest.mark.parametrize("item", h.params(h.invalid_identifiers("node")))
def test_build_path_rejects_corpus_node(item: h.HostileValue) -> None:
    with pytest.raises(InputValidationError):
        v.build_path("/nodes/{node}/qemu", node=item.value)


@pytest.mark.parametrize(
    "node",
    [
        "pve\x001",
        "pve1\u202e",
        "\uff11\uff10\uff10",  # fullwidth "100"
        "pv\u00e91",
        "a?b",
        "a#b",
        "a:b",
    ],
)
def test_build_path_rejects_dev_only_nodes(node: str) -> None:
    with pytest.raises(InputValidationError):
        v.build_path("/nodes/{node}/qemu", node=node)


def test_build_path_encodes_reserved_chars_in_upid() -> None:
    upid = "UPID:pve1:00001234:00ABCDEF:6757A2C0:qmstart:a?b#c&d=e+f;g@h!:root@pam:"
    path = v.build_path("/nodes/{node}/tasks/{upid}/status", node="pve1", upid=upid)
    seg = path.split("/")[4]
    for raw in "?#&=+;@!:":
        assert raw not in seg
    assert "%3F" in seg
    assert "%23" in seg
    assert urllib.parse.unquote(seg) == upid


@pytest.mark.parametrize("bad", ["/", "%", "\\", "..", " ", "\x00"])
def test_upid_rejects_separators(bad: str) -> None:
    upid = f"UPID:pve1:00001234:00ABCDEF:6757A2C0:qmstart:a{bad}b:root@pam:"
    with pytest.raises(InputValidationError):
        v.build_path("/nodes/{node}/tasks/{upid}/status", node="pve1", upid=upid)


def test_build_path_happy_and_type_coercion() -> None:
    path = v.build_path(
        "/nodes/{node}/{type}/{vmid}/status/current", node="pve1", type="lxc", vmid=200
    )
    assert path == "/nodes/pve1/lxc/200/status/current"
    assert isinstance(path, v.SafePath)
    for bad in ("200", True, 200.0, v.GuestType.QEMU):
        with pytest.raises(InputValidationError):
            v.build_path("/nodes/{node}/qemu/{vmid}", node="pve1", vmid=bad)  # type: ignore[arg-type]
    with pytest.raises(InputValidationError):
        v.build_path("/nodes/{node}/qemu", node=101)
    with pytest.raises(InputValidationError):
        v.build_path("/nodes/{node}/{type}", node="pve1", type="vm")


@pytest.mark.parametrize(
    ("template", "kwargs"),
    [
        ("/nodes/{node}", {}),
        ("/nodes/{node}", {"node": "pve1", "vmid": 100}),
        ("/nodes/{nodename}", {"nodename": "pve1"}),
        ("/nodes/{node}/{node}", {"node": "pve1"}),
        ("/nodes/../access", {}),
        ("nodes/{node}", {"node": "pve1"}),
        ("/nodes/{node}?x=1", {"node": "pve1"}),
        ("/Nodes/{node}", {"node": "pve1"}),
        ("/nodes//{node}", {"node": "pve1"}),
        ("", {}),
        ("/nodes/{node}/", {"node": "pve1"}),
        ("/nodes/{Node}", {"node": "pve1"}),
        ("/nodes/{node}%2F", {"node": "pve1"}),
        ("/nodes/../{node}", {"node": "pve1"}),
        ("/nodes/{evil}", {"node": "pve1"}),
        ("/nodes/{node}/qemu/{vmid}", {"node": "pve1"}),
    ],
)
def test_build_path_programming_errors(template: str, kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError) as ei:  # noqa: PT011 - ValueError is the documented contract
        v.build_path(template, **kwargs)
    assert not isinstance(ei.value, InputValidationError)


def test_safepath_not_constructible() -> None:
    with pytest.raises(TypeError):
        v.SafePath("/nodes/../access")


def test_template_placeholders() -> None:
    assert v.template_placeholders("/nodes/{node}/qemu/{vmid}") == ("node", "vmid")


def test_second_line_of_defence(monkeypatch: pytest.MonkeyPatch) -> None:
    """If a validator were ever too loose, the segment filter still refuses."""
    monkeypatch.setitem(v._VALIDATORS, "node", lambda value: value)
    for bad in ["..", "a/b", "a%2Fb", "a b", "\u0440ve1", "a\\b", ""]:
        with pytest.raises(InputValidationError):
            v.build_path("/nodes/{node}/qemu", node=bad)


# --------------------------------------------------------------------------- SR-06 upstream


RESOURCE_ROWS = [
    pytest.param(row, id=f"{item.id}[{n}]")
    for item in h.wrong_type_responses("/cluster/resources")
    for n, row in enumerate(item.data)
]
TASK_ROWS = [
    pytest.param(row, id=f"{item.id}[{n}]")
    for item in h.wrong_type_responses("/nodes/{node}/tasks")
    for n, row in enumerate(item.data)
]


@pytest.mark.parametrize("row", RESOURCE_ROWS)
def test_revalidate_upstream_node(row: dict[str, Any]) -> None:
    """A node from a Proxmox row is either returned unchanged or refused as a security event."""
    node = row["node"]
    refused: UpstreamDataError | None = None
    result = None
    try:
        result = v.revalidate_upstream(v.NodeName, node)
    except UpstreamDataError as exc:
        refused = exc
    if refused is not None:
        assert refused.security_event
        assert refused.category == "upstream_error"
        assert isinstance(refused.__cause__, InputValidationError)
        if node:
            assert node not in json.dumps(refused.to_client())
    else:
        assert result is not None
        assert result == node
        assert v.build_path("/nodes/{node}", node=result)  # usable in a path


def test_revalidate_upstream_node_corpus_has_rejections() -> None:
    """Guard against a corpus that no longer exercises the rejection arm."""
    rejected = 0
    for item in h.wrong_type_responses("/cluster/resources"):
        try:
            v.revalidate_upstream(v.NodeName, item.data[0]["node"])
        except UpstreamDataError:
            rejected += 1
    assert rejected


@pytest.mark.parametrize("row", TASK_ROWS)
def test_revalidate_upstream_upid(row: dict[str, Any]) -> None:
    """Every hostile task row (traversal, wrong type, foreign node) is refused for node pve1."""
    upid = row["upid"]
    with pytest.raises(UpstreamDataError) as ei:
        v.revalidate_upstream(lambda x: v.parse_upid(x, expected_node="pve1"), upid)
    assert ei.value.security_event
    assert isinstance(ei.value.__cause__, InputValidationError)


@pytest.mark.parametrize("value", ["100", 100.0, True, None, 99, 0])
def test_revalidate_upstream_vmid_rejects(value: object) -> None:
    with pytest.raises(UpstreamDataError):
        v.revalidate_upstream(v.VMID, value)


def test_revalidate_upstream_vmid_accepts_valid() -> None:
    assert v.revalidate_upstream(v.VMID, 100) == 100


# --------------------------------------------------------------------------- pydantic strict types


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    node: v.NodeName
    vmid: v.VMID
    storage: v.StorageId | None = None
    snapname: v.SnapshotName | None = None
    upid: v.UPID | None = None
    description: v.DescriptionText | None = None
    limit: v.ListLimit = 50
    timeout_s: v.TimeoutSeconds = 60
    guest_type: v.GuestType = v.GuestType.QEMU


@pytest.mark.parametrize(
    "bad",
    [
        {"node": "pve1", "vmid": "100"},
        {"node": "pve1", "vmid": True},
        {"node": "pve1", "vmid": 100.0},
        {"node": "pve1", "vmid": 99},
        {"node": 1, "vmid": 100},
        {"node": b"pve1", "vmid": 100},
        {"node": "pve1/..", "vmid": 100},
        {"node": "pve1", "vmid": 100, "skiplock": 1},
        {"node": "pve1", "vmid": 100, "limit": 501},
        {"node": "pve1", "vmid": 100, "limit": "5"},
        {"node": "pve1", "vmid": 100, "snapname": "current"},
        {"node": "pve1", "vmid": 100, "description": "x" * 1025},
        {"node": "pve1", "vmid": 100, "upid": "UPID:x"},
        {"node": "pve1", "vmid": 100, "limit": 0},
        {"node": "pve1", "vmid": 100, "timeout_s": 301},
        {"node": "pve1", "vmid": 100, "guest_type": "kvm"},
    ],
)
def test_pydantic_strict_rejects(bad: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        _Args.model_validate(bad)


def test_pydantic_json_mode_and_roundtrip() -> None:
    args = _Args.model_validate_json(
        '{"node":"pve1","vmid":100,"storage":"local-lvm","snapname":"s1",'
        '"upid":"UPID:pve1:00001234:00ABCDEF:6757A2C0:qmstart:100:root@pam:",'
        '"description":"line1\\nline2\\u202e\\u0000x"}'
    )
    assert args.vmid == 100
    assert isinstance(args.vmid, v.VMID)
    assert args.description == "line1\nline2x"
    dumped = json.loads(args.model_dump_json())
    assert dumped["vmid"] == 100
    assert dumped["upid"].startswith("UPID:pve1:")
    with pytest.raises(ValidationError):
        _Args.model_validate_json('{"node":"pve1","vmid":"100"}')


@pytest.mark.parametrize("item", h.params(h.control_strings(sr23_only=True)))
def test_description_strips_controls(item: h.HostileString) -> None:
    if len(item.value) > v.DESCRIPTION_MAX:
        with pytest.raises(InputValidationError):
            v.sanitize_description(item.value)
        return
    out = v.sanitize_description(item.value)
    assert h.forbidden_chars(out, multiline=True) == []


def test_description_rejects_non_str_and_overlong() -> None:
    with pytest.raises(InputValidationError):
        v.sanitize_description(5)
    with pytest.raises(InputValidationError):
        v.sanitize_description(h.huge_string(v.DESCRIPTION_MAX + 1))
    assert v.sanitize_description("ok") == "ok"
