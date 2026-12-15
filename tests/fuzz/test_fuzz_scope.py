"""Property tests for the allowlists, the pool scope, the echo guard and the secret intake.

Added by the v1.0.0 test audit (QS-TEST-9). `test_fuzz.py` fuzzes the validators and the
loaders. Nothing drew random allowlists, random ``/cluster/resources`` answers or random
secret input, although these decide which guest a call may touch (SR-12, SR-41) and what
is stored as the token secret (SR-44). Every oracle here is written out again in the
test: none calls the code it checks.
"""

from __future__ import annotations

from typing import Any

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from proxmox_mcp.auth import SECRET_MAX_LEN, SECRET_MIN_LEN
from proxmox_mcp.cli.intake import secret_from_input
from proxmox_mcp.cli.refusal import RefusedError
from proxmox_mcp.config import Settings
from proxmox_mcp.errors import (
    InputValidationError,
    TargetNotAllowed,
    UpstreamDataError,
)
from proxmox_mcp.pools import GuestSnapshot
from proxmox_mcp.target_guard import CONFIRM_FORMATS, check_confirm

fuzz = settings(deadline=None)

BASE = {"base_url": "https://pve.test:8006", "token_id": "mcp@pve!fuzz"}
VMID_MIN, VMID_MAX = 100, 999_999_999


def _settings(**keys: object) -> Settings:
    return Settings.model_validate({**BASE, **keys})


# ---------------------------------------------------------------- the VMID list (SR-12)

# Small numbers, so that a probe often falls on a boundary.
_VMID = st.one_of(st.integers(VMID_MIN, 140), st.sampled_from([VMID_MAX - 1, VMID_MAX]))
_SPAN = st.tuples(_VMID, _VMID).map(lambda pair: (min(pair), max(pair)))


@st.composite
def _vmid_entries(draw: st.DrawFn) -> tuple[list[object], list[tuple[int, int]]]:
    """A list as an operator writes it, and the inclusive spans it means."""
    spans = draw(st.lists(_SPAN, min_size=1, max_size=5))
    written: list[object] = []
    for first, last in spans:
        if first == last:
            written.append(draw(st.sampled_from([first, str(first), f" {first} "])))
        else:
            written.append(draw(st.sampled_from([f"{first}-{last}", f" {first}-{last} "])))
    return written, spans


@fuzz
@given(
    entries=_vmid_entries(),
    probe=st.one_of(st.integers(0, 160), st.integers(VMID_MAX - 2, VMID_MAX + 2)),
)
@example(entries=([100], [(100, 100)]), probe=99)
@example(entries=(["100-101"], [(100, 101)]), probe=102)
@example(entries=([VMID_MAX], [(VMID_MAX, VMID_MAX)]), probe=VMID_MAX)
def test_the_vmid_allowlist_admits_exactly_the_listed_guests(
    entries: tuple[list[object], list[tuple[int, int]]], probe: int
) -> None:
    written, spans = entries
    listed = any(first <= probe <= last for first, last in spans)
    assert _settings(allowed_vmids=written).vmid_allowed(probe) is listed
    # The same list from the environment form: one comma-separated string.
    env = {
        "PROXMOX_MCP_BASE_URL": BASE["base_url"],
        "PROXMOX_MCP_TOKEN_ID": BASE["token_id"],
        "PROXMOX_MCP_ALLOWED_VMIDS": ",".join(str(item) for item in written),
    }
    from proxmox_mcp.config import load_settings

    assert load_settings(environ=env).vmid_allowed(probe) is listed


_BAD_ENTRIES: list[object] = [
    "99",
    "0100x",
    "100-",
    "-100",
    "101-100",
    "100--101",
    "100-101-102",
    "1e3",
    "*",
    "",
    "100\u2013101",
    "\uff11\uff10\uff10",
    "\u0661\u0660\u0660",
    "100,101",
    None,
    True,
    100.0,
    [100],
]


@pytest.mark.parametrize("entry", _BAD_ENTRIES, ids=repr)
@pytest.mark.parametrize(
    "good", [[], [100], [100, "120-130"]], ids=["alone", "after one", "after two"]
)
def test_a_vmid_entry_that_is_not_an_id_or_a_range_refuses_the_whole_list(
    entry: object, good: list[object]
) -> None:
    """One bad entry is never dropped or read as "everything": the configuration is refused."""
    with pytest.raises(ValueError, match="allowed_vmids"):
        _settings(allowed_vmids=[*good, entry])


@fuzz
@given(entry=st.one_of(st.integers(-5, 99), st.integers(VMID_MAX + 1, VMID_MAX + 50)))
def test_a_vmid_outside_the_proxmox_range_refuses_the_whole_list(entry: int) -> None:
    for written in (entry, str(entry), f"100-{entry}", f"{entry}-200"):
        with pytest.raises(ValueError, match="allowed_vmids"):
            _settings(allowed_vmids=[100, written])


# ---------------------------------------------------------------- the pool scope (SR-41)

_ODD_NODES = st.sampled_from(["PVE1", "pve1 ", "pve/1", "\uff50ve1", "", 5, None])
_ODD_POOLS = st.sampled_from(["Prod", "PROD", "prod ", "prod/a", "..", "", 7, None, ["prod"]])
_VMIDS = st.sampled_from([100, 101])


@st.composite
def _row(draw: st.DrawFn) -> object:
    """Mostly a well-formed row of one of two guests; now and then one odd field or shape."""
    row: dict[str, Any] = {
        "vmid": draw(st.one_of(_VMIDS, _VMIDS, _VMIDS, st.sampled_from(["100", 100.0, True]))),
        "node": draw(st.sampled_from(["pve1", "pve2"])),
    }
    kind = draw(st.integers(0, 9))
    if kind == 0:
        row["node"] = draw(_ODD_NODES)
    if kind == 1:
        del row["node"]
    if kind == 2:
        row["pool"] = draw(_ODD_POOLS)
    elif kind != 3:
        row["pool"] = draw(st.sampled_from(["prod", "dev"]))
    return draw(st.sampled_from(["row", None, [row]])) if kind == 4 else row


def _is_node_name(value: object) -> bool:
    return value in ("pve1", "pve2", "PVE1")  # the only DNS labels the rows can hold


@fuzz
@given(
    rows=st.lists(_row(), max_size=4),
    pools=st.sets(st.sampled_from(["prod", "dev"]), min_size=1),
    nodes=st.one_of(st.none(), st.sets(st.sampled_from(["pve1", "pve2"]), min_size=1)),
    vmid=_VMIDS,
    node_arg=st.sampled_from([None, "pve1", "pve2"]),
)
@example(  # on a node outside allowed_nodes, no node argument
    rows=[{"vmid": 100, "node": "pve2", "pool": "prod"}],
    pools={"prod"},
    nodes={"pve1"},
    vmid=100,
    node_arg=None,
)
@example(  # a pool that differs by case only
    rows=[{"vmid": 100, "node": "pve1", "pool": "Prod"}],
    pools={"prod"},
    nodes=None,
    vmid=100,
    node_arg=None,
)
@example(  # the same guest listed on two nodes
    rows=[
        {"vmid": 100, "node": "pve1", "pool": "prod"},
        {"vmid": 100, "node": "pve2", "pool": "prod"},
    ],
    pools={"prod"},
    nodes=None,
    vmid=100,
    node_arg="pve1",
)
@example(  # out of scope and duplicated: still the one quiet answer
    rows=[{"vmid": 100, "node": "pve1"}, {"vmid": 100, "node": "pve/1", "pool": "dev"}],
    pools={"prod"},
    nodes=None,
    vmid=100,
    node_arg=None,
)
def test_a_guest_is_in_scope_only_with_one_row_in_an_allowed_pool_on_an_allowed_node(
    rows: list[object],
    pools: set[str],
    nodes: set[str] | None,
    vmid: int,
    node_arg: str | None,
) -> None:
    scope = _settings(
        allowed_pools=sorted(pools), allowed_nodes=None if nodes is None else sorted(nodes)
    )
    snapshot = GuestSnapshot.from_upstream(rows)
    mine = [
        r for r in rows if isinstance(r, dict) and type(r.get("vmid")) is int and r["vmid"] == vmid
    ]
    in_pool = [r for r in mine if isinstance(r.get("pool"), str) and r["pool"] in pools]

    if not in_pool:
        expected: object = TargetNotAllowed  # one answer, whatever else is wrong with the rows
    elif len(mine) > 1 or not _is_node_name(mine[0].get("node")):
        expected = UpstreamDataError
    elif (node_arg is not None and mine[0]["node"] != node_arg) or (
        nodes is not None and mine[0]["node"] not in nodes
    ):
        expected = TargetNotAllowed
    else:
        expected = None

    if expected is None:
        entry = snapshot.require(vmid, scope, node=node_arg)
        assert (entry.node, entry.pool) == (mine[0]["node"], mine[0]["pool"])
    else:
        with pytest.raises(expected):  # type: ignore[call-overload]
            snapshot.require(vmid, scope, node=node_arg)

    # The list filter never raises and never shows more than `require` would fetch.
    shown = snapshot.admits(vmid, scope, node=node_arg, pin_node=node_arg is not None)
    assert shown is (expected is None)
    assert snapshot.admits(str(vmid), scope) is False  # a VMID is an integer, never text
    assert snapshot.admits(True, scope) is False


@fuzz
@given(
    data=st.recursive(
        st.none() | st.booleans() | st.integers() | st.text(max_size=5),
        lambda c: (
            st.lists(c, max_size=3)
            | st.dictionaries(st.sampled_from(["vmid", "node", "pool", "x"]), c, max_size=4)
        ),
        max_leaves=12,
    )
)
def test_any_answer_gives_a_snapshot_or_an_upstream_error_and_no_scope_by_accident(
    data: object,
) -> None:
    scope = _settings(allowed_pools=["prod"])
    try:
        snapshot = GuestSnapshot.from_upstream(data)
    except UpstreamDataError:
        assert not isinstance(data, list)
        return
    assert isinstance(data, list)
    for vmid in snapshot.vmids():
        rows = [r for r in data if isinstance(r, dict) and r.get("vmid") == vmid]
        if not any(r.get("pool") == "prod" for r in rows):
            assert snapshot.admits(vmid, scope) is False
            with pytest.raises(TargetNotAllowed):
                snapshot.require(vmid, scope)


# ---------------------------------------------------------------- the echo guard (T-116)

_ARGS: dict[str, object] = {
    "node": "pve1",
    "vmid": 100,
    "new_vmid": 150,
    "guest_type": "qemu",
    "snapname": "snap1",
}
_EXPECTED = {
    "pve_rollback_snapshot": "rollback qemu 100 on pve1 to snap1",
    "pve_delete_snapshot": "delete snapshot snap1 of qemu 100 on pve1",
    "pve_delete_vm": "delete vm 100 on pve1",
    "pve_delete_container": "delete container 100 on pve1",
    "pve_update_vm_config": "update vm 100 on pve1",
    "pve_update_container_config": "update container 100 on pve1",
    "pve_clone_vm": "clone qemu 100 on pve1 to 150",
    "pve_clone_container": "clone lxc 100 on pve1 to 150",
}


def test_the_echo_table_is_the_one_written_here() -> None:
    assert dict(CONFIRM_FORMATS).keys() == _EXPECTED.keys()
    for tool, echo in _EXPECTED.items():
        check_confirm(tool, _ARGS, echo)


@st.composite
def _near_miss(draw: st.DrawFn) -> tuple[str, object]:
    tool = draw(st.sampled_from(sorted(_EXPECTED)))
    echo = _EXPECTED[tool]
    near = [
        echo.upper(),
        echo.title(),
        echo + " ",
        " " + echo,
        echo + "\n",
        echo.replace(" ", "  ", 1),
        echo.replace("100", "1000"),
        echo.replace("100", "101"),
        echo.replace("100", "\uff11\uff10\uff10"),
        echo.replace("pve1", "pve2"),
        echo.replace("pve1", "pve10"),
        echo.replace("pve1", "PVE1"),
        echo.replace("snap1", "snap2"),
        echo[:-1],
        "",
        echo.encode(),
        [echo],
        None,
        True,
        100,
        *_EXPECTED.values(),
    ]
    wrong = draw(st.one_of(st.sampled_from(near), st.text(max_size=60)).filter(lambda x: x != echo))
    return tool, wrong


@fuzz
@given(case=_near_miss())
def test_only_the_exact_echo_passes(case: tuple[str, object]) -> None:
    tool, wrong = case
    with pytest.raises(InputValidationError) as refused:
        check_confirm(tool, _ARGS, wrong)
    # The answer is not handed back. Every string checked is fixed here, none is drawn, so a
    # drawn value can never be a piece of the fixed message by chance (T-266).
    message = str(refused.value)
    assert all(echo not in message for echo in _EXPECTED.values())


# ---------------------------------------------------------------- secret intake (SR-44)


def _is_secret(value: bytes) -> bool:
    return SECRET_MIN_LEN <= len(value) <= SECRET_MAX_LEN and all(0x21 <= b <= 0x7E for b in value)


def _is_standard(value: bytes) -> bool:
    return len(value) == 36 and all(b in b"0123456789abcdef-" for b in value)


_UUIDISH = st.text("0123456789abcdef-", min_size=34, max_size=38).map(str.encode)
_PRINTABLE = st.text(
    st.characters(min_codepoint=0x21, max_codepoint=0x7E), min_size=1, max_size=60
).map(str.encode)
_ENDING = st.sampled_from([b"", b"\n", b"\r\n", b"\r", b"\n\n", b" ", b"\x00", b"\t\n"])

# A drawn value can be a piece of the fixed wording ("rejected", ten stars), so a test
# that looks for it inside a message would fail by chance (T-266). The messages and the
# repr are therefore compared whole against the text written here: any leak changes them,
# wherever it is placed, and no drawn value is ever searched for.
_REFUSED_SHAPE = (
    f"input rejected: a token secret is {SECRET_MIN_LEN}-{SECRET_MAX_LEN} printable "
    "ASCII characters without spaces"
)
_REFUSED_FORM = (
    "input rejected: not the 36-character form of a Proxmox token secret "
    "(--allow-nonstandard-secret accepts another form)"
)
_SECRET_REPR = "Secret(**********)"  # noqa: S105 - the masked form, not a secret


@fuzz
@given(
    body=st.one_of(_UUIDISH, _PRINTABLE, st.binary(max_size=60), st.just(b"x" * 513)),
    ending=_ENDING,
    nonstandard=st.booleans(),
)
@example(body=b"0123456789abcdef0123456789abcdef-012", ending=b"\n", nonstandard=False)
@example(body=b"0123456789ABCDEF0123456789abcdef-012", ending=b"", nonstandard=False)
@example(body=b"x" * 512, ending=b"\r\n", nonstandard=True)
@example(body=b"x" * 7, ending=b"\n", nonstandard=True)
# A value that is a piece of the fixed wording must not look like a leak (T-266).
@example(body=b"rejected", ending=b"", nonstandard=False)
@example(body=b"*" * 10, ending=b"", nonstandard=True)
def test_the_stored_secret_is_the_input_less_one_line_end_or_nothing(
    body: bytes, ending: bytes, nonstandard: bool
) -> None:
    raw = body + ending
    # One trailing LF, with its CR, is the line end; anything else is part of the value.
    value = raw[:-2] if raw.endswith(b"\r\n") else raw[:-1] if raw.endswith(b"\n") else raw
    accepted = _is_secret(value) and (nonstandard or _is_standard(value))
    given_buffer = bytearray(raw)
    if not accepted:
        with pytest.raises(RefusedError) as refused:
            secret_from_input(given_buffer, allow_nonstandard=nonstandard)
        in_range = SECRET_MIN_LEN <= len(value) <= SECRET_MAX_LEN
        shape_ok = in_range and all(0x21 <= b <= 0x7E for b in value)
        assert str(refused.value) == (_REFUSED_FORM if shape_ok else _REFUSED_SHAPE)
        return
    with secret_from_input(given_buffer, allow_nonstandard=nonstandard) as secret:
        assert bytes(secret.view()) == value
        assert repr(secret) == str(secret) == _SECRET_REPR
        view = secret.view()
    assert bytes(view) == bytes(len(value))  # wiped on the way out
    assert bytes(given_buffer) == raw  # the caller's buffer is the caller's to wipe


# A fixed secret that no fixed wording contains, so a plain `not in` is exact here.
_FIXED_SECRET = "Zq7mK2xLp9vWd4Rt"  # noqa: S105 - a test value


@pytest.mark.parametrize("nonstandard", [True, False])
def test_a_fixed_secret_is_in_no_message_and_no_repr(nonstandard: bool) -> None:
    raw = (_FIXED_SECRET + "\n").encode()
    assert _FIXED_SECRET not in _REFUSED_SHAPE + _REFUSED_FORM + _SECRET_REPR  # the premise
    if not nonstandard:
        with pytest.raises(RefusedError) as refused:
            secret_from_input(bytearray(raw), allow_nonstandard=False)
        assert _FIXED_SECRET not in str(refused.value)
        return
    with secret_from_input(bytearray(raw), allow_nonstandard=True) as secret:
        assert _FIXED_SECRET not in repr(secret) + str(secret)
