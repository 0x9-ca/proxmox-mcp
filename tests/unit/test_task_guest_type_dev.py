"""A task maps to a guest only when its UPID type is a guest type (QS-SEC-12)."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from proxmox_mcp.validation import VMID, upid_guest_vmid


def _upid(task_type: str, task_id: str) -> str:
    return f"UPID:pve1:00001234:0000ABCD:65F00000:{task_type}:{task_id}:root@pam:"


GUEST_TYPES = [
    "hastart",
    "hastop",
    "qmstart",
    "qmshutdown",
    "qmsnapshot",
    "vzstart",
    "vzdump",
    "vzdelsnapshot",
    "resize",
    "move_volume",
]
NON_GUEST_TYPES = [
    "cephcreatepool",
    "clustercreate",
    "srvstart",
    "aptupdate",
    "vncshell",
    "vncproxy",
    "spiceproxy",
    "spiceshell",
    "pull_file",
    "push_file",
    "harelocate",
    "hashutdown",
    "resizes",
    "move_volumes",
    "download",
    "qm",
    "vz",
    "xqmstart",
    "qm1",
    "hamigrate",
    "hastarts",
]


@pytest.mark.parametrize("ttype", GUEST_TYPES)
def test_guest_type_with_digit_id_is_that_guest(ttype: str) -> None:
    assert upid_guest_vmid(_upid(ttype, "100")) == 100


@pytest.mark.parametrize("ttype", NON_GUEST_TYPES)
def test_non_guest_type_with_digit_id_is_not_a_guest(ttype: str) -> None:
    assert upid_guest_vmid(_upid(ttype, "100")) is None


@pytest.mark.parametrize("ttype", NON_GUEST_TYPES)
def test_non_guest_type_with_out_of_range_digits_is_not_a_guest(ttype: str) -> None:
    assert upid_guest_vmid(_upid(ttype, "5")) is None


@pytest.mark.parametrize("ttype", GUEST_TYPES)
def test_guest_type_with_out_of_range_id_still_refused(ttype: str) -> None:
    with pytest.raises(ValueError, match=r"vmid|invalid"):
        upid_guest_vmid(_upid(ttype, "5"))


@pytest.mark.parametrize("ttype", GUEST_TYPES)
@pytest.mark.parametrize("ident", ["", "pveproxy", "100,101", "100a"])
def test_guest_type_with_non_numeric_id_is_not_a_guest(ttype: str, ident: str) -> None:
    assert upid_guest_vmid(_upid(ttype, ident)) is None


@given(
    ttype=st.from_regex(r"[a-z0-9_-]{1,20}", fullmatch=True),
    vmid=st.integers(min_value=VMID.MIN, max_value=VMID.MAX),
)
def test_property_only_guest_types_map(ttype: str, vmid: int) -> None:
    result = upid_guest_vmid(_upid(ttype, str(vmid)))
    rest = ttype[2:]
    if ttype in ("hastart", "hastop") or (
        ttype.startswith(("qm", "vz")) and rest.isalpha() and rest.islower()
    ):
        assert result == vmid
    else:
        assert result is None
