"""``pve_list_backups`` against a real Proxmox (T-170b; SR-35, SR-37; read only).

Opt-in twice: ``PROXMOX_MCP_LIVE=1`` and ``PVE_LIVE_BACKUP_STORAGE`` (a storage of the lab that
holds vzdump backups the operator made of lab guests; the tool never makes one). The token named
by ``PVE_LIVE_TOKEN_READ_*`` must also hold the backup pair on that storage and the lab guests
(docs/PROXMOX_SETUP.md section 13). The tests change nothing. Not yet seen live and so only
covered by unit tests: the PBS volume-ID form, non-standard names, ``.tgz`` and ``.bz2`` rows.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from tests.integration.live import _support as sup

_RE_TIME = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"


def _any_stderr_says(cfgdir: Path, text: str) -> bool:
    return any(text in p.read_text() for p in cfgdir.glob("*.stderr"))


def _storage() -> str:
    storage = os.environ.get("PVE_LIVE_BACKUP_STORAGE", "").strip()
    if not storage:
        pytest.skip("set PVE_LIVE_BACKUP_STORAGE to a lab storage that holds vzdump backups")
    return storage


def _config(storage: str) -> dict[str, Any]:
    return {"backup_tools": True, "allowed_storages": [storage]}


async def test_the_pair_with_the_switch_off_is_refused_at_start_up(
    live: sup.LiveEnv, cfgdir: Path
) -> None:
    """With ``backup_tools`` off the server never runs with this token, so the tool cannot
    be absent-but-reachable: the read token of this module holds the backup pair, and the
    start-up check refuses it (exit 8, ``token_refused``) by design. The absence of the tool
    without the switch is proved offline (``tests/tools/test_backups.py``)."""
    with pytest.raises(BaseException):  # noqa: B017, PT011 - any start-up failure of the child
        async with sup.live_session(live, cfgdir, "read"):
            pass
    # not another failure (node unreachable, bad secret)
    assert _any_stderr_says(cfgdir, "code=token_refused")


async def test_backups_of_lab_guests_are_listed_with_the_pair(
    live: sup.LiveEnv, cfgdir: Path
) -> None:
    storage = _storage()
    async with sup.live_session(live, cfgdir, "read", **_config(storage)) as s:
        assert "pve_list_backups" in await s.tool_names()
        out = await s.ok("pve_list_backups", node=live.node, storage=storage)
    assert out["backups"], "the operator must have made a vzdump backup of a lab guest"
    for b in out["backups"]:
        assert live.in_lab(b["vmid"])
        assert b["storage"] == storage
        assert b["guest_type"] in ("qemu", "lxc")
        assert b["volid"].startswith(f"{storage}:backup/vzdump-{b['guest_type']}-{b['vmid']}-")
        assert isinstance(b["time"], str)
        assert "Z" not in b["time"]  # the file-name time is node local time, not UTC
    sup.observe(
        "backups_listed",
        count=len(out["backups"]),
        formats=sorted({b["format"] for b in out["backups"]}),
        types=sorted({b["guest_type"] for b in out["backups"]}),
        fields=sorted({k for b in out["backups"] for k in b}),
    )


async def test_one_guest_filter_and_a_guest_outside_the_allowlist(
    live: sup.LiveEnv, cfgdir: Path
) -> None:
    storage = _storage()
    async with sup.live_session(live, cfgdir, "read", **_config(storage)) as s:
        every = await s.ok("pve_list_backups", node=live.node, storage=storage)
        first = every["backups"][0]["vmid"]
        one = await s.ok("pve_list_backups", node=live.node, storage=storage, vmid=first)
        # The harness range guard of `s.call` would stop this before anything is sent.
        outside = await s.client.call_tool(
            "pve_list_backups",
            {"node": live.node, "storage": storage, "vmid": live.vmid_base - 1},
        )
    assert {b["vmid"] for b in one["backups"]} == {first}
    assert outside.is_error
    assert sup.err_code(outside) == "target_not_allowed"


async def test_an_unlisted_storage_is_refused(live: sup.LiveEnv, cfgdir: Path) -> None:
    storage = _storage()
    other = "local" if storage != "local" else "local-lvm"
    async with sup.live_session(live, cfgdir, "read", **_config(storage)) as s:
        result = await s.call("pve_list_backups", node=live.node, storage=other)
    assert sup.err_code(result) == "target_not_allowed"


async def test_the_content_tool_never_lists_backups(live: sup.LiveEnv, cfgdir: Path) -> None:
    storage = _storage()
    async with sup.live_session(live, cfgdir, "read", **_config(storage)) as s:
        asked = await s.ok(
            "pve_list_storage_content", node=live.node, storage=storage, content="backup"
        )
        every = await s.ok("pve_list_storage_content", node=live.node, storage=storage)
    assert asked["volumes"] == []
    assert not [v for v in every["volumes"] if v.get("content") == "backup"]


# Not reachable live, and why: with ``backup_tools`` on, an unset or empty ``allowed_storages``
# is a start-up configuration error (exit 3) and the environment variable is refused, so the
# runtime ``target_not_allowed`` for "unset" is covered offline only. A token that holds the pair
# on a storage that is not listed is refused at start-up (exit 8). Proxmox returns only the first
# line of a notes file, so a multi-line note is shorter here than in the notes file.
