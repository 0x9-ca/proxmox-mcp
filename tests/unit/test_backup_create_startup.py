"""Mixed-content and unclassified storage warnings at start-up (T-258, BK-18).

Counts only: a storage name never appears. With the switch off nothing is read or written.
"""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any

import pytest
from tests.fakes.canary import SecretCanary
from tests.fakes.pve import FakePVE, Status

from proxmox_mcp.server import startup

PAIR = {
    "/storage/local": {"Datastore.Audit": 1, "Datastore.AllocateSpace": 1},
    "/pool/mcp-lab": {"VM.Audit": 1, "VM.Backup": 1},
}
MIXED = "1 listed storage(s) hold both backup and guest-disk content."
UNCLASSIFIED = "1 listed storage(s) could not be classified"


def _env(tmp_path: Path, canary: SecretCanary, extra: str) -> dict[str, str]:
    path = tmp_path / "config.toml"
    path.write_text(
        'base_url = "https://pve.test:8006"\ntoken_id = "mcp@pve!read"\n' + extra,
        encoding="utf-8",
    )
    path.chmod(0o600)
    return {"PROXMOX_MCP_CONFIG": str(path), "PROXMOX_MCP_TOKEN_SECRET": canary.secret}


def _content(fake: FakePVE, content: Any) -> None:
    for row in fake.state.storage["pve1"]:
        if row["storage"] == "local":
            if content is None:
                del row["content"]
            else:
                row["content"] = content


async def _lines(fake: FakePVE, env: dict[str, str]) -> list[str]:
    err = io.StringIO()
    started = await startup(environ=env, transport=fake.transport, stderr=err)
    await started.aclose()
    return [ln for ln in err.getvalue().splitlines() if "SECURITY WARNING" in ln]


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        ("backup,images", MIXED),
        ("rootdir,backup", MIXED),
        ("backup,iso,vztmpl", None),
        ("images", None),
        (None, UNCLASSIFIED),
        ("", UNCLASSIFIED),
        ("backup;images", UNCLASSIFIED),
    ],
)
async def test_the_start_warns_once_and_with_counts_only(
    fake_pve: FakePVE,
    secret_canary: SecretCanary,
    tmp_path: Path,
    content: Any,
    expected: str | None,
) -> None:
    """Mutants: the classifier is not asked; the storage name is written; both are warned twice."""
    fake_pve.state.permissions.update(PAIR)
    _content(fake_pve, content)
    env = _env(tmp_path, secret_canary, 'backup_tools = true\nallowed_storages = ["local"]\n')
    lines = await _lines(fake_pve, env)
    mine = [ln for ln in lines if "storage(s)" in ln]
    if expected is None:
        assert mine == []
    else:
        assert len(mine) == 1
        assert expected in mine[0]
        assert "local" not in mine[0].replace("proxmox-mcp: SECURITY WARNING:", "")


async def test_a_failed_read_does_not_stop_the_start(
    fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path
) -> None:
    fake_pve.state.permissions.update(PAIR)
    fake_pve.inject(Status(500, "boom"), method="GET", path="/nodes")
    env = _env(tmp_path, secret_canary, 'backup_tools = true\nallowed_storages = ["local"]\n')
    lines = await _lines(fake_pve, env)
    assert any(UNCLASSIFIED in ln for ln in lines)


async def test_with_the_switch_off_there_is_no_storage_read_and_no_warning(
    fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path
) -> None:
    _content(fake_pve, "backup,images")
    env = _env(tmp_path, secret_canary, 'allowed_storages = ["local"]\n')
    lines = await _lines(fake_pve, env)
    assert not [ln for ln in lines if "storage(s)" in ln]
    assert "/nodes" not in fake_pve.request_paths
    assert not [p for p in fake_pve.request_paths if p.endswith("/storage")]
