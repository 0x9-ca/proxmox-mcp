"""The backup switch at start-up, through the real ``startup`` (T-170a; SR-37)."""

from __future__ import annotations

import io
from pathlib import Path

import pytest
from tests.fakes.canary import SecretCanary
from tests.fakes.pve import FakePVE

from proxmox_mcp.server import ExitCode, StartupError, startup

PAIR = {
    "/storage/local-zfs": {"Datastore.Audit": 1, "Datastore.AllocateSpace": 1},
    "/pool/mcp-lab": {"VM.Audit": 1, "VM.Backup": 1},
}


def _env(tmp_path: Path, canary: SecretCanary, extra: str) -> dict[str, str]:
    path = tmp_path / "config.toml"
    path.write_text(
        'base_url = "https://pve.test:8006"\ntoken_id = "mcp@pve!read"\n' + extra,
        encoding="utf-8",
    )
    path.chmod(0o600)
    return {"PROXMOX_MCP_CONFIG": str(path), "PROXMOX_MCP_TOKEN_SECRET": canary.secret}


async def _start(fake: FakePVE, env: dict[str, str], err: io.StringIO) -> None:
    started = await startup(environ=env, transport=fake.transport, stderr=err)
    await started.aclose()


async def test_the_pair_is_refused_with_the_switch_off(
    fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path
) -> None:
    """Mutation: the server does not pass ``backup_tools`` on -> still refused (as today)."""
    fake_pve.state.permissions.update(PAIR)
    env = _env(tmp_path, secret_canary, 'allowed_storages = ["local-zfs"]\n')
    with pytest.raises(StartupError) as ei:
        await _start(fake_pve, env, io.StringIO())
    assert ei.value.exit_code is ExitCode.TOKEN_REFUSED


async def test_the_pair_starts_with_the_switch_on(
    fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path
) -> None:
    """Mutation: the server does not pass ``backup_tools`` on -> this start-up is refused."""
    fake_pve.state.permissions.update(PAIR)
    env = _env(tmp_path, secret_canary, 'backup_tools = true\nallowed_storages = ["local-zfs"]\n')
    err = io.StringIO()
    await _start(fake_pve, env, err)
    assert "backup_tools = true" in err.getvalue()  # the warning is shown, once
    assert "REFUSED" not in err.getvalue()


async def test_the_pair_on_a_storage_outside_the_list_is_refused(
    fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path
) -> None:
    """Mutation: the server does not pass ``allowed_storages`` on."""
    fake_pve.state.permissions.update(PAIR)
    env = _env(tmp_path, secret_canary, 'backup_tools = true\nallowed_storages = ["other"]\n')
    with pytest.raises(StartupError) as ei:
        await _start(fake_pve, env, io.StringIO())
    assert ei.value.exit_code is ExitCode.TOKEN_REFUSED


async def test_the_switch_without_a_list_never_reaches_proxmox(
    fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path
) -> None:
    env = _env(tmp_path, secret_canary, "backup_tools = true\n")
    with pytest.raises(StartupError):
        await _start(fake_pve, env, io.StringIO())
    fake_pve.assert_no_requests()


async def test_no_switch_no_difference(
    fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path
) -> None:
    await _start(fake_pve, _env(tmp_path, secret_canary, ""), io.StringIO())
