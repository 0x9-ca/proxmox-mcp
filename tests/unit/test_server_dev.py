"""Developer tests for server.py / __main__.py (T-019): start-up, exit codes, stdio hygiene."""

from __future__ import annotations

import io
import logging
import os
import resource
from pathlib import Path
from typing import Any

import httpx2
import pytest
from mcp.client.client import Client
from tests.fakes.canary import LeakChecker, SecretCanary
from tests.fakes.pve import FakePVE, Raise, Status

from proxmox_mcp import server as server_mod
from proxmox_mcp.client import ProxmoxClient
from proxmox_mcp.config import Tier
from proxmox_mcp.errors import NotFound, UpstreamDataError
from proxmox_mcp.logsetup import CAPPED_LOGGERS, configure_logging
from proxmox_mcp.policy import ToolEnv, ToolRegistry
from proxmox_mcp.server import ExitCode, ServerClient, Started, StartupError, main, startup
from proxmox_mcp.target_guard import ConfirmEcho
from proxmox_mcp.tools import REGISTRY
from proxmox_mcp.validation import VMID, NodeName

TOKEN_ID = "mcp@pve!read"  # noqa: S105 - token ID, not a secret


def env_for(canary: SecretCanary, **extra: str) -> dict[str, str]:
    return {
        "PROXMOX_MCP_BASE_URL": "https://pve.test:8006",
        "PROXMOX_MCP_TOKEN_ID": TOKEN_ID,
        "PROXMOX_MCP_TOKEN_SECRET": canary.secret,
        **extra,
    }


async def start(fake: FakePVE, env: dict[str, str], err: io.StringIO) -> Started:
    return await startup(environ=env, transport=fake.transport, stderr=err)


async def start_fails(fake: FakePVE, env: dict[str, str], err: io.StringIO) -> StartupError:
    with pytest.raises(StartupError) as ei:
        await start(fake, env, err)
    return ei.value


# ---------------------------------------------------------------- happy path


async def test_startup_success(fake_pve: FakePVE, secret_canary: SecretCanary) -> None:
    env = env_for(secret_canary)
    err = io.StringIO()
    started = await start(fake_pve, env, err)
    try:
        assert "PROXMOX_MCP_TOKEN_SECRET" not in env  # SR-03 scrub
        assert started.settings.tier.value == "read"
        assert started.pve_version
        assert fake_pve.request_paths == ["/version", "/access/permissions"]
        assert secret_canary.secret not in err.getvalue()
        # read tier: some tools are registered, and none above the tier (SR-33 tier gate)
        assert started.tools
        assert set(started.tools) == {
            sp.name
            for sp in REGISTRY.specs
            if started.settings.tier.allows(sp.tier) and sp.requires_switch is None
        }
        async with Client(started.server) as c:
            caps = c.server_capabilities
            assert caps is not None
            assert caps.tools is not None
            assert not caps.tools.list_changed  # SR-33
            assert {t.name for t in (await c.list_tools()).tools} == set(started.tools)
            assert (await c.list_prompts()).prompts == []
            assert (await c.list_resources()).resources == []
    finally:
        await started.aclose()
        await started.aclose()  # idempotent


async def test_startup_registers_only_tools_at_or_below_tier(
    fake_pve: FakePVE, secret_canary: SecretCanary, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SR-10: with a lifecycle and a destructive tool in the registry, a read-tier
    start-up still exposes only the read tool."""
    reg = ToolRegistry(["pve_t_read", "pve_t_lifecycle", "pve_delete_vm"])

    def common(name: str, tier: Tier) -> dict[str, Any]:
        return {
            "name": name,
            "tier": tier,
            "description": "Test tool.",
            "destructive": tier is Tier.DESTRUCTIVE,
            "idempotent": True,
            "open_world": False,
        }

    @reg.tool(**common("pve_t_read", Tier.READ), read_only=True)
    async def _read(env: ToolEnv) -> dict[str, object]:
        return {}

    targets: dict[str, Any] = {"node": "node", "vmid": "vmid"}

    @reg.tool(**common("pve_t_lifecycle", Tier.LIFECYCLE), read_only=False, targets=targets)
    async def _mutate(env: ToolEnv, node: NodeName, vmid: VMID) -> dict[str, object]:
        return {}

    @reg.tool(**common("pve_delete_vm", Tier.DESTRUCTIVE), read_only=False, targets=targets)
    async def _destroy(
        env: ToolEnv, node: NodeName, vmid: VMID, confirm: ConfirmEcho
    ) -> dict[str, object]:
        return {}

    monkeypatch.setattr(server_mod, "TOOL_REGISTRY", reg)
    started = await start(fake_pve, env_for(secret_canary), io.StringIO())
    try:
        assert started.tools == ("pve_t_read",)
    finally:
        await started.aclose()


async def test_production_registry_respects_the_tier(
    fake_pve: FakePVE, secret_canary: SecretCanary
) -> None:
    """SR-10 on the real tools: a lifecycle tool is not served at tier read."""
    started = await start(fake_pve, env_for(secret_canary), io.StringIO())
    try:
        assert "pve_list_vms" in started.tools
        assert not {"pve_start_vm", "pve_stop_container"} & set(started.tools)
    finally:
        await started.aclose()


async def test_security_warnings_written_to_stderr_directly(
    fake_pve: FakePVE, secret_canary: SecretCanary
) -> None:
    env = env_for(
        secret_canary,
        PROXMOX_MCP_INCLUDE_UNTRUSTED_TEXT="true",
        PROXMOX_MCP_CONFIRM_DESTRUCTIVE="client",
    )
    err = io.StringIO()
    started = await start(fake_pve, env, err)
    await started.aclose()
    expected = started.settings.security_warnings()
    assert len(expected) == 2  # both unsafe settings are flagged by the settings layer
    lines = err.getvalue().splitlines()
    for warning in expected:  # each is written to the stream exactly once, as a SECURITY line
        assert (
            sum(
                1
                for ln in lines
                if ln.startswith("proxmox-mcp: SECURITY WARNING:") and warning in ln
            )
            == 1
        )


async def test_overprivileged_token_allowed_by_override(
    fake_pve: FakePVE, secret_canary: SecretCanary
) -> None:
    fake_pve.state.permissions["/"] = {"Permissions.Modify": 1}
    env = env_for(secret_canary, PROXMOX_MCP_ALLOW_OVERPRIVILEGED_TOKEN="true")  # noqa: S106
    err = io.StringIO()
    started = await start(fake_pve, env, err)
    await started.aclose()
    out = err.getvalue()
    assert "Permissions.Modify" in out
    assert "allow_overprivileged_token" in out


# ---------------------------------------------------------------- failure classes


@pytest.mark.parametrize(
    ("extra", "code"),
    [
        ({"PROXMOX_MCP_TIER": "admin"}, ExitCode.CONFIG),
        ({"PROXMOX_MCP_BASE_URL": "http://pve.test:8006"}, ExitCode.CONFIG),
        ({"PROXMOX_MCP_TEIR": "read"}, ExitCode.CONFIG),
        ({"PROXMOX_MCP_TOKEN_ID": "root@pam!mcp"}, ExitCode.TOKEN_REFUSED),
        ({"PROXMOX_MCP_TOKEN_ID": "not-a-token"}, ExitCode.CONFIG),
    ],
)
async def test_config_failures_send_no_request(
    fake_pve: FakePVE, secret_canary: SecretCanary, extra: dict[str, str], code: ExitCode
) -> None:
    exc = await start_fails(fake_pve, env_for(secret_canary, **extra), io.StringIO())
    assert exc.exit_code is code
    assert exc.phase == "config"
    fake_pve.assert_no_requests()


async def test_missing_secret(fake_pve: FakePVE, secret_canary: SecretCanary) -> None:
    env = env_for(secret_canary)
    del env["PROXMOX_MCP_TOKEN_SECRET"]
    exc = await start_fails(fake_pve, env, io.StringIO())
    assert (exc.exit_code, exc.phase) == (ExitCode.SECRET, "token")
    fake_pve.assert_no_requests()


async def test_unsafe_secret_file(
    fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path
) -> None:
    path = secret_canary.write_secret_file(tmp_path, mode=0o644)
    env = env_for(secret_canary, PROXMOX_MCP_TOKEN_SECRET_FILE=str(path))
    del env["PROXMOX_MCP_TOKEN_SECRET"]
    exc = await start_fails(fake_pve, env, io.StringIO())
    assert exc.exit_code is ExitCode.SECRET
    assert str(path) in exc.error.safe_message()
    fake_pve.assert_no_requests()


async def test_both_secret_sources(
    fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path
) -> None:
    path = secret_canary.write_secret_file(tmp_path)
    env = env_for(secret_canary, PROXMOX_MCP_TOKEN_SECRET_FILE=str(path))
    exc = await start_fails(fake_pve, env, io.StringIO())
    assert exc.exit_code is ExitCode.SECRET
    assert "PROXMOX_MCP_TOKEN_SECRET" not in env


@pytest.mark.parametrize(
    ("behaviour", "code"),
    [
        (Status(500, "Internal error"), ExitCode.UNREACHABLE),
        (Status(401, "authentication failure"), ExitCode.AUTH),
        (Status(403, "Permission check failed"), ExitCode.AUTH),
        (Raise(httpx2.ConnectError("refused")), ExitCode.UNREACHABLE),
    ],
)
async def test_version_failures(
    fake_pve: FakePVE, secret_canary: SecretCanary, behaviour: object, code: ExitCode
) -> None:
    fake_pve.inject(behaviour, path="/version")  # type: ignore[arg-type]
    exc = await start_fails(fake_pve, env_for(secret_canary), io.StringIO())
    assert (exc.exit_code, exc.phase) == (code, "connect")
    fake_pve.assert_not_requested(path="/access/permissions")


@pytest.mark.parametrize(
    "permissions",
    [
        {"/": {"Permissions.Modify": 1}},
        {"/vms": {"VM.PowerMgmt": 1}},  # above the read tier
        {"/": {"Sys.Console": 1}},
    ],
)
async def test_overprivileged_token_refused(
    fake_pve: FakePVE,
    secret_canary: SecretCanary,
    permissions: dict[str, dict[str, int]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_pve.state.permissions.update(permissions)
    registered: list[object] = []
    monkeypatch.setattr(server_mod, "register_enabled", lambda *a, **k: registered.append(a))
    exc = await start_fails(fake_pve, env_for(secret_canary), io.StringIO())
    assert (exc.exit_code, exc.phase) == (ExitCode.TOKEN_REFUSED, "privileges")
    assert registered == []  # refusal happens before any tool is registered


@pytest.mark.parametrize("data", [[], "x", {"/": ["VM.Audit"]}])
# 500 on the permissions call also fails closed (D-10)
async def test_malformed_permissions_refused(
    fake_pve: FakePVE, secret_canary: SecretCanary, data: object
) -> None:
    fake_pve.set_json("GET", "/access/permissions", data)
    exc = await start_fails(fake_pve, env_for(secret_canary), io.StringIO())
    assert exc.exit_code is ExitCode.TOKEN_REFUSED


async def test_startup_failures_never_leak_secret(
    fake_pve: FakePVE, secret_canary: SecretCanary, leak_check: LeakChecker
) -> None:
    errors: list[object] = []
    fake_pve.inject(Status(401, f"bad token {secret_canary.secret}"), path="/version", times=1)
    err = io.StringIO()
    errors.append(await start_fails(fake_pve, env_for(secret_canary), err))
    errors.append(
        await start_fails(
            fake_pve, env_for(secret_canary, PROXMOX_MCP_TIER=secret_canary.secret), err
        )
    )
    leak_check.check(*errors, [e.error.to_client() for e in errors], err.getvalue())  # type: ignore[attr-defined]


async def test_startup_creates_no_library_log_records_below_warning(
    fake_pve: FakePVE, secret_canary: SecretCanary
) -> None:
    """SR-21 regression (T-080): with the logging set-up `main()` does first, a start-up
    that makes real requests at root level DEBUG creates no httpx2/httpcore2/mcp record
    below WARNING at all (the cap works at the logger, before any handler or filter)."""
    for name in CAPPED_LOGGERS:  # a fresh process: no cap yet (the autouse fixture sets one)
        logging.getLogger(name).setLevel(logging.NOTSET)
    configure_logging(logging.DEBUG)  # what main() runs before startup()
    records: list[logging.LogRecord] = []

    class Collect(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record)

    collector = Collect(logging.NOTSET)
    root = logging.getLogger()
    root.addHandler(collector)
    try:
        fake_pve.inject(Status(401, f"bad token {secret_canary.secret}"), path="/version", times=1)
        await start_fails(fake_pve, env_for(secret_canary), io.StringIO())
        started = await start(fake_pve, env_for(secret_canary), io.StringIO())
        await started.aclose()
    finally:
        root.removeHandler(collector)
    assert fake_pve.request_paths  # requests really were made
    assert any(r.name.startswith("proxmox_mcp") for r in records)  # DEBUG capture is live
    capped = tuple(CAPPED_LOGGERS)
    leaked = [
        f"{r.name} {r.levelname}"
        for r in records
        if r.levelno < logging.WARNING and r.name.split(".")[0] in capped
    ]
    assert not leaked


# ---------------------------------------------------------------- ServerClient


async def test_server_client_locate_guest(fake_pve: FakePVE, secret_canary: SecretCanary) -> None:
    started = await start(fake_pve, env_for(secret_canary), io.StringIO())
    try:
        sc = ServerClient(started.client)
        assert await sc.locate_guest(VMID(102)) == "pve2"
        with pytest.raises(NotFound):
            await sc.locate_guest(VMID(999))
        fake_pve.set_json("GET", "/cluster/resources", [{"vmid": 100, "node": "bad/node"}])
        with pytest.raises(UpstreamDataError):
            await sc.locate_guest(VMID(100))
    finally:
        await started.aclose()


# ---------------------------------------------------------------- main(): exit codes, stdio


def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    for key in [k for k in os.environ if k.startswith("PROXMOX_MCP_")]:
        monkeypatch.delenv(key)


def test_main_unconfigured_is_inert(
    monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    """Nothing configured: usage exit, with no start-up, no logging set-up, no core-dump change."""
    _clean_env(monkeypatch)

    async def never(**_k: object) -> None:
        raise AssertionError  # must not start

    monkeypatch.setattr(server_mod, "startup", never)
    factory = logging.getLogRecordFactory()
    core = resource.getrlimit(resource.RLIMIT_CORE)
    assert main([]) == ExitCode.USAGE
    out, err = capfd.readouterr()
    assert out == ""
    assert err  # something tells the operator what to do (wording is covered by the smoke test)
    assert logging.getLogRecordFactory() is factory
    assert resource.getrlimit(resource.RLIMIT_CORE) == core


@pytest.mark.parametrize("argv", [["--version"], ["--help"], ["--bogus"]])
def test_main_cli_writes_nothing_to_stdout(
    argv: list[str], capfd: pytest.CaptureFixture[str]
) -> None:
    code = main(argv)
    out, err = capfd.readouterr()
    assert out == ""
    assert err
    assert code == (ExitCode.USAGE if argv == ["--bogus"] else ExitCode.OK)


def test_main_config_failure_exit_code(
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
    secret_canary: SecretCanary,
) -> None:
    _clean_env(monkeypatch)
    for key, value in env_for(secret_canary, PROXMOX_MCP_TIER="admin").items():
        monkeypatch.setenv(key, value)
    assert main([]) == ExitCode.CONFIG
    out, err = capfd.readouterr()
    assert out == ""
    assert "correlation_id=" in err  # the operator can match it to a log line
    assert "Traceback" not in err
    assert secret_canary.secret not in err
    assert resource.getrlimit(resource.RLIMIT_CORE)[0] == 0  # SR-03


def test_main_root_pam_exit_code(
    monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    _clean_env(monkeypatch)
    cfg = tmp_path / "config.toml"
    cfg.write_text('base_url = "https://pve.test:8006"\ntoken_id = "root@pam!mcp"\n')
    cfg.chmod(0o600)
    assert main(["--config", str(cfg)]) == ExitCode.TOKEN_REFUSED
    out, err = capfd.readouterr()
    assert out == ""
    assert "root@pam" in err


def test_main_config_from_env_var(
    monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    _clean_env(monkeypatch)
    cfg = tmp_path / "config.toml"
    cfg.write_text('base_url = "https://pve.test:8006"\ntoken_id = "mcp@pve!read"\n')
    cfg.chmod(0o600)
    monkeypatch.setenv("PROXMOX_MCP_CONFIG", str(cfg))
    assert main([]) == ExitCode.SECRET  # config loaded; fails at the (missing) secret
    out, err = capfd.readouterr()
    assert out == ""
    assert "config: tier = read" in err
    assert "startup failed (token)" in err


async def test_permissions_call_failure_fails_closed(
    fake_pve: FakePVE, secret_canary: SecretCanary
) -> None:
    fake_pve.inject(Status(500, "Internal error"), path="/access/permissions")
    exc = await start_fails(fake_pve, env_for(secret_canary), io.StringIO())
    assert (exc.exit_code, exc.phase) == (ExitCode.TOKEN_REFUSED, "privileges")


async def test_serve_closes_client_on_exit(
    fake_pve: FakePVE, secret_canary: SecretCanary, monkeypatch: pytest.MonkeyPatch
) -> None:
    from proxmox_mcp import server as server_mod

    started = await start(fake_pve, env_for(secret_canary), io.StringIO())
    calls: list[str] = []
    real_aclose = ProxmoxClient.aclose

    async def spy_aclose(self: ProxmoxClient) -> None:
        calls.append("client_closed")
        await real_aclose(self)

    async def fake_stdio() -> None:
        calls.append("stdio")
        raise RuntimeError

    monkeypatch.setattr(ProxmoxClient, "aclose", spy_aclose)
    monkeypatch.setattr(started.server, "run_stdio_async", fake_stdio)
    with pytest.raises(RuntimeError):
        await server_mod._serve(started)
    assert calls == ["stdio", "client_closed"]  # closed after serving ended, even on error


# ---------------------------------------------------------------- T-069 / T-070


def test_main_security_warning_appears_once_on_stderr(
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
    secret_canary: SecretCanary,
) -> None:
    _clean_env(monkeypatch)
    env = env_for(secret_canary, PROXMOX_MCP_CONFIRM_DESTRUCTIVE="client")
    del env["PROXMOX_MCP_TOKEN_SECRET"]  # stop at the token step, no network
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    assert main([]) == ExitCode.SECRET
    _, err = capfd.readouterr()
    # the INFO config summary also names the setting; only the warning line is counted
    warnings = [ln for ln in err.splitlines() if "SECURITY WARNING" in ln]
    assert len(warnings) == 1
    assert "confirm_destructive" in warnings[0]


def test_main_removes_secret_from_environ_when_config_fails(
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
    secret_canary: SecretCanary,
) -> None:
    _clean_env(monkeypatch)
    for key, value in env_for(secret_canary, PROXMOX_MCP_TIER="admin").items():
        monkeypatch.setenv(key, value)
    assert main([]) == ExitCode.CONFIG
    assert "PROXMOX_MCP_TOKEN_SECRET" not in os.environ
    assert secret_canary.secret not in capfd.readouterr().err


async def test_startup_removes_secret_even_when_config_fails(
    fake_pve: FakePVE, secret_canary: SecretCanary
) -> None:
    env = env_for(secret_canary, PROXMOX_MCP_TIER="admin")
    await start_fails(fake_pve, env, io.StringIO())
    assert "PROXMOX_MCP_TOKEN_SECRET" not in env


async def test_startup_uses_secret_captured_by_main(
    fake_pve: FakePVE, secret_canary: SecretCanary
) -> None:
    env = env_for(secret_canary)
    del env["PROXMOX_MCP_TOKEN_SECRET"]
    started = await startup(
        environ=env,
        transport=fake_pve.transport,
        stderr=io.StringIO(),
        env_secret=secret_canary.secret,
    )
    await started.aclose()


async def test_pool_allowlist_with_a_wider_acl_warns_at_start_up(
    fake_pve: FakePVE, secret_canary: SecretCanary
) -> None:
    """T-154 P-14 end to end: the configured pools reach the privilege check."""
    fake_pve.state.permissions["/vms"] = {"VM.Audit": 1}
    fake_pve.state.permissions["/pool/mcp"] = {"Pool.Audit": 1}  # SR-41 item 7
    quiet = io.StringIO()
    await (await start(fake_pve, env_for(secret_canary), quiet)).aclose()
    assert "pool allowlist" not in quiet.getvalue()
    err = io.StringIO()
    started = await start(fake_pve, env_for(secret_canary, PROXMOX_MCP_ALLOWED_POOLS="mcp"), err)
    await started.aclose()
    out = err.getvalue()
    assert "WARNING: the Proxmox ACL is broader than the pool allowlist" in out
    assert "/vms" in out
    assert "pools = 1" in out  # the start-up summary counts the pools
    assert "mcp" not in out.split("pools = 1", 1)[1].splitlines()[0]  # and never names them


def _documented_acls(*, mcp_pool_audit: bool) -> dict[str, dict[str, int]]:
    """``/access/permissions`` of the read token after the setup guide (SR-35, T-162 (a))."""
    guest = {"VM.Audit": 1, **({"Pool.Audit": 1} if mcp_pool_audit else {})}
    return {
        "/pool/mcp": guest,
        "/nodes/pve1": {"Sys.Audit": 1},
        "/storage/local-lvm": {"Datastore.Audit": 1},
    }


@pytest.mark.parametrize("override", ["false", "true"])
async def test_allowed_pools_without_mcp_pool_audit_refuses_start_up(
    fake_pve: FakePVE, secret_canary: SecretCanary, override: str
) -> None:
    """SR-41 item 7: no override; the refusal names the listed pool and no other."""
    fake_pve.state.permissions = _documented_acls(mcp_pool_audit=False)
    fake_pve.state.permissions["/pool/other-team"] = {"Pool.Audit": 1}
    env = env_for(
        secret_canary,
        PROXMOX_MCP_ALLOWED_POOLS="mcp",
        PROXMOX_MCP_ALLOW_OVERPRIVILEGED_TOKEN=override,
    )
    err = io.StringIO()
    exc = await start_fails(fake_pve, env, err)
    assert exc.exit_code is ExitCode.TOKEN_REFUSED
    out = err.getvalue()
    assert "REFUSED: allowed_pools is set" in out
    assert "Pool.Audit on /pool/mcp" in out
    assert "other-team" not in out
    assert fake_pve.request_paths == ["/version", "/access/permissions"]


async def test_allowed_pools_with_mcp_pool_audit_serves_the_guest_in_the_pool(
    fake_pve: FakePVE, secret_canary: SecretCanary
) -> None:
    """SR-41 verify (i): the documented ACLs start, and the in-scope guest is admitted."""
    fake_pve.state.permissions = _documented_acls(mcp_pool_audit=True)
    fake_pve.guest(100).pool = "mcp"
    fake_pve.guest(102).pool = "other-team"
    err = io.StringIO()
    started = await start(fake_pve, env_for(secret_canary, PROXMOX_MCP_ALLOWED_POOLS="mcp"), err)
    try:
        assert "token privilege check" not in err.getvalue()
        async with Client(started.server) as c:
            listed = await c.call_tool("pve_list_vms", {})
            status = await c.call_tool("pve_get_vm_status", {"node": "pve1", "vmid": 100})
        assert listed.structured_content is not None
        assert [v["vmid"] for v in listed.structured_content["vms"]] == [100]
        assert not status.is_error
    finally:
        await started.aclose()
