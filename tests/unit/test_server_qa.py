"""QA tests for server.py (coverage gate, D-03 F-05): failure branches and the process boundary.

Complements ``test_server_dev.py``. Each start-up failure must map to its own
exit code, close what was opened, send no further request and leak no secret.
"""

from __future__ import annotations

import contextlib
import io
from pathlib import Path
from typing import Any

import httpx2
import pytest
from tests.fakes.canary import LeakChecker, SecretCanary
from tests.fakes.pve import FakePVE, Raise, Status

from proxmox_mcp import audit as audit_mod
from proxmox_mcp import logsetup
from proxmox_mcp import server as server_mod
from proxmox_mcp.client import ProxmoxClient
from proxmox_mcp.config import Tier
from proxmox_mcp.errors import (
    AuthError,
    ConfigError,
    InternalError,
    NotFound,
    PermissionDenied,
    TLSError,
    TokenRefused,
    UpstreamDataError,
    UpstreamError,
    UpstreamTimeout,
)
from proxmox_mcp.policy import ToolEnv, ToolRegistry, create_server, register_enabled
from proxmox_mcp.server import (
    ExitCode,
    ServerClient,
    StartupError,
    _say,
    _upstream_code,
    main,
    startup,
)
from proxmox_mcp.validation import VMID

TOKEN_ID = "mcp@pve!read"  # noqa: S105 - token ID, not a secret


def _env(canary: SecretCanary, **extra: str) -> dict[str, str]:
    return {
        "PROXMOX_MCP_BASE_URL": "https://pve.test:8006",
        "PROXMOX_MCP_TOKEN_ID": TOKEN_ID,
        "PROXMOX_MCP_TOKEN_SECRET": canary.secret,
        **extra,
    }


async def _fails(fake: FakePVE, env: dict[str, str]) -> tuple[StartupError, str]:
    err = io.StringIO()
    with pytest.raises(StartupError) as ei:
        await startup(environ=env, transport=fake.transport, stderr=err)
    return ei.value, err.getvalue()


def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    for key in [k for k in os.environ if k.startswith("PROXMOX_MCP_")]:
        monkeypatch.delenv(key)


# ---------------------------------------------------------------- _say


def test_say_none_stream_is_a_noop() -> None:
    _say(None, "anything")


def test_say_cannot_forge_a_second_line() -> None:
    out = io.StringIO()
    _say(out, "config: path = /tmp/x\nproxmox-mcp: SECURITY OK\r\x1b[2K\u2028")
    assert out.getvalue().count("\n") == 1
    assert "\x1b" not in out.getvalue()
    assert "\r" not in out.getvalue()


# ---------------------------------------------------------------- exit-code mapping


@pytest.mark.parametrize(
    ("exc", "code"),
    [
        (TLSError(), ExitCode.TLS),
        (UpstreamTimeout(), ExitCode.UNREACHABLE),
        (AuthError(), ExitCode.AUTH),
        (PermissionDenied(), ExitCode.AUTH),
        (TokenRefused(), ExitCode.TOKEN_REFUSED),
        (UpstreamError(), ExitCode.UNREACHABLE),
        (UpstreamDataError(), ExitCode.UNREACHABLE),
        (InternalError(), ExitCode.UNREACHABLE),
    ],
)
def test_upstream_code_mapping(exc: Any, code: ExitCode) -> None:
    assert _upstream_code(exc) is code


def test_exit_codes_are_distinct() -> None:
    values = [c.value for c in ExitCode]
    assert len(values) == len(set(values))
    assert int(ExitCode.OK) == 0


# ---------------------------------------------------------------- locate_guest hostile data


@pytest.mark.parametrize(
    ("payload", "error"),
    [
        ({"vmid": 100}, UpstreamDataError),
        (None, UpstreamDataError),
        ("100", UpstreamDataError),
        (5, UpstreamDataError),
        ([["x"]], NotFound),
        ([], NotFound),
    ],
)
async def test_locate_guest_non_list_or_bad_items_fail_closed(
    fake_pve: FakePVE, secret_canary: SecretCanary, payload: object, error: type[Exception]
) -> None:
    started = await startup(
        environ=_env(secret_canary), transport=fake_pve.transport, stderr=io.StringIO()
    )
    try:
        fake_pve.set_json("GET", "/cluster/resources", payload)
        sc = ServerClient(started.client)
        with pytest.raises(error) as ei:
            await sc.locate_guest(VMID(100))
        assert secret_canary.secret not in repr(ei.value)
    finally:
        await started.aclose()


async def test_locate_guest_skips_non_mapping_and_bool_vmids(
    fake_pve: FakePVE, secret_canary: SecretCanary
) -> None:
    started = await startup(
        environ=_env(secret_canary), transport=fake_pve.transport, stderr=io.StringIO()
    )
    try:
        fake_pve.set_json(
            "GET",
            "/cluster/resources",
            ["junk", None, 5, {"vmid": True, "node": "evil"}, {"vmid": "100", "node": "evil"},
             {"vmid": 100.0, "node": "evil"}, {"vmid": 100, "node": "pve1"}],
        )  # fmt: skip
        assert await ServerClient(started.client).locate_guest(VMID(100)) == "pve1"
    finally:
        await started.aclose()


async def test_locate_guest_match_is_revalidated(
    fake_pve: FakePVE, secret_canary: SecretCanary
) -> None:
    started = await startup(
        environ=_env(secret_canary), transport=fake_pve.transport, stderr=io.StringIO()
    )
    try:
        fake_pve.set_json("GET", "/cluster/resources", [{"vmid": 100, "node": "../../etc"}])
        with pytest.raises(UpstreamDataError):
            await ServerClient(started.client).locate_guest(VMID(100))
        assert fake_pve.request_paths[-1] == "/cluster/resources"
    finally:
        await started.aclose()


@pytest.mark.parametrize(
    "nodes", [("pve1", "pve2"), ("pve2", "pve1"), ("pve2", "pve2")], ids=["second", "first", "same"]
)
async def test_locate_guest_duplicate_vmid_fails_closed(
    fake_pve: FakePVE, secret_canary: SecretCanary, nodes: tuple[str, str]
) -> None:
    """T65-7: an ambiguous VMID is refused, whichever row the node allowlist would allow."""
    started = await startup(
        environ=_env(secret_canary), transport=fake_pve.transport, stderr=io.StringIO()
    )
    try:
        fake_pve.set_json("GET", "/cluster/resources", [{"vmid": 100, "node": n} for n in nodes])
        registry = ToolRegistry()

        @registry.tool(
            "pve_get_vm_status",
            tier=Tier.READ,
            description="Get the status of a virtual machine.",
            read_only=True,
            destructive=False,
            idempotent=True,
            open_world=False,
            targets={"vmid": "vmid"},  # no node: policy must resolve it
        )
        async def status(env: ToolEnv, vmid: VMID) -> dict[str, object]:
            return {}

        settings = started.settings.model_copy(update={"allowed_nodes": frozenset({"pve2"})})
        policy = register_enabled(
            create_server(),
            settings,
            client=ServerClient(started.client),
            audit=started.audit,
            registry=registry,
        )
        spec = registry.get("pve_get_vm_status")
        assert spec is not None
        fake_pve.reset_requests()
        with pytest.raises(UpstreamDataError):
            await policy.check_targets(spec, {"vmid": VMID(100)})
        assert fake_pve.request_paths == ["/cluster/resources"]
    finally:
        await started.aclose()


# ---------------------------------------------------------------- start-up failure phases


async def test_token_refused_phase_maps_to_token_refused_exit(
    fake_pve: FakePVE, secret_canary: SecretCanary, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_a: object, **_k: object) -> object:
        raise TokenRefused()

    monkeypatch.setattr(server_mod, "load_api_token", refuse)
    exc, _ = await _fails(fake_pve, _env(secret_canary))
    assert (exc.exit_code, exc.phase) == (ExitCode.TOKEN_REFUSED, "token")
    fake_pve.assert_no_requests()


async def test_client_construction_failure_maps_to_tls_or_config(
    fake_pve: FakePVE, secret_canary: SecretCanary, monkeypatch: pytest.MonkeyPatch
) -> None:
    for error, code in ((TLSError(), ExitCode.TLS), (ConfigError(), ExitCode.CONFIG)):

        def boom(*_a: object, _e: Exception = error, **_k: object) -> object:
            raise _e

        monkeypatch.setattr(server_mod, "ProxmoxClient", boom)
        exc, _ = await _fails(fake_pve, _env(secret_canary))
        assert (exc.exit_code, exc.phase) == (code, "client")
    fake_pve.assert_no_requests()


@pytest.mark.parametrize(
    ("behaviour", "code"),
    [
        (Status(401, "no ticket"), ExitCode.AUTH),
        (Status(403, "Permission check failed"), ExitCode.AUTH),
        # unreachable on the permission check fails closed as a refusal (D-10)
        (Raise(httpx2.ConnectError("refused")), ExitCode.TOKEN_REFUSED),
    ],
)
async def test_permissions_call_transport_failures_use_upstream_codes(
    fake_pve: FakePVE,
    secret_canary: SecretCanary,
    behaviour: Any,
    code: ExitCode,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_pve.inject(behaviour, path="/access/permissions")
    registered: list[object] = []
    monkeypatch.setattr(server_mod, "register_enabled", lambda *a, **k: registered.append(a))
    exc, _ = await _fails(fake_pve, _env(secret_canary))
    assert (exc.exit_code, exc.phase) == (code, "privileges")
    assert registered == []  # nothing is registered after a failed permission check


async def test_permissions_auth_failure_is_auth_exit(
    fake_pve: FakePVE, secret_canary: SecretCanary
) -> None:
    fake_pve.inject(Status(401, "authentication failure"), path="/access/permissions")
    exc, _ = await _fails(fake_pve, _env(secret_canary))
    assert (exc.exit_code, exc.phase) == (ExitCode.AUTH, "privileges")


async def test_register_failure_closes_client_and_audit(
    fake_pve: FakePVE,
    secret_canary: SecretCanary,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    leak_check: LeakChecker,
) -> None:
    closed: list[str] = []
    real_close = audit_mod.AuditLogger.close

    def spy_close(self: Any) -> None:
        closed.append("audit")
        real_close(self)

    monkeypatch.setattr(audit_mod.AuditLogger, "close", spy_close)

    def boom(*_a: object, **_k: object) -> object:
        raise ConfigError()

    monkeypatch.setattr(server_mod, "register_enabled", boom)
    env = _env(secret_canary, PROXMOX_MCP_AUDIT_LOG_PATH=str(tmp_path / "audit.jsonl"))
    exc, err = await _fails(fake_pve, env)
    assert (exc.exit_code, exc.phase) == (ExitCode.CONFIG, "register")
    assert closed == ["audit"]  # the audit logger opened before registration is released
    leak_check.check(err, exc.error.to_client())


async def test_failure_after_registration_closes_audit_and_reraises(
    fake_pve: FakePVE,
    secret_canary: SecretCanary,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    def boom() -> None:
        raise RuntimeError

    closed: list[str] = []
    real_audit_close = audit_mod.AuditLogger.close
    real_client_close = ProxmoxClient.aclose

    def spy_audit_close(self: Any) -> None:
        closed.append("audit")
        real_audit_close(self)

    async def spy_client_close(self: Any) -> None:
        closed.append("client")
        await real_client_close(self)

    monkeypatch.setattr(audit_mod.AuditLogger, "close", spy_audit_close)
    monkeypatch.setattr(ProxmoxClient, "aclose", spy_client_close)
    monkeypatch.setattr(logsetup, "ensure_redaction", boom)
    env = _env(secret_canary, PROXMOX_MCP_AUDIT_LOG_PATH=str(tmp_path / "audit.jsonl"))
    with pytest.raises(RuntimeError):
        await startup(environ=env, transport=fake_pve.transport, stderr=io.StringIO())
    assert sorted(closed) == ["audit", "client"]  # both resources released, each once


# ---------------------------------------------------------------- main(): process boundary


def test_main_core_dump_failure_is_internal_error(
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
    secret_canary: SecretCanary,
) -> None:
    _clean_env(monkeypatch)
    for key, value in _env(secret_canary).items():
        monkeypatch.setenv(key, value)

    def refuse() -> None:
        raise OSError("denied")

    monkeypatch.setattr(server_mod, "disable_core_dumps", refuse)

    async def never(*_a: object, **_k: object) -> None:
        raise AssertionError  # must not start when core dumps cannot be disabled

    monkeypatch.setattr(server_mod, "startup", never)
    assert main([]) == ExitCode.INTERNAL
    out, err = capfd.readouterr()
    assert out == ""
    assert "core dumps" in err
    assert secret_canary.secret not in err


def test_main_runs_serve_and_returns_ok(
    monkeypatch: pytest.MonkeyPatch, secret_canary: SecretCanary
) -> None:
    _clean_env(monkeypatch)
    for key, value in _env(secret_canary).items():
        monkeypatch.setenv(key, value)
    seen: list[object] = []

    async def fake_startup(**kwargs: Any) -> str:
        seen.append(kwargs["env_secret"])
        return "started"

    async def fake_serve(started: object) -> None:
        seen.append(started)

    monkeypatch.setattr(server_mod, "startup", fake_startup)
    monkeypatch.setattr(server_mod, "_serve", fake_serve)
    assert main([]) == ExitCode.OK
    assert seen == [secret_canary.secret, "started"]  # the secret was taken from the env first


def test_main_keyboard_interrupt_exit_code(
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
    secret_canary: SecretCanary,
) -> None:
    _clean_env(monkeypatch)
    for key, value in _env(secret_canary).items():
        monkeypatch.setenv(key, value)

    async def interrupted(**_k: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(server_mod, "startup", interrupted)
    assert main([]) == ExitCode.INTERRUPTED
    out, err = capfd.readouterr()
    assert out == ""
    assert "Traceback" not in err


def test_main_unexpected_exception_no_traceback_no_message(
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
    secret_canary: SecretCanary,
) -> None:
    _clean_env(monkeypatch)
    for key, value in _env(secret_canary).items():
        monkeypatch.setenv(key, value)

    async def explode(**_k: object) -> None:
        msg = f"boom {secret_canary.secret}"
        raise RuntimeError(msg)

    monkeypatch.setattr(server_mod, "startup", explode)
    assert main([]) == ExitCode.INTERNAL
    out, err = capfd.readouterr()
    assert out == ""
    assert "Traceback" not in err
    assert "internal error" in err
    assert secret_canary.secret not in err
    assert "boom" not in err


def test_main_startup_error_prints_safe_message_only(
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
    secret_canary: SecretCanary,
) -> None:
    _clean_env(monkeypatch)
    for key, value in _env(secret_canary).items():
        monkeypatch.setenv(key, value)

    async def refuse(**_k: object) -> None:
        server_mod._fail(ExitCode.TLS, "connect", TLSError())

    monkeypatch.setattr(server_mod, "startup", refuse)
    assert main([]) == ExitCode.TLS
    out, err = capfd.readouterr()
    assert out == ""
    assert "correlation_id=" in err  # the operator can match it to a log line
    assert secret_canary.secret not in err


# ---------------------------------------------------------------- SR-03 core dumps (T130-1)


def test_disable_core_dumps_sets_rlimit_core_to_zero() -> None:
    """The control itself: the process core limit really is (0, 0) afterwards."""
    import resource

    old = resource.getrlimit(resource.RLIMIT_CORE)
    try:
        resource.setrlimit(
            resource.RLIMIT_CORE, (old[1], old[1])
        )  # start from a non-zero soft limit
        server_mod.disable_core_dumps()
        assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
    finally:
        # Lowering the hard limit is irreversible for an unprivileged process; restore what we can.
        with contextlib.suppress(ValueError, OSError):
            resource.setrlimit(resource.RLIMIT_CORE, old)


def test_main_disables_core_dumps_before_startup(
    monkeypatch: pytest.MonkeyPatch, secret_canary: SecretCanary
) -> None:
    _clean_env(monkeypatch)
    for key, value in _env(secret_canary).items():
        monkeypatch.setenv(key, value)
    order: list[str] = []
    monkeypatch.setattr(server_mod, "disable_core_dumps", lambda: order.append("core"))

    async def fake_startup(**_k: Any) -> str:
        order.append("startup")
        return "started"

    async def fake_serve(_s: object) -> None:
        order.append("serve")

    monkeypatch.setattr(server_mod, "startup", fake_startup)
    monkeypatch.setattr(server_mod, "_serve", fake_serve)
    assert main([]) == ExitCode.OK
    assert order == ["core", "startup", "serve"]
