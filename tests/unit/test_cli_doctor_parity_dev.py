"""``doctor`` exits as the server would (T-193; SR-47).

The corpus is the one the server's own tests use: the config cases of
``test_config.py`` and the secret-file cases of ``test_auth.py``, plus the
cases of the client and audit steps. Each is run through `server.main`
(FakePVE behind the client, the stdio loop replaced) and through ``doctor``,
offline and ``--online`` (T-194); the exit status must be the same, and a
refusal must carry the server's words. Cases where Proxmox decides are
compared with ``--online`` only: offline, ``doctor`` cannot know.
"""

from __future__ import annotations

import json
import os
import re
import socket
import ssl
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx2
import pytest
from tests.fakes.canary import SecretCanary
from tests.fakes.fastbuild import fast_build
from tests.fakes.pve import FakePVE, Json, Raise, Status, Timeout, unauthorized
from tests.unit import test_auth as auth_tests
from tests.unit import test_config as config_tests
from tests.unit.test_cli_doctor_dev import make_cert

from proxmox_mcp import cli
from proxmox_mcp import server as server_mod
from proxmox_mcp.__main__ import main
from proxmox_mcp.audit import AuditLogger, check_audit_path
from proxmox_mcp.errors import ConfigError
from proxmox_mcp.server import ExitCode

SECRET_VAR = "PROXMOX_MCP_TOKEN_SECRET"  # noqa: S105 - variable name


@dataclass(frozen=True)
class Case:
    """One start-up situation. ``{dir}`` and ``{s}`` in text are the directory and canary."""

    label: str
    config: str | None = None  # None: no config file
    env: dict[str, str] = field(default_factory=dict)
    env_secret: str | None = "{s}"  # noqa: S105 - placeholder
    mode: int = 0o600
    prepare: Callable[[Path, str], None] | None = None
    argv: tuple[str, ...] | None = None  # None: --config <the file>, if there is one
    upstream: Callable[[FakePVE], None] | None = None  # what Proxmox does differently


def _values(test: Any) -> list[Any]:
    """The values a ``parametrize`` mark of another test module runs with."""
    (mark,) = [m for m in test.pytestmark if m.name == "parametrize"]
    return list(mark.args[1])


def _settable(text: str) -> bool:
    """False for values no process environment can hold."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return "\x00" not in text


def _config_corpus() -> Iterator[Case]:
    base = config_tests.BASE
    toml = config_tests.toml_str

    def lines(test: Any) -> Iterator[Case]:
        for i, line in enumerate(_values(test)):
            yield Case(f"{test.__name__}-{i}", base + line + "\n")

    def envs(label: str, pairs: list[tuple[str, str]]) -> Iterator[Case]:
        for i, (name, value) in enumerate(pairs):
            if _settable(name) and _settable(value):
                yield Case(f"{label}-{i}", base, env={name: value})

    yield Case("minimal", base)
    for test in (
        config_tests.test_unknown_file_keys_are_fatal,
        config_tests.test_booleans_are_strict_in_files,
        config_tests.test_bad_allowlists_rejected,
        config_tests.test_bad_paths_rejected,
    ):
        yield from lines(test)
    yield from envs(
        "unknown-env",
        [(n, "1") for n in _values(config_tests.test_unknown_env_vars_are_fatal)],
    )
    yield from envs(
        "env-url",
        [("PROXMOX_MCP_BASE_URL", u) for u in config_tests.ENV_REJECTED_URLS]
        + [
            ("PROXMOX_MCP_BASE_URL", u)
            for u, _ in _values(config_tests.test_url_accepted_and_normalized)
        ],
    )
    for i, url in enumerate(config_tests.REJECTED_URLS):
        yield Case(f"file-url-{i}", f"base_url = {toml(url)}\ntoken_id = 'mcp@pve!qa'\n")
    yield from envs("file-only", [(n, v) for n, vs in config_tests.FILE_ONLY.items() for v in vs])
    for i, proxy in enumerate(_values(config_tests.test_proxy_rejections)):
        yield Case(f"proxy-bad-{i}", base + f"proxy = {toml(proxy)}\n")
    for i, (proxy, _) in enumerate(_values(config_tests.test_proxy_http_only_accepted)):
        yield Case(f"proxy-good-{i}", base + f"proxy = {toml(proxy)}\n")
    for i, tier in enumerate(_values(config_tests.test_unknown_tiers_fail)):
        yield Case(f"tier-{i}", base + f"tier = {tier}\n")
    yield from envs(
        "env-tier",
        [("PROXMOX_MCP_TIER", t) for t in _values(config_tests.test_unknown_tiers_fail_from_env)],
    )
    yield from envs(
        "env-bool",
        [
            ("PROXMOX_MCP_INCLUDE_UNTRUSTED_TEXT", v)
            for v in _values(config_tests.test_booleans_are_strict_in_env)
        ],
    )
    for key, (good, bad) in config_tests.BOUNDS.items():
        for i, literal in enumerate(good + bad):
            yield Case(f"bounds-{key}-{i}", base + f"{key} = {literal}\n")
    yield from envs("env-number", _values(config_tests.test_env_numbers_strict))
    for i, token_id in enumerate(_values(config_tests.test_bad_token_ids_rejected)):
        yield Case(f"token-id-{i}", f'base_url = "https://pve.test"\ntoken_id = "{token_id}"\n')
    for mode in _values(config_tests.test_config_modes_accepted) + _values(
        config_tests.test_group_or_world_writable_config_rejected
    ):
        yield Case(f"config-mode-{mode:o}", base, mode=mode)
    for tier in ("read", "lifecycle", "destructive"):
        text = base + f'tier = "{tier}"\ntls_insecure_skip_verify = true\n'
        yield Case(f"insecure-{tier}", text)
        yield Case(f"insecure-{tier}-ack", text + "i_understand_tls_risk = true\n")
    yield Case("missing-key", "token_id = 'mcp@pve!qa'\n")
    yield Case("not-toml", "base_url = \n")
    yield Case("pools", base + "allowed_pools = ['mcp-lab']\n")
    yield Case("pools-bad", base + "allowed_pools = ['a/b']\n")
    yield Case("pools-empty", base + "allowed_pools = []\n")
    yield Case("pools-env", base, env={"PROXMOX_MCP_ALLOWED_POOLS": "mcp-lab"})
    yield Case("root-from-env", base, env={"PROXMOX_MCP_TOKEN_ID": "root@pam!x1"})
    yield Case(
        "env-only",
        env={"PROXMOX_MCP_BASE_URL": "https://pve.test", "PROXMOX_MCP_TOKEN_ID": "mcp@pve!qa"},
    )
    yield Case("config-from-variable", base, env={"PROXMOX_MCP_CONFIG": "{dir}/c.toml"}, argv=())
    yield Case("nothing-configured", env_secret=None)
    yield Case("secret-variable-only", env_secret="{s}")  # noqa: S106
    yield Case("relative-config", argv=("--config", "c.toml"))
    yield Case("empty-config-argument", argv=("--config", ""))
    yield Case("missing-config", argv=("--config", "{dir}/none.toml"))

    def symlink(directory: Path, _s: str) -> None:
        (directory / "link.toml").symlink_to(directory / "c.toml")

    yield Case("config-symlink", base, prepare=symlink, argv=("--config", "{dir}/link.toml"))


def _secret_file(data: bytes, mode: int = 0o600) -> Callable[[Path, str], None]:
    def prepare(directory: Path, secret: str) -> None:
        path = directory / "secret"
        path.write_bytes(data.replace(b"%s", secret.encode()))
        path.chmod(mode)

    return prepare


def _secret_corpus() -> Iterator[Case]:
    text = config_tests.BASE + 'token_secret_file = "{dir}/secret"\n'

    def case(label: str, prepare: Callable[[Path, str], None], **more: Any) -> Case:
        return Case(f"secret-{label}", text, prepare=prepare, **{"env_secret": None, **more})

    good = _secret_file(b"%s\n")
    yield case("good", good)
    yield case("and-variable", good, env_secret="{s}")  # noqa: S106
    for mode in [0o600, 0o400, *_values(auth_tests.test_other_modes_rejected)]:
        yield case(f"mode-{mode:o}", _secret_file(b"%s\n", mode))
    for i, (_label, data) in enumerate(_values(auth_tests.test_bad_secret_content_rejected)):
        yield case(f"content-{i}", _secret_file(data))
    for i, value in enumerate(_values(auth_tests.test_bad_env_secret_rejected_and_scrubbed)):
        if _settable(value):
            yield Case(f"env-secret-{i}", config_tests.BASE, env_secret=value.replace("%s", "{s}"))
    yield Case("env-secret-empty", config_tests.BASE, env_secret="")
    yield Case("no-secret", config_tests.BASE, env_secret=None)

    def symlink(directory: Path, secret: str) -> None:
        _secret_file(b"%s\n")(directory, secret)
        (directory / "secret").rename(directory / "real")
        (directory / "secret").symlink_to(directory / "real")

    def fifo(directory: Path, _s: str) -> None:
        os.mkfifo(directory / "secret", 0o600)

    def folder(directory: Path, _s: str) -> None:
        (directory / "secret").mkdir(mode=0o700)

    def absent(_directory: Path, _s: str) -> None:
        return

    for make in (symlink, fifo, folder, absent):
        yield case(make.__name__, make)


def _later_step_corpus() -> Iterator[Case]:
    """The client step (TLS trust) and the audit log, which the server opens last."""
    base = config_tests.BASE

    def pem(days: float, *, ca: bool) -> Callable[[Path, str], None]:
        def prepare(directory: Path, _s: str) -> None:
            make_cert(directory / "ca.pem", "Corpus CA", days=days, ca=ca)

        return prepare

    def junk(directory: Path, _s: str) -> None:
        (directory / "ca.pem").write_text("not a certificate\n")

    with_ca = base + 'ca_bundle = "{dir}/ca.pem"\n'
    for label, prepare in (
        ("good", pem(900, ca=True)),
        ("leaf", pem(900, ca=False)),
        ("junk", junk),
    ):
        yield Case(f"ca-{label}", with_ca, prepare=prepare)

    with_audit = base + 'audit_log_path = "{dir}/audit.log"\n'

    def existing(mode: int) -> Callable[[Path, str], None]:
        def prepare(directory: Path, _s: str) -> None:
            (directory / "audit.log").write_text("")
            (directory / "audit.log").chmod(mode)

        return prepare

    def link(directory: Path, _s: str) -> None:
        (directory / "audit.log").symlink_to(directory / "elsewhere")

    yield Case("audit-absent", with_audit)
    yield Case("audit-good", with_audit, prepare=existing(0o600))
    yield Case("audit-shared", with_audit, prepare=existing(0o640))
    yield Case("audit-symlink", with_audit, prepare=link)
    # The secret fails first: the server never reaches the audit log.
    yield Case("audit-and-secret", with_audit, env_secret="short", prepare=link)  # noqa: S106


def _upstream_corpus() -> Iterator[Case]:
    """Steps 6 and 7: what only Proxmox can decide."""
    base = config_tests.BASE

    def fault(behaviour: Any, path: str) -> Callable[[FakePVE], None]:
        def change(fake: FakePVE) -> None:
            fake.inject(behaviour, path=path)

        return change

    def acl(permissions: dict[str, dict[str, int]]) -> Callable[[FakePVE], None]:
        def change(fake: FakePVE) -> None:
            fake.state.permissions = permissions

        return change

    tls_error = httpx2.ConnectError("handshake")
    tls_error.__cause__ = ssl.SSLCertVerificationError("bad certificate")
    for label, behaviour, path in (
        ("connect", Raise(httpx2.ConnectError("refused")), "/version"),
        ("timeout", Timeout("connect"), "/version"),
        ("tls", Raise(tls_error), "/version"),
        ("redirect-like", Status(302, "Found"), "/version"),
        ("500", Status(500, "internal"), "/version"),
        ("bad-version", Json([]), "/version"),
        ("401", unauthorized(), "/version"),
        ("403", Status(403, "Permission check failed"), "/version"),
        ("401-permissions", unauthorized(), "/access/permissions"),
        ("403-permissions", Status(403, "no"), "/access/permissions"),
        ("500-permissions", Status(500, "internal"), "/access/permissions"),
        ("timeout-permissions", Timeout("read"), "/access/permissions"),
        ("tls-permissions", Raise(tls_error), "/access/permissions"),
        ("bad-permissions", Json({"/": "x"}), "/access/permissions"),
        ("500-guests", Status(500, "internal"), "/cluster/resources"),
    ):
        yield Case(f"upstream-{label}", base, upstream=fault(behaviour, path))

    above = acl({"/vms": {"VM.Audit": 1, "VM.PowerMgmt": 1}})
    yield Case("upstream-above-tier", base, upstream=above)
    override = base + "allow_overprivileged_token = true\n"
    yield Case("upstream-above-tier-override", override, upstream=above)
    yield Case("upstream-sys-audit-on-root", base, upstream=acl({"/": {"Sys.Audit": 1}}))
    yield Case("upstream-no-permissions", base, upstream=acl({}))
    pools = base + 'allowed_pools = ["mcp-lab"]\n'
    yield Case("upstream-pool-audit-missing", pools, upstream=acl({"/vms": {"VM.Audit": 1}}))


def _path_shape_corpus() -> Iterator[Case]:
    """T-201: paths of the wrong shape, and two faults at once (the first one decides)."""
    base = config_tests.BASE

    def audit(path: str) -> str:
        return base + f'audit_log_path = "{{dir}}/{path}"\n'

    def folder(name: str, mode: int = 0o700) -> Callable[[Path, str], None]:
        return lambda directory, _s: (directory / name).mkdir(mode=mode)

    def plain(name: str, data: bytes) -> Callable[[Path, str], None]:
        def prepare(directory: Path, _s: str) -> None:
            (directory / name).write_bytes(data)

        return prepare

    yield Case("audit-is-a-directory", audit("a"), prepare=folder("a"))
    yield Case("audit-parent-missing", audit("none/a.log"))
    yield Case("audit-parent-is-a-file", audit("f/a.log"), prepare=plain("f", b""))
    yield Case("audit-parent-read-only", audit("ro/a.log"), prepare=folder("ro", 0o500))
    with_ca = base + 'ca_bundle = "{dir}/ca.pem"\n'
    yield Case("ca-absent", with_ca)
    yield Case("ca-is-a-directory", with_ca, prepare=folder("ca.pem"))
    yield Case("ca-empty", with_ca, prepare=plain("ca.pem", b""))

    def junk_ca(directory: Path, _s: str) -> None:
        (directory / "ca.pem").write_bytes(b"junk")
        (directory / "a.log").touch()
        (directory / "a.log").chmod(0o640)  # refused only when the server opens it, last

    both = with_ca + 'audit_log_path = "{dir}/a.log"\n'
    yield Case("ca-and-audit", both, prepare=junk_ca)
    yield Case("ca-and-secret", with_ca, prepare=junk_ca, env_secret="short")  # noqa: S106
    yield Case("config-is-a-directory", prepare=folder("d"), argv=("--config", "{dir}/d"))
    for label, data in (("not-utf8", b"\xff\xfe"), ("bom", b"\xef\xbb\xbf")):
        yield Case(
            f"config-{label}",
            prepare=plain("b.toml", data + base.encode()),
            argv=("--config", "{dir}/b.toml"),
        )


CORPUS = [
    *_config_corpus(),
    *_secret_corpus(),
    *_later_step_corpus(),
    *_upstream_corpus(),
    *_path_shape_corpus(),
]

# One case per start-up status, pinned so that the corpus cannot drift into one outcome.
PINNED = {
    "minimal": ExitCode.OK,
    "nothing-configured": ExitCode.USAGE,
    "missing-config": ExitCode.CONFIG,
    "audit-shared": ExitCode.CONFIG,
    "secret-mode-644": ExitCode.SECRET,
    "audit-and-secret": ExitCode.SECRET,
    "ca-junk": ExitCode.TLS,
    "root-from-env": ExitCode.TOKEN_REFUSED,
    "upstream-connect": ExitCode.UNREACHABLE,
    "upstream-401": ExitCode.AUTH,
    "upstream-tls": ExitCode.TLS,
    "upstream-above-tier": ExitCode.TOKEN_REFUSED,
    "upstream-above-tier-override": ExitCode.OK,
    "upstream-500-guests": ExitCode.OK,
    "audit-is-a-directory": ExitCode.CONFIG,
    "ca-and-audit": ExitCode.TLS,
    "ca-and-secret": ExitCode.SECRET,
}

_REFUSAL = re.compile(r"proxmox-mcp: startup failed \([a-z]+\): (.*) \[code=\S+, correlation_id=")


@pytest.fixture
def server_fake(monkeypatch: pytest.MonkeyPatch) -> FakePVE:
    """`server.main` talks to FakePVE and returns instead of serving stdio."""
    fake = FakePVE()
    fake.state.permissions["/pool/mcp-lab"] = {"Pool.Audit": 1}
    real_client = vars(server_mod)["ProxmoxClient"]

    def client(settings: Any, token: Any, *, transport: Any = None) -> Any:
        del transport
        # httpx2 mounts a configured proxy over the injected transport; the fake
        # must answer, so an http:// proxy (the only kind accepted) is dropped here.
        if (settings.proxy or "").startswith("http://"):
            settings = settings.model_copy(update={"proxy": None})
        return real_client(settings, token, transport=fake.transport)

    async def serve(started: server_mod.Started) -> None:
        await started.aclose()

    monkeypatch.setattr(server_mod, "ProxmoxClient", client)
    monkeypatch.setattr(server_mod, "_serve", serve)
    monkeypatch.setattr(server_mod, "disable_core_dumps", lambda: None)
    monkeypatch.setattr(cli, "disable_core_dumps", lambda: None)
    return fake


# The corpus uses other host names than the fake's; nothing leaves the fake transport.
@pytest.mark.allow_other_origin
@pytest.mark.parametrize("case", CORPUS, ids=lambda c: c.label)
def test_doctor_exits_as_the_server_would(
    case: Case,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
    server_fake: FakePVE,
    secret_canary: SecretCanary,
) -> None:
    def fill(text: str) -> str:
        return text.replace("{dir}", str(tmp_path)).replace("{s}", secret_canary.secret)

    for key in [k for k in os.environ if k.startswith("PROXMOX_MCP_")]:
        monkeypatch.delenv(key)
    argv: list[str] = []
    if case.config is not None:
        path = tmp_path / "c.toml"
        path.write_text(fill(case.config))
        path.chmod(case.mode)
        argv = ["--config", str(path)]
    if case.argv is not None:
        argv = [fill(a) for a in case.argv]
    if case.prepare is not None:
        case.prepare(tmp_path, secret_canary.secret)
    environment = {name: fill(value) for name, value in case.env.items()}
    if case.env_secret is not None:
        environment[SECRET_VAR] = fill(case.env_secret)

    def run(*command: str) -> tuple[int, str, str]:
        for name, value in environment.items():
            monkeypatch.setenv(name, value)
        monkeypatch.setattr(server_mod, "_SERVER_PATH", threading.Event())
        capfd.readouterr()
        code = main([*command, *argv])
        out, err = capfd.readouterr()
        return code, out, err

    if case.upstream is not None:
        case.upstream(server_fake)
    with fast_build():
        offline_code, offline, _ = run("doctor", "--json")
        server_fake.assert_no_requests()
        online_code, online, _ = run("doctor", "--online", "--json")
        asked = {(r.method, r.path) for r in server_fake.requests}
        server_code, _, log = run()

    assert asked <= {
        ("GET", "/version"),
        ("GET", "/access/permissions"),
        ("GET", "/cluster/resources"),
    }
    reports = [(online_code, online)]
    if case.upstream is None:
        reports.append((offline_code, offline))
    assert server_code == PINNED.get(case.label, server_code), log
    refusal = _REFUSAL.search(log)
    assert (refusal is None) == (server_code in (ExitCode.OK, ExitCode.USAGE))
    for doctor_code, report in reports:
        assert doctor_code == server_code, f"server: {log}\ndoctor: {report}"
        if refusal is not None:
            checks = json.loads(report)["checks"]
            failures = [c["message"] for c in checks if c["severity"] == "fail"]
            assert failures, report
            assert failures[0].startswith(refusal.group(1)), (refusal.group(1), failures[0])


def test_the_corpus_reaches_every_start_up_status() -> None:
    """A guard on the corpus: it must not shrink to cases that all end alike."""
    assert len(CORPUS) > 250
    assert set(PINNED) <= {c.label for c in CORPUS}
    assert set(PINNED.values()) == {
        ExitCode.OK,
        ExitCode.USAGE,
        ExitCode.CONFIG,
        ExitCode.SECRET,
        ExitCode.TLS,
        ExitCode.UNREACHABLE,
        ExitCode.AUTH,
        ExitCode.TOKEN_REFUSED,
    }


def _words(path: Path) -> tuple[str, str]:
    """The refusal of *path* as an audit log, from ``doctor``'s prediction and from the server."""
    with pytest.raises(ConfigError) as predicted:
        check_audit_path(path)
    with pytest.raises(ConfigError) as real:
        AuditLogger(tls_verify=True, token_id="mcp@pve!qa", path=path, to_stderr=False)  # noqa: S106
    return predicted.value.safe_message(), real.value.safe_message()


def test_a_fifo_as_audit_log_is_refused_in_the_servers_words(tmp_path: Path) -> None:
    """T-230 (T201-2): the same words, and the true reason."""
    path = tmp_path / "audit.fifo"
    os.mkfifo(path, 0o600)
    predicted, real = _words(path)
    assert predicted == real == "Audit log path is not a regular file."


def test_a_socket_as_audit_log_is_refused_in_the_servers_words(tmp_path: Path) -> None:
    path = tmp_path / "audit.sock"
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(str(path))
        predicted, real = _words(path)
    assert predicted == real == "Audit log path is not a regular file."


def test_a_file_of_another_user_is_refused_in_the_servers_words(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Another owner, as far as the code can tell (the test is not root)."""
    path = tmp_path / "audit.log"
    path.touch(mode=0o600)
    mine = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: mine + 1)
    predicted, real = _words(path)
    assert predicted == real == "Audit log file is not owned by this user."


def test_a_file_the_server_cannot_open_because_of_its_owner_is_worded_as_doctor_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The open itself fails (EACCES, as for another user's 0600 file): what is there decides."""
    path = tmp_path / "audit.log"
    path.touch(mode=0o600)
    mine = os.geteuid()
    real_open = os.open

    def refuse(target: Any, *args: Any, **kwargs: Any) -> int:
        if target == path:
            raise PermissionError(13, "denied")
        return real_open(target, *args, **kwargs)

    monkeypatch.setattr(os, "geteuid", lambda: mine + 1)
    monkeypatch.setattr(os, "open", refuse)
    predicted, real = _words(path)
    assert predicted == real == "Audit log file is not owned by this user."


@pytest.mark.parametrize("mode", [0o644, 0o666])
def test_a_loose_audit_file_is_refused_in_the_servers_words(tmp_path: Path, mode: int) -> None:
    path = tmp_path / "audit.log"
    path.touch(mode=0o600)
    path.chmod(mode)
    predicted, real = _words(path)
    assert predicted == real == "Audit log file must not be group/other accessible (use 0600)."


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write a file in mode 0400")
def test_an_unwritable_audit_file_is_refused_in_the_servers_words(tmp_path: Path) -> None:
    path = tmp_path / "audit.log"
    path.touch(mode=0o400)
    predicted, real = _words(path)
    assert predicted == real == "Audit log file could not be opened safely."


def test_a_symlink_and_a_directory_keep_the_generic_words(tmp_path: Path) -> None:
    (tmp_path / "dir").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "dir")
    for name in ("dir", "link"):
        predicted, real = _words(tmp_path / name)
        assert predicted == real == "Audit log file could not be opened safely."


@pytest.mark.allow_other_origin
@pytest.mark.parametrize("switch", [True, False])
def test_the_clone_limit_warnings_from_the_environment_are_the_same_in_doctor_and_the_server(
    switch: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
    server_fake: FakePVE,
    secret_canary: SecretCanary,
) -> None:
    """T-282.1: the lines for a limit taken from the environment are word for word the server's.

    Mutants: ``doctor`` builds its D-10 list apart from ``security_warnings``; the server
    prints the lines without the prefix test below; the lines appear with the switch off.
    """
    for key in [k for k in os.environ if k.startswith("PROXMOX_MCP_")]:
        monkeypatch.delenv(key)
    path = tmp_path / "c.toml"
    path.write_text(
        'base_url = "https://pve.test"\ntoken_id = "mcp@pve!qa"\ntier = "destructive"\n'
        'allowed_storages = ["vmdisks"]\nallowed_vmids = [100]\n'
        + ("clone_tools = true\n" if switch else "")
    )
    path.chmod(0o600)
    environment = {
        SECRET_VAR: secret_canary.secret,
        "PROXMOX_MCP_ALLOWED_VMIDS": "100-199",
        "PROXMOX_MCP_ALLOWED_POOLS": "mcp-lab",
        "PROXMOX_MCP_CONFIRM_DESTRUCTIVE": "require",
    }
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    with fast_build():
        capfd.readouterr()
        main(["doctor", "--json", "--config", str(path)])
        report, _ = capfd.readouterr()
        monkeypatch.setattr(server_mod, "_SERVER_PATH", threading.Event())
        main(["--config", str(path)])
        _, log = capfd.readouterr()
    checks = json.loads(report)["checks"]
    from_doctor = [
        c["message"]
        for c in checks
        if c["id"] == "D-10" and c["severity"] == "warn" and "environment variable" in c["message"]
    ]
    prefix = "proxmox-mcp: SECURITY WARNING: "
    from_server = [
        line[len(prefix) :]
        for line in log.splitlines()
        if line.startswith(prefix) and "environment variable" in line
    ]
    assert from_doctor == from_server
    assert len(from_server) == (3 if switch else 0)
    for line in from_server:
        assert "mcp-lab" not in line
        assert "100-199" not in line
