"""``pve_update_vm_config`` and ``pve_update_container_config`` (T-104, T-105).

The production registry behind a real policy, confirmer, guard and audit file on
the fake Proxmox, driven through the MCP client (T-113 U-1 to U-6, A-1 to A-5).
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from mcp.client.client import Client
from mcp_types import CallToolResult, ElicitRequestFormParams, ElicitResult
from pydantic import SecretStr
from tests.fakes.canary import SecretCanary
from tests.fakes.pve import FakePVE, Status

from proxmox_mcp.audit import AuditLogger
from proxmox_mcp.auth import ApiToken, TokenId
from proxmox_mcp.client import ProxmoxClient
from proxmox_mcp.config import Settings
from proxmox_mcp.confirm import ElicitationConfirmer
from proxmox_mcp.endpoints import EndpointId, endpoint
from proxmox_mcp.guards import MutationGuard
from proxmox_mcp.policy import create_server, register_enabled
from proxmox_mcp.server import ServerClient
from proxmox_mcp.tools import REGISTRY

MODES = pytest.mark.parametrize("mode", ["legacy", "auto"])
MARKER = "zzmarker"


@dataclass(frozen=True)
class Kind:
    tool: str
    endpoint: EndpointId
    path: str
    target: dict[str, Any]
    echo: str
    sample: dict[str, Any]
    """Every settable parameter with a valid value."""
    wire: dict[str, str]
    """The form body *sample* must produce."""

    def args(self, **extra: Any) -> dict[str, Any]:
        return {**self.target, "confirm": self.echo, **extra}


VM = Kind(
    tool="pve_update_vm_config",
    endpoint=EndpointId.QEMU_CONFIG_UPDATE,
    path="/nodes/pve1/qemu/101/config",
    target={"node": "pve1", "vmid": 101},
    echo="update vm 101 on pve1",
    sample={
        "name": "db02.lab",
        "description": f"line one\n{MARKER}",
        "tags": f"prod, {MARKER};prod",
        "onboot": False,
        "cores": 4,
        "sockets": 2,
        "memory": 8192,
        "balloon": 0,
    },
    wire={
        "name": "db02.lab",
        "description": f"line one\n{MARKER}",
        "tags": f"prod;{MARKER}",
        "onboot": "0",
        "cores": "4",
        "sockets": "2",
        "memory": "8192",
        "balloon": "0",
    },
)
CT = Kind(
    tool="pve_update_container_config",
    endpoint=EndpointId.LXC_CONFIG_UPDATE,
    path="/nodes/pve1/lxc/200/config",
    target={"node": "pve1", "vmid": 200},
    echo="update container 200 on pve1",
    sample={
        "description": f"line one\n{MARKER}",
        "tags": f"prod {MARKER}",
        "onboot": True,
        "cores": 2,
        "memory": 1024,
        "swap": 0,
    },
    wire={
        "description": f"line one\n{MARKER}",
        "tags": f"prod;{MARKER}",
        "onboot": "1",
        "cores": "2",
        "memory": "1024",
        "swap": "0",
    },
)
KINDS = pytest.mark.parametrize("kind", [VM, CT], ids=["vm", "ct"])


@dataclass
class Rig:
    fake: FakePVE
    server: Any
    audit_path: Path
    prompts: list[str] = field(default_factory=list)
    approve: bool = True

    async def ask(self, context: Any, params: Any) -> ElicitResult:
        assert isinstance(params, ElicitRequestFormParams)
        self.prompts.append(params.message)
        if self.approve:
            return ElicitResult(action="accept", content={"approve": True})
        return ElicitResult(action="decline")

    async def call(self, tool: str, args: dict[str, Any], *, mode: str = "auto") -> CallToolResult:
        async with Client(self.server, mode=mode, elicitation_callback=self.ask) as client:
            return await client.call_tool(tool, args)

    def records(self) -> list[dict[str, Any]]:
        if not self.audit_path.exists():
            return []
        return [json.loads(line) for line in self.audit_path.read_text().splitlines()]


Build = Callable[..., Rig]


@pytest.fixture
async def build(
    fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path
) -> AsyncIterator[Build]:
    clients: list[ProxmoxClient] = []

    def make(**overrides: Any) -> Rig:
        settings = Settings.model_validate(
            {
                "base_url": "https://pve.test:8006",
                "token_id": secret_canary.token_id,
                "tier": "destructive",
                "mutations_per_minute": 100,
                "mutations_per_session": 1000,
                **overrides,
            }
        )
        api = ProxmoxClient(
            settings,
            ApiToken(
                token_id=TokenId(secret_canary.token_id), secret=SecretStr(secret_canary.secret)
            ),
            transport=fake_pve.transport,
        )
        clients.append(api)
        server = create_server()
        audit_path = tmp_path / "audit.jsonl"
        register_enabled(
            server,
            settings,
            client=ServerClient(api, pve_version=None),
            audit=AuditLogger(
                tls_verify=True,
                token_id=secret_canary.token_id,
                path=audit_path,
                to_stderr=False,
            ),
            registry=REGISTRY,
            pre_mutation=[MutationGuard()],
            confirmer=ElicitationConfirmer(),
        )
        return Rig(fake_pve, server, audit_path)

    yield make
    for api in clients:
        await api.aclose()


def body(fake: FakePVE, kind: Kind) -> dict[str, str]:
    """The form body of the one request the tool made."""
    (request,) = fake.requests
    assert (request.method, request.path, request.query) == ("PUT", kind.path, [])
    form = request.form()
    assert all(len(values) == 1 for values in form.values())
    return {key: values[0] for key, values in form.items()}


def error_of(result: CallToolResult) -> dict[str, Any]:
    assert result.is_error, result.structured_content
    assert result.structured_content is not None
    return dict(result.structured_content["error"])


def assert_untouched(rig: Rig, result: CallToolResult) -> None:
    assert result.is_error, result.structured_content
    assert rig.prompts == []
    rig.fake.assert_no_requests()


# ---------------------------------------------------------------- declaration and schema


@KINDS
def test_declaration(kind: Kind) -> None:
    spec = REGISTRY.get(kind.tool)
    assert spec is not None
    assert spec.tier.value == "destructive"
    hints = spec.annotations
    assert (hints.destructive_hint, hints.read_only_hint) == (True, False)
    assert (hints.idempotent_hint, hints.open_world_hint) == (False, False)
    assert dict(spec.targets) == {"node": "node", "vmid": "vmid"}


@KINDS
async def test_input_schema_is_closed(build: Build, kind: Kind) -> None:
    async with Client(build().server) as client:
        tools = {t.name: t for t in (await client.list_tools()).tools}
    schema = tools[kind.tool].input_schema
    assert set(schema["properties"]) == {"node", "vmid", "confirm", "digest", *kind.sample}
    assert set(schema["required"]) == {"node", "vmid", "confirm"}
    assert schema["additionalProperties"] is False
    assert '"type": "null"' not in json.dumps(schema)


@KINDS
async def test_integer_bounds_are_the_registry_bounds(build: Build, kind: Kind) -> None:
    async with Client(build().server) as client:
        tools = {t.name: t for t in (await client.list_tools()).tools}
    checked = 0
    for name, prop in tools[kind.tool].input_schema["properties"].items():
        if prop["type"] != "integer" or name == "vmid":
            continue
        rule = endpoint(kind.endpoint).rule_for(name)
        low, high = prop["minimum"], prop["maximum"]
        assert (rule(name, low), rule(name, high)) == (low, high)
        for outside in (low - 1, high + 1):
            with pytest.raises(ValueError, match=name):
                rule(name, outside)
        checked += 1
    assert checked >= 3


# ---------------------------------------------------------------- the request (A-5, U-2, U-5)


@KINDS
@MODES
async def test_approved_update_sends_exactly_the_given_keys(
    build: Build, kind: Kind, mode: str
) -> None:
    rig = build()
    result = await rig.call(kind.tool, kind.args(**kind.sample), mode=mode)
    assert not result.is_error, result.structured_content
    assert body(rig.fake, kind) == kind.wire
    out = result.structured_content
    assert out is not None
    assert out["guest"] == kind.target
    assert out["changed"] == list(kind.sample)
    assert MARKER not in json.dumps(out)
    assert len(rig.prompts) == 1


@KINDS
async def test_one_key_and_digest(build: Build, kind: Kind) -> None:
    rig = build()
    digest = rig.fake.state.guests[kind.target["vmid"]].config_record()["digest"]
    result = await rig.call(kind.tool, kind.args(cores=3, digest=digest))
    assert not result.is_error, result.structured_content
    assert body(rig.fake, kind) == {"cores": "3", "digest": digest}
    assert result.structured_content is not None
    assert result.structured_content["changed"] == ["cores"]


# ---------------------------------------------------------------- SDK pre-parse (U-4)


@KINDS
@pytest.mark.parametrize("text", ["null", '{"a":1}', "[1]", '"quoted"', "true", "7"])
async def test_json_looking_description_arrives_unchanged(
    build: Build, kind: Kind, text: str
) -> None:
    rig = build()
    result = await rig.call(kind.tool, kind.args(description=text))
    assert not result.is_error, result.structured_content
    assert body(rig.fake, kind) == {"description": text}


@pytest.mark.parametrize(("kind", "key"), [(VM, "name"), (VM, "tags"), (CT, "tags")])
async def test_the_word_null_is_a_value(build: Build, kind: Kind, key: str) -> None:
    rig = build()
    result = await rig.call(kind.tool, kind.args(**{key: "null"}))
    assert not result.is_error, result.structured_content
    assert body(rig.fake, kind) == {key: "null"}


@KINDS
@pytest.mark.parametrize("key", ["description", "tags"])
async def test_empty_string_clears(build: Build, kind: Kind, key: str) -> None:
    rig = build()
    result = await rig.call(kind.tool, kind.args(**{key: ""}))
    assert not result.is_error, result.structured_content
    assert body(rig.fake, kind) == {key: ""}


@KINDS
async def test_explicit_null_is_refused_for_every_parameter(build: Build, kind: Kind) -> None:
    rig = build()
    for key in (*kind.sample, "digest"):
        # With a second, valid change: the null must not be dropped from it.
        other = {"cores": 2} if key != "cores" else {"memory": 64}
        assert_untouched(rig, await rig.call(kind.tool, kind.args(**{key: None}, **other)))


@KINDS
async def test_text_for_a_number_or_flag_is_refused(build: Build, kind: Kind) -> None:
    rig = build()
    for key, value in kind.sample.items():
        if isinstance(value, str):
            continue
        for text in ("null", "1", "true"):
            assert_untouched(rig, await rig.call(kind.tool, kind.args(**{key: text})))


# ---------------------------------------------------------------- refused before the question

BAD_VALUES: list[tuple[Kind, str, Any]] = [
    *[(VM, "name", v) for v in ("", "-a", "a_b", "a b", "a\n", "a." * 64 + "a")],
    *[(VM, "sockets", v) for v in (0, 65)],
    *[(VM, "balloon", v) for v in (-1, 8 * 1024 * 1024 + 1)],
    (CT, "swap", -1),
    *[
        (kind, key, value)
        for kind in (VM, CT)
        for key, value in [
            ("tags", "-a"),
            ("tags", "a=b"),
            ("tags", ";".join(f"t{i}" for i in range(33))),
            ("description", "x" * 1025),
            ("digest", "g" * 40),
            ("digest", "a" * 41),
            ("digest", ""),
            ("onboot", 1),
            ("cores", 0),
            ("cores", 1025),
            ("cores", True),
            ("cores", 1.5),
            ("memory", 15),
        ]
    ],
]


@pytest.mark.parametrize(("kind", "key", "value"), BAD_VALUES)
async def test_bad_value_is_refused_before_the_question(
    build: Build, kind: Kind, key: str, value: Any
) -> None:
    rig = build()
    extra = {"onboot": True, key: value} if key == "digest" else {key: value}
    assert_untouched(rig, await rig.call(kind.tool, kind.args(**extra)))


@KINDS
@pytest.mark.parametrize(
    "key",
    [
        "delete", "revert", "protection", "force", "skiplock", "args", "hookscript", "hostpci0",
        "lock", "mp0", "rootfs", "net0", "features", "lxc.apparmor.profile", "unprivileged",
        "hostname", "nameserver", "searchdomain",
    ],
)  # fmt: skip
async def test_other_keys_cannot_be_expressed(build: Build, kind: Kind, key: str) -> None:
    rig = build()
    result = await rig.call(kind.tool, kind.args(cores=2, **{key: "protection"}))
    assert_untouched(rig, result)
    assert error_of(result)["code"] == "invalid_input"


@KINDS
@pytest.mark.parametrize("extra", [{}, {"digest": "a" * 40}], ids=["nothing", "digest-only"])
async def test_nothing_to_change(build: Build, kind: Kind, extra: dict[str, Any]) -> None:
    rig = build()
    assert_untouched(rig, await rig.call(kind.tool, kind.args(**extra)))
    (record,) = rig.records()
    assert (record["outcome"], record["args"]["changed"]) == ("denied", [])


@KINDS
async def test_wrong_echo_and_allowlist(build: Build, kind: Kind) -> None:
    rig = build()
    wrong = {**kind.args(cores=2), "confirm": kind.echo.replace("update", "delete")}
    assert_untouched(rig, await rig.call(kind.tool, wrong))
    for allow in ({"allowed_vmids": [999]}, {"allowed_nodes": ["pve2"]}):
        limited = build(**allow)
        result = await limited.call(kind.tool, kind.args(cores=2))
        assert_untouched(limited, result)
        assert error_of(result)["code"] == "target_not_allowed"


@KINDS
@pytest.mark.parametrize("tier", ["read", "lifecycle"])
async def test_absent_below_the_destructive_tier(build: Build, kind: Kind, tier: str) -> None:
    rig = build(tier=tier)
    async with Client(rig.server, elicitation_callback=rig.ask) as client:
        assert kind.tool not in {t.name for t in (await client.list_tools()).tools}
    try:
        result: CallToolResult | None = await rig.call(kind.tool, kind.args(cores=2))
    except Exception:  # noqa: BLE001 - "unknown tool" may be a protocol error
        result = None
    assert result is None or result.is_error
    assert rig.prompts == []
    rig.fake.assert_no_requests()


# ---------------------------------------------------------------- confirmation and audit


@KINDS
@MODES
async def test_declined_sends_nothing_and_audits_names_only(
    build: Build, kind: Kind, mode: str
) -> None:
    rig = build()
    rig.approve = False
    result = await rig.call(kind.tool, kind.args(**kind.sample), mode=mode)
    assert error_of(result)["code"] == "declined"
    rig.fake.assert_no_requests()
    records = rig.records()
    assert records[-1]["outcome"] == "declined"
    assert all(r["args"]["changed"] == list(kind.sample) for r in records)
    assert MARKER not in rig.audit_path.read_text()


@KINDS
async def test_success_records_and_prompt_hold_no_text(build: Build, kind: Kind) -> None:
    rig = build()
    assert not (await rig.call(kind.tool, kind.args(**kind.sample))).is_error
    records = rig.records()
    assert [r["outcome"] for r in records][-1] == "success"
    assert all(r["args"] == {**kind.target, "changed": list(kind.sample)} for r in records)
    assert MARKER not in rig.audit_path.read_text()
    (prompt,) = rig.prompts
    assert f"cores={kind.sample['cores']}" in prompt
    assert "description" in prompt
    assert MARKER not in prompt
    assert "db02" not in prompt


@KINDS
async def test_client_without_elicitation_is_refused(build: Build, kind: Kind) -> None:
    rig = build()
    async with Client(rig.server) as client:
        result = await client.call_tool(kind.tool, kind.args(cores=2))
    assert error_of(result)["code"] == "declined"
    rig.fake.assert_no_requests()


# ---------------------------------------------------------------- upstream failures (A-5)


@KINDS
@pytest.mark.parametrize(("status", "unknown"), [(500, True), (403, False), (400, False)])
async def test_upstream_error_is_not_retried(
    build: Build, fake_pve: FakePVE, kind: Kind, status: int, unknown: bool
) -> None:
    rig = build()
    fake_pve.inject(Status(status, MARKER), path=kind.path)
    result = await rig.call(kind.tool, kind.args(cores=2))
    error = error_of(result)
    assert error.get("outcome_unknown", False) is unknown
    assert MARKER not in rig.audit_path.read_text()  # Proxmox text is not audited
    assert len(fake_pve.requests) == 1
    assert rig.records()[-1]["args"]["changed"] == ["cores"]


@KINDS
@pytest.mark.parametrize(
    ("key", "value"),
    [("tags", ""), ("tags", " ;, "), ("description", ""), ("description", "​‮")],
    ids=["tags-empty", "tags-separators", "description-empty", "description-invisible"],
)
async def test_prompt_says_a_value_is_cleared(
    build: Build, kind: Kind, key: str, value: str
) -> None:
    rig = build()
    assert not (await rig.call(kind.tool, kind.args(**{key: value}))).is_error
    assert body(rig.fake, kind) == {key: ""}
    (prompt,) = rig.prompts
    assert f"\nchanges: {key} (cleared)\n" in prompt
