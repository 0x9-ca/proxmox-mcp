"""QA cases shared by ``test_qemu_config.py`` and ``test_lxc_config.py`` (T-109, T-110).

Not collected by itself. Each test module defines the ``case`` fixture and imports
the ``test_*`` functions below. The developer suite (``test_config_update_dev.py``)
covers the closed schema, the body of an all-keys change, the keys no tool may set,
the pre-parse of ``description``, ``name`` and ``tags``, bad values, the declined
and nothing-to-change calls and upstream 400/403/500.

A value the parameter type refuses is answered by the SDK, before policy: there is
no SR-22 category (T-030 A-3), so the assertion is that the SDK's argument error
names that parameter. Everything policy or Proxmox refuses is asserted by category
and code.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx2
import pytest
from mcp.client.client import Client
from mcp_types import CallToolResult, ElicitRequestFormParams, ElicitResult, TextContent
from pydantic import SecretStr
from tests.fakes.canary import SecretCanary
from tests.fakes.fastbuild import fast_build
from tests.fakes.pve import FakePVE, Raise, Status, Timeout

from proxmox_mcp.audit import AuditLogger
from proxmox_mcp.auth import ApiToken, TokenId
from proxmox_mcp.client import ProxmoxClient
from proxmox_mcp.config import Settings
from proxmox_mcp.confirm import ElicitationConfirmer
from proxmox_mcp.guards import MutationGuard
from proxmox_mcp.policy import create_server, register_enabled
from proxmox_mcp.server import ServerClient
from proxmox_mcp.tools import REGISTRY

MARKER = "qa-cfg-marker-5b1e"
MIB_MAX = 8 * 1024 * 1024


@dataclass(frozen=True)
class Case:
    tool: str
    read_tool: str
    kind: str
    vmid: int
    noun: str
    bounds: Mapping[str, tuple[int, int]]
    """Integer parameter -> the smallest and largest value the tool accepts."""
    foreign: tuple[str, ...]
    """Settings of the other guest type."""

    @property
    def target(self) -> dict[str, Any]:
        return {"node": "pve1", "vmid": self.vmid}

    @property
    def echo(self) -> str:
        return f"update {self.noun} {self.vmid} on pve1"

    @property
    def path(self) -> str:
        return f"/nodes/pve1/{self.kind}/{self.vmid}/config"

    def args(self, **changes: Any) -> dict[str, Any]:
        return {**self.target, "confirm": self.echo, **changes}


@dataclass
class Rig:
    server: Any
    fake: FakePVE
    audit_path: Path
    prompts: list[str] = field(default_factory=list)

    async def _approve(self, context: Any, params: Any) -> ElicitResult:
        assert isinstance(params, ElicitRequestFormParams)
        self.prompts.append(params.message)
        return ElicitResult(action="accept", content={"approve": True})

    async def call(
        self, tool: str, args: dict[str, Any], *, elicitation: bool = True
    ) -> CallToolResult:
        callback = self._approve if elicitation else None
        async with Client(self.server, elicitation_callback=callback) as client:
            return await client.call_tool(tool, args)

    def puts(self, case: Case) -> list[dict[str, str]]:
        """The form bodies sent to the guest's configuration, one dict per PUT."""
        bodies = []
        for request in self.fake.calls("PUT", case.path):
            form = request.form()
            assert request.query == []
            assert all(len(values) == 1 for values in form.values()), form
            bodies.append({key: values[0] for key, values in form.items()})
        return bodies

    def records(self) -> list[dict[str, Any]]:
        if not self.audit_path.exists():
            return []
        return [json.loads(line) for line in self.audit_path.read_text().splitlines()]


Build = Callable[..., Rig]


@pytest.fixture
async def build(
    fake_pve: FakePVE, secret_canary: SecretCanary, tmp_path: Path
) -> AsyncIterator[Build]:
    """The production tools with the guard and confirmer, on the fake Proxmox."""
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
        token = ApiToken(
            token_id=TokenId(secret_canary.token_id), secret=SecretStr(secret_canary.secret)
        )
        with fast_build():
            api = ProxmoxClient(settings, token, transport=fake_pve.transport)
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
        return Rig(server, fake_pve, audit_path)

    yield make
    for api in clients:
        await api.aclose()


def ok(result: CallToolResult) -> dict[str, Any]:
    assert not result.is_error, result.content
    assert result.structured_content is not None
    return dict(result.structured_content)


def error_of(result: CallToolResult) -> dict[str, Any]:
    assert result.is_error
    assert result.structured_content is not None, result.content
    return dict(result.structured_content["error"])


def assert_refused_for(rig: Rig, result: CallToolResult, parameter: str) -> None:
    """The SDK refused *parameter* itself: nothing was asked, sent or changed."""
    assert result.is_error, result.structured_content
    assert result.structured_content is not None
    err = result.structured_content["error"]
    assert (err["category"], err["code"], err["field"]) == (
        "validation",
        "invalid_input",
        parameter,
    )
    (content,) = result.content
    assert isinstance(content, TextContent)
    assert "validation error" not in content.text
    assert rig.prompts == []
    rig.fake.assert_no_requests()


# ---------------------------------------------------------------- bounds (SR-09)


async def test_each_bound_itself_is_accepted_and_sent(build: Build, case: Case) -> None:
    rig = build()
    for key, limits in case.bounds.items():
        for value in limits:
            rig.fake.reset_requests()
            ok(await rig.call(case.tool, case.args(**{key: value})))
            assert rig.puts(case) == [{key: str(value)}]


async def test_one_step_past_a_bound_is_refused(build: Build, case: Case) -> None:
    rig = build()
    for key, (low, high) in case.bounds.items():
        for value in (low - 1, high + 1):
            assert_refused_for(rig, await rig.call(case.tool, case.args(**{key: value})), key)


async def test_longest_description_and_most_tags_are_accepted(build: Build, case: Case) -> None:
    rig = build()
    description = "d" * 1024
    tags = ";".join(f"t{i}" for i in range(32))
    ok(await rig.call(case.tool, case.args(description=description, tags=tags)))
    assert rig.puts(case) == [{"description": description, "tags": tags}]


# ---------------------------------------------------------------- digest


async def test_the_digest_from_the_read_tool_guards_the_change(build: Build, case: Case) -> None:
    rig = build()
    read = ok(await rig.call(case.read_tool, case.target))
    digest = read["config"]["digest"]

    ok(await rig.call(case.tool, case.args(cores=7, digest=digest)))
    guest = rig.fake.guest(case.vmid)
    assert guest.config["cores"] == "7"

    # The configuration has moved on, so the same digest must now stop the change.
    stale = await rig.call(case.tool, case.args(cores=9, digest=digest))
    error = error_of(stale)
    assert (error["category"], error["code"]) == ("upstream_error", "upstream_error")
    assert error["outcome_unknown"] is True  # a 500 does not say whether it applied
    assert guest.config["cores"] == "7"
    assert [put["digest"] for put in rig.puts(case)] == [digest, digest]  # never dropped
    assert rig.records()[-1]["outcome"] == "error"


async def test_a_sha256_digest_is_sent_unchanged(build: Build, case: Case) -> None:
    rig = build()
    digest = "AbCd" * 16
    await rig.call(case.tool, case.args(cores=2, digest=digest))
    assert rig.puts(case) == [{"cores": "2", "digest": digest}]


@pytest.mark.parametrize("digest", ["null", '{"a":1}', "a" * 39, "a" * 63])
async def test_an_unusable_digest_never_becomes_an_unguarded_change(
    build: Build, case: Case, digest: str
) -> None:
    """Dropping it (as the SDK does with ``null`` for ``str | None``) would lose the guard."""
    rig = build()
    result = await rig.call(case.tool, case.args(cores=2, digest=digest))
    assert_refused_for(rig, result, "digest")


# ---------------------------------------------------------------- what is sent and shown


async def test_text_cannot_add_a_key_to_the_request(build: Build, case: Case) -> None:
    rig = build()
    text = "x&protection=1&delete=protection\nprotection: 1\n&digest=" + "a" * 40
    rig.fake.guest(case.vmid).config["protection"] = 1
    ok(await rig.call(case.tool, case.args(description=text)))
    assert rig.puts(case) == [{"description": text}]
    assert rig.fake.guest(case.vmid).config["protection"] == 1


async def test_invisible_characters_are_not_sent(build: Build, case: Case) -> None:
    rig = build()
    text = "a\u202eb\x00c\u200bd\x1b[31me\nline\u2028two"
    ok(await rig.call(case.tool, case.args(description=text)))
    ((key, sent),) = rig.puts(case)[0].items()
    assert key == "description"
    assert sent.startswith("abcde\nline")
    assert not {"\u202e", "\x00", "\u200b", "\x1b", "\u2028"} & set(sent)


async def test_the_question_states_every_number_and_flag(build: Build, case: Case) -> None:
    rig = build()
    numbers = {key: low + 1 + i for i, (key, (low, _)) in enumerate(case.bounds.items())}
    ok(await rig.call(case.tool, case.args(onboot=False, **numbers)))
    (prompt,) = rig.prompts
    for key, value in numbers.items():
        assert f"{key}={value}" in prompt
    assert "onboot=false" in prompt
    assert "onboot=true" not in prompt


async def test_digest_and_echo_are_neither_shown_nor_audited(build: Build, case: Case) -> None:
    rig = build()
    digest = rig.fake.guest(case.vmid).config_record()["digest"]
    ok(await rig.call(case.tool, case.args(cores=2, digest=digest)))
    (prompt,) = rig.prompts
    audit = rig.audit_path.read_text()
    for text in (prompt, audit):
        assert digest not in text
        assert case.echo not in text
    assert "digest" not in prompt
    records = rig.records()
    assert records[-1]["outcome"] == "success"
    assert all(r["args"] == {**case.target, "changed": ["cores"]} for r in records)


# ---------------------------------------------------------------- refusals (SR-09, SR-31)


async def test_a_setting_of_the_other_guest_type_is_refused(build: Build, case: Case) -> None:
    for key in case.foreign:
        rig = build()
        error = error_of(await rig.call(case.tool, case.args(cores=2, **{key: 2})))
        assert (error["category"], error["code"]) == ("validation", "invalid_input")
        assert rig.prompts == []
        rig.fake.assert_no_requests()


REFUSALS: dict[str, tuple[dict[str, Any], dict[str, Any], bool, str, str, str]] = {
    # name: settings, argument overrides, client can ask, category, code, audit outcome
    "wrong-echo": ({}, {"confirm": "update 1"}, True, "validation", "invalid_input", "denied"),
    "allowlist": (
        {"allowed_vmids": [999]}, {}, True, "forbidden", "target_not_allowed", "denied",
    ),
    "cannot-ask": ({}, {}, False, "forbidden", "declined", "declined"),
    "rate-limit": (
        {"mutations_per_minute": 0}, {}, True, "rate_limited", "rate_limited", "rate_limited",
    ),
}  # fmt: skip


@pytest.mark.parametrize("name", list(REFUSALS))
async def test_a_refused_change_is_audited_with_key_names_only(
    build: Build, case: Case, name: str
) -> None:
    settings, override, can_ask, category, code, outcome = REFUSALS[name]
    rig = build(**settings)
    args = {**case.args(description=MARKER, cores=2), **override}
    error = error_of(await rig.call(case.tool, args, elicitation=can_ask))
    assert (error["category"], error["code"]) == (category, code)
    rig.fake.assert_no_requests()
    (record,) = rig.records()
    assert (record["outcome"], record["error_code"]) == (outcome, code)
    assert record["args"] == {**case.target, "changed": ["description", "cores"]}
    assert MARKER not in rig.audit_path.read_text()


# ---------------------------------------------------------------- lost answers (A-5)


@pytest.mark.parametrize(
    ("fault", "category", "code"),
    [
        (Timeout("read"), "timeout", "upstream_timeout"),
        (Raise(httpx2.ReadError("reset")), "upstream_error", "upstream_error"),
    ],
    ids=["read-timeout", "broken-connection"],
)
async def test_a_lost_answer_is_reported_as_unknown_and_not_resent(
    build: Build, case: Case, fault: Timeout | Raise, category: str, code: str
) -> None:
    rig = build()
    rig.fake.inject(fault, path=case.path)
    error = error_of(await rig.call(case.tool, case.args(cores=2)))
    assert (error["category"], error["code"]) == (category, code)
    assert error["outcome_unknown"] is True
    assert len(rig.fake.requests) == 1
    assert rig.records()[-1]["outcome"] == "error"


@pytest.mark.parametrize(
    ("status", "category", "code"),
    [(401, "forbidden", "auth_failed"), (404, "not_found", "not_found")],
)
async def test_a_definite_refusal_by_proxmox_is_not_unknown(
    build: Build, case: Case, status: int, category: str, code: str
) -> None:
    rig = build()
    rig.fake.inject(Status(status), path=case.path)
    error = error_of(await rig.call(case.tool, case.args(cores=2)))
    assert (error["category"], error["code"]) == (category, code)
    assert "outcome_unknown" not in error
    assert len(rig.fake.requests) == 1
