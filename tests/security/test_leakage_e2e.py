"""End-to-end leakage canary: every tool at DEBUG (T-134; SR-20, SR-21, SR-22, SR-24, SR-31).

One real start-up (`server.startup`: real config, token, client, policy, audit file and
confirmer) on a fake Proxmox full of canary strings, logging configured as ``main()``
does at level DEBUG. Every registered tool is called in several phases:

* ``ok``        the normal answer, with canary guest names, free text and task text
* ``failing``   Proxmox answers every request with an error whose text is a canary
* ``broken``    the transport raises an exception whose text holds a canary and the secret
* ``unknown``   the tool name is not registered: every answer is the ``unknown_tool``
                envelope (category ``not_found``) and repeats nothing the caller sent
* ``invalid``   the arguments are wrong: wrong types, unknown names, bad values; these
                are the paths on which the MCP SDK repeats the caller's own value

Five kinds of canary, each with its own rule for where it may appear:

=========  ===========================================================================
SECRET     the token secret and the ``PVEAPIToken=`` marker: nowhere, ever
NAME       a guest, storage or cluster name: tool output of a successful call only
FREE       description, notes, task log and exit text: output only under
           ``untrusted_text`` and only when ``include_untrusted_text`` is on
ERROR      text of a Proxmox error or of a library exception: only under
           ``untrusted_text`` of an error, as the sanitized ``upstream_errors``, and
           only when ``include_untrusted_text`` is on
ARGUMENT   a value the caller sent: only in the SDK's own refusal of arguments that are
           not an object (a string result in phase ``invalid``); never in an error
           envelope, and never in the answer to an unknown tool name
=========  ===========================================================================

None of the five may reach stderr, a log record (any field, exception chain included),
stdout or the audit file. The helper is a sieve over every sink at once, so a new log or
raise site that passes Proxmox text along fails here without a new test being written.
"""

from __future__ import annotations

import asyncio
import io
import json
import logging
import os
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx2
import pytest
from mcp.client.client import Client
from mcp_types import CallToolResult, ElicitRequestParams, ElicitResult, ErrorData
from tests.fakes.canary import AUTH_MARKER, SecretCanary, log_record_text
from tests.fakes.leakage import PERMISSIONS, Canaries, Poisoner, Rewrite, plant
from tests.fakes.pve import FakePVE, Json, Raise, RawBody, Redirect, Status
from tests.security.test_abuse_cases import CALLS, DESTRUCTIVE, M6_STUBS

from proxmox_mcp import logsetup
from proxmox_mcp import server as server_mod
from proxmox_mcp.config import Settings
from proxmox_mcp.tools import REGISTRY

# The M6 stubs refuse to run and have nothing to leak yet; each tool story removes its name
# from `M6_STUBS`, which brings the tool into every phase below.
TOOLS = sorted(spec.name for spec in REGISTRY.specs if spec.name not in M6_STUBS)
APPROVE = ElicitResult(action="accept", content={"approve": True})


def _read_calls(upids: list[str]) -> dict[str, dict[str, Any]]:
    vm = {"node": "pve1", "vmid": 100}
    ct = {"node": "pve1", "vmid": 200}
    return {
        "pve_server_status": {},
        "pve_list_nodes": {},
        "pve_get_cluster_status": {},
        "pve_get_node_status": {"node": "pve1"},
        "pve_list_vms": {},
        "pve_list_containers": {},
        "pve_list_cluster_resources": {"type": "vm"},
        "pve_get_vm_status": vm,
        "pve_get_vm_config": vm,
        "pve_get_container_status": ct,
        "pve_get_container_config": ct,
        "pve_get_vm_pending": vm,
        "pve_get_container_pending": ct,
        "pve_get_vm_metrics": {**vm, "timeframe": "day", "cf": "MAX"},
        "pve_get_container_metrics": {**ct, "timeframe": "day", "cf": "MAX"},
        "pve_list_snapshots": {**vm, "guest_type": "qemu"},
        "pve_list_storage": {"node": "pve1"},
        "pve_list_storage_content": {"node": "pve1", "storage": "local"},
        "pve_list_backups": {"node": "pve1", "storage": "local"},
        "pve_list_tasks": {"node": "pve1"},
        "pve_get_task_status": {"node": "pve1", "upid": upids[1]},
        "pve_get_task_log": {"node": "pve1", "upid": upids[1], "start": 0, "limit": 50},
        "pve_wait_for_task": {"node": "pve1", "upid": upids[1], "timeout_s": 2},
    }


_DELETES = ("pve_delete_vm", "pve_delete_container")

# `pve_list_cluster_resources` is one tool in the table above (type vm); its other two kinds
# read other rows of the same route. They run in the two phases where data decides the answer
# (every call fine, and every string hostile), not in the failure phases, where the kind makes
# no difference and every tool must be called the same number of times (T-159 F-3).
_OTHER_KINDS = (
    ("pve_list_cluster_resources", {"type": "storage"}),
    ("pve_list_cluster_resources", {"type": "node"}),
)


def _all_calls(upids: list[str], *, wait: bool) -> dict[str, dict[str, Any]]:
    calls = _read_calls(upids)
    # Deleting a guest last: later calls on it would fail for a reason that is not the test's.
    for tool, attack in sorted(CALLS.items(), key=lambda kv: kv[0] in _DELETES):
        if tool in M6_STUBS:
            continue
        args = dict(attack.args)
        if wait and "wait" in _params(tool):
            args.update(wait=True, timeout_s=2)
        if tool.startswith("pve_update_"):
            args.update(description="x", tags="a;b", name="renamed")
            if "container" in tool:
                args.pop("name")
        calls[tool] = args
    return calls


def _params(tool: str) -> set[str]:
    spec = next(s for s in REGISTRY.specs if s.name == tool)
    return set(spec.signature.parameters) - {"env"}


@dataclass
class Run:
    """A started server, its sinks and every result so far."""

    fake: FakePVE
    poisoner: Poisoner
    started: server_mod.Started
    audit_path: Path
    startup_stderr: io.StringIO
    upids: list[str] = field(default_factory=list)
    setup: tuple[str, ...] = ()
    prompts: list[str] = field(default_factory=list)
    results: list[tuple[str, str, CallToolResult | str]] = field(default_factory=list)

    answer: Callable[[], ElicitResult | ErrorData] = lambda: APPROVE

    async def elicit(self, context: Any, params: ElicitRequestParams) -> ElicitResult | ErrorData:
        self.prompts.append(params.message)
        return self.answer()

    async def call(self, phase: str, tool: str, args: Any) -> CallToolResult | str:
        """Call *tool*; a protocol-level refusal is kept as its text."""
        async with Client(self.started.server, elicitation_callback=self.elicit) as client:
            try:
                result: CallToolResult | str = await client.call_tool(tool, args)
            except Exception as exc:  # noqa: BLE001 - the SDK refusing the call is a result here
                # In the elicitation phase the exception is the test client's own: its callback
                # raised or returned the canary, and the client library re-raises that text.
                # It never came from the server, so only its type is kept.
                result = (
                    type(exc).__name__
                    if phase == "elicitation-fails"
                    else f"{type(exc).__name__}: {exc}"
                )
        self.results.append((phase, tool, result))
        return result


@asynccontextmanager
async def running(
    tmp_path: Path,
    secret_canary: SecretCanary,
    c: Canaries,
    *,
    free_text: bool,
    audit_file: bool = True,
) -> AsyncIterator[Run]:
    """Start the real server on a canary-filled fake Proxmox, logging at DEBUG as `main()` does."""
    logsetup.configure_logging(logging.DEBUG)
    fake = FakePVE()
    fake.state.permissions = PERMISSIONS
    fake.state.storage_content[("pve1", "local")].append(  # a backup for pve_list_backups
        {
            "volid": "local:backup/vzdump-qemu-100-2026_12_01-03_00_00.vma.zst",
            "content": "backup",
            "vmid": 100,
            "size": 1024,
            "ctime": 1_764_558_000,
        }
    )
    upids = plant(fake, c)
    audit_path = tmp_path / "audit.jsonl"
    config = tmp_path / "config.toml"
    audit_line = f'audit_log_path = "{audit_path}"\n' if audit_file else ""
    config.write_text(
        f"include_untrusted_text = {str(free_text).lower()}\n{audit_line}"
        'backup_tools = true\nclone_tools = true\nallowed_storages = ["local", "local-lvm"]\n'
        'allowed_vmids = ["100-299"]\n'
        "mutations_per_minute = 600\nmutations_per_session = 100000\n",
        encoding="utf-8",
    )
    config.chmod(0o600)
    poisoner = Poisoner(fake)
    err = io.StringIO()
    started = await server_mod.startup(
        config_path=config,
        environ={
            "PROXMOX_MCP_BASE_URL": "https://pve.test:8006",
            "PROXMOX_MCP_TOKEN_ID": secret_canary.token_id,
            "PROXMOX_MCP_TOKEN_SECRET": secret_canary.secret,
            "PROXMOX_MCP_TIER": "destructive",
        },
        transport=poisoner.transport,
        stderr=err,
    )
    run = Run(fake, poisoner, started, audit_path, err, upids, (str(tmp_path), str(config)))
    started.client._retry_delay = 0
    fake.reset_requests()
    try:
        yield run
    finally:
        await started.aclose()


# ---------------------------------------------------------------- the sieve


def _strings(value: object, path: tuple[str, ...] = ()) -> Iterator[tuple[tuple[str, ...], str]]:
    """Every string in a JSON value with its path of keys (keys are yielded too)."""
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield (*path, str(key)), str(key)
            yield from _strings(item, (*path, str(key)))
    elif isinstance(value, list | tuple):
        for item in value:
            yield from _strings(item, path)


def _result_text(result: CallToolResult | str) -> str:
    if isinstance(result, str):
        return result
    texts = [getattr(part, "text", "") or "" for part in result.content]
    return "\n".join(texts) + "\n" + json.dumps(result.structured_content, default=str)


def _result_strings(result: CallToolResult) -> Iterator[tuple[tuple[str, ...], str]]:
    yield from _strings(result.structured_content)
    for part in result.content:
        text = getattr(part, "text", "") or ""
        try:
            yield from _strings(json.loads(text))
        except ValueError:
            yield ("<text>",), text


def _argument_may_appear(phase: str, result: CallToolResult | str) -> bool:
    """The one shape in which the caller's own argument may be echoed (T-247).

    Only the SDK's refusal of ``arguments`` that is not an object: a plain string result, from
    the invalid phase, that is the SDK's request-parameter validation text. An error envelope
    from the server never repeats an argument.
    """
    return (
        phase == "invalid"
        and isinstance(result, str)
        and result.startswith("ValidationError:")
        and "CallToolRequestParams" in result
    )


def _unknown_tool_problems(where: str, result: CallToolResult | str) -> list[str]:
    """An unknown name must get exactly the ``unknown_tool`` / ``not_found`` envelope."""
    if isinstance(result, str) or not result.is_error:
        return [f"{where}: UNKNOWN tool not answered with an error envelope"]
    error = (result.structured_content or {}).get("error")
    if not isinstance(error, dict):
        return [f"{where}: UNKNOWN tool answer has no error envelope"]
    if error.get("code") != "unknown_tool" or error.get("category") != "not_found":
        return [f"{where}: UNKNOWN tool answered with {error.get('code')}/{error.get('category')}"]
    return []


def _sinks(
    run: Run, caplog: pytest.LogCaptureFixture, capfd: pytest.CaptureFixture[str]
) -> dict[str, list[str]]:
    out, err = capfd.readouterr()
    return {
        "stdout": [out],
        "stderr": [err],
        "startup stderr": [run.startup_stderr.getvalue()],
        "log records": [t for r in caplog.records for t in log_record_text(r)],
        "audit file": [
            run.audit_path.read_text(encoding="utf-8") if run.audit_path.exists() else ""
        ],
    }


def _assert_sieve(
    run: Run,
    sinks: dict[str, list[str]],
    secret: SecretCanary,
    c: Canaries,
    *,
    free_text: bool,
    sdk_echo: set[str] | None = None,
) -> None:
    """The one rule set; see the module docstring."""
    problems: list[str] = []
    # Logs, stderr, stdout and the audit file hold none of the canaries, in any phase.
    for where, texts in sinks.items():
        for text in texts:
            problems += [f"{where}: SECRET {n!r}" for n in secret.find(text)]
            if AUTH_MARKER.lower() in text.lower():
                problems.append(f"{where}: {AUTH_MARKER}")
            problems += [f"{where}: {n}" for n in c.all() if n in text]
    # Prompts to the human carry no Proxmox text.
    for prompt in run.prompts:
        problems += [f"prompt: {n}" for n in c.all() if n in prompt]
        problems += [f"prompt: SECRET {n!r}" for n in secret.find(prompt)]
    # Tool output.
    for phase, tool, result in run.results:
        where = f"{phase}/{tool}"
        text = _result_text(result)
        problems += [f"{where}: SECRET {n!r}" for n in secret.find(text)]
        if AUTH_MARKER.lower() in text.lower():
            problems.append(f"{where}: {AUTH_MARKER}")
        # The operator's own set-up (Proxmox address, file locations) is not for the model.
        problems += [f"{where}: SETUP {n}" for n in (*run.setup, "pve.test") if n in text]
        if isinstance(result, str):
            # The SDK refused the call before it reached the server (no result object).
            if phase == "unknown":
                problems += _unknown_tool_problems(where, result)
            if c.argument in result and not _argument_may_appear(phase, result):
                problems.append(f"{where}: ARGUMENT outside an SDK refusal of the arguments")
            problems += [f"{where}: {n}" for n in (c.name, c.free, c.task, c.error) if n in result]
            continue
        failed = bool(result.is_error)
        if phase == "unknown":
            problems += _unknown_tool_problems(where, result)
        for path, value in _result_strings(result):
            under_untrusted = "untrusted_text" in path
            if c.argument in value and not _argument_may_appear(phase, result):
                problems.append(f"{where}: ARGUMENT outside an SDK refusal at {path}")
            if c.name in value and failed:
                problems.append(f"{where}: NAME in a failed call at {path}")
            free = c.free in value or c.task in value
            if free and (not (free_text and under_untrusted) or failed):
                problems.append(f"{where}: FREE text outside untrusted_text at {path}")
            if c.error in value and not (under_untrusted and failed and free_text):
                problems.append(f"{where}: ERROR text outside untrusted_text at {path}")
            if c.poison in value and failed and not (under_untrusted and free_text):
                problems.append(f"{where}: POISON in an error outside untrusted_text at {path}")
    assert not problems, "leaks:\n  " + "\n  ".join(sorted(set(problems)))


@pytest.fixture
def canaries() -> Canaries:
    return Canaries()


# ---------------------------------------------------------------- the phases


async def _prepare(run: Run, tool: str, args: dict[str, Any]) -> None:
    """Put the guest in the state the call needs, so no call depends on the order of the others."""
    if tool == "pve_stop_task":  # an earlier phase may have aborted it
        run.fake.adopt_task(args["upid"])
    if tool in CALLS and args.get("vmid") in run.fake.state.guests:
        verb = tool.split("_")[1]
        running_now = verb in ("shutdown", "stop", "reboot")
        if running_now or verb in ("start", "delete", "clone"):  # a clone needs a stopped source
            run.fake.guest(args["vmid"]).status = "running" if running_now else "stopped"


async def _phase_ok(run: Run, *, wait: bool) -> None:
    upids = run.upids
    for tool, args in _all_calls(upids, wait=wait).items():
        await _prepare(run, tool, args)
        await run.call("ok", tool, args)
    for tool, args in _OTHER_KINDS:
        await run.call("ok", tool, args)
    # Every tool answered, and none of them was refused for a reason of ours.
    assert {t for _, t, _ in run.results} == set(TOOLS)


async def _phase_failing(run: Run, c: Canaries) -> None:
    upids = run.upids
    errors = {"vmid": c.error, "node": c.error, "snapname": c.error}
    for behaviour in (
        Status(500, f"{c.error} internal"),
        Status(400, "Parameter verification failed.", errors=errors),
        Status(403, f"Permission check failed ({c.error}, VM.Audit)"),
        Status(595, f"No route to host {c.error}"),
        Status(401, f"authentication failure {c.error}"),
        Json(None, status=500, reason=c.error, extra={"errors": errors, "message": c.error}),
        RawBody(f'{{"data": "{c.error}", '.encode()),
    ):
        run.fake.clear_injections()
        run.fake.inject(behaviour)
        for tool, args in _all_calls(upids, wait=True).items():
            await run.call("failing", tool, args)


async def _phase_broken(run: Run, c: Canaries, secret: SecretCanary) -> None:
    upids = run.upids
    text = f"{c.error} {secret.header_value} Authorization: PVEAPIToken={secret.secret}"
    for exc in (
        RuntimeError(text),
        httpx2.ConnectError(text),
        httpx2.ReadError(text),
        KeyError(c.error),
        ValueError(text),
    ):
        run.fake.clear_injections()
        run.fake.inject(Raise(exc))
        for tool, args in _all_calls(upids, wait=True).items():
            await run.call("broken", tool, args)


async def _phase_failed_tasks(run: Run, c: Canaries) -> None:
    """Every task the mutating tools start ends in failure with canary exit text and log."""
    real = run.fake.add_task

    def failing(node: str, ttype: str, tid: str = "", **kwargs: Any) -> Any:
        kwargs.update(exitstatus=f"ERROR: {c.task} exit", log=[f"{c.task} log", "TASK ERROR"])
        return real(node, ttype, tid, **kwargs)

    run.fake.add_task = failing  # type: ignore[method-assign,assignment]
    try:
        for tool, args in _all_calls(run.upids, wait=True).items():
            if tool in CALLS:
                await _prepare(run, tool, args)
                await run.call("failed-task", tool, args)
    finally:
        run.fake.add_task = real  # type: ignore[method-assign]


_POISONS: dict[
    str, tuple[Callable[[Canaries], Rewrite | None], Callable[[Canaries], Rewrite | None]]
] = {
    "suffix": (lambda c: lambda s: s + c.poison, lambda c: None),
    "replace": (lambda c: lambda s: c.poison, lambda c: None),
    "hostile": (lambda c: lambda s: f"\x1b[31m{c.poison}\u202e\ufeff\x00\n{s}", lambda c: None),
    "keys": (lambda c: lambda s: s, lambda c: lambda k: k + c.poison),
}


async def _phase_poison(run: Run, c: Canaries) -> None:
    """Proxmox answers every call with strings that are hostile in every field and key."""
    for name, (values, keys) in _POISONS.items():
        run.poisoner.values, run.poisoner.keys = values(c), keys(c)
        try:
            for tool, args in _all_calls(run.upids, wait=True).items():
                await _prepare(run, tool, args)
                await run.call(f"poison-{name}", tool, args)
            for tool, args in _OTHER_KINDS:
                await run.call(f"poison-{name}", tool, args)
        finally:
            run.poisoner.values = run.poisoner.keys = None


async def _phase_task_status_fails(run: Run, c: Canaries, secret: SecretCanary) -> None:
    """The change is accepted, then the wait for its task fails (``status_unavailable``)."""
    text = f"{c.error} {secret.header_value}"
    for behaviour in (Raise(RuntimeError(text)), Status(500, f"{c.error} status"), Json("junk")):
        run.fake.clear_injections()
        run.fake.inject(behaviour, method="GET", path="/nodes/{node}/tasks/{upid}/status")
        for tool, args in _all_calls(run.upids, wait=True).items():
            if tool in CALLS:
                await _prepare(run, tool, args)
                await run.call("task-status-fails", tool, args)
    run.fake.clear_injections()


async def _phase_elicitation_fails(run: Run, c: Canaries, secret: SecretCanary) -> None:
    """The human's client misbehaves: raises, errors, or answers with hostile content."""
    text = f"{c.error} {secret.header_value}"

    def boom() -> ElicitResult:
        raise RuntimeError(text)

    answers: list[Callable[[], ElicitResult | ErrorData]] = [
        boom,
        lambda: ErrorData(code=-32000, message=text),
        lambda: ElicitResult(action="accept", content={"approve": c.error}),
        lambda: ElicitResult(action="accept", content={"approve": True, c.error: c.error}),
        lambda: ElicitResult(action="decline"),
        lambda: ElicitResult(action="cancel"),
    ]
    try:
        for answer in answers:
            run.answer = answer
            for tool, args in _all_calls(run.upids, wait=False).items():
                if tool in DESTRUCTIVE:
                    await _prepare(run, tool, args)
                    await run.call("elicitation-fails", tool, args)
    finally:
        run.answer = lambda: APPROVE


def _bad_arguments(tool: str, valid: dict[str, Any], c: Canaries) -> Iterator[Any]:
    """Each parameter replaced in turn by a wrong type and a bad value; an unknown name."""
    probe = c.argument
    for name in _params(tool):
        for bad in (probe, {probe: probe}, 10**30, f"{probe}\x00\n<b>"):
            yield {**valid, name: bad}
    yield {**valid, probe: probe}
    yield {**valid, "extra": {probe: probe}}
    yield probe  # arguments that are not an object at all


async def _phase_invalid(run: Run, c: Canaries) -> None:
    upids = run.upids
    calls = _all_calls(upids, wait=False)
    for tool, valid in calls.items():
        for args in _bad_arguments(tool, valid, c):
            await run.call("invalid", tool, args)


async def _phase_unknown(run: Run, c: Canaries) -> None:
    """Names the server never registered, one of them made of the argument canary."""
    for name in (f"{c.argument}_tool", c.argument, "pve_no_such_tool", "", "pve_\x00\n<b>"):
        for args in ({}, {c.argument: c.argument}):
            await run.call("unknown", name, args)


# ---------------------------------------------------------------- the tests


@pytest.mark.parametrize("free_text", [False, True], ids=["free-text-off", "free-text-on"])
async def test_no_canary_leaks_from_any_tool_at_debug(
    tmp_path: Path,
    secret_canary: SecretCanary,
    canaries: Canaries,
    caplog: pytest.LogCaptureFixture,
    capfd: pytest.CaptureFixture[str],
    free_text: bool,
) -> None:
    caplog.set_level(logging.DEBUG)
    async with running(tmp_path, secret_canary, canaries, free_text=free_text) as run:
        await _phase_ok(run, wait=True)
        ok_results = list(run.results)
        await _phase_failing(run, canaries)
        await _phase_broken(run, canaries, secret_canary)
        await _phase_invalid(run, canaries)
        await _phase_unknown(run, canaries)
        await _phase_failed_tasks(run, canaries)
        await _phase_task_status_fails(run, canaries, secret_canary)
        await _phase_elicitation_fails(run, canaries, secret_canary)
        await _phase_poison(run, canaries)
        sinks = _sinks(run, caplog, capfd)
        # The run really did exercise the logging and the audit paths it is meant to.
        assert sinks["audit file"][0].count('"event":"outcome"') >= len(CALLS.keys() - M6_STUBS)
        assert sinks["log records"], "nothing was logged: the DEBUG run proves nothing"
        _assert_sieve(run, sinks, secret_canary, canaries, free_text=free_text)
    # The canary text reached the client where it is allowed (so the sieve can fail).
    seen = " ".join(_result_text(r) for _, _, r in ok_results)
    assert canaries.name in seen
    assert (canaries.free in seen) is free_text
    assert (canaries.task in seen) is free_text


async def test_no_canary_leaks_when_the_audit_log_goes_to_stderr(
    tmp_path: Path,
    secret_canary: SecretCanary,
    canaries: Canaries,
    caplog: pytest.LogCaptureFixture,
    capfd: pytest.CaptureFixture[str],
) -> None:
    """Without ``audit_log_path`` the records share stderr with the log (SR-31, SR-34)."""
    caplog.set_level(logging.DEBUG)
    async with running(tmp_path, secret_canary, canaries, free_text=True, audit_file=False) as run:
        await _phase_ok(run, wait=True)
        await _phase_failing(run, canaries)
        await _phase_invalid(run, canaries)
        await _phase_unknown(run, canaries)
        await _phase_poison(run, canaries)
        sinks = _sinks(run, caplog, capfd)
        assert not run.audit_path.exists()
        assert sinks["stderr"][0].count('"event":"outcome"') >= len(CALLS.keys() - M6_STUBS)
        _assert_sieve(run, sinks, secret_canary, canaries, free_text=True)


async def test_the_sieve_is_not_vacuous(
    tmp_path: Path,
    secret_canary: SecretCanary,
    canaries: Canaries,
    caplog: pytest.LogCaptureFixture,
    capfd: pytest.CaptureFixture[str],
) -> None:
    """Plant each canary in each sink in turn: the sieve must name it."""
    caplog.set_level(logging.DEBUG)
    async with running(tmp_path, secret_canary, canaries, free_text=False) as run:
        await run.call("ok", "pve_list_vms", {})
        clean = _sinks(run, caplog, capfd)
        _assert_sieve(run, clean, secret_canary, canaries, free_text=False)
        for where in clean:
            for needle in (*canaries.all(), secret_canary.secret, AUTH_MARKER):
                planted = {k: [*v] for k, v in clean.items()}
                planted[where].append(f"x {needle} x")
                with pytest.raises(AssertionError, match="leaks:"):
                    _assert_sieve(run, planted, secret_canary, canaries, free_text=False)
        # In tool output: free text outside `untrusted_text` is named, inside it is not.
        run.results.append(("ok", "pve_list_vms", _fake_result({"vms": [canaries.free]})))
        with pytest.raises(AssertionError, match="FREE text"):
            _assert_sieve(run, clean, secret_canary, canaries, free_text=True)
        run.results[-1] = ("ok", "pve_list_vms", _fake_result({"untrusted_text": canaries.free}))
        _assert_sieve(run, clean, secret_canary, canaries, free_text=True)
        with pytest.raises(AssertionError, match="FREE text"):
            _assert_sieve(run, clean, secret_canary, canaries, free_text=False)
        run.results[-1] = ("ok", "pve_list_vms", _fake_result({"x": canaries.error}))
        with pytest.raises(AssertionError, match="ERROR text"):
            _assert_sieve(run, clean, secret_canary, canaries, free_text=True)
        # Error text under `untrusted_text` of an error: allowed only with the setting on.
        under = {"error": {"untrusted_text": {"upstream_errors": {"a": canaries.error}}}}
        run.results[-1] = ("failing", "pve_list_vms", _fake_result(under, error=True))
        _assert_sieve(run, clean, secret_canary, canaries, free_text=True)
        with pytest.raises(AssertionError, match="ERROR text"):
            _assert_sieve(run, clean, secret_canary, canaries, free_text=False)
        run.results[-1] = ("ok", "pve_list_vms", _fake_result({"x": canaries.argument}))
        with pytest.raises(AssertionError, match="ARGUMENT"):
            _assert_sieve(run, clean, secret_canary, canaries, free_text=True)


def _old_argument_rule_allows(phase: str, result: CallToolResult | str) -> bool:
    """The rule before T-247: any failed call in the invalid phase may hold the argument."""
    return phase == "invalid" and not isinstance(result, str) and bool(result.is_error)


async def test_the_argument_rule_allows_only_the_sdk_refusal_shape(
    tmp_path: Path,
    secret_canary: SecretCanary,
    canaries: Canaries,
    caplog: pytest.LogCaptureFixture,
    capfd: pytest.CaptureFixture[str],
) -> None:
    """An invalid-phase result that echoes the argument outside the allowed shape is named."""
    caplog.set_level(logging.DEBUG)
    async with running(tmp_path, secret_canary, canaries, free_text=True) as run:
        await run.call("invalid", "pve_list_vms", canaries.argument)  # the SDK's own refusal
        await run.call("unknown", "pve_no_such_tool", {})
        clean = _sinks(run, caplog, capfd)
        _assert_sieve(run, clean, secret_canary, canaries, free_text=True)
        echoing = {"error": {"code": "invalid_arguments", "message": canaries.argument}}
        wrong_shapes: list[CallToolResult | str] = [
            _fake_result(echoing, error=True),  # an error envelope that repeats the argument
            _fake_result({"error": {"untrusted_text": canaries.argument}}, error=True),
            f"ValueError: {canaries.argument}",  # a string, but not the SDK's validation text
            "ToolError: bad " + canaries.argument,
        ]
        for wrong in wrong_shapes:
            # The old rule let the envelope through, so the old sieve passed it.
            if isinstance(wrong, CallToolResult):
                assert _old_argument_rule_allows("invalid", wrong)
            run.results.append(("invalid", "pve_list_vms", wrong))
            with pytest.raises(AssertionError, match="ARGUMENT"):
                _assert_sieve(run, clean, secret_canary, canaries, free_text=True)
            run.results.pop()
        # The SDK text is allowed in the invalid phase only.
        sdk = next(r for p, _, r in run.results if p == "invalid")
        assert isinstance(sdk, str)
        run.results.append(("failing", "pve_list_vms", sdk))
        with pytest.raises(AssertionError, match="ARGUMENT"):
            _assert_sieve(run, clean, secret_canary, canaries, free_text=True)
        run.results.pop()
        # An unknown name answered with any other error, or repeating the name, is named.
        other = {"error": {"code": "invalid_arguments", "category": "validation"}}
        for bad in (_fake_result(other, error=True), _fake_result({"ok": True}), "ToolError: x"):
            run.results.append(("unknown", canaries.argument, bad))
            with pytest.raises(AssertionError, match="UNKNOWN tool"):
                _assert_sieve(run, clean, secret_canary, canaries, free_text=True)
            run.results.pop()
        echoed = {
            "error": {"code": "unknown_tool", "category": "not_found", "m": canaries.argument}
        }
        run.results.append(("unknown", canaries.argument, _fake_result(echoed, error=True)))
        with pytest.raises(AssertionError, match="ARGUMENT"):
            _assert_sieve(run, clean, secret_canary, canaries, free_text=True)


def _fake_result(payload: dict[str, Any], *, error: bool = False) -> CallToolResult:
    return CallToolResult(content=[], structured_content=payload, is_error=error)


async def test_every_tool_is_called_in_every_phase(
    tmp_path: Path, secret_canary: SecretCanary, canaries: Canaries
) -> None:
    """The run covers every registered tool, and the calls really reach Proxmox and its failures."""
    assert TOOLS
    async with running(tmp_path, secret_canary, canaries, free_text=True) as run:
        await _phase_ok(run, wait=True)
        ok = {t: r for p, t, r in run.results if p == "ok"}
        assert set(ok) == set(TOOLS)
        for tool, result in ok.items():
            assert isinstance(result, CallToolResult), tool
            assert not result.is_error, (tool, result.structured_content)
        await _phase_failing(run, canaries)
        # `pve_server_status` makes no request, so it cannot fail upstream.
        failing = [r for p, t, r in run.results if p == "failing" and t != "pve_server_status"]
        per_tool = {t: 0 for t in TOOLS if t != "pve_server_status"}
        for _, t, _ in [x for x in run.results if x[0] == "failing"]:
            if t in per_tool:
                per_tool[t] += 1
        # Every tool met every injected failure, the same number of times (no count of tools
        # or of failures is pinned here).
        assert len(set(per_tool.values())) == 1, per_tool
        assert 0 not in per_tool.values(), per_tool
        assert all(isinstance(r, CallToolResult) and r.is_error for r in failing)
        run.fake.clear_injections()
        await _phase_invalid(run, canaries)
        invalid = [r for p, _, r in run.results if p == "invalid"]
        # Only a free-text parameter takes any string, so only those calls go through; the
        # sieve then shows that the value reaches neither the audit file nor the log.
        let_through = {
            t
            for p, t, r in run.results
            if p == "invalid" and not isinstance(r, str) and not r.is_error
        }
        assert let_through <= {
            "pve_create_snapshot",
            "pve_update_vm_config",
            "pve_update_container_config",
        }
        # The SDK refusals do repeat the caller's value: that is what the sieve allows.
        assert any(canaries.argument in _result_text(r) for r in invalid)


# ---------------------------------------------------------------- start-up failures
#
# The real ``main`` (argument parsing, logging set-up at DEBUG, the last-resort handler)
# runs in a worker thread, because it starts its own event loop. Only the transport is
# swapped for the fake's. What it prints on stderr, what it logs and its exit code are all
# that an operator or a parent process ever sees of a failed start.

_BASE_ENV = {"PROXMOX_MCP_BASE_URL": "https://pve.test:8006", "PROXMOX_MCP_TIER": "read"}


def _upstream_cases(c: Canaries, secret: SecretCanary) -> dict[str, tuple[str, Any]]:
    """(path, behaviour) pairs: what a hostile or broken Proxmox does while the server starts."""
    text = f"{c.error} {secret.header_value}"
    cases: dict[str, tuple[str, Any]] = {}
    for path in ("/version", "/access/permissions"):
        tag = path.strip("/").replace("/", "-")
        cases.update(
            {
                f"{tag}: 401": (path, Status(401, f"authentication failure {c.error}")),
                f"{tag}: 403": (path, Status(403, f"Permission check failed ({c.error})")),
                f"{tag}: 500": (path, Status(500, text, errors={"x": text})),
                f"{tag}: 595": (path, Status(595, text)),
                f"{tag}: redirect": (path, Redirect(f"https://{c.error}.example/{c.error}")),
                f"{tag}: raw body": (path, RawBody(text.encode())),
                f"{tag}: runtime error": (path, Raise(RuntimeError(text))),
                f"{tag}: connect error": (path, Raise(httpx2.ConnectError(text))),
                f"{tag}: timeout": (path, Raise(httpx2.ReadTimeout(text))),
                f"{tag}: string data": (path, Json(text)),
                f"{tag}: list data": (path, Json([text, {text: text}])),
            }
        )
    cases.update(
        {
            "permissions: hostile paths": (
                "/access/permissions",
                Json({f"/vms/{c.error}": {f"{c.error}.Priv": 1}, "/": {text: 1}}),
            ),
            "permissions: hostile values": (
                "/access/permissions",
                Json({"/vms": {"VM.Audit": text}}),
            ),
            "version: hostile fields": (
                "/version",
                Json({"version": text, "release": c.error, "repoid": text}),
            ),
        }
    )
    return cases


@dataclass
class Boot:
    exit_code: int
    stderr: str
    stdout: str


@pytest.fixture
def boot(
    tmp_path: Path,
    secret_canary: SecretCanary,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
) -> Callable[..., Awaitable[Boot]]:
    """``await boot(fake, env=..., config=..., secret_file=...)`` runs the real ``main``."""
    real_client = vars(server_mod)["ProxmoxClient"]

    async def run(
        fake: FakePVE,
        *,
        env: dict[str, str] | None = None,
        config: str | None = None,
        secret_file: str | None = None,
    ) -> Boot:
        def patched(settings: Any, token: Any, *, transport: Any = None) -> Any:
            del transport
            return real_client(settings, token, transport=fake.transport, retry_delay=0)

        monkeypatch.setitem(vars(server_mod), "ProxmoxClient", patched)
        for name in [n for n in os.environ if n.startswith("PROXMOX_MCP_")]:
            monkeypatch.delenv(name)
        environ = {
            **_BASE_ENV,
            "PROXMOX_MCP_TOKEN_ID": secret_canary.token_id,
            **({} if secret_file else {"PROXMOX_MCP_TOKEN_SECRET": secret_canary.secret}),
            **(env or {}),
        }
        if secret_file is not None:
            environ["PROXMOX_MCP_TOKEN_SECRET_FILE"] = secret_file
        for name, value in environ.items():
            monkeypatch.setenv(name, value)
        argv = ["--log-level", "DEBUG"]
        if config is not None:
            path = tmp_path / "bad.toml"
            path.write_text(config, encoding="utf-8")
            path.chmod(0o600)
            argv += ["--config", str(path)]
        capfd.readouterr()
        code = await asyncio.to_thread(server_mod.main, argv)
        out, err = capfd.readouterr()
        return Boot(int(code), err, out)

    return run


def _assert_boot_clean(
    result: Boot,
    secret: SecretCanary,
    c: Canaries,
    caplog: pytest.LogCaptureFixture,
    label: object,
    *,
    canaries: bool = True,
    names_shown: tuple[str, ...] = (),
) -> None:
    """Nothing of the secret or of a canary in what the start-up wrote, in any letter case.

    *names_shown* are names of settings that hold a canary and that the server may repeat
    (it names a setting, never its value). They are taken out first; what is left is searched
    without regard to case, so a value that comes back upper- or lower-cased is found too.
    """
    texts = [result.stderr, result.stdout, *(t for r in caplog.records for t in log_record_text(r))]
    for name in names_shown:
        texts = [t.replace(name, "") for t in texts]
    needles = c.all() if canaries else []
    found = sorted(
        {
            n
            for t in texts
            for n in (*secret.find(t), *(n for n in needles if n.lower() in t.lower()))
        }
        | {AUTH_MARKER for t in texts if AUTH_MARKER.lower() in t.lower()}
    )
    shown = "\n".join(t[:300] for t in texts if any(n.lower() in t.lower() for n in found))
    assert not found, f"leaked at start-up ({label}): {found}\n{shown}"
    assert result.stdout == "", label
    assert "Traceback" not in result.stderr, label
    assert result.exit_code not in (0, 130), (label, result.exit_code)
    caplog.clear()


async def test_upstream_failures_at_start_up_leak_nothing(
    secret_canary: SecretCanary,
    canaries: Canaries,
    caplog: pytest.LogCaptureFixture,
    boot: Callable[..., Awaitable[Boot]],
) -> None:
    caplog.set_level(logging.DEBUG)
    cases = _upstream_cases(canaries, secret_canary)
    for label, (path, behaviour) in cases.items():
        fake = FakePVE()
        fake.state.permissions = {"/vms": {"VM.Audit": 1}, "/storage": {"Datastore.Audit": 1}}
        fake.inject(behaviour, path=path)
        result = await boot(fake)
        _assert_boot_clean(result, secret_canary, canaries, caplog, label)


async def test_bad_settings_and_secrets_at_start_up_leak_nothing(
    tmp_path: Path,
    secret_canary: SecretCanary,
    canaries: Canaries,
    caplog: pytest.LogCaptureFixture,
    boot: Callable[..., Awaitable[Boot]],
) -> None:
    """Every setting, the token and the secret file get a canary where it makes them invalid."""
    caplog.set_level(logging.DEBUG)
    x, s = canaries.error, secret_canary.secret
    env_cases: dict[str, dict[str, str]] = {
        f"env {key} = {value[:12]}": {f"PROXMOX_MCP_{key.upper()}": value}
        for key in sorted(Settings.model_fields)
        for value in (x, f"{x} {s}", f"https://user:{s}@{x}.example:8006")
        if key not in ("token_secret_file", "base_url", "token_id", "tier")
    }
    env_cases.update(
        {
            f"{key} = {value[:12]}": {f"PROXMOX_MCP_{key.upper()}": value}
            for key in ("base_url", "token_id", "tier")
            for value in (x, f"{x} {s}", f"https://user:{s}@{x}.example:8006")
        }
    )
    env_cases.update(
        {
            "unknown env": {f"PROXMOX_MCP_{x.upper()}": s},
            "token id": {"PROXMOX_MCP_TOKEN_ID": f"{x}@{s}!{x}"},
            "secret with a space": {"PROXMOX_MCP_TOKEN_SECRET": f"{s} {x}"},
            "secret too short": {"PROXMOX_MCP_TOKEN_SECRET": s[:4]},
            # A value that is a secret, not a path, put in a path setting by mistake: a path
            # that is not absolute is refused without being repeated.
            "relative secret file": {"PROXMOX_MCP_TOKEN_SECRET_FILE": f"{x}/{s}"},
            "secret as the secret file": {"PROXMOX_MCP_TOKEN_SECRET_FILE": s},
            "secret as the config path": {"PROXMOX_MCP_CONFIG": s},
        }
    )
    # The server names an unknown variable, which is right: a name is not a value. This name
    # is made from the canary, so it is taken out before the search, and only there.
    unknown_name = f"PROXMOX_MCP_{x.upper()}"
    assert unknown_name in env_cases["unknown env"]
    failures = 0
    for label, env in env_cases.items():
        result = await boot(FakePVE(), env=env)
        if result.exit_code in (0, 130):
            continue  # accepted: not every value is invalid for every key
        failures += 1
        names = (unknown_name,) if label == "unknown env" else ()
        _assert_boot_clean(result, secret_canary, canaries, caplog, label, names_shown=names)
    assert failures >= 30
    # An absolute path is the operator's own and is named so they can fix it.
    for label, env in {
        "missing secret file": {"PROXMOX_MCP_TOKEN_SECRET_FILE": f"/{x}/secret"},
        "missing config": {"PROXMOX_MCP_CONFIG": f"/{x}/config.toml"},
    }.items():
        result = await boot(FakePVE(), env=env)
        _assert_boot_clean(result, secret_canary, canaries, caplog, label, canaries=False)
    caplog.clear()

    toml_cases = [
        f'{x} = "{s}"',
        f'tier = "{x} {s}"',
        f'base_url = "{x}"',
        f'allowed_nodes = ["{x}", "{s}"]',
        f'allowed_vmids = ["{x}"]',
        f'ca_bundle = "/{x}/{s}.pem"',
        f'audit_log_path = "/{x}/{s}/audit"',
        f'proxy = "http://{x}:{s}@proxy.example:3128"',
        f'include_untrusted_text = "{s}"',
        f'max_list_items = "{x}"',
        f'tier = "read\nx = "{s}"',  # broken TOML quoting
        f"[[{x}]]\n{s} = ",
        f'a = """{s}',
        "\x00" + s,
    ]
    for i, text in enumerate(toml_cases):
        result = await boot(FakePVE(), config=text)
        _assert_boot_clean(result, secret_canary, canaries, caplog, f"toml {i}")

    secret_files = {
        "world readable": (s + "\n", 0o644),
        "with a space": (f"{s} {x}\n", 0o600),
        "two lines": (f"{s}\n{x}\n", 0o600),
        "binary": (s + "\x00\xff", 0o600),
        "too short": ("abc\n", 0o600),
        "empty": ("", 0o600),
    }
    for label, (content, mode) in secret_files.items():
        path = tmp_path / f"secret-{label.replace(' ', '-')}"
        path.write_bytes(content.encode("latin-1", "replace"))
        path.chmod(mode)
        result = await boot(FakePVE(), secret_file=str(path))
        # Only the secret itself must stay out; the operator's own file path may be named.
        _assert_boot_clean(result, secret_canary, canaries, caplog, label, canaries=False)


@pytest.mark.parametrize("opt_in", [False, True], ids=["opt-in-off", "opt-in-on"])
async def test_an_injected_upstream_error_follows_include_untrusted_text(
    tmp_path: Path, secret_canary: SecretCanary, canaries: Canaries, opt_in: bool
) -> None:
    """QS-LIVE-6, SR-24: Proxmox error text is in an error result only with the opt-in."""
    async with running(tmp_path, secret_canary, canaries, free_text=opt_in) as run:
        run.fake.inject(Status(400, f"bad {canaries.error}", errors={"vmid": canaries.error}))
        await run.call("failing", "pve_list_vms", {})
        _, _, result = run.results[-1]
    assert isinstance(result, CallToolResult)
    assert result.is_error
    assert result.structured_content is not None
    error = result.structured_content["error"]
    if opt_in:
        assert error["untrusted_text"]["upstream_errors"]["vmid"]
        assert canaries.error in json.dumps(error["untrusted_text"])
        assert error["_notice"]
        outside = {k: v for k, v in error.items() if k not in ("untrusted_text", "_notice")}
        assert canaries.error not in json.dumps(outside)
    else:
        assert canaries.error not in _result_text(result)
        assert "untrusted_text" not in error
