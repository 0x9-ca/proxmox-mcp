"""The free-number pre-check of the clone tools (T-267; Sprint 5 ruling, section 2).

Before the clone request the tool asks ``GET /cluster/nextid?vmid=<new number>``. Proxmox answers
for every kind of guest and for guests the token cannot see (the guest list hides them), so a
number held by a hidden guest of either kind is refused before anything changes. The control
fails closed: only a clean "free" lets the request go out.

Every answer the fake gives is built from ``tests/fixtures/nextid_live.py``, the live answers of
PVE 8.4 and PVE 9.3 (T-267.1): a taken number is a 400 with an ``errors.vmid`` text that differs
by version (and the reason sentence in the status line and in the body ``message``, which the
product does not read: a hop may rewrite the status text); a free number is the number as a JSON
string. Each test names the mutation it kills. "Zero POSTs" means nothing that changes
anything was sent.
"""

from __future__ import annotations

import gzip
import json
import logging
import re
import ssl
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx2
import pytest
from tests.fakes.harness import HarnessFactory
from tests.fakes.pve import (
    FakePVE,
    Guest,
    Json,
    Raise,
    RawBody,
    Redirect,
    Status,
    Stream,
    Timeout,
    forbidden,
    oversized,
    unauthorized,
)
from tests.fixtures import nextid_live
from tests.tools.test_clone import (
    BOTH,
    CLONE_PATH,
    CT,
    NODE,
    RECORDED,
    STORAGES,
    TAKEN_TEXT,
    VM,
    audit,
    clone,
    hide,
    message,
    on,
    posts,
)

from proxmox_mcp import policy
from proxmox_mcp.errors import NewNumberTaken
from proxmox_mcp.tools import clone as module

NEXTID = "/cluster/nextid"
FREE = 150  # nobody holds it, inside the allowed range
HELD_CT = 160  # a container the token cannot see
HELD_VM = 161  # a virtual machine the token cannot see
# Every word of a Proxmox answer a refusal must not carry: the 8.4 taken text ("exist"), the 9.3
# taken text ("in use", "guest ID"), the reason sentence and the endpoint.
PROXMOX_WORDS = (
    "exist",
    "unable",
    "config file",
    "Parameter verification",
    "nextid",
    "in use",
    "guest ID",
)


def reads(fake: FakePVE) -> list[Any]:
    return fake.calls("GET", NEXTID)


def hold(fake: FakePVE, kind: str, vmid: int) -> None:
    """A guest of *kind* under *vmid* that the token cannot see (no row in the guest list)."""
    config = {"hostname": "held"} if kind == "lxc" else {"name": "held"}
    fake.state.guests[vmid] = Guest(vmid, NODE, kind, "stopped", config)  # type: ignore[arg-type]
    hide(fake, vmid)


UUID4 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")


def id_spelling(number: int) -> str:
    """A well-formed correlation id whose digits spell *number* three times.

    A random id does this by chance about once in two hundred draws for a three-digit number,
    so a test that searches the whole answer for the number has to cope with it every time.
    """
    return f"{number:0>8}-0000-4000-8000-{number:0>6}{number:0>6}"


def said(result: Any) -> str:
    """Everything the answer says, as one text, without the correlation id.

    The id is a random uuid: 32 hex digits that can spell any short number. It is the server's
    own value and carries nothing from Proxmox, so it is checked for its form and then taken
    out of the text that is searched; the search is then the same on every run.
    """
    content = result.structured_content
    cid = content["error"]["correlation_id"]
    assert UUID4.fullmatch(cid), cid
    rest = json.dumps(content).replace(cid, "")
    assert "correlation_id" in rest  # only the value was taken out
    return rest


# ---------------------------------------------------------------- the clean answer goes ahead


@BOTH
async def test_a_free_number_goes_ahead_after_one_read_with_the_number(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """Mutants: the read never sent; the clone refused on a clean answer (the live answer is the
    number as a string); the number left out of the read."""
    h = on(harness, fake_pve)
    out = h.ok(await clone(h, tool, new_vmid=FREE))
    assert out["task"]["new_vmid"] == FREE
    (read,) = reads(fake_pve)
    assert read.params == {"vmid": str(FREE)}
    assert len(posts(fake_pve)) == 1


@BOTH
async def test_the_read_is_the_last_request_before_the_clone(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """Mutants: the clone sent before the check (the check is then too late); the read moved
    ahead of the other checks (a longer gap between the answer and the request)."""
    h = on(harness, fake_pve)
    h.ok(await clone(h, tool))
    seen = [(r.method, r.path) for r in fake_pve.requests]
    assert seen[-2:] == [("GET", NEXTID), ("POST", CLONE_PATH[tool])]
    assert seen.count(("GET", NEXTID)) == 1


@BOTH
async def test_the_request_is_never_sent_without_the_number(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """Mutant: the `vmid` key dropped from the read. Without it Proxmox picks a number itself
    (the fake answers with one of its own), which the call could mistake for a go-ahead or, worse,
    use. Every read, for a free and for a taken number, has exactly the one key and it is the
    caller's new number."""
    hold(fake_pve, "lxc", HELD_CT)
    h = on(harness, fake_pve)
    h.ok(await clone(h, tool, new_vmid=FREE))
    assert h.error_code(await clone(h, tool, new_vmid=HELD_CT)) == "target_not_allowed"
    sent = [r.params for r in reads(fake_pve)]
    assert sent == [{"vmid": str(FREE)}, {"vmid": str(HELD_CT)}]


# ---------------------------------------------------------------- a taken number, either kind


@pytest.mark.parametrize("correlation_id", ["random", "spells-the-number"])
@pytest.mark.parametrize("version", nextid_live.VERSIONS)
@pytest.mark.parametrize(
    ("tool", "held_kind"),
    [(VM, "lxc"), (VM, "qemu"), (CT, "qemu"), (CT, "lxc")],
    ids=["vm-onto-hidden-ct", "vm-onto-hidden-vm", "ct-onto-hidden-vm", "ct-onto-hidden-ct"],
)
async def test_a_number_held_by_a_hidden_guest_of_either_kind_is_refused_before_any_post(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    monkeypatch: pytest.MonkeyPatch,
    tool: str,
    held_kind: str,
    version: str,
    correlation_id: str,
) -> None:
    """The cross-kind case of the Sprint 5 ruling, with the same text as every other unusable
    number, on the taken text of each recorded version (they differ). Mutants: the check
    skipped; the clone sent before the check; Proxmox text, the number or the word nextid in the
    answer, the audit line or the chain.

    The answer is searched without its correlation id (see `said`). The second id case makes
    the id spell the held number on purpose: the search has to pass then too, which it did not
    while it ran over the id (about one full run in twenty-five failed on that alone)."""
    monkeypatch.setattr(nextid_live, "SERVED_VERSION", version)
    held = HELD_CT if held_kind == "lxc" else HELD_VM
    if correlation_id == "spells-the-number":
        monkeypatch.setattr(policy, "new_correlation_id", lambda: id_spelling(held))
    hold(fake_pve, held_kind, held)
    h = on(harness, fake_pve, include_untrusted_text=True)
    result = await clone(h, tool, new_vmid=held)
    assert h.error_code(result) == "target_not_allowed"
    error = result.structured_content["error"]
    assert error["message"] == TAKEN_TEXT
    assert set(error) == {"category", "code", "message", "correlation_id"}
    if correlation_id == "spells-the-number":
        assert error["correlation_id"] == id_spelling(held)  # the forced id is the one shown
    dump = said(result)
    assert not any(word in dump for word in PROXMOX_WORDS)
    assert str(held) not in dump
    assert posts(fake_pve) == []  # no POST at all: the check is the control, not Proxmox
    assert len(reads(fake_pve)) == 1


async def test_the_answer_is_the_same_for_a_visible_hidden_and_listed_out_number(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    """Nothing separates the three: a visible guest, a hidden one and a number the lists refuse
    give one text. Mutant: a different text or code for the pre-check."""
    hold(fake_pve, "lxc", HELD_CT)
    h = on(harness, fake_pve)
    hidden = await clone(h, VM, new_vmid=HELD_CT)
    visible = await clone(h, VM, new_vmid=102)
    outside = await clone(h, VM, new_vmid=900)
    assert {h.error_code(r) for r in (hidden, visible, outside)} == {"target_not_allowed"}
    assert message(h, hidden) == message(h, visible) == message(h, outside) == TAKEN_TEXT


async def test_the_audit_line_and_chain_of_the_refusal_have_no_proxmox_text(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mutants: the Proxmox reason stored in the audit record; the exception kept in the chain
    (`raise ... from None` dropped); the generic outcome-unknown text on a read that changed
    nothing."""
    from proxmox_mcp import policy
    from proxmox_mcp.errors import to_client_error

    seen: list[BaseException] = []
    real = to_client_error

    def spy(exc: BaseException, **kw: Any) -> Any:
        seen.append(exc)
        return real(exc, **kw)

    monkeypatch.setattr(policy, "to_client_error", spy, raising=True)
    hold(fake_pve, "lxc", HELD_CT)
    h = on(harness, fake_pve)
    await clone(h, VM, new_vmid=HELD_CT)
    last = audit(tmp_path)[-1]
    assert (last["error_code"], last["outcome"]) == ("target_not_allowed", "denied")
    assert not any(word in json.dumps(last) for word in PROXMOX_WORDS)
    (err,) = [e for e in seen if isinstance(e, NewNumberTaken)]
    assert err.__cause__ is None
    assert err.__suppress_context__ is True


# ---------------------------------------------------------------- not cleanly free is not free

# What a taken number looks like (status, reason, `message` and the one `vmid` error) is the live
# answer; see `nextid_live`. Every row below is an answer that is not a clean "free", with the
# code that must come back and, for a failed read, the reason it is not a go-ahead.
REASON = nextid_live.TAKEN_REASON
REFUSALS = [
    pytest.param(
        Status(400, REASON, errors={"vmid": text.format(n=FREE)}), id=f"400-taken-{version}"
    )
    for version, text in nextid_live.TAKEN_TEXT.items()
] + [
    # Out of the schema: same status, reason and key; the text is the only difference.
    pytest.param(
        Status(400, REASON, errors={"vmid": nextid_live.OUT_OF_RANGE_TEXT}), id="400-range"
    ),
    pytest.param(Status(400, REASON, errors={"vmid": "type check failed"}), id="400-type"),
    pytest.param(Status(400, REASON, errors={"vmid": "", "other": "x"}), id="400-extra-key"),
]
FAILED_READS = [
    # A 4xx that is not the live "taken" shape is a failed read: the key and the status are each
    # part of the test. The reason phrase is not (a hop may rewrite it; see the test for it).
    pytest.param(Status(400, "boom"), "upstream_error", id="400-no-errors"),
    pytest.param(Status(400, REASON), "upstream_error", id="400-reason-only"),
    pytest.param(Status(400, REASON, errors={"newid": "x"}), "upstream_error", id="400-other-key"),
    pytest.param(
        Status(422, REASON, errors={"vmid": f"VM {FREE} already exists"}),
        "upstream_error",
        id="422-taken-shape",
    ),
    pytest.param(
        Status(409, REASON, errors={"vmid": f"VM {FREE} already exists"}),
        "upstream_error",
        id="409-taken-shape",
    ),
    # The key is exactly `vmid`: another spelling, a longer name or a name that holds it is not it.
    pytest.param(Status(400, REASON, errors={"VMID": "x"}), "upstream_error", id="400-key-upper"),
    pytest.param(Status(400, REASON, errors={"vmid2": "x"}), "upstream_error", id="400-key-longer"),
    pytest.param(Status(400, REASON, errors={"newvmid": "x"}), "upstream_error", id="400-key-ends"),
    # The status is exactly 400: its neighbours and the other 4xx a gateway may answer with.
    pytest.param(Status(401, REASON, errors={"vmid": "x"}), "auth_failed", id="401-taken-shape"),
    pytest.param(Status(404, REASON, errors={"vmid": "x"}), "not_found", id="404-taken-shape"),
    pytest.param(Status(500, "boom"), "upstream_error", id="500"),
    # Proxmox does not answer a taken number with a 500 (the old, late form): no longer taken.
    pytest.param(Status(500, RECORDED.format(n=FREE)), "upstream_error", id="500-taken-in-reason"),
    pytest.param(
        Status(500, REASON, errors={"vmid": f"VM {FREE} already exists"}),
        "upstream_error",
        id="500-taken-in-errors",
    ),
    pytest.param(
        Status(500, REASON, errors={"vmid": f"guest ID {FREE} is already in use"}),
        "upstream_error",
        id="500-taken-in-errors-9",
    ),
    pytest.param(Status(500, ""), "upstream_error", id="500-empty"),
    pytest.param(Status(502, "bad gateway"), "upstream_error", id="502"),
    pytest.param(Status(501, "not implemented"), "upstream_error", id="501"),
    pytest.param(Status(595, "No route to host"), "upstream_error", id="595"),
    pytest.param(Timeout("read"), "upstream_timeout", id="timeout"),
    # No privilege is needed beyond a valid token, so a token that is refused is a failed read,
    # not a taken number. Live: a wrong secret or a removed token is a 401 with an empty body.
    pytest.param(forbidden("/", "Sys.Audit"), "permission_denied", id="403"),
    pytest.param(unauthorized(), "auth_failed", id="401"),
    pytest.param(Status(404, "Not Found"), "not_found", id="404"),
]
NOT_CLEAN = [
    None, "", " 150", "150 ", "150\n", "0150", "1500", "15", 151, 149, 0, -150, 150.0, 150.5, 150,
    True, False, [150], ["150"], {"vmid": 150}, "+150", "-150", "1e2", "0x96",
    "\u0661\u0665\u0660", "one",
]  # fmt: skip


@BOTH
@pytest.mark.parametrize("fault", REFUSALS)
async def test_a_refusal_is_the_text_of_not_available_and_sends_no_post(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, fault: Any
) -> None:
    """Mutants: a refusal treated as free (the clone goes out); the refusal given another code;
    Proxmox text kept. The live shape (400, the reason, the `vmid` error) is "not available"
    whatever its text."""
    fake_pve.inject(fault, method="GET", path=NEXTID)
    h = on(harness, fake_pve, include_untrusted_text=True)
    result = await clone(h, tool, new_vmid=FREE)
    assert h.error_code(result) == "target_not_allowed"
    assert message(h, result) == TAKEN_TEXT
    assert "untrusted_text" not in json.dumps(result.structured_content)
    assert posts(fake_pve) == []


def live_taken(version: str, reason: str | None) -> Status:
    """The live taken answer of *version* with the status line written by *reason* (a hop that
    writes its own status text changes only that). The body is the verbatim live body, with its
    ``message`` key."""
    return Status(
        nextid_live.TAKEN_STATUS,
        reason,
        errors={nextid_live.TAKEN_KEY: nextid_live.TAKEN_TEXT[version].format(n=HELD_CT)},
        extra={"message": nextid_live.TAKEN_MESSAGE},
    )


# The status line as a hop in front of the API may leave it: as measured, the canonical text for
# the code (a gateway that writes its own), none at all (HTTP/2 upstream, or an empty phrase),
# and the live sentence without its full stop.
STATUS_LINES = [
    pytest.param(nextid_live.TAKEN_REASON, id="live"),
    pytest.param("Bad Request", id="canonical"),
    pytest.param("", id="empty"),
    pytest.param(None, id="default-phrase"),
    pytest.param(nextid_live.TAKEN_REASON.rstrip("."), id="no-full-stop"),
    pytest.param("Parameter verification failed. ", id="trailing-space"),
]


@BOTH
@pytest.mark.parametrize("version", nextid_live.VERSIONS)
@pytest.mark.parametrize("reason", STATUS_LINES)
async def test_the_refusal_of_a_taken_number_does_not_depend_on_the_status_line(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    monkeypatch: pytest.MonkeyPatch,
    tool: str,
    version: str,
    reason: str | None,
) -> None:
    """A number held by a guest the token cannot see gets the one fixed refusal whatever the
    status text of the answer (a TLS-terminating hop may rewrite or drop it; the status code and
    the body survive): same code, same bytes as the live answer, no Proxmox word and no
    `untrusted_text` even with the operator's opt-in, and no POST. Mutants: the reason phrase
    required in the taken test (the answer becomes `upstream_error` and, with the opt-in, carries
    the upstream sentence about the number); the `vmid` key or the status test dropped."""
    monkeypatch.setattr(nextid_live, "SERVED_VERSION", version)
    hold(fake_pve, "lxc", HELD_CT)
    h = on(harness, fake_pve, include_untrusted_text=True)
    reference = await clone(h, tool, new_vmid=HELD_CT)
    fake_pve.inject(live_taken(version, reason), method="GET", path=NEXTID)
    result = await clone(h, tool, new_vmid=HELD_CT)
    assert h.error_code(result) == "target_not_allowed"
    error = result.structured_content["error"]
    assert error["message"] == TAKEN_TEXT
    assert set(error) == {"category", "code", "message", "correlation_id"}
    dump = json.dumps(result.structured_content)
    assert "untrusted_text" not in dump
    assert not any(word in dump for word in (*PROXMOX_WORDS, "Bad Request"))
    wanted = {**reference.structured_content["error"], "correlation_id": ""}
    assert {**error, "correlation_id": ""} == wanted
    assert posts(fake_pve) == []


@BOTH
@pytest.mark.parametrize("reason", ["Bad Request", ""])
async def test_a_changed_status_line_does_not_make_a_wrong_status_taken(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, reason: str
) -> None:
    """The status code and the `vmid` key stay part of the test whatever the status line says.
    Mutant: the taken test reduced to the body alone."""
    errors = {"vmid": "VM 150 already exists"}
    extra = {"message": nextid_live.TAKEN_MESSAGE}
    for fault in (
        Status(422, reason, errors=errors, extra=extra),
        Status(500, reason, errors=errors, extra=extra),
        Status(400, reason, errors={"newid": "x"}, extra=extra),
        Status(400, reason, extra=extra),
    ):
        fake_pve.inject(fault, method="GET", path=NEXTID, times=1)
        h = on(harness, fake_pve)
        assert h.error_code(await clone(h, tool, new_vmid=FREE)) == "upstream_error"
    assert posts(fake_pve) == []


@BOTH
@pytest.mark.parametrize(("fault", "code"), FAILED_READS)
async def test_a_failed_read_is_never_a_go_ahead(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, fault: Any, code: str
) -> None:
    """Mutants: any error treated as free (the clone goes out); a 5xx mapped to "not available"
    (a failed read is an upstream error, so the caller may try again); the status test loosened
    to any 4xx; the `vmid` key test dropped; the old 500 form (phrase and
    number) read as taken."""
    fake_pve.inject(fault, method="GET", path=NEXTID)
    h = on(harness, fake_pve)
    result = await clone(h, tool, new_vmid=FREE)
    assert h.error_code(result) == code
    assert posts(fake_pve) == []


UPSTREAM_INVALID = "Proxmox returned data that failed validation."


@BOTH
@pytest.mark.parametrize("untrusted", [False, True], ids=["plain", "untrusted-text"])
@pytest.mark.parametrize("data", NOT_CLEAN, ids=repr)
async def test_an_answer_that_is_not_exactly_the_number_is_an_upstream_data_error(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tmp_path: Path,
    tool: str,
    data: Any,
    untrusted: bool,
) -> None:
    """T-275.1 (R7, R19). A success answer that is not exactly the number as its plain decimal
    text, an integer included, is the upstream-data error (the class default text, no status, no
    outcome flag, no Proxmox text even with the opt-in), one read and no request that changes
    anything. Before this change it was `target_not_allowed` with the allowlist text.
    Mutants: any 200 treated as free; the integer accepted; the value compared loosely (float,
    boolean, prefix, padded or signed text, a list); the branch mapped back to
    `target_not_allowed`; the type check turned into a comparison after conversion.
    Audit: the record is the error kind, not the denied kind (see the audit test below)."""
    fake_pve.inject(Json(data), method="GET", path=NEXTID)
    h = on(harness, fake_pve, include_untrusted_text=untrusted)
    result = await clone(h, tool, new_vmid=FREE)
    assert h.error_code(result) == "upstream_invalid_data"
    error = result.structured_content["error"]
    assert error["message"] == UPSTREAM_INVALID
    assert error["category"] == "upstream_error"
    assert set(error) == {"category", "code", "message", "correlation_id"}
    assert posts(fake_pve) == []
    assert len(reads(fake_pve)) == 1


@BOTH
async def test_a_number_that_is_taken_keeps_the_allowlist_refusal(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """T-275.1. The taken shape (400 and an error on `vmid`) is still `target_not_allowed` with
    the fixed text, next to the new error for a success answer. Mutant: every refusal of the read
    mapped to the upstream-data error."""
    fake_pve.inject(live_taken("8.4", None), method="GET", path=NEXTID)
    h = on(harness, fake_pve)
    result = await clone(h, tool, new_vmid=FREE)
    assert h.error_code(result) == "target_not_allowed"
    assert message(h, result) == TAKEN_TEXT
    assert posts(fake_pve) == []


@BOTH
@pytest.mark.parametrize("untrusted", [False, True], ids=["plain", "untrusted-text"])
async def test_a_wrong_answer_is_one_warning_and_holds_no_upstream_value(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    caplog: pytest.LogCaptureFixture,
    tool: str,
    untrusted: bool,
) -> None:
    """T-275.1. The policy layer writes the one warning line for this error class; the handler
    adds none. Mutants: a second log call in the handler; the upstream value in the record or
    the answer. The value is a marker text with a letter outside hex and a space, so neither the
    random correlation id nor a log field can hold it by chance."""
    marker = "upstream value q-z marker"
    fake_pve.inject(Json({"x": marker}), method="GET", path=NEXTID)
    h = on(harness, fake_pve, include_untrusted_text=untrusted)
    with caplog.at_level(logging.DEBUG):
        result = await clone(h, tool, new_vmid=FREE)
    assert h.error_code(result) == "upstream_invalid_data"
    warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(warnings) == 1
    (record,) = warnings
    assert record.name == "proxmox_mcp.policy"
    assert record.getMessage() == "tool call refused or failed"
    assert getattr(record, "error_code", None) == "upstream_invalid_data"
    assert getattr(record, "security_event", None) is True
    assert marker not in caplog.text
    assert marker not in json.dumps(result.structured_content)
    assert marker not in "".join(repr(v) for v in vars(record).values())


@BOTH
@pytest.mark.parametrize("untrusted", [False, True], ids=["plain", "untrusted-text"])
async def test_the_audit_outcome_of_a_wrong_answer_is_error_and_of_a_taken_one_denied(
    harness: HarnessFactory, fake_pve: FakePVE, tmp_path: Path, tool: str, untrusted: bool
) -> None:
    """T-275.1. A malformed success answer is not a decision about the caller, so it is recorded
    as the error kind (before: the denied kind, as a policy refusal); a taken number stays the
    denied kind. No Proxmox word in either record. Mutant: the new error recorded as denied (the
    error mapped back to a policy class)."""
    fake_pve.inject(Json(151), method="GET", path=NEXTID, times=1)
    fake_pve.inject(live_taken("9.3", "Bad Request"), method="GET", path=NEXTID, times=1)
    h = on(harness, fake_pve, include_untrusted_text=untrusted)
    await clone(h, tool, new_vmid=FREE)
    wrong = audit(tmp_path)[-1]
    await clone(h, tool, new_vmid=FREE)
    taken = audit(tmp_path)[-1]
    assert (wrong["error_code"], wrong["outcome"]) == ("upstream_invalid_data", "error")
    assert (taken["error_code"], taken["outcome"]) == ("target_not_allowed", "denied")
    assert not any(word in json.dumps([wrong, taken]) for word in PROXMOX_WORDS)
    assert posts(fake_pve) == []


class Recorded:
    """One recorded answer of ``nextid_live.RECORDED_ANSWERS``, served byte for byte.

    The fake's own answers keep their defaults (its 401 sends a body, it never sends the body
    ``message`` key); this is injected for the replay test only.
    """

    def __init__(self, name: str, number: int) -> None:
        self.status, self.reason, template = nextid_live.RECORDED_ANSWERS[name]
        self.body = template.replace("{n}", str(number))

    async def respond(self, request: httpx2.Request) -> httpx2.Response:
        extensions = {} if self.reason is None else {"reason_phrase": self.reason.encode("ascii")}
        headers = {"Content-Type": "application/json"} if self.body else {}
        return httpx2.Response(
            self.status, content=self.body.encode(), headers=headers, extensions=extensions
        )


REPLAYS = [
    ("taken-8.4", "target_not_allowed"),
    ("taken-8.4-message-first", "target_not_allowed"),
    ("taken-9.3", "target_not_allowed"),
    ("taken-9.3-errors-first", "target_not_allowed"),
    ("free", None),
    ("unauthorized-wrong-secret", "auth_failed"),
    ("unauthorized-no-credentials", "auth_failed"),
]


def test_every_recorded_answer_has_a_replay_and_its_whole_body() -> None:
    """T-276 (b). Mutants: a body shortened (the `message` or `data` key dropped, the text cut, a
    401 given a body); a recorded answer with no replay."""
    assert [name for name, _ in REPLAYS] == list(nextid_live.RECORDED_ANSWERS)
    for name, (status, reason, template) in nextid_live.RECORDED_ANSWERS.items():
        body = template.replace("{n}", str(FREE))
        if name.startswith("taken"):
            parsed = json.loads(body)
            assert set(parsed) == nextid_live.TAKEN_BODY_KEYS, name
            assert (status, reason) == (400, nextid_live.TAKEN_REASON), name
            assert parsed["data"] is None, name
            assert parsed["message"] == nextid_live.TAKEN_MESSAGE, name
            assert list(parsed["errors"]) == [nextid_live.TAKEN_KEY], name
            version = "8.4" if "8.4" in name else "9.3"
            assert parsed["errors"][nextid_live.TAKEN_KEY] == nextid_live.TAKEN_TEXT[
                version
            ].format(n=FREE), name
        elif name == "free":
            assert (status, json.loads(body)) == (200, {"data": str(FREE)})
        else:
            assert (status, body) == (401, ""), name
            assert reason in nextid_live.UNAUTHORIZED_REASONS
    unauthorized = [n for n in nextid_live.RECORDED_ANSWERS if n.startswith("unauthorized")]
    assert {nextid_live.RECORDED_ANSWERS[n][1] for n in unauthorized} == set(
        nextid_live.UNAUTHORIZED_REASONS
    )


@BOTH
@pytest.mark.parametrize(("name", "code"), REPLAYS)
async def test_a_recorded_answer_replayed_gives_the_recorded_outcome(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, name: str, code: str | None
) -> None:
    """T-276 (b). Each full recorded answer goes through the client and the pre-check. Taken (both
    versions, either key order): the fixed refusal, no Proxmox word, no POST. Free: one POST.
    401 with an empty body, with and without a status text: an authentication failure. Mutants: a
    body key read that the product does not read; the empty 401 body treated as a taken or
    free answer; the live key order mattering.
    The searched text holds the random correlation id: it is hex digits and dashes only, and every
    word searched for has a letter outside a-f or a space, so a chance match cannot happen."""
    fake_pve.inject(Recorded(name, FREE), method="GET", path=NEXTID)
    h = on(harness, fake_pve, include_untrusted_text=True)
    result = await clone(h, tool, new_vmid=FREE)
    if code is None:
        assert h.ok(result)["task"]["new_vmid"] == FREE
        assert len(posts(fake_pve)) == 1
        return
    assert h.error_code(result) == code
    assert posts(fake_pve) == []
    if code == "target_not_allowed":
        assert message(h, result) == TAKEN_TEXT
        dump = json.dumps(result.structured_content)
        assert "untrusted_text" not in dump
        assert not any(word in dump for word in PROXMOX_WORDS)


@BOTH
async def test_a_failed_read_does_not_leave_a_second_chance_in_the_same_call(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """Mutant: a retry that sends the clone when the second read works. One call, one read."""
    fake_pve.inject(Status(500, "boom"), method="GET", path=NEXTID, times=1)
    h = on(harness, fake_pve)
    assert h.error_code(await clone(h, tool, new_vmid=FREE)) == "upstream_error"
    assert len(reads(fake_pve)) == 1
    assert posts(fake_pve) == []


# ---------------------------------------------------------------- a read with no error status

JSON = "application/json"


class LostWhileRead:
    """The chunks of an answer whose connection is lost after the first one.

    A new iterator on every read, so the two tools (and a second read, if a mutant makes one)
    each get the same broken body.
    """

    def __iter__(self) -> Iterator[bytes]:
        yield b'{"data": "1'
        raise httpx2.ReadError("reset")


def refused_certificate() -> httpx2.ConnectError:
    """What the transport raises when the certificate of the server is not the trusted one."""
    exc = httpx2.ConnectError("handshake failed")
    exc.__cause__ = ssl.SSLCertVerificationError(1, "certificate verify failed")
    return exc


# A read can fail with a 2xx or a 3xx on the wire, or with no answer at all. None of these has
# the status of a refusal, so a check that reads only 4xx and 5xx as failures lets them through.
# The codes are written out: each is the error of the read itself, never "free". The third
# column is the status the error carries (None: it has none). It tells the rows apart: two
# answers with the same code can leave the client by different refusals, and a row has to
# reach the one it is named for.
UNREADABLE = [
    pytest.param(RawBody("<html>150</html>"), "upstream_error", 200, id="200-html"),
    pytest.param(RawBody('"150"', content_type=JSON), "upstream_error", 200, id="200-bare-string"),
    pytest.param(RawBody('{"data": "150"', content_type=JSON), "upstream_error", 200, id="200-cut"),
    pytest.param(
        RawBody('{"other": "150"}', content_type=JSON), "upstream_error", 200, id="200-no-data"
    ),
    pytest.param(
        RawBody('{"data": "150", "data": "150"}', content_type=JSON),
        "upstream_invalid_data",
        200,
        id="200-repeated-key",
    ),
    pytest.param(
        RawBody('{"data": ' + "[" * 200 + "]" * 200 + "}", content_type=JSON),
        "upstream_invalid_data",
        200,
        id="200-too-deep",
    ),
    # The clean answer, compressed for real: the client refuses the coding itself (status 200).
    pytest.param(
        RawBody(
            gzip.compress(b'{"data": "150"}'),
            content_type=JSON,
            headers={"Content-Encoding": "gzip"},
        ),
        "upstream_error",
        200,
        id="200-compressed",
    ),
    # The header alone, on a body that is not compressed: the transport cannot decode it and the
    # read fails before the client sees a status. Not the same refusal as the row above.
    pytest.param(
        RawBody('{"data": "150"}', content_type=JSON, headers={"Content-Encoding": "gzip"}),
        "upstream_error",
        None,
        id="200-coding-header-only",
    ),
    pytest.param(
        RawBody(b"", content_type=JSON, status=204), "upstream_error", 204, id="204-empty"
    ),
    pytest.param(Redirect(), "upstream_error", 302, id="302"),
    pytest.param(oversized(), "response_too_large", 200, id="200-oversized"),
    pytest.param(Stream(LostWhileRead()), "upstream_error", None, id="200-lost-while-read"),
    pytest.param(Raise(httpx2.ConnectError("refused")), "upstream_error", None, id="no-connection"),
    pytest.param(Raise(httpx2.ReadError("reset")), "upstream_error", None, id="connection-lost"),
    pytest.param(Raise(refused_certificate()), "tls_error", None, id="certificate-refused"),
]


@BOTH
@pytest.mark.parametrize(("fault", "code", "status"), UNREADABLE)
async def test_a_read_that_fails_without_an_error_status_is_never_a_go_ahead(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str, fault: Any, code: str, status: int | None
) -> None:
    """Mutants: a body the client refuses treated as free (the number is in the body, the
    clone goes out); a read with no HTTP status treated as free; every status under 400 treated
    as free; an oversized answer treated as free; one refusal of the client alone treated as
    free (a compressed answer, an answer lost while it is read, a certificate that is not
    trusted). The 4xx and 5xx rows above do not reach these: each of them has an error status."""
    fake_pve.inject(fault, method="GET", path=NEXTID)
    h = on(harness, fake_pve)
    result = await clone(h, tool, new_vmid=FREE)
    assert h.error_code(result) == code
    assert result.structured_content["error"].get("http_status") == status
    assert posts(fake_pve) == []


CALL_ID = "0badc0de-0000-4000-8000-00000badc0de"


@BOTH
@pytest.mark.parametrize(
    ("answer", "code"),
    [
        pytest.param(
            Status(400, REASON, errors={"vmid": "taken"}), "target_not_allowed", id="taken"
        ),
        pytest.param(Json(None), "upstream_invalid_data", id="not-the-number"),
        pytest.param(Json(FREE), "upstream_invalid_data", id="the-number-as-an-integer"),
        pytest.param(Status(500, "boom"), "upstream_error", id="failed-read"),
    ],
)
async def test_every_answer_of_the_check_carries_the_id_of_the_call(
    harness: HarnessFactory,
    fake_pve: FakePVE,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    tool: str,
    answer: Any,
    code: str,
) -> None:
    """The id shown to the client is the one in the audit line of the same call, so a refusal
    can be found in the log. Mutant: a refusal raised without the call's id (it then gets a
    fresh random one that is in no log line). The id is fixed here, so nothing is random."""
    monkeypatch.setattr(policy, "new_correlation_id", lambda: CALL_ID)
    fake_pve.inject(answer, method="GET", path=NEXTID)
    h = on(harness, fake_pve)
    result = await clone(h, tool, new_vmid=FREE)
    assert h.error_code(result) == code
    assert result.structured_content["error"]["correlation_id"] == CALL_ID
    assert audit(tmp_path)[-1]["correlation_id"] == CALL_ID
    assert posts(fake_pve) == []


# ---------------------------------------------------------------- the other controls stay


@BOTH
async def test_a_call_refused_before_the_read_sends_no_read(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """The read follows the refusals that need none (list, kind, lock, storage): a call refused
    by them asks nothing more of Proxmox. Mutant: the read moved to the front."""
    h = on(harness, fake_pve, allowed_storages=["vmstore"])
    assert h.error_code(await clone(h, tool, new_vmid=FREE)) == "target_not_allowed"
    fake_pve.assert_no_requests()
    h = on(harness, fake_pve)
    fake_pve.state.storage[NODE] = []
    assert h.error_code(await clone(h, tool, new_vmid=FREE)) == "storage_not_usable"
    assert reads(fake_pve) == []
    assert any(r.path == STORAGES for r in fake_pve.requests)


@BOTH
async def test_a_blind_check_leaves_the_refusal_of_the_request_in_force(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """The second control stays: if the read says "free" and Proxmox still refuses the clone as
    taken (the recognised 500 form), the answer is the same text. Mutant: the old mapping
    removed because the pre-check seems to make it dead."""
    from tests.fakes.pve import NextidFree

    hold(fake_pve, "qemu", HELD_VM)
    fake_pve.inject(NextidFree(), method="GET", path=NEXTID)
    h = on(harness, fake_pve)
    result = await clone(h, tool, new_vmid=HELD_VM)
    assert h.error_code(result) == "target_not_allowed"
    assert len(posts(fake_pve)) == 1


@BOTH
async def test_a_locked_new_number_is_told_busy_before_the_read(
    harness: HarnessFactory, fake_pve: FakePVE, tool: str
) -> None:
    """A locked guest that the lists admit is still told as busy, and before the read (the
    guest list decides it). Mutant: the lock refusal moved behind the read."""
    fake_pve.guest(102).config["lock"] = "clone"
    h = on(harness, fake_pve)
    assert h.error_code(await clone(h, tool, new_vmid=102)) == "clone_busy"
    assert reads(fake_pve) == []


def test_only_the_clone_module_names_the_endpoint() -> None:
    """Mutant: another tool reads the free number (and may send it bare). The one call site is
    `tools/clone.py`; the registry names the entry."""
    root = Path(module.__file__).resolve().parents[1]
    users = sorted(
        str(p.relative_to(root)) for p in root.rglob("*.py") if "CLUSTER_NEXTID" in p.read_text()
    )
    assert users == ["endpoints.py", "tools/clone.py"]
