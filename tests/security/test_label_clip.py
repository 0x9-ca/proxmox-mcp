"""Free-form labels are cut with a marker, identifiers never are; tags keep a class (T-256.2b).

Design: SR-23. A *label* (guest name, status, config string, task user) is presentation: over
its cap it is cut to the cap (shorter only past the pre-clip bound, see below) and ends in
``…[truncated]``, and its row is kept. An *identifier* is shown whole or its row is left out.
A *tag* is shown only if it is in the class Proxmox accepts; whatever is left out or cut gives
a trailing marker item.

Every cap below is a literal, not read from ``src/``: widening or narrowing a cap in the source
fails here, and regenerating the golden cannot hide it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from tests.fakes.pve import FakePVE
from tests.tools.conftest import HarnessFactory

from proxmox_mcp import task_tracker as tt
from proxmox_mcp.endpoints import EndpointId, endpoint
from proxmox_mcp.errors import UpstreamDataError
from proxmox_mcp.output import DigestStr, FieldKind, UntrustedRecord, project
from proxmox_mcp.tools import cluster as cl
from proxmox_mcp.tools import lxc_read as lx
from proxmox_mcp.tools import qemu_read as qm
from proxmox_mcp.tools import storage as st
from proxmox_mcp.tools import tasks as tk

MARKER = "…[truncated]"
"""The cut marker: ends a cut label; a cut tag list ends with it as an item."""

# (model, property, cap): every free-form label the clip applies to (design note 3.1).
LABELS: list[tuple[Any, str, int]] = [
    (qm.VmSummary, "name", 64),
    (qm.VmStatus, "name", 64),
    (qm.VmConfig, "name", 64),
    (cl.VmResource, "name", 64),
    (lx.ContainerSummary, "name", 64),
    (lx.ContainerStatus, "name", 64),
    (lx.ContainerConfig, "hostname", 64),
    (lx.NicRecord, "name", 64),
    (lx.NicRecord, "bridge", 64),
    (qm.NicRecord, "bridge", 64),
    (qm.VmSummary, "status", 32),
    (qm.VmStatus, "status", 32),
    (cl.VmResource, "status", 32),
    (lx.ContainerSummary, "status", 32),
    (lx.ContainerStatus, "status", 32),
    (qm.VmSummary, "lock", 32),
    (qm.VmStatus, "lock", 32),
    (qm.VmConfig, "lock", 32),
    (lx.ContainerSummary, "lock", 32),
    (lx.ContainerStatus, "lock", 32),
    (lx.ContainerConfig, "lock", 32),
    (qm.VmStatus, "qmpstatus", 32),
    (qm.VmStatus, "running_machine", 64),
    (qm.VmStatus, "running_qemu", 64),
    (qm.VmConfig, "arch", 32),
    (qm.VmConfig, "bios", 32),
    (qm.VmConfig, "bootdisk", 32),
    (qm.VmConfig, "ostype", 32),
    (qm.VmConfig, "scsihw", 32),
    (qm.VmConfig, "cpulimit", 32),
    (lx.ContainerConfig, "arch", 32),
    (lx.ContainerConfig, "ostype", 32),
    (lx.ContainerConfig, "cpulimit", 32),
    (qm.VmConfig, "agent", 128),
    (qm.VmConfig, "boot", 256),
    (qm.VmConfig, "cpu", 256),
    (qm.VmConfig, "machine", 128),
    (qm.VmConfig, "vga", 128),
    (qm.VmConfig, "startup", 128),
    (lx.ContainerConfig, "startup", 128),
    (lx.ContainerConfig, "features", 128),
    (tk.TaskSummary, "user", 128),
    (tt.TaskStatusRecord, "user", 128),
    (st.StorageContentRecord, "content", 32),
    (st.StorageContentRecord, "format", 32),
    (st.BackupRecord, "time", 32),
]

_REQUIRED: dict[str, Any] = {
    "vmid": 100,
    "node": "pve1",
    "slot": "net0",
    "guest_type": "qemu",
    "upid": "UPID:pve1:00000001:00000001:00000001:qmstart:100:root@pam:",
    "status": "running",
    "volid": "local:iso/a.iso",
    "storage": "local",
    "time": "2026-01-01 00:00:00",
    "format": "vma",
}


def _row(model: Any, prop: str, value: Any) -> dict[str, Any]:
    row = {k: v for k, v in _REQUIRED.items() if k in model.model_fields}
    row[prop] = value
    return row


def _shown(model: Any, prop: str, value: Any) -> str:
    out = model.model_validate(_row(model, prop, value))
    return str(getattr(out, prop))


def _ids(items: list[tuple[Any, str, int]]) -> list[str]:
    return [f"{m.__module__.rsplit('.', 1)[-1]}.{m.__name__}.{p}" for m, p, _ in items]


@pytest.mark.parametrize(("model", "prop", "cap"), LABELS, ids=_ids(LABELS))
def test_a_label_at_its_cap_is_shown_whole(model: Any, prop: str, cap: int) -> None:
    value = ("ab" * cap)[:cap]
    assert _shown(model, prop, value) == value


@pytest.mark.parametrize(("model", "prop", "cap"), LABELS, ids=_ids(LABELS))
def test_a_label_one_over_its_cap_is_cut_to_the_cap_and_marked(
    model: Any, prop: str, cap: int
) -> None:
    shown = _shown(model, prop, "x" * (cap + 1))
    assert len(shown) == cap
    assert shown == "x" * (cap - len(MARKER)) + MARKER


def test_boot_and_cpu_have_a_cap_of_256_and_the_other_config_strings_stay_at_128() -> None:
    """Security ruling of Sprint 6: valid boot and cpu strings run over 128, so those two
    fields are capped at 256. The caps are literals here, not read from the constants."""
    props = qm.VmConfig.model_json_schema()["properties"]
    for name in ("boot", "cpu"):
        assert _max_length(props[name]) == 256, name
    for name in ("agent", "machine", "vga", "startup"):
        assert _max_length(props[name]) == 128, name


def _max_length(prop: dict[str, Any]) -> int:
    options = prop.get("anyOf", [prop])
    return int(next(o["maxLength"] for o in options if "maxLength" in o))


@pytest.mark.parametrize(("model", "prop", "cap"), LABELS, ids=_ids(LABELS))
def test_hidden_characters_do_not_move_the_cut(model: Any, prop: str, cap: int) -> None:
    padded = ("a" * cap) + "​" * 40  # zero-width after exactly cap characters
    assert _shown(model, prop, padded) == "a" * cap
    over = "a" * (cap + 1) + "​" * 40
    shown = _shown(model, prop, over)
    assert len(shown) == cap
    assert shown.endswith(MARKER)


ZERO_WIDTH = "\u200b"


@pytest.mark.parametrize(("model", "prop", "cap"), LABELS, ids=_ids(LABELS))
def test_a_label_cut_before_cleaning_is_marked_even_if_it_ends_up_short(
    model: Any, prop: str, cap: int
) -> None:
    """Pins the result across the pre-clip bound (4 * cap + 64 raw characters).

    Input past the bound is cut before the invisible characters are stripped. What is left can
    be far shorter than the cap and the label is still marked. So "cut" does not mean "exactly
    the cap long": the length is the cap only when the cleaned text is long enough to fill it.
    A label of exactly the bound is not past it: it is shown whole and unmarked. The docs say
    so (TOOLS.md, SR-23, CHANGELOG); this test keeps docs and code together.
    """
    bound = cap * 4 + 64
    at_bound = "ab" + ZERO_WIDTH * (bound - 2)
    assert len(at_bound) == bound
    assert _shown(model, prop, at_bound) == "ab"
    past_bound = "ab" + ZERO_WIDTH * (bound - 1)
    assert len(past_bound) == bound + 1
    shown = _shown(model, prop, past_bound)
    assert shown == "ab" + MARKER
    assert len(shown) < cap  # marked, shorter than its cap, never longer


# ----------------------------------------- what the cap is measured on (the clauses of the docs)


@pytest.mark.parametrize(("model", "prop", "cap"), LABELS, ids=_ids(LABELS))
def test_the_cap_is_measured_after_cleaning_so_text_that_grows_is_cut(
    model: Any, prop: str, cap: int
) -> None:
    """Clause: the cap applies to the cleaned text, not the raw value. NFKC turns one ellipsis
    character into three dots, so a raw value of cap // 2 + 1 characters under the cap is over
    it once cleaned and is cut to exactly the cap. Kills: the clip measured on the raw length."""
    raw = "\u2026" * (cap // 2 + 1)
    assert len(raw) < cap
    shown = _shown(model, prop, raw)
    assert len(shown) == cap
    assert shown == "." * (cap - len(MARKER)) + MARKER


@pytest.mark.parametrize(("model", "prop", "cap"), LABELS, ids=_ids(LABELS))
def test_a_raw_value_over_the_cap_that_cleans_to_under_it_is_whole_and_unmarked(
    model: Any, prop: str, cap: int
) -> None:
    """Clause: a value that is long only before cleaning is shown whole and unmarked. Kills: a
    marker added because the raw value was over the cap."""
    raw = "ab" + ZERO_WIDTH * cap
    assert len(raw) > cap
    assert _shown(model, prop, raw) == "ab"


@pytest.mark.parametrize(("model", "prop", "cap"), LABELS, ids=_ids(LABELS))
def test_the_cap_is_measured_after_registered_secrets_are_masked(
    model: Any, prop: str, cap: int
) -> None:
    """Clause: the cleaned text, with registered secrets masked, is what the cap counts. A
    secret of 36 characters becomes three, so a raw value over the cap can end under it and is
    then shown whole. Kills: both masking steps moved after the clip (the value would be cut first).
    Moving only the second step is not caught here: the first step masks a whole literal
    before the clip."""
    from proxmox_mcp import logsetup

    logsetup.register_redaction_literal(TAG_SECRET)
    raw = "a" * (cap - 10) + TAG_SECRET
    assert len(raw) > cap
    assert _shown(model, prop, raw) == "a" * (cap - 10) + MASK


@pytest.mark.parametrize(("model", "prop", "cap"), LABELS, ids=_ids(LABELS))
def test_a_raw_value_past_the_work_bound_whose_cleaned_text_fills_the_cap_is_cut_to_the_cap(
    model: Any, prop: str, cap: int
) -> None:
    """Clause: the exception for a raw value past four times the cap plus 64 gives a shorter
    result only when the cleaned part is short; if it fills the cap the cut is exactly the cap."""
    shown = _shown(model, prop, "x" * (cap * 4 + 65))
    assert len(shown) == cap
    assert shown == "x" * (cap - len(MARKER)) + MARKER


# ------------------------------------------------------------------ the row is kept (condition 1)

LONG_NAME = "n" * 100
MANY_TAGS = ";".join(f"tag{i}" for i in range(40))


async def test_a_guest_with_over_cap_labels_is_listed_cut_and_its_twin_outside_scope_is_absent(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    for vmid in (100, 102):  # 100: pve1, pool prod. 102: pve2, pool dev (out of scope)
        fake_pve.guest(vmid).pool = {100: "prod", 102: "dev"}[vmid]
        fake_pve.guest(vmid).set(name=LONG_NAME, tags=MANY_TAGS)
    h = harness(allowed_nodes=["pve1"], allowed_vmids=[100, 102], allowed_pools=["prod"])
    out = h.ok(await h.call("pve_list_vms", {"node": "pve1"}))
    rows = {r["vmid"]: r for r in out["vms"]}
    assert 102 not in rows  # the twin is out of scope: absent, whatever its labels
    row = rows[100]
    assert row["name"] == "n" * 52 + MARKER
    assert len(row["tags"]) == 16
    assert row["tags"][-1] == MARKER
    assert out["total"] == 1


async def test_the_single_reads_keep_the_row_and_cut_the_label(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.guest(100).set(name=LONG_NAME, tags=MANY_TAGS, lock="l" * 50)
    h = harness()
    status = h.ok(await h.call("pve_get_vm_status", {"node": "pve1", "vmid": 100}))["status"]
    assert status["name"] == "n" * 52 + MARKER
    cfg = h.ok(await h.call("pve_get_vm_config", {"node": "pve1", "vmid": 100}))["config"]
    assert cfg["name"] == "n" * 52 + MARKER
    assert cfg["lock"] == "l" * 20 + MARKER


# ------------------------------------------------------------------ identifiers are untouched

IDENTIFIERS = [
    (st.StorageContentRecord, "volid", 256),
    (st.BackupRecord, "volid", 200),
    (tk.TaskSummary, "id", 128),
    (tk.TaskSummary, "upid", 256),
    (cl.VmResource, "pool", 64),
]


@pytest.mark.parametrize(("model", "prop", "cap"), IDENTIFIERS, ids=_ids(IDENTIFIERS))
def test_an_identifier_is_whole_at_its_cap_and_refused_over_it(
    model: Any, prop: str, cap: int
) -> None:
    value = "a" * cap
    assert _shown(model, prop, value) == value
    with pytest.raises(ValidationError) as err:
        model.model_validate(_row(model, prop, "a" * (cap + 1)))
    assert MARKER not in str(err.value)


def test_a_task_id_of_41_characters_is_shown_whole() -> None:
    """The longest task id seen live was 41 characters; a cap of 32 would have cut real tasks."""
    value = "i" * 41
    assert _shown(tk.TaskSummary, "id", value) == value


async def test_a_storage_id_of_100_characters_is_shown_whole(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    storage = "s" * 100
    fake_pve.set_json(
        "GET",
        "/nodes/pve1/storage",
        [{"storage": storage, "type": "dir", "content": "iso", "active": 1}],
    )
    h = harness()
    out = h.ok(await h.call("pve_list_storage", {"node": "pve1"}))
    assert [s["storage"] for s in out["storages"]] == [storage]


# ------------------------------------------------------------------ digest (condition 5)

DIGEST_HEX = "0123456789abcdef"


@pytest.mark.parametrize("model", [qm.VmConfig, lx.ContainerConfig])
@pytest.mark.parametrize("length", [40, 64])
def test_a_digest_up_to_64_characters_is_shown_whole(model: Any, length: int) -> None:
    value = (DIGEST_HEX * 4)[:length]
    assert _shown(model, "digest", value) == value


@pytest.mark.parametrize("model", [qm.VmConfig, lx.ContainerConfig])
def test_a_digest_over_64_characters_fails_the_read_and_shows_nothing(model: Any) -> None:
    with pytest.raises(UpstreamDataError) as err:
        model.from_upstream(_row(model, "digest", "DIGESTMARK" + "a" * 60))
    assert "DIGESTMARK" not in repr(err.value)
    assert err.value.__cause__ is None


DIGEST_FORM = r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$"
"""The form of a digest, written out: 40 or 64 hex digits, either case (T-273 b)."""
HEX40 = "0123456789abcdef0123456789abcdef01234567"
HEX64 = "0123456789abcdef" * 4

DIGESTS_IN_FORM = {
    "40-lower": HEX40,
    "64-lower": HEX64,
    "40-upper": HEX40.upper(),
    "64-mixed": "AbCd" * 16,
    "40-zeros": "0" * 40,
}

# Values off the form; a refusal shows none of them (its whole payload is compared).
DIGESTS_OFF_FORM: dict[str, object] = {
    "empty": "",
    "one-letter": "x",
    "free-text": "digest written by someone",
    "39-hex": HEX40[:39],
    "41-hex": HEX40 + "a",
    "63-hex": HEX64[:63],
    "65-hex": HEX64 + "a",
    "40-not-hex": HEX40[:39] + "g",
    "trailing-newline": HEX40 + "\n",
    "leading-newline": "\n" + HEX40,
    "trailing-space": HEX40 + " ",
    "zero-width-inside": HEX40[:20] + "​" + HEX40[20:],
    "bidi-inside": HEX40[:20] + "‮" + HEX40[20:],
    "full-width-digits": "".join(chr(0xFF10 + int(c)) for c in "1234567890" * 4),
    "40-digit-integer": int("1" * 40),
    "list": [HEX40],
}


@pytest.mark.parametrize("model", [qm.VmConfig, lx.ContainerConfig])
@pytest.mark.parametrize("value", DIGESTS_IN_FORM.values(), ids=DIGESTS_IN_FORM.keys())
def test_a_digest_in_its_form_is_shown_whole_in_any_letter_case(model: Any, value: str) -> None:
    """T-273 (b): 40 or 64 hex digits, either case, are shown unchanged.
    Mutant: the form written for lower case only."""
    assert _shown(model, "digest", value) == value


@pytest.mark.parametrize("model", [qm.VmConfig, lx.ContainerConfig])
@pytest.mark.parametrize("value", DIGESTS_OFF_FORM.values(), ids=DIGESTS_OFF_FORM.keys())
def test_a_digest_off_its_form_fails_the_single_read_and_shows_nothing(
    model: Any, value: object
) -> None:
    """T-273 (b): a digest that is not 40 or 64 hex digits fails the read, as an identifier over
    its cap does. The form is matched whole on the raw value, before any cleaning.

    Mutants: no form; the form matched after cleaning (the zero-width, bidi and full-width
    rows clean to hex); the form matched with a plain ``$`` (the trailing newline passes);
    lengths 40 to 64 let through (the 41 and 63 rows); a number turned into text first."""
    with pytest.raises(UpstreamDataError) as err:
        model.from_upstream(_row(model, "digest", value))
    assert err.value.__cause__ is None
    # The whole payload is compared, not searched: a short value such as "x" is also a letter
    # of the fixed message, so a search would be a chance match (RA-35).
    payload = err.value.to_client(include_untrusted_text=True)["error"]
    assert isinstance(payload, dict)
    payload.pop("correlation_id")
    assert payload == {
        "category": "upstream_error",
        "code": "upstream_invalid_data",
        "message": "Proxmox returned data that failed validation.",
    }


def test_the_digest_form_is_the_registrys_input_rule_for_digest() -> None:
    """Everything shown can be sent back and nothing the update tools accept is refused on
    read: the read form and the registry's input rule agree on every value of both tables.
    Mutant: either side's language changed alone."""
    rule = endpoint(EndpointId.QEMU_CONFIG_UPDATE).rule_for("digest")
    for value in [*DIGESTS_IN_FORM.values(), *DIGESTS_OFF_FORM.values()]:
        try:
            rule("digest", value)
            accepted_back = True
        except ValueError:
            accepted_back = False
        try:
            qm.VmConfig.from_upstream(_row(qm.VmConfig, "digest", value))
            shown = True
        except UpstreamDataError:
            shown = False
        assert shown == accepted_back, repr(value)[:12]


def test_a_digest_holding_a_registered_secret_is_refused_not_shown_masked() -> None:
    """A digest in form that holds the registered secret (its hex form) would be masked by the
    cleaning and then not be a digest any more. It is refused, never shown masked; in a list it
    would leave its row out like any identifier off its form (next test).
    Mutant: the check that cleaning left the digest unchanged removed (the schema pattern alone
    then refuses it, with an error type that fails a whole list instead of one row)."""
    from proxmox_mcp import logsetup

    logsetup.register_redaction_literal(TAG_SECRET)
    value = "fedcba98" + TAG_SECRET.replace("-", "")
    assert len(value) == 40
    with pytest.raises(UpstreamDataError) as err:
        qm.VmConfig.from_upstream(_row(qm.VmConfig, "digest", value))
    assert "fedcba98" not in repr(err.value)
    assert _ListRow.from_upstream_or_drop({"vmid": 1, "digest": value}) is None


class _ListRow(UntrustedRecord):
    """A list row that carries a digest. No list tool shows one today; this model shows what a
    list does with a digest off its form, so the rule does not depend on which tool adds it."""

    vmid: int
    digest: DigestStr | None = None


@pytest.mark.parametrize("value", DIGESTS_OFF_FORM.values(), ids=DIGESTS_OFF_FORM.keys())
def test_in_a_list_a_digest_off_its_form_leaves_its_row_out(value: object) -> None:
    """The list flow: a row whose only defect is a digest off its form is left out (and counted
    in ``dropped`` by the page, as for an identifier over its cap); with another defect too the
    list read fails. Mutant: the off-form refusal not counted as an identifier refusal."""
    assert _ListRow.from_upstream_or_drop({"vmid": 1, "digest": value}) is None
    with pytest.raises(UpstreamDataError):
        _ListRow.from_upstream_or_drop({"vmid": "not a number", "digest": value})
    row = _ListRow.from_upstream_or_drop({"vmid": 1, "digest": HEX40})
    assert row is not None
    assert row.digest == HEX40


@pytest.mark.parametrize("model", [qm.VmConfig, lx.ContainerConfig])
def test_the_schema_shows_the_digest_form(model: Any) -> None:
    """The form is in the output schema, so the output-model golden shows it.
    Mutant: the pattern left out of the schema (or placed where pydantic drops it)."""
    prop = model.model_json_schema()["properties"]["digest"]
    options = [o for o in prop.get("anyOf", [prop]) if o.get("type") == "string"]
    assert options == [{"maxLength": 64, "pattern": DIGEST_FORM, "type": "string"}]


# ------------------------------------------------------------------ tags (conditions 6 and 7)


def _tags(value: Any) -> list[str]:
    return list(qm.VmSummary.model_validate({"vmid": 1, "tags": value}).tags)


@pytest.mark.parametrize("tag", ["Prod_1", "a.b", "a+b", "a-b", "_x", "9x", "A", "x" * 32])
def test_a_tag_in_the_class_is_shown_whole_with_no_marker(tag: str) -> None:
    assert _tags(f"first;{tag}") == ["first", tag]


@pytest.mark.parametrize(
    "bad",
    ["-ab", ".ab", "+ab", "a:b", "\uff41\uff42", "\u00e9", "a\x07b", "a​b", "a‮b", "a/b", "a[b"],
)
def test_an_item_off_the_class_is_left_out_and_the_list_ends_with_the_marker(bad: str) -> None:
    assert _tags(f"first;{bad};second") == ["first", "second", MARKER]


TAG_CHARACTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.+-"
"""The whole class, written out: letters, digits and four signs. Nothing is read from src."""
TAG_FIRST_CHARACTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"
TAG_SEPARATORS = ";, "


@pytest.mark.parametrize("code", range(128), ids=lambda c: f"U+{c:04X}")
def test_every_ascii_character_is_in_the_class_or_takes_its_item_out(code: int) -> None:
    """The examples above name eleven characters; this is every ASCII character, inside an item
    and at its start. Mutant: one more character let into the class (an equals sign, a colon, an
    at sign, a quote: whatever a later change finds harmless)."""
    char = chr(code)
    if char in TAG_SEPARATORS:
        assert _tags(f"first;a{char}b;second") == ["first", "a", "b", "second"]
        return
    inside = f"a{char}b"
    kept = ["first", inside, "second"]
    left_out = ["first", "second", MARKER]
    assert _tags(f"first;{inside};second") == (kept if char in TAG_CHARACTERS else left_out)
    leading = f"{char}ab"
    kept = ["first", leading, "second"]
    assert _tags(f"first;{leading};second") == (kept if char in TAG_FIRST_CHARACTERS else left_out)


@pytest.mark.parametrize("code", range(128), ids=lambda c: f"U+{c:04X}")
def test_every_ascii_character_is_judged_the_same_at_every_place_in_an_item(code: int) -> None:
    """The walk above looks at the first two places of a three-character item. This one puts
    the character at each of the 32 places of an item as long as the cap, the last included.
    Mutant: a character let in at the end only (an optional sign after the class, or an end
    anchor that lets a final newline through), or only from the third place on."""
    char = chr(code)
    for place in range(32):
        before, after = "a" * place, "b" * (31 - place)
        if char in TAG_SEPARATORS:
            pieces = [piece for piece in (before, after) if piece]
            assert _tags(f"first;{before}{char}{after};second") == ["first", *pieces, "second"]
            continue
        item = f"{before}{char}{after}"
        allowed = TAG_FIRST_CHARACTERS if place == 0 else TAG_CHARACTERS
        expected = ["first", item, "second"] if char in allowed else ["first", "second", MARKER]
        assert _tags(f"first;{item};second") == expected, f"place {place}"


def test_a_character_past_the_cap_of_a_long_item_is_judged_too() -> None:
    """An item over 32 characters is cut in place when all of it is in the class. One character
    off the class takes the item out even when it sits past the cap, where a cut would hide it.
    Mutant: the class applied to the part that is shown and not to the whole item."""
    for code in range(128):
        char = chr(code)
        if char in TAG_SEPARATORS:
            continue
        for item in ("a" * 32 + char, "a" * 32 + char + "b" * 7, "a" * 39 + char):
            cut = ["first", "a" * 20 + MARKER, "second"]
            expected = cut if char in TAG_CHARACTERS else ["first", "second", MARKER]
            assert _tags(f"first;{item};second") == expected, f"U+{code:04X}, {len(item)} long"


def _off_ascii_probe(char: str) -> str:
    """Three items with *char* inside, at the start and at the end."""
    return f"a{char}b;{char}ab;ab{char}"


def test_no_character_outside_ascii_is_in_the_class_or_is_a_separator() -> None:
    """Every code point from U+0080 to U+10FFFF, inside an item, at its start and at its end:
    each such item is left out and none is split. The examples above name five such characters.
    Mutants: a letter or a digit of another script let in (a class written with a shorthand, or
    matched without regard to case, with no ASCII flag: a look-alike then reads as a plain
    letter after normalizing), one more character let into the class, a no-break space taken
    as a separator.

    Forty characters share one tag string. The valid last item shows that the whole string was
    read; a string that fails is walked again one character at a time to name the character."""
    offenders: list[str] = []
    for start in range(0x80, 0x110000, 40):
        chars = [chr(c) for c in range(start, min(start + 40, 0x110000))]
        value = ";".join(_off_ascii_probe(c) for c in chars) + ";end"
        if _tags(value) != ["end", MARKER]:
            alone = [c for c in chars if _tags(_off_ascii_probe(c)) != [MARKER]]
            offenders += [f"U+{ord(c):04X}" for c in alone] or [f"string from U+{start:04X}"]
    assert offenders == []


def test_an_item_off_the_class_is_judged_before_normalizing() -> None:
    """A full-width look-alike would become a valid tag under NFKC; it must not."""
    assert _tags("\uff41\uff42") == [MARKER]


def test_sixteen_valid_tags_show_whole_with_no_marker_item() -> None:
    value = ";".join("t" * 32 if i == 0 else f"t{i}" for i in range(16))
    shown = _tags(value)
    assert len(shown) == 16
    assert MARKER not in shown


def test_sixteen_tags_of_the_longest_length_are_not_cut_by_the_work_bound() -> None:
    value = ";".join(f"{i:02d}" + "z" * 30 for i in range(16))
    assert len(value) > 500
    shown = _tags(value)
    assert len(shown) == 16
    assert MARKER not in shown


def test_seventeen_tags_give_fifteen_and_the_marker_item() -> None:
    shown = _tags(";".join(f"t{i}" for i in range(17)))
    assert shown == [f"t{i}" for i in range(15)] + [MARKER]


@pytest.mark.parametrize(
    "value",
    [
        ";".join(f"t{i}" for i in range(10_000)),
        "a" * 1_000_000,
        " ".join(["ok"] * 5000),
        ";".join(["a" * 40] * 600),
    ],
    ids=["10000-tags", "1MB-one-tag", "5000-short-tags", "600-long-tags"],
)
def test_a_flood_of_tags_gives_at_most_sixteen_items_ending_in_the_marker(value: str) -> None:
    shown = _tags(value)
    assert 1 <= len(shown) <= 16
    assert shown[-1] == MARKER


def test_an_item_over_32_characters_is_cut_and_marked_in_place() -> None:
    shown = _tags("a" * 33 + ";b")
    assert shown == ["a" * 20 + MARKER, "b"]
    assert _tags("a" * 32) == ["a" * 32]


def test_the_marker_item_is_refused_by_the_tags_write_rule() -> None:
    """A caller that reads a cut list and writes it back gets a refusal, not a silent loss."""
    shown = _tags(";".join(f"t{i}" for i in range(17)))
    write = ";".join(shown)
    with pytest.raises(ValueError, match="tags"):
        endpoint(EndpointId.QEMU_CONFIG_UPDATE).prepare({"tags": write}, node="pve1", vmid=100)


def test_a_marked_list_validates_to_itself() -> None:
    once = _tags(";".join(f"t{i}" for i in range(17)))
    assert _tags(once) == once


def test_the_tag_cut_cannot_leave_half_a_registered_secret() -> None:
    """A registered secret that straddles the cut of a tag is masked, so no part of it is shown.
    Kills: masking left out of the tag path (the kept part would hold the first characters of
    the secret). The clip-before-mask order needs a hidden character inside the secret, which a
    tag cannot carry (it is left out by the class), so that mutant is killed by the label tests in
    ``test_output_redaction_dev.py``, not here."""
    from proxmox_mcp import logsetup

    secret = "0123abcd-4567-89ef-fedc-ba9876543210"  # noqa: S105
    logsetup.register_redaction_literal(secret)
    # Tag cut keeps 20 characters: ten filler characters, then ten of the secret.
    shown = _tags("a" * 10 + secret)
    assert len(shown) == 1
    assert len(shown[0]) <= 32
    low = shown[0].lower()
    assert "0123abcd" not in low
    assert "4567" not in low


# ------------------------------------------------------------------ tags: every cut case (T-273)

TAG_WORK = 544
"""Raw characters of a tag string the code reads: (32 + 2) * 16, a literal, not read from src."""
TAG_SECRET = "0123abcd-4567-89ef-fedc-ba9876543210"  # noqa: S105 - a fixed test value, no secret
MASK = "***"
"""What a registered secret is replaced with (the log redactor's mask)."""


def _reach(kept: str, item: str, inside: int, tail: str = "") -> str:
    """*kept*, a run of separators, then *item*, placed so that the first *inside* characters
    of *item* are the last ones the code reads; *tail* follows the item."""
    gap = TAG_WORK - len(kept) - inside
    assert gap >= 1
    return kept + ";" * gap + item + tail


def _items(value: str) -> list[str]:
    """The whole items of a tag string, split by the test itself (three separators, literal)."""
    return [item for item in value.replace(",", ";").replace(" ", ";").split(";") if item]


def _off_the_rule(value: str, shown: list[str]) -> list[str]:
    """The shown tags that break the rule: each shown tag is a whole item of the original
    string, or carries the cut marker after the start of one, or is a whole item with the
    registered secret masked; the marker item comes only last."""
    items = _items(value)
    body = shown[:-1] if shown[-1:] == [MARKER] else shown
    bad = []
    for tag in body:
        whole = tag in items
        cut = tag.endswith(MARKER) and any(i.startswith(tag[: -len(MARKER)]) for i in items)
        masked = MASK in tag and tag in [i.replace(TAG_SECRET, MASK) for i in items]
        if not (whole or cut or masked) or tag == MARKER:
            bad.append(tag)
    return bad


# (id, tag string, the whole list shown). Kept short: every row names one way a list is cut.
TAG_CUT_CASES: list[tuple[str, str, list[str]]] = [
    ("nothing-cut", "prod;web,db  x", ["prod", "web", "db", "x"]),
    ("sixteen-whole", ";".join(f"t{i}" for i in range(16)), [f"t{i}" for i in range(16)]),
    ("over-count", ";".join(f"t{i}" for i in range(17)), [*(f"t{i}" for i in range(15)), MARKER]),
    ("item-off-the-class", "first;a/b;second", ["first", "second", MARKER]),
    ("item-over-the-cap", "a" * 33 + ";b", ["a" * 20 + MARKER, "b"]),
    ("item-past-the-pre-cut", "b" * 300 + ";c", ["b" * 20 + MARKER, "c"]),
    ("secret-item-masked", f"ok;{TAG_SECRET};more", ["ok", MASK, "more"]),
    # The bound falls inside an item: the part read is not shown as if it were a whole tag.
    ("bound-inside-an-item", _reach("keep", "web-front-end", 4), ["keep", MARKER]),
    ("bound-after-one-character", _reach("keep", "web-front-end", 1), ["keep", MARKER]),
    ("bound-before-the-last-character", _reach("keep", "webx", 3), ["keep", MARKER]),
    # The bound falls right after a sign inside an item: a sign is no separator.
    ("bound-after-a-dot", _reach("keep", "ab.cd", 3), ["keep", MARKER]),
    ("bound-after-a-plus", _reach("keep", "ab+cd", 3), ["keep", MARKER]),
    ("bound-after-a-minus", _reach("keep", "ab-cd", 3), ["keep", MARKER]),
    ("bound-after-an-underscore", _reach("keep", "ab_cd", 3), ["keep", MARKER]),
    # The bound falls at the end of an item: the code cannot see that the item ends there.
    ("bound-at-an-item-end", _reach("keep", "prod", 4, ";more"), ["keep", MARKER]),
    ("bound-in-a-separator-run", "keep" + ";" * 545 + "late", ["keep", MARKER]),
    ("bound-inside-an-item-over-the-cap", _reach("keep", "z" * 40, 35), ["keep", MARKER]),
    ("bound-inside-an-item-off-the-class", _reach("keep", "a/b-long", 4), ["keep", MARKER]),
    ("bound-inside-a-secret", _reach("keep", TAG_SECRET, 10), ["keep", MARKER]),
    ("bound-inside-the-only-item", "a" * 1000, [MARKER]),
    (
        "bound-and-count",
        ";".join(f"{i:02d}" + "q" * 30 for i in range(17)),
        [*(f"{i:02d}" + "q" * 30 for i in range(15)), MARKER],
    ),
]


def _tags_through(flow: str, value: str) -> list[str]:
    """The tags shown for *value* by the projection, a list row or a single read."""
    if flow == "project":
        shown = project({"tags": value}, {"tags": FieldKind.TAGS}).get("tags", [])
        assert isinstance(shown, list)
        return [str(tag) for tag in shown]
    model: Any = {"list-row": qm.VmSummary, "single-read": qm.VmConfig}[flow]
    return list(model.model_validate(_row(model, "tags", value)).tags)


TAG_FLOWS = ["project", "list-row", "single-read"]


@pytest.mark.parametrize("flow", TAG_FLOWS)
@pytest.mark.parametrize(
    ("value", "expected"),
    [case[1:] for case in TAG_CUT_CASES],
    ids=[case[0] for case in TAG_CUT_CASES],
)
def test_every_cut_case_shows_whole_items_or_marks_the_cut(
    flow: str, value: str, expected: list[str]
) -> None:
    """T-273 (a): in every way a tag list is cut, each tag shown is a whole item of the original
    string, or an item over the cap that carries the marker itself, and a list with anything
    left out ends in the marker item. The whole returned list is compared, in the projection
    and in both model reads (a list row and a single read).

    Mutants: the last item of a string cut by the work bound kept (its first characters shown
    as if they were a whole tag); that item left out also when the string is not cut; the item
    that ends exactly at the bound kept."""
    from proxmox_mcp import logsetup

    logsetup.register_redaction_literal(TAG_SECRET)
    assert _off_the_rule(value, expected) == []  # the table itself obeys the rule
    assert _tags_through(flow, value) == expected


def test_the_bound_falls_at_every_place_of_an_item_and_no_part_is_shown() -> None:
    """The rows above put the bound after one, four and all but one character of an item; this
    puts it after every character of a 32-character item, and once just before it. The value
    that ends at the bound is not cut: its last item is whole and shown.
    Mutant: the last item dropped only when the bound falls past its first character."""
    item = "abcdefghijklmnopqrstuvwxyz012345"
    for inside in range(len(item) + 1):
        value = _reach("keep", item, inside, ";tail")
        assert _tags(value) == ["keep", MARKER], inside
    assert _tags(_reach("keep", item, len(item))) == ["keep", item]


# (id, item placed between "ok" and "more", the tag shown for it). Every masked form: the shaping
# keeps no guard against an empty tag, so the mask itself must never be empty (T-275.2).
MASKED_ITEMS: list[tuple[str, str, str]] = [
    ("secret", TAG_SECRET, MASK),
    ("secret-upper-case", TAG_SECRET.upper(), MASK),
    ("secret-without-dashes", TAG_SECRET.replace("-", ""), MASK),
    ("first-group-only", TAG_SECRET[:8], MASK),
    ("first-group-twice", TAG_SECRET[:8] * 2, MASK * 2),
    ("secret-twice", TAG_SECRET * 2, MASK * 2),
    ("secret-after-a-letter", "a" + TAG_SECRET, "a" + MASK),
    ("past-the-pre-cut", TAG_SECRET * 6, "*" * 18 + MARKER),
]

ONE_CHARACTER_TAGS = TAG_FIRST_CHARACTERS


@pytest.mark.parametrize("flow", TAG_FLOWS)
@pytest.mark.parametrize(
    ("item", "masked"),
    [case[1:] for case in MASKED_ITEMS],
    ids=[case[0] for case in MASKED_ITEMS],
)
def test_no_shown_tag_is_empty_even_a_masked_secret(flow: str, item: str, masked: str) -> None:
    """A tag that is, or holds, a registered secret is shown masked, never as an empty string,
    and keeps its place. Since T-275.2 nothing in the tag shaping drops an empty tag, so this
    pins what that relies on: cleaning a raw item of the class never returns an empty text.

    Mutants: the mask made empty; cleaning that strips the mask characters; the masked text
    removed instead of replaced. Each would show an empty tag here."""
    from proxmox_mcp import logsetup

    logsetup.register_redaction_literal(TAG_SECRET)
    shown = _tags_through(flow, f"ok;{item};more")
    assert shown == ["ok", masked, "more"]
    assert "" not in shown


@pytest.mark.parametrize("flow", TAG_FLOWS)
def test_no_shown_tag_is_empty_for_any_one_character_tag(flow: str) -> None:
    """Every tag of one character (the shortest a tag can be) is shown as itself, sixteen to a
    string. Mutant: cleaning that removes a character of the class."""
    for start in range(0, len(ONE_CHARACTER_TAGS), 16):
        group = list(ONE_CHARACTER_TAGS[start : start + 16])
        shown = _tags_through(flow, ";".join(group))
        assert shown == group
        assert "" not in shown


SIXTEEN_LONGEST = [f"{i:02d}" + "w" * 30 for i in range(16)]
"""Sixteen tags of the longest length shown whole (32 characters each)."""
AT_THE_BOUND = SIXTEEN_LONGEST[0] + ";" * 18 + ";".join(SIXTEEN_LONGEST[1:])
"""Exactly 544 characters: 16 * 32 tag characters and 32 separators, the last tag ending at the
last character read."""

# (id, tag string, its length, the whole list shown).
TAG_BOUND_CASES: list[tuple[str, str, int, list[str]]] = [
    ("at-the-bound", AT_THE_BOUND, 544, SIXTEEN_LONGEST),
    ("one-over-after-a-whole-tag", AT_THE_BOUND + ";", 545, [*SIXTEEN_LONGEST[:15], MARKER]),
    ("one-over-inside-a-tag", AT_THE_BOUND + "w", 545, [*SIXTEEN_LONGEST[:15], MARKER]),
    ("one-over-few-tags", "keep" + ";" * 536 + "last" + ";", 545, ["keep", MARKER]),
    ("at-the-bound-few-tags", "keep" + ";" * 536 + "last", 544, ["keep", "last"]),
]


@pytest.mark.parametrize(
    ("value", "length", "expected"),
    [case[1:] for case in TAG_BOUND_CASES],
    ids=[case[0] for case in TAG_BOUND_CASES],
)
def test_the_tag_work_bound_is_exactly_544_characters(
    value: str, length: int, expected: list[str]
) -> None:
    """T-273 (c): the code reads exactly (32 + 2) * 16 = 544 characters of a tag string. A string
    of 544 whose last tag ends at its last character is shown whole; one character more, a
    separator or a tag character, cuts it: the tag that reaches the bound is left out and the
    list ends in the marker item.

    Only the exact bound gives these lists. A bound of 543 or less (the count fourfold smaller,
    a sign or a tag cap left out of the product, ``>=`` in place of ``>``, the slice one short)
    cuts or shortens the 544-character strings. A bound of 545 or more (``cap + 3``, a
    seventeenth tag, the bound plus one) leaves the 545-character strings uncut. The slice one
    longer while the cut test stays exact reads the separator after ``last`` and keeps it."""
    assert len(value) == length
    assert _off_the_rule(value, expected) == []
    for flow in TAG_FLOWS:
        assert _tags_through(flow, value) == expected, flow


# ------------------------------------------------------------------ D-A: marker only (condition 8)


def _walk(node: Any) -> list[str]:
    keys: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            keys.append(str(k))
            keys.extend(_walk(v))
    elif isinstance(node, list):
        for v in node:
            keys.extend(_walk(v))
    return keys


def test_no_output_schema_carries_a_truncation_flag() -> None:
    import typing

    from proxmox_mcp.tools import REGISTRY

    for spec in REGISTRY.specs:
        ret = typing.get_type_hints(spec.handler)["return"]
        keys = _walk(ret.model_json_schema())
        assert not [k for k in keys if "truncated_fields" in k.lower()], spec.name


async def test_no_tool_result_carries_a_truncation_flag(
    harness: HarnessFactory, fake_pve: FakePVE
) -> None:
    fake_pve.guest(100).set(name=LONG_NAME, tags=MANY_TAGS)
    h = harness()
    for tool, args in (
        ("pve_list_vms", {"node": "pve1"}),
        ("pve_get_vm_status", {"node": "pve1", "vmid": 100}),
        ("pve_get_vm_config", {"node": "pve1", "vmid": 100}),
    ):
        result = await h.call(tool, args)
        assert "_truncated_fields" not in json.dumps(result.structured_content), tool


# ------------------------------------------------------------------ approved types (condition 3)


def test_the_new_types_are_accepted_and_a_plain_or_unapproved_string_is_refused() -> None:
    from typing import Annotated, get_args

    from pydantic import BeforeValidator, Field

    from proxmox_mcp.output import (
        Label32Str,
        Label64Str,
        Label128Str,
        UntrustedRecord,
    )

    class Fine(UntrustedRecord):
        a: Label32Str | None = None
        b: Label64Str | None = None
        c: Label128Str | None = None
        d: DigestStr | None = None

    assert Fine.model_validate({"a": "x"}).a == "x"

    with pytest.raises(TypeError, match="plain str"):

        class Plain(UntrustedRecord):
            a: str

    with pytest.raises(TypeError, match="unapproved"):

        class Unapproved(UntrustedRecord):
            a: Annotated[str, BeforeValidator(lambda v: v), Field(max_length=10)]

    with pytest.raises(TypeError, match="misplaced"):

        class Misplaced(UntrustedRecord):
            a: Annotated[int, get_args(Label32Str)[1]]

    with pytest.raises(TypeError, match="conflicting"):

        class Twice(UntrustedRecord):
            a: Annotated[str, get_args(Label32Str)[1], get_args(Label64Str)[1]]


# ------------------------------------------------- what the documents say about a cut label


def test_a_cut_label_is_at_most_its_cap_long_and_can_be_shorter() -> None:
    """A raw value past four times the cap plus 64 is cut before invisible characters go, so a
    cut label is never longer than its cap but may be much shorter. The documents say so."""
    over = "ab" + "​" * 400
    shown = _shown(qm.VmSummary, "name", over)
    assert shown.endswith(MARKER)
    assert len(shown) <= 64
    assert len(shown) < 64  # the case the documents must not call "exactly the cap"


_ROOT = Path(__file__).resolve().parents[2]
_DOCS_WITH_THE_CLAIM = [
    "docs/TOOLS.md",
    "CHANGELOG.md",
    "docs/security/SECURITY_REQUIREMENTS.md",
]


def _flat(path: str) -> str:
    return " ".join((_ROOT / path).read_text(encoding="utf-8").split())


@pytest.mark.parametrize("path", _DOCS_WITH_THE_CLAIM)
def test_no_document_says_a_cut_label_is_exactly_its_cap_long(path: str) -> None:
    text = _flat(path)
    assert "exactly its cap long" not in text
    assert "a cut label is exactly" not in text.lower()
    assert "label shown cut is exactly" not in text.lower()


@pytest.mark.parametrize("path", _DOCS_WITH_THE_CLAIM)
def test_each_document_says_a_cut_label_is_at_most_its_cap_long(path: str) -> None:
    assert "at most its cap long" in _flat(path)


def test_the_requirement_verify_line_covers_the_cut_length() -> None:
    text = _flat("docs/security/SECURITY_REQUIREMENTS.md")
    verify = text.split("### SR-23", 1)[1].split("### SR-24", 1)[0].split("- Verify:", 1)[1]
    assert "at most its cap" in verify
