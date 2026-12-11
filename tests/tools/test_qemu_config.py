"""QA tests for ``pve_update_vm_config`` (T-109; SR-09, SR-16, SR-31).

The shared cases are in ``config_cases.py``.
"""

from __future__ import annotations

import pytest
from tests.tools.config_cases import (
    MIB_MAX,
    Build,
    Case,
    assert_refused_for,
    build,
    ok,
    test_a_definite_refusal_by_proxmox_is_not_unknown,
    test_a_lost_answer_is_reported_as_unknown_and_not_resent,
    test_a_refused_change_is_audited_with_key_names_only,
    test_a_setting_of_the_other_guest_type_is_refused,
    test_a_sha256_digest_is_sent_unchanged,
    test_an_unusable_digest_never_becomes_an_unguarded_change,
    test_digest_and_echo_are_neither_shown_nor_audited,
    test_each_bound_itself_is_accepted_and_sent,
    test_invisible_characters_are_not_sent,
    test_longest_description_and_most_tags_are_accepted,
    test_one_step_past_a_bound_is_refused,
    test_text_cannot_add_a_key_to_the_request,
    test_the_digest_from_the_read_tool_guards_the_change,
    test_the_question_states_every_number_and_flag,
)

__all__ = [
    "build",
    "test_a_definite_refusal_by_proxmox_is_not_unknown",
    "test_a_lost_answer_is_reported_as_unknown_and_not_resent",
    "test_a_refused_change_is_audited_with_key_names_only",
    "test_a_setting_of_the_other_guest_type_is_refused",
    "test_a_sha256_digest_is_sent_unchanged",
    "test_an_unusable_digest_never_becomes_an_unguarded_change",
    "test_digest_and_echo_are_neither_shown_nor_audited",
    "test_each_bound_itself_is_accepted_and_sent",
    "test_invisible_characters_are_not_sent",
    "test_longest_description_and_most_tags_are_accepted",
    "test_one_step_past_a_bound_is_refused",
    "test_text_cannot_add_a_key_to_the_request",
    "test_the_digest_from_the_read_tool_guards_the_change",
    "test_the_question_states_every_number_and_flag",
]


@pytest.fixture
def case() -> Case:
    return Case(
        tool="pve_update_vm_config",
        read_tool="pve_get_vm_config",
        kind="qemu",
        vmid=101,
        noun="vm",
        bounds={
            "cores": (1, 1024),
            "sockets": (1, 64),
            "memory": (16, MIB_MAX),
            "balloon": (0, MIB_MAX),
        },
        foreign=("swap",),
    )


@pytest.mark.parametrize("name", ["a" * 63, "a." * 63 + "aa"], ids=["label-63", "total-128"])
async def test_longest_names_are_accepted(build: Build, case: Case, name: str) -> None:
    rig = build()
    ok(await rig.call(case.tool, case.args(name=name)))
    assert rig.puts(case) == [{"name": name}]


async def test_a_name_label_of_64_is_refused(build: Build, case: Case) -> None:
    rig = build()
    assert_refused_for(rig, await rig.call(case.tool, case.args(name="a" * 64)), "name")
