"""QA tests for the six QEMU power tools (T-086; SR-07, SR-09, SR-11, SR-12, SR-31).

The cases are in ``power_cases.py``; this module only says which tools they run on.
"""

from __future__ import annotations

import pytest
from tests.tools.power_cases import (
    Case,
    test_a_post_answer_that_is_not_this_guests_task_is_refused,
    test_both_allowlists_admit_exactly_the_listed_guest,
    test_cancel_during_the_wait_still_audits_the_upid,
    test_direct_call_at_tier_read_is_denied,
    test_failed_post_is_sent_once_and_says_whether_it_may_have_happened,
    test_failed_task_exit_text_stays_under_untrusted_text,
    test_hostile_target_sends_nothing,
    test_missing_target_is_refused_with_no_request,
    test_unknown_argument_is_refused_with_no_request,
    test_wait_that_times_out_is_a_successful_start,
)

__all__ = [
    "test_a_post_answer_that_is_not_this_guests_task_is_refused",
    "test_both_allowlists_admit_exactly_the_listed_guest",
    "test_cancel_during_the_wait_still_audits_the_upid",
    "test_direct_call_at_tier_read_is_denied",
    "test_failed_post_is_sent_once_and_says_whether_it_may_have_happened",
    "test_failed_task_exit_text_stays_under_untrusted_text",
    "test_hostile_target_sends_nothing",
    "test_missing_target_is_refused_with_no_request",
    "test_unknown_argument_is_refused_with_no_request",
    "test_wait_that_times_out_is_a_successful_start",
]


@pytest.fixture(params=["start", "shutdown", "stop", "reboot", "suspend", "resume"])
def power(request: pytest.FixtureRequest) -> Case:
    action: str = request.param
    return Case(f"pve_{action}_vm", "qemu", action, vmid=100, other_vmid=102)


@pytest.fixture
def stop() -> Case:
    return Case("pve_stop_vm", "qemu", "stop", vmid=100, other_vmid=102)
