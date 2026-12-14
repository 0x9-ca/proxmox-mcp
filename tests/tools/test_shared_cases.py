"""Every shared test case runs for both guest types (QS-TEST-8).

``power_cases.py`` and ``config_cases.py`` hold test functions that pytest does not
collect there (the file names do not start with ``test_``). A case runs only because
``test_qemu_*.py`` and ``test_lxc_*.py`` import it by name, and the traceability check
is satisfied by the definition alone. A case left out of one import list would never run
for that guest type and nothing else would say so.
"""

from __future__ import annotations

import inspect
from types import ModuleType

import pytest
from tests.tools import (
    config_cases,
    power_cases,
    test_lxc_config,
    test_lxc_power,
    test_qemu_config,
    test_qemu_power,
)


def _cases(module: ModuleType) -> dict[str, object]:
    return {
        name: value
        for name, value in vars(module).items()
        if name.startswith("test")
        and inspect.isfunction(value)
        and value.__module__ == module.__name__
    }


@pytest.mark.parametrize(
    ("cases", "user"),
    [
        (power_cases, test_qemu_power),
        (power_cases, test_lxc_power),
        (config_cases, test_qemu_config),
        (config_cases, test_lxc_config),
    ],
    ids=["qemu power", "lxc power", "qemu config", "lxc config"],
)
def test_every_shared_case_is_collected_in_the_module_that_runs_it(
    cases: ModuleType, user: ModuleType
) -> None:
    shared = _cases(cases)
    assert len(shared) >= 10  # the helper found the cases
    missing = sorted(name for name, case in shared.items() if getattr(user, name, None) is not case)
    assert not missing, f"defined in {cases.__name__} but not run by {user.__name__}: {missing}"
