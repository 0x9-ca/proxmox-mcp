"""The canaries of the leakage sweep can be told from a name made of them, in any case.

A start-up test puts the upper-cased canary into the name of an environment variable; the
server may show a name. With a canary of digits only the name held the canary as written and
the test failed, about once in 280 runs. `tests.fakes.leakage.Canaries` rules that out.
"""

from __future__ import annotations

from tests.fakes.leakage import Canaries


def test_every_canary_has_a_letter_and_a_digit_after_its_prefix() -> None:
    for _ in range(2000):
        canaries = Canaries().all()
        assert len(set(canaries)) == len(canaries)
        for canary in canaries:
            suffix = canary[-12:]
            assert len(canary) > 12
            assert all(ch in "0123456789abcdef" for ch in suffix), canary
            assert any(ch.isdigit() for ch in suffix), canary
            assert any(ch.isalpha() for ch in suffix), canary
            assert canary.upper() != canary
            assert canary.lower() != canary
