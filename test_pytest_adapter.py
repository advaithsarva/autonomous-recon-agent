"""Pytest entry point for the plain-assert suite in `test_recon.py`.

`test_recon.py` deliberately stays plain asserts with no pytest import (see
CLAUDE.md), so its checks are registered rather than named `test_*`. This
adapter collects those same checks -- and the pre-fix regression proof -- so
`pytest` exercises the real suite without converting it.

    python -m pytest test_pytest_adapter.py -q
"""

import pytest

import test_recon

CASES = list(test_recon._results)


@pytest.mark.parametrize("name,fn", CASES, ids=[name for name, _ in CASES])
def test_plain_assert_check(name, fn):
    fn()


def test_suite_still_catches_the_prefix_bug():
    lines, caught = test_recon.verify_suite_is_not_decorative()
    expected = sum(len(targets) for _, targets in test_recon.REGRESSIONS.values())
    assert caught == expected, lines
