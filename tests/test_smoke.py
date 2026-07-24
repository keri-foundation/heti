"""Smoke test: confirms the package imports and the test/coverage harness is live."""

import heti


def test_version_is_a_nonempty_string():
    assert isinstance(heti.__version__, str)
    assert heti.__version__
