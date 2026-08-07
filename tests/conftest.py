"""Shared ephemeral test helper: assert the *code* a failure carries, not its class.

Since @cohnne there is one exception type, so ``pytest.raises(BakoboError)`` alone would pass for any
failure. Tests name the registry entry they expect and this checks the code that arrived.
"""

from contextlib import contextmanager

import pytest

from heti.errors import BakoboError


@pytest.fixture
def raises_code():
    @contextmanager
    def _raises_code(entry):
        with pytest.raises(BakoboError) as caught:
            yield caught
        assert caught.value.code == entry.code, (
            f"expected {entry.code}, got {caught.value.code} — {caught.value}"
        )

    return _raises_code
