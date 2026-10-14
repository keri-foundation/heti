"""Fixtures the KERI 1.x bridge tests share."""

import pytest


@pytest.fixture
def passcode():
    """A passcode at keripy's 21-character floor."""
    return "0123456789abcdefghijk"
