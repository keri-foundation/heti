"""Fixtures the produce suite shares.

The expensive one — real witnesses in process — lives in ``witnesses.py`` beside this file and is
imported here so every produce test can reach it. It is deliberately *not* in ``heti.testing``:
that kit is a published surface, and a harness coupled to ``indirecting.setupWitness`` and to the
produce half's own internals is not something heti should promise anyone yet (~2rpm).
"""

import pytest


@pytest.fixture
def home(tmp_path):
    """A directory that does not yet hold a lockbox."""
    return str(tmp_path / "home")


@pytest.fixture
def passcode():
    """A passcode at keripy's 21-character floor."""
    return "0123456789abcdefghijk"


@pytest.fixture
def recovery():
    """A fresh recovery code, as heti generates one for a new lockbox (`this.i` @7eg285mu)."""
    from heti.anchored import produce
    return produce.new_recovery_code()
