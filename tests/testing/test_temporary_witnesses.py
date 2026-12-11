"""TemporaryWitnesses: throwaway keripy witnesses a plain Python script can mint against.

`this.i` @5qnlx0wr makes them a supported, test-only export of ``heti.testing``, because a newcomer
writing a first script against the anchored bundle could not mint a witnessed identifier without
reading ``heti.demo``. These tests hold the surface that decision promises: a context manager that
starts on enter and stops on exit (also when the body raises), explicit ``start``/``stop`` for a
caller that cannot use one, and an ``oobis`` property a lockbox can learn from directly.
"""

from __future__ import annotations

import socket
from urllib.parse import urlsplit

import pytest

from heti.anchored.produce import Lockbox, new_recovery_code, witnessing
from heti.testing import TemporaryWitnesses
from heti.testing import witnesses as temporary

# 21 characters from keripy's passcode alphabet: long enough for the floor today, and the exact
# format a generated passcode has, so this test does not depend on which rule is in force.
PASSCODE = "TemporaryWitness12345"


def ports(pool: TemporaryWitnesses) -> list[int]:
    """The HTTP port each witness serves its OOBI on, read back from the OOBIs themselves."""
    return [urlsplit(oobi).port for oobi in pool.oobis]


def answers(port: int) -> bool:
    """Whether anything accepts a TCP connection on ``port`` right now."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1.0):
            return True
    except OSError:
        return False


async def test_a_script_mints_a_fully_receipted_identifier_inside_the_block(tmp_path):
    """The usage the docstring leads with, end to end: learn every witness, mint at full toad."""
    async with TemporaryWitnesses(count=2) as witnesses:
        with Lockbox.create(path=tmp_path / "box", passcode=PASSCODE,
                            recovery=new_recovery_code()) as box:
            designated = [await box.learn_witness(oobi=oobi) for oobi in witnesses.oobis]
            facet = await box.mint(witnesses=designated, toad=len(witnesses.oobis))

            assert sorted(designated) == sorted(witnesses.aids)
            assert witnessing.receipts(box._hab(facet.aid)) >= 2


async def test_leaving_the_block_closes_every_witness_port():
    async with TemporaryWitnesses(count=2) as witnesses:
        serving = ports(witnesses)
        assert all(answers(port) for port in serving), "they were never up, so this proves nothing"

    assert [port for port in serving if answers(port)] == []


async def test_an_exception_in_the_block_still_stops_them_and_still_propagates():
    serving: list[int] = []

    class Deliberate(Exception):
        pass

    with pytest.raises(Deliberate):
        async with TemporaryWitnesses(count=1) as witnesses:
            serving = ports(witnesses)
            assert answers(serving[0])
            raise Deliberate

    assert serving and not answers(serving[0])


async def test_entering_hands_back_the_pool_itself():
    pool = TemporaryWitnesses(count=1)
    async with pool as entered:
        assert entered is pool


async def test_oobis_are_one_per_witness_in_a_stable_order():
    async with TemporaryWitnesses(count=3) as witnesses:
        first = witnesses.oobis
        second = witnesses.oobis

        assert len(first) == 3
        assert first == second
        assert list(first) == [witnesses.oobi(aid) for aid in witnesses.aids]
        assert len(set(first)) == 3


def test_oobis_are_empty_before_anything_has_started():
    assert TemporaryWitnesses(count=2).oobis == ()


async def test_start_and_stop_serve_a_caller_that_cannot_use_a_context_manager():
    pool = TemporaryWitnesses(count=1)
    returned = await pool.start()
    serving = ports(pool)
    try:
        assert returned is pool
        assert answers(serving[0])
    finally:
        await pool.stop()

    assert not answers(serving[0])


def test_the_demo_and_external_callers_still_reach_the_same_class():
    """Code outside heti imports these three names from ``heti.demo.witnesses``; one of each."""
    from heti.demo import witnesses as demo_witnesses
    from heti.testing import witnesses as moved

    assert demo_witnesses.Witnesses is TemporaryWitnesses
    assert demo_witnesses.free_port is moved.free_port
    assert demo_witnesses.open_witness_stores is moved.open_witness_stores


def test_the_docstring_leads_with_the_usage_and_says_they_die_with_the_process():
    doc = TemporaryWitnesses.__doc__
    assert doc.lstrip().splitlines()[0].strip()
    assert "async with TemporaryWitnesses(" in doc
    assert "toad=len(" in doc
    assert "die with the process" in doc


# --- the port allocator's retry, which cannot be provoked by asking the OS ---
# Moved here from tests/demo/test_demo.py with the allocator itself: they patch module globals,
# so they have to follow the module that owns them.


def test_a_port_already_handed_out_is_not_handed_out_twice(monkeypatch):
    """The loop exists for a real race — the OS offering a number a previous caller has not
    bound yet — which no test can arrange. So the probe is a seam, and this is what makes the
    retry a covered branch instead of a pragma."""
    offered = iter([41234, 41234, 41235])
    monkeypatch.setattr(temporary, "_probe", lambda: next(offered))
    monkeypatch.setattr(temporary, "_HANDED_OUT", set())

    first = temporary.free_port()
    second = temporary.free_port()

    assert (first, second) == (41234, 41235)


def test_a_real_probe_returns_a_usable_port():
    assert 1024 < temporary._probe() <= 65535
