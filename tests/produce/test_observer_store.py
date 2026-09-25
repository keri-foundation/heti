"""The Observer's store: extend-only chains, batch bookkeeping, one owner, survives restarts
(@0yw7j8jp, @8pj9mv50)."""

import os
import sqlite3
import stat

import pytest

from heti.observer.store import ObserverStore, StoreBusy


@pytest.fixture
def store(tmp_path):
    opened = ObserverStore(tmp_path / "observer.sqlite3")
    yield opened
    opened.close()


def test_a_chain_is_replaced_only_by_an_extension(store):
    assert store.keep("EReg", "EIss", b"rip") == "kept"
    assert store.keep("EReg", "EIss", b"rip+iss") == "kept"
    assert store.keep("EReg", "EIss", b"rip+iss") == "same"
    assert store.keep("EReg", "EIss", b"rip") == "stale"
    assert store.keep("EReg", "EIss", b"rip+other") == "fork"
    assert store.held("EReg") == b"rip+iss"
    assert store.held("EUnknown") is None


def test_the_store_starts_in_a_gap_until_a_first_full_batch(store):
    assert store.sequence() == (0, None, True)
    store.accept(number=1, arrived=100.0, full=True)
    assert store.sequence() == (1, 100.0, False)
    store.accept(number=2, arrived=105.0, full=False)
    assert store.sequence() == (2, 105.0, False)


def test_a_gap_stays_open_until_a_new_subscription_delivers_its_full_batch(store):
    store.accept(number=1, arrived=100.0, full=True)
    store.open_gap()
    assert store.sequence()[2] is True
    store.restart_sequence()
    assert store.sequence() == (0, 100.0, True), "the last arrival is kept for freshness"
    store.accept(number=1, arrived=110.0, full=True)
    assert store.sequence() == (1, 110.0, False)


def test_chains_bookkeeping_and_key_survive_a_restart(tmp_path):
    path = tmp_path / "observer.sqlite3"
    first = ObserverStore(path)
    aid = first.key().aid
    first.keep("EReg", "EIss", b"rip+iss+rev")
    first.accept(number=1, arrived=100.0, full=True)
    first.close()
    second = ObserverStore(path)
    try:
        assert second.key().aid == aid
        assert second.keep("EReg", "EIss", b"rip+iss") == "stale", "F-K7N4: no regression"
        assert second.sequence() == (1, 100.0, False)
    finally:
        second.close()


def test_one_observer_per_store_by_any_path(tmp_path):
    first = ObserverStore(tmp_path / "observer.sqlite3")
    try:
        with pytest.raises(StoreBusy):
            ObserverStore(tmp_path / "observer.sqlite3")
        (tmp_path / "alias.sqlite3").symlink_to(tmp_path / "observer.sqlite3")
        with pytest.raises(StoreBusy):
            ObserverStore(tmp_path / "alias.sqlite3")
    finally:
        first.close()


def test_the_store_is_owner_only(tmp_path):
    state = tmp_path / "state"
    state.mkdir(mode=0o755)
    opened = ObserverStore(state / "observer.sqlite3")
    try:
        assert stat.S_IMODE(os.stat(state).st_mode) == 0o700
        assert stat.S_IMODE(os.stat(state / "observer.sqlite3").st_mode) == 0o600
    finally:
        opened.close()


def test_a_failed_write_leaves_nothing_behind_and_the_store_usable(store):
    with pytest.raises(sqlite3.IntegrityError):
        store.keep("EReg", None, b"rip")
    assert store.held("EReg") is None
    assert store.keep("EReg", "EIss", b"rip") == "kept"
