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
    opened.restart_sequence("n0")
    yield opened
    opened.close()


def _apply(store, number, verified=None, *, refused=(), full=False, arrived=100.0,
           subscription="n0"):
    return store.apply(subscription=subscription, number=number, arrived=arrived, full=full,
                       refused=refused,
                       verified={regid: ("EIss", chain) for regid, chain in
                                 (verified or {}).items()})


def test_a_chain_is_replaced_only_by_an_extension(store):
    assert _apply(store, 1, {"EReg": b"rip"}, full=True) == {"EReg": "kept"}
    assert _apply(store, 2, {"EReg": b"rip+iss"}) == {"EReg": "kept"}
    assert _apply(store, 3, {"EReg": b"rip+iss"}) == {"EReg": "same"}
    assert store.snapshot("EReg")[2] is False
    assert _apply(store, 4, {"EReg": b"rip"}) == {"EReg": "stale"}
    assert _apply(store, 5, {"EReg": b"rip+other"}) == {"EReg": "fork"}
    assert store.held("EReg") == b"rip+iss"
    assert store.snapshot("EReg")[2] is True, "a refused head gaps the registry"
    assert store.held("EUnknown") is None


def test_the_store_starts_in_a_gap_until_a_first_full_batch(store):
    assert store.sequence() == (0, None, True)
    assert store.subscription() == "n0"
    _apply(store, 1, full=True)
    assert store.sequence() == (1, 100.0, False)
    _apply(store, 2, arrived=105.0)
    assert store.sequence() == (2, 105.0, False)


def test_a_refused_or_omitted_registry_is_gapped_and_the_others_are_not(store):
    _apply(store, 1, {"EOne": b"a", "ETwo": b"b", "EThree": b"c"}, full=True)
    _apply(store, 2, refused={"EOne": "e.state.missing.kel.r", "ENew": "e.x.f"})
    assert [store.snapshot(regid)[2] for regid in ("EOne", "ETwo", "EThree")] == \
        [True, False, False]
    assert store.snapshot("ENew") is None, "a refused head for a new registry keeps nothing"
    store.restart_sequence("n2")
    assert store.subscription() == "n2"
    assert all(store.snapshot(regid)[2] for regid in ("EOne", "ETwo", "EThree"))
    _apply(store, 1, {"ETwo": b"b"}, full=True, arrived=110.0, subscription="n2")
    assert store.sequence() == (1, 110.0, False)
    assert [store.snapshot(regid) for regid in ("EOne", "ETwo")] == \
        [(b"a", 110.0, True), (b"b", 110.0, False)], "only what the full batch verified"


def test_a_gap_stays_open_until_a_new_subscription_delivers_its_full_batch(store):
    _apply(store, 1, full=True)
    store.open_gap()
    assert store.sequence()[2] is True
    store.restart_sequence("n1")
    assert store.sequence() == (0, 100.0, True), "the last arrival is kept for freshness"
    _apply(store, 1, full=True, arrived=110.0, subscription="n1")
    assert store.sequence() == (1, 110.0, False)


def test_chains_bookkeeping_and_key_survive_a_restart(tmp_path):
    path = tmp_path / "observer.sqlite3"
    first = ObserverStore(path)
    aid = first.key().aid
    first.restart_sequence("n1")
    _apply(first, 1, {"EReg": b"rip+iss+rev"}, full=True, subscription="n1")
    first.close()
    second = ObserverStore(path)
    try:
        assert second.key().aid == aid
        assert second.subscription() == "n1"
        assert _apply(second, 2, {"EReg": b"rip+iss"}, subscription="n1") == \
            {"EReg": "stale"}, \
            "F-K7N4: no regression"
        assert second.sequence() == (2, 100.0, False)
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


def test_the_instance_lock_is_a_sidecar_so_sqlite_can_lock_the_database(tmp_path):
    # On macOS flock and SQLite's fcntl locks are one lock family, so an flock held on the
    # database file itself made SQLite's first write report "database is locked" (2026-11-12).
    import fcntl
    first = ObserverStore(tmp_path / "observer.sqlite3")
    try:
        with open(tmp_path / "observer.sqlite3", "ab") as database:
            fcntl.flock(database, fcntl.LOCK_EX | fcntl.LOCK_NB)  # the database itself is free
            fcntl.flock(database, fcntl.LOCK_UN)
        with open(tmp_path / "observer.sqlite3.lock", "ab") as sidecar:
            with pytest.raises(BlockingIOError):
                fcntl.flock(sidecar, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert (tmp_path / "observer.sqlite3.lock").stat().st_mode & 0o077 == 0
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


def test_a_failed_batch_leaves_nothing_behind_and_the_store_usable(store):
    with pytest.raises(sqlite3.IntegrityError):
        store.apply(subscription="n0", number=1, arrived=100.0, full=True, refused={},
                    verified={"EOk": ("EIss", b"a"), "EBad": (None, b"b")})
    assert store.held("EOk") is None, "one batch, one transaction"
    assert store.sequence() == (0, None, True)
    assert _apply(store, 1, {"EOk": b"a"}, full=True) == {"EOk": "kept"}


def test_a_batch_no_longer_expected_changes_nothing(store):
    """The recheck inside the applying transaction (Codex on heti#21)."""
    _apply(store, 1, {"EReg": b"a"}, full=True)
    assert _apply(store, 2, {"EReg": b"a+b"}, subscription="n-old") is None
    assert _apply(store, 3, {"EReg": b"a+b"}) is None, "not the next number"
    assert _apply(store, 1, {"EReg": b"a+b"}, full=True) is None, "not the next number"
    assert store.snapshot("EReg") == (b"a", 100.0, False)
    assert store.sequence() == (1, 100.0, False)


def test_retry_commit_rechecks_the_gap_generation_and_queue_inside_its_transaction(store):
    _apply(store, 1, {"EReg": b"rip"}, full=True)
    _apply(store, 2, refused={"EReg": "e.state.missing.kel.r"})
    before = store.retry_stamp("EReg")
    store.mark_queued(("EReg",), full=False, missing=False)
    assert store.accept_retry("EReg", "EIss", b"rip", expected=before,
                              queued_for=lambda: False) is None
    assert store.snapshot("EReg") == (b"rip", 100.0, True)

    current = store.retry_stamp("EReg")
    checked_in_transaction = []

    def still_queued():
        checked_in_transaction.append(store._db.in_transaction)
        return True

    assert store.accept_retry("EReg", "EIss", b"rip", expected=current,
                              queued_for=still_queued) is None
    assert checked_in_transaction == [True]
    assert store.snapshot("EReg")[2] is True

    assert store.accept_retry("EReg", "EIss", b"rip", expected=current,
                              queued_for=lambda: False) == "same"
    assert store.snapshot("EReg")[2] is False


def test_a_full_queued_batch_or_missing_number_invalidates_an_in_flight_retry(store):
    _apply(store, 1, {"EReg": b"rip"}, full=True)
    _apply(store, 2, refused={"EReg": "e.state.missing.kel.r"})
    before = store.retry_stamp("EReg")
    store.mark_queued((), full=True, missing=False)
    assert store.accept_retry("EReg", "EIss", b"rip", expected=before,
                              queued_for=lambda: False) is None
    before = store.retry_stamp("EReg")
    store.mark_queued((), full=False, missing=True)
    assert store.snapshot("EReg")[2] is True
    assert store.accept_retry("EReg", "EIss", b"rip", expected=before,
                              queued_for=lambda: False) is None


# --- refused heads kept for a retry (@3prxc795) ------------------------------------------------

def _retain(store, heads, *, due=10.0, max_heads=10, max_bytes=1000):
    return store.retain(heads, due=due, max_heads=max_heads, max_bytes=max_bytes)


def _cost(regid, chain):
    """A retained head costs its name and its chain against the byte cap."""
    return len(regid) + len(chain)


def test_a_retained_head_is_replaced_by_the_registrys_newer_one(store):
    assert _retain(store, {"EReg": b"old", "EOther": b"x"})
    (old, _) = store.due(10.0, 8)
    assert _retain(store, {"EReg": b"newer"}, due=20.0, max_heads=2,
                   max_bytes=_cost("EReg", b"newer") + _cost("EOther", b"x"))
    assert store.retained() == {"EReg": (20.0, 0), "EOther": (10.0, 0)}
    assert [item.regid for item in store.due(10.0, 8)] == ["EOther"]
    store.reschedule("EReg", old.token, due=99.0, attempts=5)
    store.release_if("EReg", old.token)
    assert store.retained()["EReg"] == (20.0, 0), "a retry of the older head touches nothing"
    (newer,) = [item for item in store.due(20.0, 8) if item.regid == "EReg"]
    assert newer.chain == b"newer" and newer.token != old.token


def test_retention_stops_at_either_cap_and_says_so(store):
    assert not _retain(store, {"EOne": b"a", "ETwo": b"b"}, max_heads=1)
    assert list(store.retained()) == ["EOne"]
    assert not _retain(store, {"EThree": b"c"}, max_bytes=_cost("EOne", b"a") + 6)
    assert list(store.retained()) == ["EOne"]


def test_a_registry_name_counts_against_the_byte_cap(store):
    """codex's hostile pass on this land: a long name with a short chain must not slip past."""
    name = "E" + "x" * 999
    assert not _retain(store, {name: b"c"}, max_bytes=100)
    assert store.retained() == {}
    assert _retain(store, {name: b"c"}, max_bytes=_cost(name, b"c"))


def test_due_heads_come_soonest_first_and_bounded(store):
    _retain(store, {"ELate": b"l"}, due=30.0)
    _retain(store, {"EEarly": b"e"}, due=10.0)
    _retain(store, {"EFuture": b"f"}, due=99.0)
    assert [item.regid for item in store.due(50.0, 8)] == ["EEarly", "ELate"]
    assert [item.regid for item in store.due(50.0, 1)] == ["EEarly"]
    (early,) = store.due(10.0, 8)
    store.reschedule("EEarly", early.token, due=60.0, attempts=1)
    assert store.retained()["EEarly"] == (60.0, 1)


def test_release_forgets_named_heads_or_all_and_frees_their_room(store):
    _retain(store, {"EOne": b"a", "ETwo": b"b"})
    store.release(["EOne", "ENever"])
    assert list(store.retained()) == ["ETwo"]
    room = _cost("ETwo", b"b") + _cost("EThree", b"c")
    assert _retain(store, {"EThree": b"c"}, max_heads=2, max_bytes=room)
    store.release()
    assert store.retained() == {}
    assert _retain(store, {"EFour": b"dd"}, max_heads=1, max_bytes=_cost("EFour", b"dd"))
    (four,) = store.due(10.0, 1)
    store.release_if("EFour", four.token)
    assert store.retained() == {}
    assert _retain(store, {"EFive": b"ee"}, max_heads=1, max_bytes=_cost("EFive", b"ee"))


def test_retained_heads_survive_a_reopen_until_a_new_subscription(tmp_path):
    path = tmp_path / "observer.sqlite3"
    first = ObserverStore(path)
    _retain(first, {"EOne": b"abc"})
    (one,) = first.due(10.0, 1)
    first.close()
    reopened = ObserverStore(path)
    try:
        assert not _retain(reopened, {"ETwo": b"d"}, max_heads=1), "its room is still taken"
        assert not _retain(reopened, {"ETwo": b"d"},
                           max_bytes=_cost("EOne", b"abc") + _cost("ETwo", b"d") - 1)
        assert _retain(reopened, {"ETwo": b"d"})
        assert reopened.due(10.0, 8)[1].token > one.token, "a reopen never reuses a token"
        reopened.restart_sequence("n1")
        assert reopened.retained() == {}
        assert _retain(reopened, {"EThree": b"e"}, max_heads=1,
                       max_bytes=_cost("EThree", b"e"))
    finally:
        reopened.close()
