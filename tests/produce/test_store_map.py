"""A lockbox's stores are mapped for a Utah issuer, and a full one says so by name (@023sxlw5).

keri-bench's 40k fill stopped at 24,681 credentials in one issuer, when the registry store reached
keripy's 100 MiB map; the event store beside it was a few thousand credentials behind. Both now
take heti's size, and a lockbox whose store fills refuses with a code an operator can act on, then
recovers when it is reopened with more room.
"""

import os

import pytest
from keri.app import keeping
from keri.db import basing, dbing

from heti.anchored import errors, stores
from heti.anchored import produce

NONE = {"witnesses": (), "toad": 0}
SMALL = 4 * 1024 * 1024
"""Enough for a lockbox to open and mint in, and quick to fill."""


def _maps(box):
    """The map size of each persistent LMDB environment the lockbox holds."""
    return {
        "events": box._hby.db.env.info()["map_size"],
        "keys": box._hby.ks.env.info()["map_size"],
        "registries": box._reger.env.info()["map_size"],
    }


def _stuff(store):
    """Fill one of the lockbox's stores from beneath it, as 24,681 credentials did.

    Large values first and then small ones, until even a small write is refused, so no leftover
    page can take the write the test makes next. Raises the store-full refusal it ends on.
    """
    sub = store.env.open_db(key=b"stuffing.")
    index = 0
    for size in (4096, 512, 64, 8):
        try:
            while True:
                index += 1
                store.putVal(sub, key=b"%08d" % index, val=b"x" * size)
        except errors.BakoboError as full:
            refusal = full
    raise refusal


def test_every_store_of_a_new_lockbox_takes_heti_size(home, passcode, recovery, monkeypatch):
    monkeypatch.delenv(stores.MAP_SIZE_VARIABLE, raising=False)
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        assert set(_maps(box).values()) == {stores.DEFAULT_MAP_SIZE}


def test_a_reopened_lockbox_takes_the_size_it_is_opened_with(home, passcode, recovery, monkeypatch):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        assert set(_maps(box).values()) == {SMALL}
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(2 * SMALL))
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        assert set(_maps(box).values()) == {2 * SMALL}


def test_keripys_own_variable_cannot_shrink_the_event_store(home, passcode, recovery, monkeypatch):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(2 * SMALL))
    monkeypatch.setenv(basing.KERIBaserMapSizeKey, str(SMALL))
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        assert _maps(box)["events"] == 2 * SMALL


def test_opening_leaves_keripys_classes_as_it_found_them(home, passcode, recovery, monkeypatch):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery):
        pass
    with produce.Lockbox.open(path=home, passcode=passcode):
        pass
    for klas in (basing.Baser, keeping.Keeper):
        assert "MapSize" not in vars(klas)
    assert dbing.LMDBer.MapSize == 104857600


def test_a_size_that_is_not_a_byte_count_refuses_before_anything_is_built(
        home, passcode, recovery, monkeypatch, raises_code):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, "big")
    with raises_code(errors.MAP_SIZE_INVALID):
        produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    assert not os.path.exists(os.path.join(home, "keri", "ks"))


async def test_a_full_event_store_refuses_by_name_and_recovers_on_a_larger_reopen(
        home, passcode, recovery, monkeypatch, raises_code):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        with raises_code(errors.STORE_FULL):
            _stuff(box._hby.db)
        # LMDB reuses pages its own commits freed, so a nearly full store still takes a few
        # small writes; an issuer that keeps working meets the refusal soon after, as the bench
        # did at 24,681 credentials.
        with raises_code(errors.STORE_FULL):
            for _ in range(1_000):
                await box.mint(**NONE)

    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(4 * SMALL))
    with produce.Lockbox.open(path=home, passcode=passcode, recovery=recovery) as box:
        facet = await box.mint(**NONE)
        assert facet.key_state.sn == 0


async def test_a_full_registry_store_refuses_by_name(home, passcode, recovery, monkeypatch,
                                                     raises_code):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        with raises_code(errors.STORE_FULL) as caught:
            _stuff(box._reger)
        assert "acdc" in caught.value.detail  # names which store, so the operator looks there


@pytest.mark.parametrize("variable", [stores.MAP_SIZE_VARIABLE])
def test_the_full_store_hint_names_the_remedy(variable):
    hint = errors.STORE_FULL.hint
    assert variable in hint
    assert "restart" in hint.lower() or "reopen" in hint.lower()


def test_a_registry_store_that_fails_as_it_opens_refuses_by_name(
        home, passcode, recovery, monkeypatch, raises_code):
    """p1.1: the registry store opens lazily, outside the published surface's wrapper."""
    import lmdb
    from heti.anchored.produce import lockbox as lockbox_module

    class Full:
        def __init__(self, **_):
            raise lmdb.MapFullError("opening a full registry store")

    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        monkeypatch.setattr(lockbox_module, "RegBaser", Full)
        with raises_code(errors.STORE_FULL) as caught:
            box._reger
        assert "acdc" in caught.value.detail
