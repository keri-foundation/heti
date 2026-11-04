"""The KERI 1.x holder's stores are mapped at heti's size, like a lockbox's (@023sxlw5)."""

from keri.app import keeping
from keri.db import basing

from heti.anchored import errors, stores
from heti.anchored.interop import keri1

SMALL = 4 * 1024 * 1024


def _maps(holder):
    return {
        "events": holder._hby.db.env.info()["map_size"],
        "keys": holder._hby.ks.env.info()["map_size"],
        "registries": holder._reger.env.info()["map_size"],
    }


def test_every_holder_store_takes_heti_size(tmp_path, passcode, monkeypatch):
    monkeypatch.delenv(stores.MAP_SIZE_VARIABLE, raising=False)
    with keri1.Holder.create(path=tmp_path / "holder", passcode=passcode) as holder:
        assert set(_maps(holder).values()) == {stores.DEFAULT_MAP_SIZE}


def test_a_reopened_holder_takes_the_size_it_is_opened_with(tmp_path, passcode, monkeypatch):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    with keri1.Holder.create(path=tmp_path / "holder", passcode=passcode) as holder:
        assert set(_maps(holder).values()) == {SMALL}
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(2 * SMALL))
    with keri1.Holder.open(path=tmp_path / "holder", passcode=passcode) as holder:
        assert set(_maps(holder).values()) == {2 * SMALL}
    for klas in (basing.Baser, keeping.Keeper):
        assert "MapSize" not in vars(klas)


def test_a_full_holder_store_refuses_by_name(tmp_path, passcode, monkeypatch, raises_code):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    with keri1.Holder.create(path=tmp_path / "holder", passcode=passcode) as holder:
        sub = holder._reger.env.open_db(key=b"stuffing.")
        with raises_code(errors.STORE_FULL):
            for index in range(100_000):
                holder._reger.putVal(sub, key=b"%08d" % index, val=b"x" * 4096)


def test_a_bad_size_refuses_the_holder_before_it_opens(tmp_path, passcode, monkeypatch,
                                                      raises_code):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, "0")
    with raises_code(errors.MAP_SIZE_INVALID):
        keri1.Holder.create(path=tmp_path / "holder", passcode=passcode)
