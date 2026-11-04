"""How big heti maps a persistent store, and what a store's own failure is called (@023sxlw5).

keri-bench filled one issuer's registry store to keripy's 100 MiB map at 24,681 credentials, and
every issuance after that failed as a raw ``lmdb.MapFullError`` that nothing above keripy could
name. These tests pin the two halves of the fix at the seam they live in: the map size heti
chooses, and the translation of whatever LMDB raises out of a transaction.
"""

import lmdb
import pytest
from keri.app import keeping
from keri.db import basing, dbing

from heti.anchored import errors, stores

SMALL = 1024 * 1024
"""A map small enough to fill in a test, and smaller than anything keripy would choose."""


def _store(tmp_path, name="probe"):
    """A bare keripy LMDBer opened at heti's map size, as heti opens every persistent store."""
    with stores.opening(dbing.LMDBer) as size:
        store = dbing.LMDBer(name=name, temp=False, headDirPath=str(tmp_path), reopen=True)
    return stores.held(store, size)


def _fill(store):
    """Write until the map refuses, through a keripy path that translates and one that does not."""
    sub = store.env.open_db(key=b"fill.")
    for index in range(100_000):
        store.putVal(sub, key=b"%08d" % index, val=b"x" * 4096)
    raise AssertionError("the map never filled")  # pragma: no cover - the loop raises first


# --- the size ---

def test_the_default_map_is_sixteen_gibibytes(monkeypatch):
    monkeypatch.delenv(stores.MAP_SIZE_VARIABLE, raising=False)
    assert stores.map_size() == stores.DEFAULT_MAP_SIZE == 16 * 1024 ** 3


def test_the_default_is_far_above_keripys_own():
    """At the measured 4.2 KB per credential, keripy's map holds about 24,700; heti's, millions."""
    assert stores.DEFAULT_MAP_SIZE >= 1_000_000 * 4300 * 3
    assert stores.DEFAULT_MAP_SIZE > dbing.LMDBer.MapSize


def test_the_variable_overrides_the_default(monkeypatch):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    assert stores.map_size() == SMALL


@pytest.mark.parametrize("value", ["", "lots", "1.5", "0", "-4096", "1e9"])
def test_a_variable_that_is_not_a_positive_byte_count_is_refused(monkeypatch, raises_code, value):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, value)
    with raises_code(errors.MAP_SIZE_INVALID) as caught:
        stores.map_size()
    assert stores.MAP_SIZE_VARIABLE in caught.value.detail


def test_an_absurdly_long_variable_is_not_echoed_whole(monkeypatch, raises_code):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, "x" * 10_000)
    with raises_code(errors.MAP_SIZE_INVALID) as caught:
        stores.map_size()
    assert len(caught.value.detail) < 1_500


def test_opening_sets_the_size_on_keripys_classes_only_while_it_lasts(monkeypatch):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    before = (basing.Baser.MapSize, keeping.Keeper.MapSize, dbing.LMDBer.MapSize)
    with stores.opening(basing.Baser, keeping.Keeper) as size:
        assert size == SMALL
        assert basing.Baser.MapSize == keeping.Keeper.MapSize == SMALL
        assert dbing.LMDBer.MapSize == before[2]  # only the classes named
    assert (basing.Baser.MapSize, keeping.Keeper.MapSize, dbing.LMDBer.MapSize) == before
    assert "MapSize" not in vars(basing.Baser)  # inherited again, not pinned to the old value


def test_opening_restores_the_classes_when_the_open_fails(monkeypatch):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    with pytest.raises(RuntimeError), stores.opening(basing.Baser):
        raise RuntimeError("the open failed")
    assert "MapSize" not in vars(basing.Baser)


def test_opening_keeps_a_size_a_class_declares_for_itself(monkeypatch):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))

    class Declared(dbing.LMDBer):
        MapSize = 12345

    with stores.opening(Declared):
        assert Declared.MapSize == SMALL
    assert vars(Declared)["MapSize"] == 12345


def test_a_held_store_is_mapped_at_heti_size(monkeypatch, tmp_path):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(4 * SMALL))
    store = _store(tmp_path)
    try:
        assert store.env.info()["map_size"] == 4 * SMALL
        assert store.MapSize == 4 * SMALL  # so keripy's own messages report the real size
    finally:
        store.close(clear=True)


def test_holding_grows_a_store_opened_smaller(monkeypatch, tmp_path):
    """keripy's KERI_BASER_MAP_SIZE, or anything else, cannot leave a store below heti's size."""
    store = dbing.LMDBer(name="small", temp=False, headDirPath=str(tmp_path), reopen=True)
    try:
        stores.held(store, 3 * dbing.LMDBer.MapSize)
        assert store.env.info()["map_size"] == 3 * dbing.LMDBer.MapSize
    finally:
        store.close(clear=True)


def test_a_held_store_still_answers_everything_else_its_environment_does(monkeypatch, tmp_path):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    store = _store(tmp_path)
    try:
        assert store.env.path() == store.path
        sub = store.env.open_db(key=b"plain.")
        assert store.putVal(sub, key=b"k", val=b"v")
        assert bytes(store.getVal(sub, key=b"k")) == b"v"
    finally:
        store.close(clear=True)


# --- the failure ---

def test_a_full_map_is_a_coded_permanent_failure(monkeypatch, raises_code, tmp_path):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    store = _store(tmp_path)
    try:
        with raises_code(errors.STORE_FULL) as caught:
            _fill(store)
        assert caught.value.code.endswith(".f")
        assert isinstance(caught.value.__cause__, lmdb.MapFullError)
        assert str(SMALL) in caught.value.detail
        assert store.path in caught.value.detail
        assert stores.MAP_SIZE_VARIABLE in caught.value.hint
    finally:
        store.close(clear=True)


def test_a_full_map_is_coded_on_keripys_translating_path_too(monkeypatch, raises_code, tmp_path):
    """keripy's _writeTxn turns MapFullError into its DatabaseError; heti's code reaches it first."""
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    store = _store(tmp_path)
    try:
        sub = store.env.open_db(key=b"fill.")
        with raises_code(errors.STORE_FULL):
            for index in range(100_000):
                store.setVal(sub, key=b"%08d" % index, val=b"x" * 4096)
    finally:
        store.close(clear=True)


def test_reads_still_work_after_the_map_fills(monkeypatch, raises_code, tmp_path):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    store = _store(tmp_path)
    try:
        with raises_code(errors.STORE_FULL):
            _fill(store)
        sub = store.env.open_db(key=b"fill.")
        assert bytes(store.getVal(sub, key=b"%08d" % 0)) == b"x" * 4096
    finally:
        store.close(clear=True)


@pytest.mark.parametrize("failure", [lmdb.CorruptedError, lmdb.ReadersFullError, lmdb.DiskError])
def test_any_other_lmdb_failure_is_coded_as_unknown(monkeypatch, raises_code, tmp_path, failure):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    store = _store(tmp_path)
    try:
        with raises_code(errors.STORE_FAILED) as caught:
            with store.env.begin(write=True):
                raise failure("injected")
        assert failure.__name__ in caught.value.detail
        assert isinstance(caught.value.__cause__, failure)
    finally:
        store.close(clear=True)


def test_an_lmdb_failure_beginning_a_transaction_is_coded(monkeypatch, raises_code, tmp_path):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    store = _store(tmp_path)
    env = store.env
    store.close(clear=True)  # a closed environment refuses to begin, in LMDB's words
    with raises_code(errors.STORE_FAILED):
        with env.begin():
            pass  # pragma: no cover - begin raises


def test_what_is_not_lmdbs_passes_through_untouched(monkeypatch, tmp_path):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    store = _store(tmp_path)
    try:
        with pytest.raises(KeyError):
            with store.env.begin(write=True):
                raise KeyError("not a storage failure")
    finally:
        store.close(clear=True)


def test_a_long_lmdb_message_is_not_echoed_whole(monkeypatch, raises_code, tmp_path):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    store = _store(tmp_path)
    try:
        with raises_code(errors.STORE_FAILED) as caught:
            with store.env.begin(write=True):
                raise lmdb.CorruptedError("y" * 10_000)
        assert len(caught.value.detail) < 1_500
    finally:
        store.close(clear=True)


def test_a_store_that_filled_recovers_when_reopened_larger(monkeypatch, raises_code, tmp_path):
    """The operator's remedy is a restart with a larger size, and LMDB keeps the larger map."""
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    store = _store(tmp_path, name="refill")
    with raises_code(errors.STORE_FULL):
        _fill(store)
    store.close()

    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(8 * SMALL))
    store = _store(tmp_path, name="refill")
    try:
        sub = store.env.open_db(key=b"fill.")
        assert store.putVal(sub, key=b"after", val=b"x" * 4096)
        assert store.env.info()["map_size"] == 8 * SMALL
    finally:
        store.close(clear=True)


def test_a_commit_that_fails_is_coded(raises_code):
    """A full map often shows only at commit, after every put inside the transaction succeeded."""

    class Committing:
        def __enter__(self):
            return self

        def __exit__(self, kind, value, traceback):
            raise lmdb.MapFullError("at commit")

    class Environment:
        def begin(self, **kwargs):
            return Committing()

    env = stores._Environment(Environment(), path="/nowhere", size=SMALL)
    with raises_code(errors.STORE_FULL) as caught:
        with env.begin(write=True):
            pass
    assert isinstance(caught.value.__cause__, lmdb.MapFullError)


def test_a_transaction_still_answers_everything_else_lmdbs_does(monkeypatch, tmp_path):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    store = _store(tmp_path)
    try:
        txn = store.env.begin()
        assert txn.id() >= 0
        txn.abort()
    finally:
        store.close(clear=True)


# --- the surface: a store error keripy re-raised as its own still arrives by its own name ---

def _full():
    return errors.STORE_FULL(path="/home/keri/db/lockbox", size=SMALL)


def _wrapped_by_keripy():
    """What Hab.make does: catch everything and raise something else, keeping only the text."""
    try:
        raise _full()
    except Exception as ex:
        raise ValueError(f"Improper Habitat inception {ex}")


class _Surface:
    def plain(self, *, value):
        return value

    def failing(self):
        _wrapped_by_keripy()

    def caused(self):
        try:
            raise _full()
        except Exception as ex:
            raise RuntimeError("Improper Habitat interaction") from ex

    def coded(self):
        try:
            _wrapped_by_keripy()
        except ValueError as ex:
            raise errors.MALFORMED_EVIDENCE(expected="a key history") from ex

    def unrelated(self):
        raise KeyError("nothing to do with storage")

    def direct(self):
        raise _full()

    async def later(self, *, value):
        _wrapped_by_keripy()

    async def later_unrelated(self):
        raise KeyError("nothing to do with storage")

    @classmethod
    def made(cls):
        _wrapped_by_keripy()

    @staticmethod
    def static():
        _wrapped_by_keripy()

    @property
    def state(self):
        _wrapped_by_keripy()

    def items(self):
        yield 1

    @classmethod
    def generated(cls):
        yield 2

    write_only = property(None, lambda self, value: None)

    def _private(self):
        _wrapped_by_keripy()

    LIMIT = 3


stores.surface(_Surface)


def test_a_store_error_keripy_rewrapped_is_raised_by_its_own_name(raises_code):
    with raises_code(errors.STORE_FULL) as caught:
        _Surface().failing()
    assert isinstance(caught.value.__cause__, ValueError)  # what wrapped it is kept


def test_an_explicit_cause_is_followed_too(raises_code):
    with raises_code(errors.STORE_FULL):
        _Surface().caused()


def test_the_store_error_wins_over_a_heti_code_wrapping_it(raises_code):
    """Nothing else can succeed until an operator acts, so that remedy is the one to report."""
    with raises_code(errors.STORE_FULL):
        _Surface().coded()


async def test_an_async_verb_is_unwrapped_and_stays_a_coroutine(raises_code):
    import inspect
    assert inspect.iscoroutinefunction(_Surface.later)
    with raises_code(errors.STORE_FULL):
        await _Surface().later(value=1)


def test_class_and_static_methods_and_properties_are_unwrapped(raises_code):
    for call in (_Surface.made, _Surface.static, lambda: _Surface().state):
        with raises_code(errors.STORE_FULL):
            call()


def test_what_is_not_a_store_failure_passes_through_as_it_was():
    with pytest.raises(KeyError):
        _Surface().unrelated()


async def test_what_an_async_verb_raises_unrelated_to_storage_passes_through():
    with pytest.raises(KeyError):
        await _Surface().later_unrelated()


def test_a_store_error_raised_directly_is_not_rebuilt():
    with pytest.raises(errors.BakoboError) as caught:
        _Surface().direct()
    assert caught.value.__cause__ is None


def test_a_wrapped_verb_keeps_its_name_signature_and_result():
    import inspect
    assert _Surface().plain(value=7) == 7
    assert _Surface.plain.__name__ == "plain"
    assert list(inspect.signature(_Surface.plain).parameters) == ["self", "value"]


def test_private_methods_generators_and_values_are_left_alone():
    with pytest.raises(ValueError):
        _Surface()._private()
    assert list(_Surface().items()) == [1]
    assert list(_Surface.generated()) == [2]
    assert _Surface.write_only.fget is None
    assert _Surface.LIMIT == 3


def test_a_cycle_in_the_chain_ends_the_search():
    first, second = ValueError("a"), ValueError("b")
    first.__context__, second.__context__ = second, first
    assert stores.stored(first) is None


def test_surfacing_twice_wraps_once(raises_code):
    stores.surface(_Surface)
    with raises_code(errors.STORE_FULL) as caught:
        _Surface().failing()
    assert isinstance(caught.value.__cause__, ValueError)


def test_the_unknown_store_failure_is_unwrapped_with_its_values(raises_code):
    failed = errors.STORE_FAILED(path="/p", kind="CorruptedError", cause="bad page")
    try:
        raise failed
    except errors.BakoboError as ex:
        wrapper = ValueError("wrapped")
        wrapper.__context__ = ex
    rebuilt = stores.stored(wrapper)
    assert rebuilt.code == errors.STORE_FAILED.code
    assert rebuilt.code_args == ("/p", "CorruptedError", "bad page")


# --- what the land's hostile pass found (p1.1-p1.3, p1.5) ---

def test_a_byte_count_too_long_to_be_one_is_refused_by_code(monkeypatch, raises_code):
    """Python refuses to convert 5,000 digits, which must not escape as its own ValueError."""
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, "9" * 5_000)
    with raises_code(errors.MAP_SIZE_INVALID):
        stores.map_size()


def test_an_lmdb_failure_while_a_store_opens_is_coded(monkeypatch, raises_code):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    with raises_code(errors.STORE_FULL) as caught:
        with stores.opening(dbing.LMDBer, where="/home/keri/acdc/reg/lockbox"):
            raise lmdb.MapFullError("opening")
    assert "/home/keri/acdc/reg/lockbox" in caught.value.detail
    assert "MapSize" not in vars(dbing.LMDBer) or dbing.LMDBer.MapSize == 104857600


def test_an_lmdb_failure_keripy_wrapped_while_opening_is_coded(monkeypatch, raises_code):
    """keripy's Habery wraps what it meets; heti's passcode refusal may wrap that in turn."""
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    with raises_code(errors.STORE_FAILED):
        with stores.opening(dbing.LMDBer, where="/home"):
            try:
                raise lmdb.DiskError("no space")
            except lmdb.Error as ex:
                raise errors.MALFORMED_EVIDENCE(expected="a store") from ex


def test_a_store_error_already_raised_while_opening_passes_as_it_is(monkeypatch):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    full = _full()
    with pytest.raises(errors.BakoboError) as caught:
        with stores.opening(dbing.LMDBer):
            raise full
    assert caught.value is full


def test_what_fails_while_opening_unrelated_to_storage_passes_through(monkeypatch):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    with pytest.raises(KeyError):
        with stores.opening(dbing.LMDBer):
            raise KeyError("not a storage failure")


def test_an_lmdb_failure_outside_a_transaction_is_coded(monkeypatch, raises_code, tmp_path):
    """keripy opens a named sub-db for every Suber, which can fail with the store's table full."""
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    store = _store(tmp_path)
    try:
        with raises_code(errors.STORE_FAILED) as caught:
            for index in range(10_000):
                store.env.open_db(key=b"sub%05d." % index)
        assert "DbsFullError" in caught.value.detail
        assert isinstance(store.env.max_key_size(), int)  # what does not fail is unchanged
    finally:
        store.close(clear=True)


def test_growing_a_map_that_refuses_is_coded(raises_code):
    class Refusing:
        def set_mapsize(self, size):
            raise lmdb.MapResizedError("refused")

    class Store:
        env = Refusing()
        path = "/home/keri/db/lockbox"

    with raises_code(errors.STORE_FAILED):
        stores.held(Store(), SMALL)


def test_a_verification_scratch_store_is_mapped_and_coded_too(monkeypatch):
    """A verifier replays an issuer's whole KEL, and keri-bench's reached 78 MB at 24k credentials."""
    from heti.anchored.consume.scratch import scratch

    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(4 * SMALL))
    with scratch() as db:
        assert db.env.info()["map_size"] == 4 * SMALL
        assert isinstance(db.env, stores._Environment)
    assert "MapSize" not in vars(basing.Baser)


def test_a_held_environment_passes_its_plain_values_through():
    class Plain:
        readonly = False

    assert stores._Environment(Plain(), path="/p", size=SMALL).readonly is False


# --- the land's second pass (p2.1, p2.2) ---

def test_a_byte_count_beyond_what_lmdb_takes_is_refused_by_code(monkeypatch, raises_code):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, "99999999999999999999")
    with raises_code(errors.MAP_SIZE_INVALID):
        stores.map_size()


def test_the_largest_byte_count_lmdb_takes_is_accepted(monkeypatch):
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(2 ** 63 - 1))
    assert stores.map_size() == 2 ** 63 - 1


def test_keripys_own_variable_does_not_shrink_a_store_while_it_opens(monkeypatch, tmp_path):
    """Baser reads KERI_BASER_MAP_SIZE in its constructor, after heti set the class's size."""
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(4 * SMALL))
    monkeypatch.setenv(basing.KERIBaserMapSizeKey, str(SMALL))
    seen = []
    original = dbing.LMDBer.reopen

    def spying(self, **kwa):
        seen.append(self.MapSize)
        return original(self, **kwa)

    monkeypatch.setattr(dbing.LMDBer, "reopen", spying)
    with stores.opening(basing.Baser) as size:
        db = basing.Baser(name="spied", temp=False, headDirPath=str(tmp_path), reopen=True)
    try:
        assert seen == [size] == [4 * SMALL]
    finally:
        db.close(clear=True)
    import os
    assert os.environ[basing.KERIBaserMapSizeKey] == str(SMALL)  # given back as it was


def test_keripys_variable_is_left_alone_when_it_was_never_set(monkeypatch):
    import os
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SMALL))
    monkeypatch.delenv(basing.KERIBaserMapSizeKey, raising=False)
    with stores.opening(basing.Baser):
        assert basing.KERIBaserMapSizeKey not in os.environ
    assert basing.KERIBaserMapSizeKey not in os.environ


def test_keripys_variable_is_left_alone_when_no_baser_is_opening(monkeypatch):
    """p3.1: only a Baser reads it, so opening anything else has no reason to touch it."""
    import os
    from keri.acdc.regbasing import RegBaser
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(4 * SMALL))
    monkeypatch.setenv(basing.KERIBaserMapSizeKey, str(SMALL))
    with stores.opening(RegBaser):
        assert os.environ[basing.KERIBaserMapSizeKey] == str(SMALL)
