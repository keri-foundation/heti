"""Recovery sealing's refusal and repair edges beyond the public recovery oracle."""

import pathlib

import pytest
from keri import kering
from keri.core import signing

from heti.anchored import produce
from heti.anchored.produce import errors, sealing

from .test_split_next_keys import leaked
from .test_recovery_code import LEGACY

NONE = dict(witnesses=(), toad=0)


def test_a_nontext_code_is_refused_before_a_home_is_written(home, passcode, raises_code):
    with raises_code(errors.MALFORMED_RECOVERY):
        produce.Lockbox.create(path=home, passcode=passcode, recovery=None)
    assert not pathlib.Path(home).exists()


def test_an_unbounded_code_is_refused_before_a_home_is_written(home, passcode, raises_code):
    with raises_code(errors.MALFORMED_RECOVERY):
        produce.Lockbox.create(path=home, passcode=passcode, recovery=" " * 257)
    assert not pathlib.Path(home).exists()


async def test_the_internal_install_guard_cannot_replace_an_existing_code(
        home, passcode, recovery, raises_code):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        facet = await box.mint(**NONE)
        with raises_code(errors.RECOVERY_EXISTS):
            sealing.install(box, produce.new_recovery_code())
        assert (await facet.rotate()).sn == 1


async def test_a_missing_seal_is_not_fabricated_by_unseal(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        facet = await box.mint(**NONE)
        pub = sealing.committed_pubs(box, facet.aid)[0]
        _, sealed = sealing._stores(box)
        sealed.rem(pub)
        sealing.unseal_into_keystore(box, facet.aid, recovery=recovery)
        assert box._hby.mgr.ks.pris.get(pub, decrypter=box._hby.mgr.decrypter) is None


async def test_open_with_a_code_repairs_a_successor_left_unsealed(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        facet = await box.mint(**NONE)
        sealing.unseal_into_keystore(box, facet.aid, recovery=recovery)
        assert leaked(box, facet.aid)
        aid = facet.aid
    with produce.Lockbox.open(path=home, passcode=passcode, recovery=recovery) as box:
        assert leaked(box, aid) == set()
        assert (await box.facet(aid=aid).rotate()).sn == 1


async def test_failed_abandonment_reseals_the_committed_key(home, passcode, recovery,
                                                             monkeypatch):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        facet = await box.mint(**NONE)
        hab = box._hab(facet.aid)
        real = type(hab).rotate

        def broken(self, *args, **kwargs):
            raise RuntimeError("keripy fell over")

        monkeypatch.setattr(type(hab), "rotate", broken)
        try:
            with pytest.raises(RuntimeError):
                await facet.abandon()
            assert leaked(box, facet.aid) == set()
        finally:
            monkeypatch.setattr(type(hab), "rotate", real)
        assert (await facet.abandon()).abandoned


async def test_failed_legacy_rotation_keeps_its_original_keeper_parameters(
        home, passcode, recovery, monkeypatch):
    produce.Lockbox.restore(archive=str(LEGACY), path=home, secret=passcode)
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        box.set_recovery(recovery=recovery)
        facet = box.facet(alias="old")
        hab = box._hab(facet.aid)
        original = hab.mgr.ks.prms.get(facet.aid)
        real = type(hab).rotate

        def broken(self, *args, **kwargs):
            raise RuntimeError("keripy fell over")

        monkeypatch.setattr(type(hab), "rotate", broken)
        try:
            with pytest.raises(RuntimeError):
                await facet.rotate()
            assert hab.mgr.ks.prms.get(facet.aid) == original
            assert not facet.split
        finally:
            monkeypatch.setattr(type(hab), "rotate", real)
        assert (await facet.rotate()).sn == 1
        assert facet.split


def _signer_of(box, pub):
    mgr = box._hby.mgr
    return mgr.ks.pris.get(pub, decrypter=mgr.decrypter)


async def test_repair_moves_a_current_key_left_under_the_transient_key(tmp_path, recovery):
    """A crash between keripy's write and heti's rewrite leaves a current key under the
    recovery code's key; repair puts it back where signing reads it."""
    from heti.anchored.produce import sealing
    with produce.Lockbox.create(path=str(tmp_path / "home"), passcode="0123456789abcdefghijk",
                                recovery=recovery) as box:
        facet = await box.mint(witnesses=(), toad=0)
        pub = box._hby.mgr.ks.sits.get(facet.aid).new.pubs[0]
        signer = _signer_of(box, pub)
        with sealing.transient(box, box._sealing_key) as pair:
            box._hby.mgr.ks.pris.pin(pub, signer, encrypter=pair.encrypter)
        with pytest.raises(ValueError):
            _signer_of(box, pub)
        sealing.repair(box, facet.aid, box._sealing_key)
        assert _signer_of(box, pub).verfer.qb64 == pub
        sealing.repair(box, "Enot-an-identifier-this-lockbox-holds", box._sealing_key)


async def test_a_key_neither_key_opens_is_left_alone(tmp_path, recovery):
    """A record no key heti holds can open is not something repair can move or seal."""
    from heti.anchored.produce import sealing
    with produce.Lockbox.create(path=str(tmp_path / "home"), passcode="0123456789abcdefghijk",
                                recovery=recovery) as box:
        facet = await box.mint(witnesses=(), toad=0)
        pub = box._hby.mgr.ks.sits.get(facet.aid).new.pubs[0]
        signer = _signer_of(box, pub)
        stranger = signing.Encrypter(verkey=signing.Signer(transferable=True).verfer.qb64)
        box._hby.mgr.ks.pris.pin(pub, signer, encrypter=stranger)
        sealing.repair(box, facet.aid, box._sealing_key)
        with pytest.raises(ValueError):
            _signer_of(box, pub)


async def test_switches_are_installed_once(tmp_path, recovery):
    from heti.anchored.produce import sealing
    with produce.Lockbox.create(path=str(tmp_path / "home"), passcode="0123456789abcdefghijk",
                                recovery=recovery) as box:
        before = (box._hby.mgr.encrypter, box._hby.mgr.decrypter)
        sealing.install_switches(box)
        assert (box._hby.mgr.encrypter, box._hby.mgr.decrypter) == before


async def test_a_sealed_seed_filed_under_another_key_is_refused(tmp_path, recovery, raises_code):
    """The seal authenticates bytes, not the entry they sit under: a seed moved to another
    public key's slot must not reach keripy as that key."""
    from heti.anchored.produce import errors, sealing
    with produce.Lockbox.create(path=str(tmp_path / "home"), passcode="0123456789abcdefghijk",
                                recovery=recovery) as box:
        one = await box.mint(witnesses=(), toad=0)
        two = await box.mint(witnesses=(), toad=0)
        _, sealed = sealing._stores(box)
        pub_one = box._hby.mgr.ks.sits.get(one.aid).nxt.pubs[0]
        pub_two = box._hby.mgr.ks.sits.get(two.aid).nxt.pubs[0]
        sealed.pin(pub_two, sealed.get(pub_one))
        with raises_code(errors.WRONG_RECOVERY):
            sealing.unseal_into_keystore(box, two.aid)


async def test_a_next_key_left_in_plain_text_is_not_split(tmp_path, recovery):
    """keripy's ingest can leave a seed unencrypted; the passcode is not even needed to read it,
    so the identifier is reported as not split rather than the read failing."""
    with produce.Lockbox.create(path=str(tmp_path / "home"), passcode="0123456789abcdefghijk",
                                recovery=recovery) as box:
        facet = await box.mint(witnesses=(), toad=0)
        pub = box._hby.mgr.ks.sits.get(facet.aid).nxt.pubs[0]
        sealing.unseal_into_keystore(box, facet.aid)
        signer = _signer_of(box, pub)
        box._hby.mgr.ks.pris.pin(pub, signer)  # no encrypter: plain text, as ingest writes it
        assert facet.split is False


def test_a_record_that_is_neither_cipher_nor_seed_reads_as_nothing():
    """Whatever keripy raises for a cipher under a key heti does not hold, the plain-text
    fallback must not turn it into a crash."""
    class Refusing:
        def get(self, pub, decrypter=None):
            raise ValueError("not a seed")

    assert sealing._plain(Refusing(), "Dpub") is None


@pytest.mark.parametrize("failure", [OSError("the disk went away"),
                                     kering.DatabaseError("the environment is closed")])
async def test_a_storage_failure_is_not_read_as_an_answer(tmp_path, recovery, monkeypatch,
                                                          failure):
    """Found by the hostile fix-pass on #41. A keystore read that fails for a reason other than
    the bytes (here an OSError) means the question was never answered: repair must not report
    success over a key it could not see, and split must not report a safety it never checked."""
    with produce.Lockbox.create(path=str(tmp_path / "home"), passcode="0123456789abcdefghijk",
                                recovery=recovery) as box:
        facet = await box.mint(witnesses=(), toad=0)
        sealing.unseal_into_keystore(box, facet.aid)  # a next key in the clear, to be repaired

        def failing(*args, **kwargs):
            raise failure

        monkeypatch.setattr(box._hby.mgr.ks.pris, "get", failing)
        with pytest.raises(type(failure)):
            sealing.repair(box, facet.aid, box._sealing_key)
        with pytest.raises(type(failure)):
            facet.split  # noqa: B018 — the property is the act under test
