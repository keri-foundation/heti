"""The recovery code: what seals a committed next key, and the acts that need it (`this.i` @7eg285mu).

A committed next key lives in the lockbox only sealed, under a key derived from a code heti
generates once and the lockbox never writes down. `test_split_next_keys.py` is the oracle that
nothing in a lockbox or its archive can produce a committed next key; this file is the behaviour
around it — which acts need the code, what a wrong or missing one does, and that a refusal
changes nothing.

The rows that matter most are the refusals that must leave state exactly as it was. A mint that
failed halfway after sealing a key under a mistyped code would commit an identifier to a next key
nobody can ever open, which is the unrecoverable loss in a new costume.
"""

import pathlib

import pytest

from heti.anchored import produce
from heti.anchored.produce import errors

from .test_split_next_keys import committed_next, leaked

NONE = dict(witnesses=(), toad=0)

LEGACY = pathlib.Path(__file__).parent.parent / "fixtures" / "legacy" / "lockbox-before-34is.zip"
"""A backup written by heti before tick 34is, holding one salty identifier aliased ``old``, keyed
by the suite's passcode. It is the real migration case: somebody's existing archive."""

CROCKFORD = set("0123456789ABCDEFGHJKMNPQRSTVWXYZ")


def other_code(code: str) -> str:
    """A well-formed code that is not ``code``."""
    while (candidate := produce.new_recovery_code()) == code:
        pass  # pragma: no cover — 2^-160
    return candidate


# --- the code itself ---

def test_a_new_code_carries_160_random_bits_in_crockford_base32():
    first, second = produce.new_recovery_code(), produce.new_recovery_code()
    payload = first.replace("-", "")
    assert len(payload) == 32 and set(payload) <= CROCKFORD
    assert first != second


async def test_a_code_is_read_back_however_a_person_types_it(home, passcode, recovery):
    """Lower case, no hyphens, spaces, and the confusable letters all reach the same code."""
    typed = recovery.replace("-", " ").lower().replace("1", "l").replace("0", "o")
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery):
        pass
    with produce.Lockbox.open(path=home, passcode=passcode, recovery=typed) as box:
        facet = await box.mint(**NONE)
        assert leaked(box, facet.aid) == set()


# --- create ---

def test_create_requires_a_recovery_code(home, passcode):
    with pytest.raises(TypeError):
        produce.Lockbox.create(path=home, passcode=passcode)


@pytest.mark.parametrize("chosen", ["correct horse battery staple, all of it",
                                    "0123456789abcdefghijk", ""])
def test_create_refuses_a_code_heti_did_not_generate(home, passcode, raises_code, chosen):
    """The entropy cannot be talked down: a phrase, the passcode, or nothing is refused, and no
    lockbox is left on disk to clean up."""
    with raises_code(errors.MALFORMED_RECOVERY):
        produce.Lockbox.create(path=home, passcode=passcode, recovery=chosen)
    assert not pathlib.Path(home).exists() or not any(pathlib.Path(home).iterdir())


# --- which acts need it ---

async def test_minting_without_the_code_is_refused_and_mints_nothing(home, passcode, recovery,
                                                                      raises_code):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery):
        pass
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        with raises_code(errors.RECOVERY_REQUIRED):
            await box.mint(**NONE)
        assert [f for f in box.facets() if isinstance(f, produce.OwnFacet)] == []


async def test_the_code_may_be_given_to_one_act_instead_of_the_open(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery):
        pass
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        facet = await box.mint(recovery=recovery, **NONE)
        await facet.rotate(recovery=recovery)
        assert facet.key_state.sn == 1
        assert leaked(box, facet.aid) == set()


async def test_signing_needs_only_the_passcode(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        aid = (await box.mint(**NONE)).aid
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        assert box.facet(aid=aid).sign(data=b"hello")


async def test_rotating_without_the_code_is_refused_and_changes_nothing(home, passcode, recovery,
                                                                        raises_code):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        aid = (await box.mint(**NONE)).aid
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        facet = box.facet(aid=aid)
        before = committed_next(box, aid)
        with raises_code(errors.RECOVERY_REQUIRED):
            await facet.rotate()
        assert facet.key_state.sn == 0 and committed_next(box, aid) == before
        assert leaked(box, aid) == set()


async def test_abandoning_needs_the_code_too(home, passcode, recovery, raises_code):
    """Abandonment is a rotation signed by the committed next key, so it cannot be done without
    unsealing that key."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        aid = (await box.mint(**NONE)).aid
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        with raises_code(errors.RECOVERY_REQUIRED):
            await box.facet(aid=aid).abandon()
        state = await box.facet(aid=aid).abandon(recovery=recovery)
        assert state.sn == 1 and committed_next(box, aid) == set()


# --- a wrong code ---

async def test_a_wrong_code_is_refused_at_open(home, passcode, recovery, raises_code):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery):
        pass
    with raises_code(errors.WRONG_RECOVERY):
        produce.Lockbox.open(path=home, passcode=passcode, recovery=other_code(recovery))


async def test_a_wrong_code_at_mint_seals_nothing(home, passcode, recovery, raises_code):
    """The case that would be unrecoverable if it got through: a next key sealed under a typo."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery):
        pass
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        with raises_code(errors.WRONG_RECOVERY):
            await box.mint(recovery=other_code(recovery), **NONE)
        assert [f for f in box.facets() if isinstance(f, produce.OwnFacet)] == []


async def test_a_wrong_code_at_rotate_changes_nothing(home, passcode, recovery, raises_code):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        aid = (await box.mint(**NONE)).aid
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        with raises_code(errors.WRONG_RECOVERY):
            await box.facet(aid=aid).rotate(recovery=other_code(recovery))
        assert box.facet(aid=aid).key_state.sn == 0
        assert leaked(box, aid) == set()


# --- a rotation that fails partway ---

async def test_a_rotation_that_fails_leaves_no_next_key_unsealed(home, passcode, recovery,
                                                                 monkeypatch):
    """Rotating unseals the committed next key so keripy can sign with it. If keripy then
    raises, that key must not be left in the clear, and the facet must still rotate afterwards."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        facet = await box.mint(**NONE)
        hab = box._hab(facet.aid)
        real = type(hab).rotate

        def broken(self, *args, **kwargs):
            raise RuntimeError("keripy fell over")

        monkeypatch.setattr(type(hab), "rotate", broken)
        with pytest.raises(RuntimeError):
            await facet.rotate()
        assert leaked(box, facet.aid) == set()

        monkeypatch.setattr(type(hab), "rotate", real)
        assert (await facet.rotate()).sn == 1
        assert leaked(box, facet.aid) == set()


# --- across close, reopen, and a backup ---

async def test_rotation_keeps_working_across_reopens(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        aid = (await box.mint(**NONE)).aid
    for expected in (1, 2, 3):
        with produce.Lockbox.open(path=home, passcode=passcode, recovery=recovery) as box:
            assert (await box.facet(aid=aid).rotate()).sn == expected
            assert leaked(box, aid) == set()


async def test_a_restored_backup_rotates_with_the_code(home, passcode, recovery, tmp_path):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        aid = (await box.mint(**NONE)).aid
    archive = str(tmp_path / "lockbox.zip")
    produce.Lockbox.back_up(path=home, passcode=passcode, archive=archive)
    elsewhere = str(tmp_path / "restored")
    produce.Lockbox.restore(archive=archive, path=elsewhere, secret=passcode)
    with produce.Lockbox.open(path=elsewhere, passcode=passcode, recovery=recovery) as box:
        assert (await box.facet(aid=aid).rotate()).sn == 1
        assert leaked(box, aid) == set()


# --- a lockbox made before the code existed ---

@pytest.fixture
def legacy(tmp_path, passcode):
    """The pre-34is archive, restored. It has no recovery code and one salty identifier."""
    home = str(tmp_path / "legacy")
    produce.Lockbox.restore(archive=str(LEGACY), path=home, secret=passcode)
    return home


async def test_a_lockbox_without_a_code_still_opens_and_signs(legacy, passcode):
    with produce.Lockbox.open(path=legacy, passcode=passcode) as box:
        old = box.facet(alias="old")
        assert old.sign(data=b"still mine")
        assert old.split is False


async def test_a_lockbox_without_a_code_refuses_to_mint_until_given_one(legacy, passcode,
                                                                        raises_code):
    with produce.Lockbox.open(path=legacy, passcode=passcode) as box:
        with raises_code(errors.NO_RECOVERY_SET):
            await box.mint(recovery=produce.new_recovery_code(), **NONE)


async def test_giving_an_old_lockbox_a_code_and_rotating_splits_it(legacy, passcode):
    """The migration: one explicit act sets the code, and the identifier's next rotation commits
    to a fresh next key under the seal. The old salt may remain; it derives nothing committed."""
    code = produce.new_recovery_code()
    with produce.Lockbox.open(path=legacy, passcode=passcode) as box:
        box.set_recovery(recovery=code)
        old = box.facet(alias="old")
        assert old.split is False
        await old.rotate(recovery=code)
        assert old.split is True
        assert leaked(box, old.aid) == set()
        assert (await box.mint(recovery=code, **NONE)).split is True


async def test_a_lockbox_that_has_a_code_refuses_a_second_one(home, passcode, recovery,
                                                              raises_code):
    """Replacing the code would strand every key sealed under the first one."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        with raises_code(errors.RECOVERY_EXISTS):
            box.set_recovery(recovery=produce.new_recovery_code())


async def test_an_abandoned_identifier_is_split(home, passcode, recovery):
    """With no next key committed there is nothing left to keep apart."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        facet = await box.mint(**NONE)
        await facet.abandon()
        assert facet.split is True


def test_a_create_that_cannot_store_the_check_leaves_the_path_unheld(home, passcode, recovery,
                                                                     monkeypatch):
    """If storing the code's check fails, the store is shut rather than left open and claimed,
    so the same path can be opened afterwards."""
    from heti.anchored.produce import sealing

    def refuse(box, code):
        raise RuntimeError("the keystore would not take the check")

    monkeypatch.setattr(sealing, "install", refuse)
    with pytest.raises(RuntimeError):
        produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    monkeypatch.undo()
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        assert box.has_recovery is False


# --- a rotation keripy establishes and then raises after ---

@pytest.mark.parametrize("act", ["rotate", "abandon"])
async def test_an_act_that_lands_and_then_raises_leaves_keys_where_they_belong(
        home, passcode, recovery, monkeypatch, act):
    """If keripy's event lands and something after it raises, the keys that became current must
    stay where signing reads them, and any new next key must be sealed rather than left behind."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        facet = await box.mint(**NONE)
        hab = box._hab(facet.aid)
        real = type(hab).rotate

        def lands_then_raises(self, *args, **kwargs):
            real(self, *args, **kwargs)
            raise RuntimeError("something after the event fell over")

        monkeypatch.setattr(type(hab), "rotate", lands_then_raises)
        with pytest.raises(RuntimeError):
            await getattr(facet, act)()
        monkeypatch.undo()
        assert facet.key_state.sn == 1
        assert facet.sign(data=b"still signs")
        assert leaked(box, facet.aid) == set()


async def test_split_answers_when_a_crash_left_a_key_under_the_transient_key(home, passcode,
                                                                            recovery):
    """Found by the hostile pass on #41: `split` must answer, not raise, when the passcode
    cannot open a record a crash left behind. The passcode cannot produce it, so it is split."""
    from heti.anchored.produce import sealing
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        facet = await box.mint(**NONE)
        with sealing.transient(box, box._sealing_key) as pair:
            sealing.unseal_into_keystore(box, facet.aid, encrypter=pair.encrypter)
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        assert box.facet(aid=facet.aid).split is True


async def test_a_damaged_sealed_key_is_a_coded_refusal(home, passcode, recovery, raises_code):
    """Found by the hostile pass on #41: a damaged sealed record stops the rotation with a code,
    and the identifier is left exactly where it was."""
    from heti.anchored.produce import sealing
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        facet = await box.mint(**NONE)
        _, sealed = sealing._stores(box)
        pub = box._hby.mgr.ks.sits.get(facet.aid).nxt.pubs[0]
        for damage in ("not-hex", "00"):  # unparseable, and too short to hold a nonce
            sealed.pin(pub, damage)
            with raises_code(errors.SEALED_KEY_UNREADABLE):
                await facet.rotate()
            assert facet.key_state.sn == 0
