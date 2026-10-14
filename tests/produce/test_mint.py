"""Minting a facet — the witnessless rows (plan group `M`, in part).

Everything here completes with no network at all, which is what makes it the right first slice: it
pins the *shape* of ``mint`` — what it requires, what it refuses, what it registers — before the
witnessing driver complicates it. The rows that need real witnesses live next door: M1, M3, M4,
M15, M23 and M26 in `test_witnessing.py`, M5 and M10 through M14 in `test_designation.py`, and M28
as W1. M24, M25 and M27 — a witness receipting the wrong digest, a receipt from outside the
designated set, and a receipt arriving after the timeout — are **not** covered here and are tracked
at `~3jny`: each needs a witness that misbehaves rather than one that is merely absent, which the
relay cannot do without forging receipts with the harness's own witness keys.

``mint`` is the verb rather than ``incept``, because inception is the KERI event while minting is
what a relationship does to a facet, and the surface is named for the party's world rather than for
the protocol's (`this.i` @9ezdh7cn).
"""

import pytest

from heti.anchored import produce
from heti.anchored.produce import errors
from heti.anchored.produce.locking import Locks

NONE = dict(witnesses=(), toad=0)


def a_witness_aid() -> str:
    """A real non-transferable AID, because the validator checks the derivation code.

    Invented strings do not survive that check, and a test that used one would be asserting the
    wrong refusal.
    """
    from keri.core import signing

    return signing.Signer(transferable=False).verfer.qb64


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as opened:
        yield opened


# --- M2, M20, M21: what minting produces ---

async def test_minting_without_witnesses_completes(box):
    """M2. Toad is satisfied trivially, so there is nothing to wait for and nothing to ask."""
    facet = await box.mint(**NONE)
    assert facet.key_state.sn == 0
    assert facet.key_state.witnesses == ()
    assert facet.key_state.witness_threshold == 0


async def test_minting_returns_an_own_facet_with_its_mutators(box):
    """M20. Typed as own, so the type says what may be done with it (@9ezdh7cn)."""
    facet = await box.mint(**NONE)
    assert isinstance(facet, produce.OwnFacet)
    assert isinstance(facet, produce.Facet)
    for verb in ("sign", "rotate"):
        assert hasattr(facet, verb)


async def test_a_minted_facet_is_registered_before_mint_returns(box):
    """M21. No window in which a facet exists but the lockbox cannot find it."""
    facet = await box.mint(alias="fresh", **NONE)
    assert box.facet(aid=facet.aid).aid == facet.aid
    assert box.facet(alias="fresh").aid == facet.aid
    assert [found.aid for found in box.facets()] == [facet.aid]


async def test_a_minted_facet_is_transferable_and_not_abandoned(box):
    """M7's positive arm: a facet must be able to extend its KEL, which is what a party *is*.

    There is no knob to ask for anything else — a non-transferable identifier is not a facet, so
    refusing it is a signature the caller cannot write rather than a check heti performs
    (@86gf883t).
    """
    facet = await box.mint(**NONE)
    assert facet.key_state.next_keys, "a transferable AID carries a pre-rotation commitment"
    assert not facet.key_state.abandoned
    with pytest.raises(TypeError):
        await box.mint(transferable=False, **NONE)


# --- M6: two facets in one lockbox ---

async def test_two_facets_share_no_key_material(box):
    """M6. The isolation invariant, checked at the only level a test can see it.

    Two facets that share key material still verify correctly. They have merely destroyed the
    isolation that is the entire reason for having two (@3v6pr7st).
    """
    first, second = await box.mint(**NONE), await box.mint(**NONE)
    assert first.aid != second.aid
    assert set(first.key_state.keys).isdisjoint(second.key_state.keys)
    assert set(first.key_state.next_keys).isdisjoint(second.key_state.next_keys)
    assert first.kel() != second.kel()


# --- M8, M9, M11, M18: what the signature requires ---

async def test_witnesses_have_no_default(box):
    """M8. A library default is exactly how the weak posture gets adopted silently (@0wrjurj0)."""
    with pytest.raises(TypeError):
        await box.mint()


async def test_toad_has_no_default_when_witnesses_are_designated(box):
    """M9. heti does not compute a threshold on the caller's behalf; it is a security decision."""
    with pytest.raises(TypeError):
        await box.mint(witnesses=(a_witness_aid(),))


async def test_toad_may_be_omitted_when_there_are_no_witnesses(box):
    """The other arm of M9: with nothing to threshold, nought is the only answer there is."""
    facet = await box.mint(witnesses=())
    assert facet.key_state.witness_threshold == 0


@pytest.mark.parametrize("bad", [7, b"bytes", ["a list"]])
async def test_an_alias_of_the_wrong_type_is_a_programmer_error(box, bad):
    """M18."""
    with pytest.raises(TypeError):
        await box.mint(alias=bad, **NONE)


# --- M16, M17: the alias ---

async def test_an_omitted_alias_leaves_the_facet_without_one(box):
    """M16. An alias is a convenience, and a facet minted by software may have nobody to name it."""
    facet = await box.mint(**NONE)
    assert facet.alias is None
    assert box.facet(aid=facet.aid).alias is None


async def test_a_colliding_alias_is_allowed_and_both_facets_keep_it(box):
    """M17. Uniqueness is not an alias's to promise, so heti does not enforce one (@9ezdh7cn).

    The cost lands where it belongs: lookup by that alias then raises rather than choosing, which
    is P21.
    """
    first, second = await box.mint(alias="work", **NONE), await box.mint(alias="work", **NONE)
    assert first.alias == second.alias == "work"
    with pytest.raises(Exception):
        box.facet(alias="work")


# --- M22: persistence ---

async def test_a_minted_facet_survives_close_and_reopen(home, passcode, box):
    """M22. Its AID and its whole key history, not merely a record that it once existed."""
    facet = await box.mint(alias="durable", **NONE)
    aid, keys, kel = facet.aid, facet.key_state.keys, facet.kel()
    box.close()

    with produce.Lockbox.open(path=home, passcode=passcode) as reopened:
        again = reopened.facet(aid=aid)
        assert again.key_state.keys == keys
        assert again.kel() == kel


# --- the locks minting takes ---

def test_one_lock_per_aid_and_the_same_one_every_time():
    """L3's structural half: granularity is a property of the objects, not of a race.

    Two facets serialize independently because their locks are different objects. Asserting that
    directly is worth more than a timing test, which passes on a fast box either way.
    """
    locks = Locks()
    first, again, other = locks.for_aid("EONE"), locks.for_aid("EONE"), locks.for_aid("ETWO")
    assert first is again
    assert first is not other
    assert first is not locks.environment


class Watched:
    """A lock that counts how often it was entered, and otherwise is the lock it wraps."""

    def __init__(self, inner) -> None:
        self.inner = inner
        self.entered = 0

    def __enter__(self):
        self.entered += 1
        return self.inner.__enter__()

    def __exit__(self, *unwinding):
        return self.inner.__exit__(*unwinding)


async def test_minting_takes_the_environment_wide_lock(box):
    """@6gd83l6k: ``Manager.incept`` reads and increments an environment-wide prefix index, so two
    inceptions race on a read-modify-write. Inception is the one mutator that needs more than its
    own AID's lock, and L2 is the race this prevents."""
    watched = Watched(box._locks.environment)
    box._locks.environment = watched
    await box.mint(**NONE)
    assert watched.entered == 1, "inception went ahead without the environment-wide lock"
