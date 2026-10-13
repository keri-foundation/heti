"""Rotation (plan group `R`), which is where a facet's authority is either kept or lost.

Pre-rotation is the property KERI exists to offer, and the loss it protects against is the only one
the spec calls unrecoverable. So the rows here are mostly about what happens when a rotation does
*not* work: the keystore must stay in step with the KEL, the facet must still be able to rotate
afterwards, and a refusal must name the cause it actually had rather than the one keripy reaches
for first.

The witness-set arithmetic — cuts, adds, thresholds — is validated in `designation.py` and tested
against every edge in `test_designation.py`, including with Hypothesis. What is tested here is that
rotation *uses* it, and what the resulting KEL and key state look like.
"""

import pytest

from heti.anchored import produce
from heti.anchored.produce import errors, witnessing

from .witnesses import DROP, PASS, Pool

NONE = dict(witnesses=(), toad=0)


@pytest.fixture
async def pool():
    running = await Pool(count=3).start()
    try:
        yield running
    finally:
        await running.stop()


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
async def facet(box):
    """A witnessless facet, for the rows where witnessing is not what is under test."""
    return await box.mint(**NONE)


async def learn_all(box, pool) -> tuple[str, ...]:
    return tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])


# --- R1, R2: rotating a witnessed facet ---

async def test_rotating_a_witnessed_facet_advances_and_is_receipted(box, pool):
    """R1. The sequence number moves, the keys change, and the receipts reach toad."""
    witnesses = (await learn_all(box, pool))[:2]
    facet = await box.mint(witnesses=witnesses, toad=2)
    before = facet.key_state.keys

    state = await facet.rotate()

    assert state.sn == 1
    assert state.keys != before
    assert witnessing.receipts(box._hab(facet.aid)) >= 2


async def test_rotating_to_add_a_witness_catches_the_new_one_up(box, pool):
    """R2. A witness added mid-life has seen none of the KEL, so it must be caught up to receipt."""
    witnesses = await learn_all(box, pool)
    facet = await box.mint(witnesses=witnesses[:2], toad=2)

    state = await facet.rotate(adds=(witnesses[2],), toad=3)

    assert set(state.witnesses) == set(witnesses)
    assert state.witness_threshold == 3
    assert witnessing.receipts(box._hab(facet.aid)) >= 3, "the new witness never caught up"


# --- R6, R7, R11: carrying forward, cutting, emptying ---

async def test_rotating_with_everything_omitted_carries_the_designation_forward(box, pool):
    """R6. Silence means "as before" and never means "as heti would have chosen"."""
    witnesses = (await learn_all(box, pool))[:2]
    facet = await box.mint(witnesses=witnesses, toad=2)

    state = await facet.rotate()

    assert state.witnesses == witnesses
    assert state.witness_threshold == 2


async def test_rotating_to_cut_a_witness_removes_it_from_key_state(box, pool):
    """R7. The cut witness is gone from the designation, and the threshold comes down with it."""
    witnesses = (await learn_all(box, pool))[:2]
    facet = await box.mint(witnesses=witnesses, toad=2)

    state = await facet.rotate(cuts=(witnesses[1],), toad=1)

    assert state.witnesses == (witnesses[0],)
    assert state.witness_threshold == 1


async def test_rotating_to_no_witnesses_at_all_is_allowed_when_the_owner_says_so(box, pool):
    """R11. A facet may become witnessless — a bad posture, and the owner's to choose (@0wrjurj0)."""
    witnesses = (await learn_all(box, pool))[:2]
    facet = await box.mint(witnesses=witnesses, toad=2)

    state = await facet.rotate(cuts=witnesses, toad=0)

    assert state.witnesses == ()
    assert state.witness_threshold == 0


# --- R15, R16, R14: falling short, and what may follow ---

async def test_a_rotation_short_of_toad_is_pending_but_is_in_the_local_kel(box, pool):
    """R15. The event happened locally; what has not happened is the witnessing (@0wrjurj0)."""
    witnesses = (await learn_all(box, pool))[:2]
    facet = await box.mint(witnesses=witnesses, toad=2)
    pool.set(witnesses[1], DROP)

    with pytest.raises(errors.BakoboError) as caught:
        await facet.rotate(timeout=4.0)

    assert caught.value.code == errors.PENDING_WITNESS.code
    assert facet.key_state.sn == 1, "the rotation itself succeeded and belongs in the KEL"


async def test_retrying_completes_the_same_rotation_without_advancing_twice(box, pool):
    """R16, R14. Retry is resume: the pending event finishes and no successor is created (@0jqunqv7)."""
    witnesses = (await learn_all(box, pool))[:2]
    facet = await box.mint(witnesses=witnesses, toad=2)
    pool.set(witnesses[1], DROP)

    with pytest.raises(errors.BakoboError):
        await facet.rotate(timeout=4.0)
    assert facet.key_state.sn == 1

    pool.set(witnesses[1], PASS)
    state = await facet.rotate(timeout=8.0)

    assert state.sn == 1, "the second call finished the first rotation rather than stacking on it"
    assert witnessing.receipts(box._hab(facet.aid)) >= 2


async def test_a_rotation_is_refused_while_the_prior_event_is_short_of_toad(box, pool):
    """R14 proper. A KEL that outruns its own receipts is a KEL nobody is accountable for yet."""
    witnesses = (await learn_all(box, pool))[:2]
    facet = await box.mint(witnesses=witnesses, toad=2)
    pool.set(witnesses[1], DROP)

    with pytest.raises(errors.BakoboError):
        await facet.rotate(timeout=4.0)

    with pytest.raises(errors.BakoboError) as caught:
        await facet.rotate(timeout=4.0)
    assert caught.value.code == errors.PENDING_WITNESS.code
    assert facet.key_state.sn == 1, "a second event was created on top of an unwitnessed one"


async def test_a_witness_reachable_at_mint_and_gone_later_is_named(box, pool):
    """The other side of M15: heti checked at mint, and an address can still be lost afterwards."""
    witnesses = (await learn_all(box, pool))[:1]
    facet = await box.mint(witnesses=witnesses, toad=1)

    box._hby.db.locs.trim(keys=(witnesses[0], ""))  # the endpoint record, forgotten

    with pytest.raises(errors.BakoboError) as caught:
        await facet.rotate(timeout=4.0)
    assert caught.value.code == errors.NO_ENDPOINT.code


# --- R5, R13: abandonment ---

async def test_abandoning_a_facet_is_reported_and_further_mutation_is_refused(facet):
    """R5, R13. An empty next-key commitment means no more events are allowed in this KEL, ever.

    heti reports abandonment and does not act on it — the flag is as evidentiary as a signature
    check, derived entirely from the KEL (@tynop7, @3pszqp) — but a mutator it would have to
    *write* is a different matter, and that one it refuses.
    """
    await facet.rotate()
    state = await facet.abandon()

    assert state.abandoned
    assert state.next_keys == ()
    assert state.sn == 2

    with pytest.raises(errors.BakoboError) as caught:
        await facet.rotate()
    assert caught.value.code == errors.ABANDONED.code

    with pytest.raises(errors.BakoboError) as caught:
        await facet.abandon()
    assert caught.value.code == errors.ABANDONED.code


async def test_an_abandoned_facet_still_signs_and_says_it_is_abandoned(facet):
    """S3. heti reports; it does not act. The key still exists, so it still works (@tynop7)."""
    await facet.abandon()
    assert facet.key_state.abandoned
    assert facet.sign(data=b"after I gave up the ability to rotate")


# --- R17, R20, R21: what a rotation leaves behind ---

async def test_two_rotations_advance_by_exactly_two(facet):
    """R17."""
    await facet.rotate()
    await facet.rotate()
    assert facet.key_state.sn == 2


async def test_key_state_after_rotation_reports_both_new_commitments(facet):
    """R20. The current keys and the next-key commitment both move; a static one would be a bug."""
    before = facet.key_state
    after = await facet.rotate()

    assert after.keys != before.keys
    assert after.next_keys != before.next_keys
    assert after.keys != before.next_keys, "the next keys are a digest commitment, not the keys"
    assert after.said != before.said
    assert after.established_at != before.established_at


async def test_the_prior_private_keys_are_erased_rather_than_merely_unused(box, facet):
    """R21. Pre-rotation is only worth anything if the old key is *gone* after it is superseded.

    keripy erases the stale private keys after the rotation event validates, and not before, so
    this also pins the ordering that keeps the keystore recoverable if validation fails.

    Measured rather than assumed: the erasure lags by one event. keripy erases the keys the *prior*
    rotation superseded, and at inception there are none, so the inception key survives its first
    rotation and goes on the second. Worth pinning at exactly that, because "one rotation behind"
    is a very different security property from "immediately" and only a test says which is true.
    """
    superseded = facet.key_state.keys
    keeper = box._hby.mgr

    def held(public):
        return keeper.ks.pris.get(keys=public.encode(), decrypter=keeper.decrypter) is not None

    assert held(superseded[0])
    await facet.rotate()
    assert held(superseded[0]), "the erasure lags one event behind, which is keripy's ordering"
    await facet.rotate()
    assert not held(superseded[0]), "the superseded private key is gone, not merely unused"


# --- R3, R4: rotations that are refused ---

async def test_a_rejected_rotation_leaves_the_keystore_in_step_with_the_kel(box, facet):
    """R3. The failure @6gd83l6k measured, arrived at the other way: not by racing, but by an
    event that does not validate.

    The rollback is keripy's, at this pin (``habbing.py``, issue #819). Testing it here is not
    duplicating keripy's suite: heti's own guarantee is that a refused rotation costs a facet
    nothing, and a future pin that lost the rollback would break that guarantee silently.
    """
    before = facet.key_state.keys

    with pytest.raises(errors.BakoboError) as caught:
        await facet.rotate(toad=3)  # no witnesses to meet it, so the event cannot be built
    assert caught.value.code == errors.BAD_TOAD.code

    assert facet.key_state.keys == before, "the KEL moved despite the refusal"
    assert box._hby.ks.sits.get(facet.aid).new.pubs == list(before), "the keystore drifted"

    state = await facet.rotate()
    assert state.sn == 1, "a later rotation must still work, which is the whole point"


async def test_a_digest_mismatch_names_the_digest_and_not_the_threshold(box, facet):
    """R4. keripy blames the prior-next threshold when the real cause is a revealed key that does
    not re-digest to what was committed, so heti checks the digest itself and says so.

    Reached by putting the keystore out of step with the KEL deliberately — which is precisely the
    state @6gd83l6k's race produces, so this is that failure caught early rather than an invention.
    """
    stolen = await box.mint(**NONE)  # a second facet's key state, which commits to other digests
    box._hby.ks.sits.pin(facet.aid, val=box._hby.ks.sits.get(stolen.aid))

    with pytest.raises(errors.BakoboError) as caught:
        await facet.rotate()

    assert caught.value.code == errors.ROTATION_DIGEST_MISMATCH.code
    assert "digest" in str(caught.value).lower()
    assert "threshold" not in str(caught.value).lower()


# --- R18, R19: where rotation is not available ---

async def test_rotating_on_a_closed_lockbox_raises(home, passcode, raises_code, recovery):
    """R18."""
    box = produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    facet = await box.mint(**NONE)
    box.close()
    with raises_code(errors.LOCKBOX_CLOSED):
        await facet.rotate()


def test_rotation_is_absent_from_other_peoples_facets():
    """R19. At the type level: speaking for somebody else is not a thing heti can do wrong."""
    assert hasattr(produce.OwnFacet, "rotate")
    assert not hasattr(produce.OtherFacet, "rotate")
    assert not hasattr(produce.Facet, "rotate")
    assert not hasattr(produce.OtherFacet, "abandon")
