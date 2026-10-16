"""Anchoring a seal (plan group `A`), which is what the whole anchored bundle is named for.

A seal binds data to a place in a key history. That is the property ephemeral evidence cannot
offer at all, and the one that makes retrograde immunity possible later: the signer does not choose
where in the KEL the seal appears, so it cannot choose which key state its artifact is judged
against (`spec-body.md:1279`, @vky5rj).

heti's job here is narrow and it stays narrow. It writes the seal the caller gives it into an
interaction event, gets that event witnessed, and reports. It does not compute a seal, does not
know what the digest is of, and does not decide whether anchoring this thing is a good idea —
that last one is validation, which has a different owner (@3pszqp).
"""

import pytest
from keri.core import Noncer

from heti.anchored import produce
from heti.anchored.consume import Evidence, Segment, resolve_key_state
from heti.anchored.produce import errors, witnessing

from .witnesses import DROP, Pool

NONE = dict(witnesses=(), toad=0)

A_DIGEST = "EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z"
"""A well-formed self-addressing identifier, standing in for something worth anchoring."""


@pytest.fixture
async def pool():
    running = await Pool(count=2).start()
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
    return await box.mint(**NONE)


# --- A1, A3, A10: anchoring, and getting it back out ---

async def test_anchoring_a_seal_writes_an_interaction_event_at_the_next_place(facet):
    """A1, A10. Witnessless, so it completes immediately and toad is satisfied trivially."""
    before = facet.key_state.sn
    state = await facet.anchor(seals=({"d": A_DIGEST},))

    assert state.sn == before + 1
    assert state.latest_ilk == "ixn", "the event written is an interaction"


async def test_an_anchored_seal_round_trips_out_of_the_exported_kel(facet):
    """A3. The seal is only worth anything if a third party can find it in the replay.

    Checked against the exported KEL rather than against heti's own memory of it, because the
    export is what a verifier actually receives.
    """
    await facet.anchor(seals=({"d": A_DIGEST},))

    stream = facet.kel()
    assert A_DIGEST.encode() in stream

    verdict = resolve_key_state(
        aid=facet.aid, evidence=Evidence(parts=(Segment(stream=stream, source=None),)),
    )
    assert verdict.key_state.sn == 1


@pytest.mark.parametrize("nonce", [Noncer(raw=b"challenge-nonce!", code="0A").qb64, A_DIGEST])
async def test_nonce_seal_round_trips_out_of_the_exported_kel(facet, nonce):
    """The nonce seal carries either a salty nonce or a digest, as Noncer allows."""
    state = await facet.anchor(seals=({"nd": nonce},))

    stream = facet.kel()
    assert state.sn == 1
    assert nonce.encode() in stream
    verdict = resolve_key_state(
        aid=facet.aid, evidence=Evidence(parts=(Segment(stream=stream, source=None),)),
    )
    assert verdict.key_state.sn == 1


async def test_several_seals_in_one_event_keep_the_order_they_were_given(facet):
    """A4. Ordering of seals is meaningful, so heti must not sort, dedupe or reorder them."""
    seals = ({"d": A_DIGEST}, {"d": "E" + "B" * 43}, {"d": "E" + "C" * 43})
    await facet.anchor(seals=seals)

    written = facet.kel()
    positions = [written.index(seal["d"].encode()) for seal in seals]
    assert positions == sorted(positions), "the seals came back in a different order"


async def test_anchoring_a_witnessed_facet_is_receipted_to_toad(box, pool):
    """A1's witnessed arm: an interaction event needs its receipts like any other."""
    witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    facet = await box.mint(witnesses=witnesses, toad=2)

    state = await facet.anchor(seals=({"d": A_DIGEST},))

    assert state.sn == 1
    assert witnessing.receipts(box._hab(facet.aid)) >= 2


# --- A9: what anchoring must not touch ---

async def test_anchoring_changes_nothing_about_the_keys(facet):
    """A9. An interaction event is not an establishment event, and must not read like one."""
    before = facet.key_state
    after = await facet.anchor(seals=({"d": A_DIGEST},))

    assert after.keys == before.keys
    assert after.next_keys == before.next_keys
    assert after.threshold == before.threshold
    assert after.witnesses == before.witnesses
    assert after.witness_threshold == before.witness_threshold
    assert after.established_at == before.established_at, "the latest establishment event moved"


# --- A5, A6: what heti refuses before writing anything ---

async def test_anchoring_nothing_is_a_programmer_error(facet):
    """A5. An interaction event that anchors nothing is a caller mistake, not a valid request.

    It would be a perfectly legal KERI event. It just cannot be what anybody meant, and writing it
    would advance the sequence number for no reason a reader could ever recover.
    """
    for nothing in ((), []):
        with pytest.raises(TypeError):
            await facet.anchor(seals=nothing)
    assert facet.key_state.sn == 0


@pytest.mark.parametrize("bad", [
    {"d": "not a digest"},
    {"nothing": "recognisable"},
    {},
    {"i": "E" + "D" * 43, "s": "not a number", "d": A_DIGEST},
    "a bare string",
    42,
    {"nd": "not a nonce"},
    {"nd": ""},
    {"nd": A_DIGEST + "x"},
    {"nd": A_DIGEST, "d": A_DIGEST},
    {"nd": 42},
    {"s": 0, "d": A_DIGEST},
    {"s": type("Zero", (), {"__str__": lambda self: "0"})(), "d": A_DIGEST},
])
async def test_a_malformed_seal_is_refused_before_any_event_exists(facet, raises_code, bad):
    """A6. Fail closed and fail early: a seal nobody can resolve is worse than no event at all."""
    with raises_code(errors.MALFORMED_SEAL):
        await facet.anchor(seals=(bad,))
    assert facet.key_state.sn == 0, "an event was written despite the refusal"


async def test_seals_of_the_wrong_shape_entirely_are_a_programmer_error(facet):
    """``seals`` is a sequence of mappings; a single mapping is the mistake a caller will make."""
    with pytest.raises(TypeError):
        await facet.anchor(seals={"d": A_DIGEST})


async def test_an_event_seal_naming_a_place_in_another_kel_is_accepted(facet, box):
    """The three-field form: which event, in whose log, with what digest. heti does not resolve it.

    heti is not the layer that decides whether the thing sealed is one it likes; that is
    validation, and it belongs to somebody else (@3pszqp).
    """
    other = await box.mint(**NONE)
    state = await facet.anchor(seals=({"i": other.aid, "s": "0", "d": other.key_state.said},))
    assert state.sn == 1


# --- A2, A7: facets that cannot be anchored to ---

async def test_anchoring_an_establishment_only_facet_names_the_trait(box, raises_code):
    """A2. The facet's own configuration forbids interaction events, permanently and by design."""
    facet = await box.mint(establishment_only=True, **NONE)
    assert "EO" in facet.key_state.traits

    with raises_code(errors.TRAIT_FORBIDS) as caught:
        await facet.anchor(seals=({"d": A_DIGEST},))
    assert "EO" in str(caught.value)
    assert facet.key_state.sn == 0


async def test_an_establishment_only_facet_can_still_rotate(box):
    """The other half of A2: what the trait forbids is interaction, not establishment."""
    facet = await box.mint(establishment_only=True, **NONE)
    assert (await facet.rotate()).sn == 1


async def test_anchoring_an_abandoned_facet_is_refused(facet, raises_code):
    """A7. No more key events are allowed in an abandoned log, and an interaction is a key event."""
    await facet.abandon()
    with raises_code(errors.ABANDONED):
        await facet.anchor(seals=({"d": A_DIGEST},))


# --- A8, A11: the same refusals every mutator has ---

async def test_anchoring_short_of_toad_is_pending_and_the_event_is_in_the_local_kel(box, pool):
    """A8. Incepted, rotated, anchored — all the same: the event happened, the witnessing has not."""
    witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    facet = await box.mint(witnesses=witnesses, toad=2)
    pool.set(witnesses[1], DROP)

    with pytest.raises(errors.BakoboError) as caught:
        await facet.anchor(seals=({"d": A_DIGEST},), timeout=4.0)

    assert caught.value.code == errors.PENDING_WITNESS.code
    assert facet.key_state.sn == 1
    assert A_DIGEST.encode() in facet.kel()


async def test_retrying_an_anchor_finishes_the_pending_event_rather_than_writing_another(box, pool):
    """@0jqunqv7 again, for the third mutator: retry is resume, whatever the verb."""
    witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    facet = await box.mint(witnesses=witnesses, toad=2)
    pool.set(witnesses[1], DROP)

    with pytest.raises(errors.BakoboError):
        await facet.anchor(seals=({"d": A_DIGEST},), timeout=4.0)
    assert facet.key_state.sn == 1

    pool.set(witnesses[1], "pass")
    state = await facet.anchor(seals=({"d": A_DIGEST},), timeout=8.0)
    assert state.sn == 1, "a second interaction event was written on top of an unwitnessed one"


async def test_abandoning_settles_a_pending_event_first_and_does_not_walk_through_the_door(
        box, pool):
    """The resume rule guarding the one-way door, which is where it is worth the most.

    A rotation is short of toad, and the caller then asks to abandon. Settling the rotation is the
    right first move; going on to abandon in the same call would take an irreversible step the
    caller asked for before they had seen the rotation land (@0jqunqv7).
    """
    witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    facet = await box.mint(witnesses=witnesses, toad=2)
    pool.set(witnesses[1], DROP)

    with pytest.raises(errors.BakoboError):
        await facet.rotate(timeout=4.0)
    assert facet.key_state.sn == 1 and not facet.key_state.abandoned

    pool.set(witnesses[1], "pass")
    state = await facet.abandon(timeout=8.0)

    assert state.sn == 1, "the pending rotation was settled"
    assert not state.abandoned, "the one-way door was walked through on a retry"
    assert witnessing.receipts(box._hab(facet.aid)) >= 2

    assert (await facet.abandon(timeout=8.0)).abandoned, "and the next call does abandon it"


async def test_an_abandonment_short_of_toad_is_finished_with_publish(box, pool):
    """The verb that exists for exactly this: the facet is already abandoned, so no mutator can
    carry the retry and there is nothing left to do but finish the receipts."""
    witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    facet = await box.mint(witnesses=witnesses, toad=2)
    pool.set(witnesses[1], DROP)

    with pytest.raises(errors.BakoboError):
        await facet.abandon(timeout=4.0)
    assert facet.key_state.abandoned, "the abandonment is in the local KEL either way"

    with pytest.raises(errors.BakoboError) as caught:
        await facet.abandon(timeout=4.0)
    assert caught.value.code == errors.ABANDONED.code, "it is abandoned; that is now simply true"

    pool.set(witnesses[1], "pass")
    assert await facet.publish(timeout=8.0) >= 2


async def test_anchoring_on_a_closed_lockbox_raises(home, passcode, raises_code, recovery):
    """A11."""
    box = produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    facet = await box.mint(**NONE)
    box.close()
    with raises_code(errors.LOCKBOX_CLOSED):
        await facet.anchor(seals=({"d": A_DIGEST},))


def test_anchoring_is_absent_from_other_peoples_facets():
    """Anchoring writes to a KEL, so it belongs where the keys are and nowhere else."""
    assert hasattr(produce.OwnFacet, "anchor")
    assert not hasattr(produce.OtherFacet, "anchor")
    assert not hasattr(produce.Facet, "anchor")


# --- L6, which needed a second mutator to exist ---

async def test_anchoring_and_rotating_at_once_serialize_into_a_well_formed_kel(box):
    """L6. Two different mutators on one facet, racing, and the KEL must survive it either way."""
    import asyncio
    import threading

    facet = await box.mint(**NONE)
    outcomes, guard = [], threading.Lock()

    def work(which):
        try:
            if which % 2:
                asyncio.run(facet.rotate())
            else:
                asyncio.run(facet.anchor(seals=({"d": A_DIGEST},)))
            with guard:
                outcomes.append("done")
        except Exception as refusal:  # noqa: BLE001 — a clean refusal is an acceptable outcome
            with guard:
                outcomes.append(type(refusal).__name__)

    threads = [threading.Thread(target=work, args=(which,)) for which in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert outcomes.count("done") == 6, outcomes
    assert facet.key_state.sn == 6
    assert box._hby.ks.sits.get(facet.aid).new.pubs == list(facet.key_state.keys)

    verdict = resolve_key_state(
        aid=facet.aid, evidence=Evidence(parts=(Segment(stream=facet.kel(), source=None),)),
    )
    assert verdict.key_state.sn == 6, "the KEL a verifier replays disagrees with the local one"
