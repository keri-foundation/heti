"""The receipting driver and the bridge under it (plan group `W`, plus the witnessed `M` rows).

heti writes its own driver because neither of keripy's will do: ``WitnessReceiptor`` pushes its
completion cue only after *every* witness has answered, with no threshold in it, and
``Receiptor.receipt`` blocks per witness on ``while not client.responses: yield`` with no deadline.
Waiting on either would make one unreachable witness look like a failed inception, when the
inception succeeded the moment toad was met (`this.i` @0wrjurj0).

Everything here runs against real keripy witnesses in this process. What is faked is only the
*network in front of them* — a relay that can be slow, silent or broken — so the witnesses
themselves are always genuine and always correct. See `witnesses.py`.
"""

import asyncio

import pytest

from heti.anchored import produce
from heti.anchored.produce import errors, witnessing
from heti.anchored.produce.bridge import Bridge

from .witnesses import DROP, GARBAGE, PASS, REFUSE, SLOW, Pool


@pytest.fixture
async def pool():
    """Two real witnesses, each behind a relay a test can reach in and change."""
    running = await Pool(count=2).start()
    try:
        yield running
    finally:
        await running.stop()


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        yield opened


async def designate(box, pool) -> tuple[str, ...]:
    """Learn where both witnesses live, by the same OOBI route a real caller would use."""
    return tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])


# --- M1, W1, W4: the happy path ---

async def test_minting_with_two_witnesses_returns_when_receipts_meet_toad(box, pool):
    """M1, W4. Exactly toad, which is where the event has occurred and the controller is bound."""
    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2)

    assert facet.key_state.witnesses == witnesses
    assert facet.key_state.witness_threshold == 2
    assert witnessing.receipts(box._hab(facet.aid)) >= 2


async def test_receipting_returns_at_toad_without_waiting_for_the_last_witness(box, pool):
    """W1. One witness is slow past the deadline; toad is 1, so heti must not wait for it.

    This is the row keripy's own driver cannot pass: it waits for every witness by construction.
    """
    witnesses = await designate(box, pool)
    pool.set(witnesses[1], SLOW, delay=30.0)

    facet = await box.mint(witnesses=witnesses, toad=1, timeout=8.0)
    assert witnessing.receipts(box._hab(facet.aid)) >= 1
    assert facet.key_state.witness_threshold == 1


# --- M3, M4, W2, W3: falling short, and coming back ---

async def test_a_mint_short_of_toad_is_pending_and_the_facet_exists_anyway(box, pool):
    """M3, W3. Incepted and witnessed are separate states, so the AID is real either way."""
    witnesses = await designate(box, pool)
    pool.set(witnesses[1], DROP)

    with pytest.raises(errors.BakoboError) as caught:
        await box.mint(witnesses=witnesses, toad=2, timeout=4.0)

    assert caught.value.code == errors.PENDING_WITNESS.code
    assert caught.value.retryable, "more receipts are exactly the remedy"

    aid = caught.value.code_args[0]
    facet = box.facet(aid=aid)
    assert facet.key_state.sn == 0, "the inception is in the local KEL"
    assert witnessing.receipts(box._hab(aid)) == 1, "the partial receipt was kept, not discarded"


async def test_publishing_after_the_witness_comes_back_completes_the_same_aid(box, pool):
    """M4. Retry is resume: the same AID finishes, and no second one is ever minted (@0jqunqv7)."""
    witnesses = await designate(box, pool)
    pool.set(witnesses[1], DROP)

    with pytest.raises(errors.BakoboError) as caught:
        await box.mint(witnesses=witnesses, toad=2, timeout=4.0)
    aid = caught.value.code_args[0]

    pool.set(witnesses[1], PASS)
    reached = await box.facet(aid=aid).publish(timeout=8.0)

    assert reached >= 2
    assert [facet.aid for facet in box.facets()] == [aid], "a second AID would be the real failure"


async def test_zero_receipts_within_the_timeout_is_pending(box, pool):
    """W2. Both witnesses silent: the KEL holds the event and the caller is told to come back."""
    witnesses = await designate(box, pool)
    for aid in witnesses:
        pool.set(aid, DROP)

    with pytest.raises(errors.BakoboError) as caught:
        await box.mint(witnesses=witnesses, toad=2, timeout=4.0)
    assert caught.value.code == errors.PENDING_WITNESS.code
    assert witnessing.receipts(box._hab(caught.value.code_args[0])) == 0


# --- W5, W6: a witness that answers badly ---

@pytest.mark.parametrize("posture", [REFUSE, GARBAGE])
async def test_a_witness_answering_badly_is_ignored_and_the_rest_still_count(box, pool, posture):
    """W5, W6. Nothing escapes the driver, and the tally is simply short by one.

    A receipt that cannot be verified has no code of its own, deliberately: the event is left short
    of its declared tally rather than accepted on a forgery, and another honest witness settles it
    (@2mvzoq).
    """
    witnesses = await designate(box, pool)
    pool.set(witnesses[1], posture)

    facet = await box.mint(witnesses=witnesses, toad=1, timeout=8.0)
    assert witnessing.receipts(box._hab(facet.aid)) == 1


async def test_no_exception_from_parsing_a_reply_escapes_the_driver(box, pool, monkeypatch):
    """W6's promise, stated as heti's own rather than as keripy's.

    Measured at this pin, keripy's parser absorbs a malformed stream instead of raising, so the
    relay's nonsense never reaches the guard. That makes the guard untested by the honest route and
    still worth having — "no exception escapes the driver" is heti's promise to its callers, not a
    bet on somebody else's parser continuing to behave. So the raise is injected.
    """
    witnesses = await designate(box, pool)
    pool.set(witnesses[1], DROP)

    with pytest.raises(errors.BakoboError) as caught:
        await box.mint(witnesses=witnesses, toad=2, timeout=4.0)
    facet = box.facet(aid=caught.value.code_args[0])

    pool.set(witnesses[1], PASS)
    hab = box._hab(facet.aid)
    monkeypatch.setattr(hab.psr, "parseOne",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("bad stream")))

    reached = await facet.publish(timeout=4.0)
    assert reached == 1, "every reply was dropped, so the tally never moved"


# --- M23, M26: counting receipts ---

async def test_a_receipt_arriving_above_toad_is_kept_rather_than_discarded(box, pool):
    """M23. Returning at toad is about when the caller stops waiting, not about what heti keeps.

    The controller goes on pursuing the remaining witnesses after the event has occurred, and every
    receipt collected makes the KEL stronger for whoever replays it later (@0wrjurj0).
    """
    witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    facet = await box.mint(witnesses=witnesses, toad=1, timeout=8.0)

    assert witnessing.receipts(box._hab(facet.aid)) >= 1
    assert await facet.publish(timeout=8.0) == len(witnesses), (
        "a receipt above toad was thrown away"
    )


async def test_a_witness_receipting_twice_is_counted_once(box, pool):
    """M26. The tally is over witnesses, not over messages, or one chatty witness meets any toad."""
    witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    facet = await box.mint(witnesses=witnesses, toad=2, timeout=8.0)
    settled = witnessing.receipts(box._hab(facet.aid))

    for _ in range(3):
        await facet.publish(timeout=4.0)
    assert witnessing.receipts(box._hab(facet.aid)) == settled


# --- W7, W9: the calls that cost nothing ---

async def test_an_empty_witness_set_returns_without_any_request(box):
    """W7. Toad 0 is satisfied trivially, so the driver must not even start a scheduler."""
    facet = await box.mint(witnesses=(), toad=0)
    assert witnessing.receipts(box._hab(facet.aid)) == 0
    assert box._bridge._doist is None, "a witnessless lockbox started an hio scheduler"


async def test_receipts_already_in_hand_cost_no_round_trip(box, pool):
    """W9. The check runs before the first turn of the scheduler, which is what makes retry cheap."""
    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2)

    for aid in witnesses:
        pool.set(aid, DROP)  # any request now would fail, so a second call must make none
    assert await facet.publish(timeout=8.0) >= 2


# --- W8: the clock ---

async def test_the_timeout_is_injectable_and_nothing_patches_the_clock():
    """W8. Receipting is bounded by a deadline read from a clock the caller supplies (plan §2.2)."""
    ticks = iter([0.0, 0.0, 5.0, 5.0, 5.0])
    bridge = Bridge(now=lambda: next(ticks, 5.0))
    bridge.enlist([])

    assert await bridge.until(lambda: False, timeout=1.0) is False
    bridge.close()


async def test_a_condition_already_true_needs_no_scheduler_turn():
    """The other arm of W8: ``until`` checks before it pumps, so nothing is driven needlessly."""
    turns = []
    bridge = Bridge(now=lambda: (turns.append(1), 0.0)[1])
    bridge.enlist([])
    assert await bridge.until(lambda: True, timeout=1.0) is True
    assert len(turns) == 1, "the clock was read more than once for a condition already met"
    bridge.close()


def test_closing_a_bridge_that_never_started_is_a_no_op():
    """A lockbox that only ever signs never starts a scheduler, and closing it must not care."""
    bridge = Bridge()
    bridge.close()
    assert bridge._doist is None


# --- W10: cancellation ---

async def test_cancelling_the_driver_leaves_nothing_a_retry_cannot_resume(box, pool):
    """W10. The state that matters is in the KEL and the receipt store, not in the coroutine."""
    witnesses = await designate(box, pool)
    for aid in witnesses:
        pool.set(aid, SLOW, delay=2.0)

    running = asyncio.create_task(box.mint(witnesses=witnesses, toad=2, timeout=20.0))
    await asyncio.sleep(0.5)
    running.cancel()
    with pytest.raises(asyncio.CancelledError):
        await running

    for aid in witnesses:
        pool.set(aid, PASS)
    minted = box.facets()
    assert len(minted) == 1, "the cancelled mint left its facet behind, which is correct"
    assert await minted[0].publish(timeout=10.0) >= 2


# --- M15, and the endpoints a designation depends on ---

async def test_a_witness_with_no_known_endpoint_is_refused_before_any_event_exists(box, pool):
    """M15. The set goes into the inception event permanently, so this is the moment to catch it."""
    known = await box.learn_witness(oobi=pool.oobi(pool.aids[0]))
    stranger = pool.aids[1]  # a real witness, running, whose OOBI heti has not been given

    with pytest.raises(errors.BakoboError) as caught:
        await box.mint(witnesses=(known, stranger), toad=2)
    assert caught.value.code == errors.NO_ENDPOINT.code
    assert stranger in str(caught.value)
    assert box.facets() == (), "an event was created despite the refusal"


async def test_learning_a_witness_returns_the_aid_it_turned_out_to_be_for(box, pool):
    """@6rhk39t8: an AID is not an address, so a lockbox learns the address before it can designate."""
    learned = await box.learn_witness(oobi=pool.oobi(pool.aids[0]))
    assert learned == pool.aids[0]


async def test_a_witness_written_down_by_name_is_designated_by_what_the_book_answers(box, pool):
    """@93zcwvcs: the address book holds a witness with nothing to resolve, and mint honours it.

    An address and a name are separate facts about the same identifier — the OOBI teaches the
    first and nothing has to be fetched for the second — so the entry is written down after the
    address is known, and the designation reaches a real witness either way.
    """
    learned = await box.learn_witness(oobi=pool.oobi(pool.aids[0]))
    box.remember(aid=learned, alias="wan")

    facet = await box.mint(witnesses=(box.facet(alias="wan").aid,), toad=1)

    assert facet.key_state.witnesses == (pool.aids[0],)
    assert witnessing.receipts(box._hab(facet.aid)) >= 1


async def test_an_oobi_that_does_not_answer_is_retryable(box, pool):
    """O5's shape, reached from the witness side: nothing was written, so trying again is honest."""
    pool.set(pool.aids[0], DROP)
    with pytest.raises(errors.BakoboError) as caught:
        await box.learn_witness(oobi=pool.oobi(pool.aids[0]), timeout=2.0)
    assert caught.value.code == errors.OOBI_UNANSWERED.code
    assert caught.value.retryable


async def test_an_oobi_that_answers_with_an_error_is_retryable(box, pool):
    """A 503 is the witness saying "not now", which is the same fact as silence to a caller."""
    pool.set(pool.aids[0], REFUSE)
    with pytest.raises(errors.BakoboError) as caught:
        await box.learn_witness(oobi=pool.oobi(pool.aids[0]), timeout=2.0)
    assert caught.value.code == errors.OOBI_UNANSWERED.code


async def test_an_oobi_that_answers_with_nonsense_teaches_heti_no_address(box, pool):
    """Fail closed. Unparseable bytes are dropped, so the endpoint is simply still unknown."""
    pool.set(pool.aids[0], GARBAGE)
    with pytest.raises(errors.BakoboError) as caught:
        await box.learn_witness(oobi=pool.oobi(pool.aids[0]), timeout=2.0)
    assert caught.value.code == errors.NO_ENDPOINT.code


@pytest.mark.parametrize("wrong", ["http://example.test/", "http://example.test/oobi",
                                   "not a url at all"])
async def test_an_oobi_that_is_not_an_oobi_url_is_a_programmer_error(box, wrong):
    """O7's shape: refused before any network call, because the URL alone settles it."""
    with pytest.raises(TypeError):
        await box.learn_witness(oobi=wrong)


async def test_an_oobi_of_the_wrong_type_is_a_programmer_error(box):
    """O7."""
    with pytest.raises(TypeError):
        await box.learn_witness(oobi=b"http://example.test/oobi/E/controller")


async def test_learning_a_witness_on_a_closed_lockbox_raises(home, passcode, raises_code, recovery):
    """The whole surface shuts, not only the mutators."""
    box = produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    box.close()
    with raises_code(errors.LOCKBOX_CLOSED):
        await box.learn_witness(oobi="http://example.test/oobi/EAID/controller")
