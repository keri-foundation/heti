"""The receipting driver and the lanes under it (plan group `W`, plus the witnessed `M` rows).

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
from keri.core import coring

from heti.anchored import produce
from heti.anchored.produce import errors, witnessing
from heti.anchored.produce.lanes import Lanes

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


async def test_a_call_that_needs_a_backing_off_witness_for_toad_wakes_it_at_once(
        box, pool, monkeypatch):
    """M4 under a long backoff (@3lpr76cd). A lane backing off is not woken by new work, except by
    a call that cannot reach toad without it: here toad is 2 of 2, so the retry must not wait out
    a backoff far longer than its own deadline."""
    from heti.anchored.produce import lanes as laning

    monkeypatch.setattr(laning, "BACKOFF_FLOOR", 60.0)
    monkeypatch.setattr(laning, "BACKOFF_CEILING", 60.0)
    witnesses = await designate(box, pool)
    pool.set(witnesses[1], DROP)

    with pytest.raises(errors.BakoboError) as caught:
        await box.mint(witnesses=witnesses, toad=2, timeout=2.0)
    aid = caught.value.code_args[0]
    assert box._lanes._lanes[witnesses[1]].failing

    pool.set(witnesses[1], PASS)
    assert await box.facet(aid=aid).publish(timeout=4.0) >= 2


@pytest.mark.parametrize("failure", ["MissingEntryError", "SerializeError"])
async def test_an_event_that_cannot_be_cloned_is_skipped_not_raised(box, pool, monkeypatch, failure):
    """Land p1.3, p2.2. keripy's replay skips an event it cannot clone, missing or unserializable,
    and a lane reading history one event at a time must too: an exception escaping here would end
    the lane's task for good."""
    from keri import kering
    from keri.db import basing

    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2)

    def missing(*args, **kwargs):
        raise getattr(kering, failure)("cannot clone")

    monkeypatch.setattr(basing.Baser, "cloneEvtMsg", missing)
    assert witnessing.event(box._hab(facet.aid), 0) == b""


async def test_a_walk_holds_one_entry_per_witness_whatever_the_gap(box, pool):
    """Land p2.1. Walking down, only the newest event each receipt index holds can be the answer,
    so that is all a walk keeps between slices: its memory is bounded by the witnesses, not by
    how far it is from the establishment event that governs what it read."""
    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=1)
    hab = box._hab(facet.aid)
    inception = hab.kever.serder.saidb
    pool.set(witnesses[1], DROP)
    for each in range(12):
        await facet.anchor(seals=({"d": coring.Diger(ser=f"walk {each}".encode()).qb64},))
    walk = witnessing.Walk(witnesses[1], top=hab.kever.sner.num + 1)
    sizes = []
    while not walk.done:
        walk.step(hab, 3)
        sizes.append(sum(len(vars(walk).get(kept, ())) for kept in ("_pending", "_latest")))
    assert max(sizes) <= len(witnesses), f"a walk held {max(sizes)} entries for 2 witnesses"
    assert walk.result == (1, inception), "the witness that went down receipted only inception"


async def test_a_walk_passes_over_a_sequence_number_with_no_event(box, pool, monkeypatch):
    """Land p2.3. A gap in the KEL holds no receipt and governs nothing, so the walk steps over it
    rather than ending the lane's task on it."""
    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2)
    for each in range(3):
        await facet.anchor(seals=({"d": coring.Diger(ser=f"walk {each}".encode()).qb64},))
    hab = box._hab(facet.aid)
    kels = type(hab.db.kels)
    original = kels.getLast

    def holed(self, keys, on=0, **kwargs):
        return None if on == 2 else original(self, keys=keys, on=on, **kwargs)

    monkeypatch.setattr(kels, "getLast", holed)
    walk = witnessing.Walk(pool.aids[0], top=3)
    while not walk.done:
        walk.step(hab, 8)
    assert walk.result == (2, witnessing._bytes(original(hab.db.kels, keys=hab.kever.prefixer.qb64b,
                                                           on=1)))


async def test_a_walk_trusts_no_receipt_above_an_event_it_cannot_read(box, pool, monkeypatch):
    """Land p3.1. An unreadable event may be the rotation that governs the receipts above it, so
    their indices cannot be attributed to a witness; the walk drops them and finds an earlier
    point, which costs resending history and never omits any. Here the unreadable event is that
    rotation, so the walk cannot know the witness set in force above it from the key state either.
    """
    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2)
    await facet.anchor(seals=({"d": coring.Diger(ser=b"hole 0").qb64},))
    await facet.rotate()
    await facet.anchor(seals=({"d": coring.Diger(ser=b"hole 1").qb64},))
    hab = box._hab(facet.aid)
    assert hab.kever.lastEst.s == 2
    kels = type(hab.db.kels)
    original = kels.getLast

    def holed(self, keys, on=0, **kwargs):
        return None if on == 2 else original(self, keys=keys, on=on, **kwargs)

    monkeypatch.setattr(kels, "getLast", holed)
    walk = witnessing.Walk(pool.aids[0], top=4)
    while not walk.done:
        walk.step(hab, 8)
    assert walk.result[0] == 2, f"the walk credited a receipt above the hole: {walk.result}"


async def test_a_walk_stops_at_the_first_receipt_above_the_last_establishment_event(
        box, pool, monkeypatch):
    """bench-stock-2. The witness set in force above the latest establishment event is the key
    state's own, so the walk knows this witness's receipt index there without reading down to that
    event. A witness that is current is found in one read, however long the KEL has grown since
    the identifier last rotated. Before, every lane of an issuer that had never rotated read its
    whole KEL after each restart — 40,000 events, three lanes, 25 s before the first credential
    after the restart was witnessed."""
    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2)
    for each in range(12):
        await facet.anchor(seals=({"d": coring.Diger(ser=f"long {each}".encode()).qb64},))
    hab = box._hab(facet.aid)
    top = hab.kever.sner.num
    kels = type(hab.db.kels)
    original = kels.getLast
    read = []

    def counting(self, keys, on=0, **kwargs):
        read.append(on)
        return original(self, keys=keys, on=on, **kwargs)

    monkeypatch.setattr(kels, "getLast", counting)
    walk = witnessing.Walk(witnesses[1], top=top)
    while not walk.done:
        walk.step(hab, 256)
    assert walk.result == (top, witnessing.said_at(hab, top - 1))
    assert set(read) <= {0, top - 1}, f"the walk read {sorted(set(read))} to find a current witness"


async def test_a_walk_above_a_rotation_finds_a_witness_behind_it_by_the_rotations_set(box, pool):
    """The seed is the latest establishment event's witness set, and only above that event: a
    witness down since before a rotation is found below it, by the set the rotation stored."""
    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=1)
    hab = box._hab(facet.aid)
    pool.set(witnesses[1], DROP)
    await facet.anchor(seals=({"d": coring.Diger(ser=b"behind 0").qb64},))
    await facet.rotate()
    await facet.anchor(seals=({"d": coring.Diger(ser=b"behind 1").qb64},))
    walk = witnessing.Walk(witnesses[1], top=hab.kever.sner.num + 1)
    while not walk.done:
        walk.step(hab, 2)
    assert walk.result == (1, witnessing.said_at(hab, 0)), "it receipted only inception"


async def test_a_walk_takes_no_seed_above_a_key_state_that_is_behind_its_top(box, pool):
    """Events above the key state's head are not the key state's: after a recovery they may be
    a superseded branch, governed by another witness set. A walk starting there borrows nothing
    from the key state and walks down as it always did."""
    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2)
    for each in range(3):
        await facet.anchor(seals=({"d": coring.Diger(ser=f"behind {each}".encode()).qb64},))
    hab = box._hab(facet.aid)
    head = hab.kever.sner.num
    walk = witnessing.Walk(witnesses[0], top=head + 3)
    while not walk.done:
        walk.step(hab, 1)
    assert walk.result == (head + 1, witnessing.said_at(hab, head))
    assert walk.below == 0, "it read down to inception rather than trusting the key state"


async def test_a_walk_takes_no_seed_for_a_witness_the_last_rotation_cut(box, pool):
    """A witness outside the set in force has no index above the rotation that removed it, so
    nothing there is its receipt: the walk reads down to that rotation and past it."""
    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=1)
    await facet.anchor(seals=({"d": coring.Diger(ser=b"cut 0").qb64},))
    await facet.rotate(cuts=[witnesses[1]], toad=1)
    await facet.anchor(seals=({"d": coring.Diger(ser=b"cut 1").qb64},))
    hab = box._hab(facet.aid)
    walk = witnessing.Walk(witnesses[1], top=hab.kever.sner.num + 1)
    while not walk.done:
        walk.step(hab, 8)
    assert walk.result == (2, witnessing.said_at(hab, 1))


async def test_a_walk_drops_its_seed_when_the_key_state_moves_between_slices(
        box, pool, monkeypatch):
    """Land p1.1. A walk runs in slices off the AID lock, so a recovery can rewrite the latest
    establishment event between two of them and give this witness's old index to another witness.
    The seed is the key state's word as it stood when the walk began, so once the key state
    names another establishment event the walk stops taking it and finds the governing event for
    itself, as it did before there was a seed."""
    from keri.core.eventing import LastEstLoc

    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=1)
    pool.set(witnesses[1], DROP)
    for each in range(3):
        await facet.anchor(seals=({"d": coring.Diger(ser=f"moved {each}".encode()).qb64},))
    hab = box._hab(facet.aid)
    walk = witnessing.Walk(witnesses[1], top=hab.kever.sner.num + 1)
    walk.step(hab, 1)
    assert not walk.done
    top = walk.below + 1
    monkeypatch.setattr(hab.kever, "lastEst", LastEstLoc(s=1, d="E" + "r" * 43))
    monkeypatch.setattr(witnessing, "held", lambda _hab, _said: {1})
    kels = type(hab.db.kels)
    original = kels.getLast
    read = []

    def counting(self, keys, on=0, **kwargs):
        read.append(on)
        return original(self, keys=keys, on=on, **kwargs)

    monkeypatch.setattr(kels, "getLast", counting)
    while not walk.done:
        walk.step(hab, 1)
    assert walk.below == 0, "it credited a receipt under an index the key state no longer vouches for"
    assert top - 1 in read, "it kept what it read before the key state moved (land p2.1)"


async def test_a_walk_starts_again_when_the_key_state_moves_inside_a_slice(
        box, pool, monkeypatch):
    """Land p2.1. A recovery on another thread can land between two events of one slice, so the
    walk checks the key state on every event and, finding it moved, stops the slice and reads
    again from its top on the next one."""
    from keri.core.eventing import LastEstLoc

    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=1)
    pool.set(witnesses[1], DROP)
    for each in range(3):
        await facet.anchor(seals=({"d": coring.Diger(ser=f"inside {each}".encode()).qb64},))
    hab = box._hab(facet.aid)
    top = hab.kever.sner.num + 1
    real = witnessing.held
    calls = []

    def moving(this, said):
        calls.append(said)
        if len(calls) == 1:
            monkeypatch.setattr(hab.kever, "lastEst", LastEstLoc(s=1, d="E" + "r" * 43))
        return real(this, said)

    monkeypatch.setattr(witnessing, "held", moving)
    walk = witnessing.Walk(witnesses[1], top=top)
    walk.step(hab, 8)
    assert not walk.done and walk.below == top, "it went on reading after the key state moved"
    while not walk.done:
        walk.step(hab, 8)
    assert walk.result == (1, witnessing.said_at(hab, 0)), "it receipted only inception"


async def test_a_walk_takes_no_seed_from_an_establishment_event_it_cannot_read(
        box, pool, monkeypatch):
    """Land p1.2. The key state's latest establishment event must read in full, not only as a
    pointer in the KEL, before the walk takes the set in force from it: an unreadable one is
    treated as the walk treats any unreadable event, and every receipt above it is dropped."""
    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2)
    for each in range(2):
        await facet.anchor(seals=({"d": coring.Diger(ser=f"body {each}".encode()).qb64},))
    hab = box._hab(facet.aid)
    inception = hab.kever.lastEst.d.encode()
    evts = type(hab.db.evts)
    original = evts.get

    def bodiless(self, keys, *args, **kwargs):
        if tuple(witnessing._bytes(key) for key in keys)[1:] == (inception,):
            return None
        return original(self, keys, *args, **kwargs)

    monkeypatch.setattr(evts, "get", bodiless)
    walk = witnessing.Walk(witnesses[0], top=hab.kever.sner.num + 1)
    while not walk.done:
        walk.step(hab, 8)
    assert walk.result == (0, None)


async def test_a_walk_takes_no_seed_from_a_body_that_is_not_the_establishment_event(
        box, pool, monkeypatch):
    """Land p2.2. What reads under the establishment event's key must be that event, by SAID,
    sequence number and kind, before the walk takes the set in force from it."""
    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2)
    for each in range(2):
        await facet.anchor(seals=({"d": coring.Diger(ser=f"swap {each}".encode()).qb64},))
    hab = box._hab(facet.aid)
    preb = hab.kever.prefixer.qb64b
    inception = hab.kever.lastEst.d.encode()
    other = hab.db.evts.get(keys=(preb, witnessing.said_at(hab, 1)))
    evts = type(hab.db.evts)
    original = evts.get

    def swapped(self, keys, *args, **kwargs):
        if tuple(witnessing._bytes(key) for key in keys)[1:] == (inception,):
            return other
        return original(self, keys, *args, **kwargs)

    monkeypatch.setattr(evts, "get", swapped)
    walk = witnessing.Walk(witnesses[0], top=hab.kever.sner.num + 1)
    while not walk.done:
        walk.step(hab, 8)
    assert walk.result == (0, None)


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


async def test_a_tally_names_the_event_it_was_asked_about_not_the_latest(box, pool):
    """Row P2's finding. A tally for an event the KEL has moved past still names that event.

    Labelling one event's receipts with the next event's sequence number sent each witness receipts
    for an event it did not hold yet, which keripy escrows and never clears once that event arrives.
    """
    from keri.core import serdering

    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2, timeout=8.0)
    await facet.anchor(seals=({"d": "EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},), timeout=8.0)
    hab = box._hab(facet.aid)
    earlier = hab.kever.serder
    await facet._write_interaction(({"d": "EBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"},))
    assert hab.kever.sner.num == earlier.sn + 1

    message, told = witnessing.tally(hab, witnesses, earlier.saidb, to=witnesses[0])
    receipt = serdering.SerderKERI(raw=message)
    assert (receipt.sn, receipt.said) == (earlier.sn, earlier.said)
    assert told == frozenset({1})


# --- W7, W9: the calls that cost nothing ---

async def test_an_empty_witness_set_returns_without_any_request(box):
    """W7. Toad 0 is satisfied trivially, so the driver must not even start a lane."""
    facet = await box.mint(witnesses=(), toad=0)
    assert witnessing.receipts(box._hab(facet.aid)) == 0
    assert box._lanes.live() == 0, "a witnessless lockbox started a lane"


async def test_receipts_already_in_hand_cost_no_round_trip(box, pool):
    """W9. The check runs before the first turn of the scheduler, which is what makes retry cheap."""
    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2)

    for aid in witnesses:
        pool.set(aid, DROP)  # any request now would fail, so a second call must make none
    assert await facet.publish(timeout=8.0) >= 2


# --- W8: the clock ---

async def test_the_timeout_is_injectable_and_nothing_patches_the_clock(box, pool):
    """W8. Receipting is bounded by a deadline read from a clock the caller supplies (plan §2.2).

    The clock jumps past the deadline on its second reading, so the wait ends without a real one.
    """
    witnesses = await designate(box, pool)
    for aid in witnesses:
        pool.set(aid, DROP)
    with pytest.raises(errors.BakoboError):
        await box.mint(witnesses=witnesses, toad=2, timeout=0.5)
    hab = box._hab(box.facets()[0].aid)
    ticks = iter([0.0, 5.0])
    lanes = Lanes(box=box, now=lambda: next(ticks, 5.0))

    started = asyncio.get_running_loop().time()
    assert await lanes.receipted(hab, toad=2, timeout=1.0) == 0
    assert asyncio.get_running_loop().time() - started < 0.5, "the deadline waited in real time"
    lanes.close()


async def test_a_condition_already_true_needs_no_lane(box, pool):
    """The other arm of W8: receipts already at toad return before any lane exists."""
    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2)
    turns = []
    lanes = box._lanes  # the lanes that told the witnesses the tally, so toad is established
    lanes._now = lambda: (turns.append(1), 0.0)[1]
    assert await lanes.receipted(box._hab(facet.aid), toad=2, timeout=1.0) >= 2
    assert turns == [], "the clock was read for a condition already met"
    assert lanes.idle(), "a lane was owed work for a condition already met"


def test_closing_lanes_that_never_started_is_a_no_op(box):
    """A lockbox that only ever signs never starts a lane, and closing it must not care."""
    lanes = Lanes(box=box)
    lanes.close()
    assert lanes.live() == 0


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


# --- the lanes' edges: what a closed lockbox, a lost address or a foreign AID leaves them ---

async def test_owed_work_for_an_identifier_that_is_gone_is_dropped(box):
    lanes = Lanes(box=box)
    lanes._owed().pin(keys=("Egone",), val="Esaid")
    lanes.claim()
    assert lanes._owed().get(keys=("Egone",)) is None
    lanes.close()


async def test_owed_work_toward_a_witness_whose_address_is_lost_skips_that_witness(box, pool):
    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2, timeout=8.0)
    box._hby.db.locs.trim(keys=(witnesses[0], ""))
    lanes = Lanes(box=box)
    lanes._owed().pin(keys=(facet.aid,), val=box._hab(facet.aid).kever.serder.said)
    lanes.claim()
    assert witnesses[0] not in lanes._lanes and witnesses[1] in lanes._lanes
    for _ in range(200):
        if lanes.idle():
            break
        await asyncio.sleep(0.02)
    assert lanes.idle()
    assert lanes._owed().get(keys=(facet.aid,)) is not None, "the lost witness's debt was forgotten"
    assert witnesses[0] in lanes._owing[facet.aid][1]
    lanes.close()


def test_bookkeeping_after_close_writes_nothing(box):
    lanes = Lanes(box=box)
    lanes.close()
    lanes._owe("Eaid", "Esaid", [])
    lanes._delivered("Eaid", "Bwit", "Esaid")
    lanes._receipted("Eaid", "Esaid", [], by="Bwit", toad=1)
    assert lanes._owed().get(keys=("Eaid",)) is None


def test_bookkeeping_for_an_event_nobody_owes_is_kept_straight(box):
    lanes = Lanes(box=box)
    lanes._delivered("Eaid", "Bwit", "Esaid")  # nothing owed at all
    lanes._owing["Eaid"] = ("Eolder", {"Bwit"})
    lanes._delivered("Eaid", "Bwit", "Esaid")  # owed, but for another event
    assert lanes._owing["Eaid"] == ("Eolder", {"Bwit"})
    lanes._receipted("Eaid", "Esaid", [], by="Bwit", toad=1)  # a receipt for a newer one starts afresh
    assert lanes._owing["Eaid"] == ("Esaid", set())
    assert lanes._owed().get(keys=("Eaid",)) == "Esaid"
    lanes.close()


async def test_a_receipt_from_beyond_the_witness_list_establishes_nothing(box, pool, monkeypatch):
    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2, timeout=8.0)
    hab = box._hab(facet.aid)
    monkeypatch.setattr(witnessing, "held", lambda hab, said: {0: None, 9: None})
    assert box._lanes._established(hab, hab.kever.serder.saidb, 1) == 1


async def test_closing_the_lanes_releases_a_waiter_with_a_refusal(box, pool):
    witnesses = await designate(box, pool)
    for aid in witnesses:
        pool.set(aid, DROP)
    with pytest.raises(errors.BakoboError):
        await box.mint(witnesses=witnesses, toad=2, timeout=0.5)
    hab = box._hab(box.facets()[0].aid)
    lanes = Lanes(box=box)
    waiting = asyncio.create_task(lanes.receipted(hab, toad=2, timeout=20.0))
    await asyncio.sleep(0.2)
    lanes.close()
    with pytest.raises(errors.BakoboError) as caught:
        await waiting
    assert caught.value.code == errors.LOCKBOX_CLOSED.code


def test_a_lane_that_never_started_can_be_owed_and_stopped(box):
    from heti.anchored.produce.lanes import _Lane

    lane = _Lane(lanes=Lanes(box=box), witness="Bwit", url="http://127.0.0.1:1/")
    lane.owe("Eaid")
    lane.stop()
    assert not lane.idle() and not lane.running()


async def test_a_lane_restarted_elsewhere_lets_its_old_task_go(box, pool):
    witnesses = await designate(box, pool)
    await box.mint(witnesses=witnesses, toad=2, timeout=8.0)
    lane = box._lanes._lanes[witnesses[0]]
    old, woken = lane._task, lane._wake
    lane.start(asyncio.get_running_loop())
    woken.set()
    await asyncio.wait_for(old, 2.0)
    assert lane.running()


async def test_a_lane_owed_an_identifier_it_does_not_witness_lets_it_go(box, pool):
    witnesses = await designate(box, pool)
    await box.mint(witnesses=witnesses, toad=2, timeout=8.0)
    plain = await box.mint(witnesses=(), toad=0)
    lane = box._lanes._lanes[witnesses[0]]
    lane.owe(plain.aid)
    for _ in range(100):
        if lane.idle():
            break
        await asyncio.sleep(0.02)
    assert lane.idle()


async def test_a_closed_lockbox_gives_a_lane_nothing_to_deliver(box, pool):
    import httpx

    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2, timeout=8.0)
    lane = box._lanes._lanes[witnesses[0]]
    box._lanes.close()
    async with httpx.AsyncClient() as client:
        assert await lane._deliver(client, facet.aid) is None
    assert lane._latest(facet.aid) is None


async def test_an_answer_past_the_cap_counts_as_no_answer(box, pool, monkeypatch):
    from heti.anchored.produce import lanes as laning

    monkeypatch.setattr(laning, "ANSWER_CAP", 8)
    witnesses = await designate(box, pool)
    with pytest.raises(errors.BakoboError):
        await box.mint(witnesses=witnesses, toad=2, timeout=1.0)
    assert witnessing.receipts(box._hab(box.facets()[0].aid)) == 0


async def test_quiescing_with_no_time_left_returns_at_once():
    from heti.anchored.produce import lanes as laning

    await laning.quiesce(timeout=0)


# --- answers to the land's hostile pass ---

async def test_a_witness_refusing_a_tally_has_not_been_told_it(box, pool):
    """Any answer outside 2xx is a refusal on every path, not only on ``/receipts``."""
    import httpx

    from heti.anchored.produce.lanes import _Lane, _Unreachable

    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2, timeout=8.0)
    message = witnessing.submission(box._hab(facet.aid), 0)
    lane = _Lane(lanes=box._lanes, witness=witnesses[0], url="http://witness.invalid/")
    for status in (503, 404):
        transport = httpx.MockTransport(lambda request, status=status: httpx.Response(status))
        async with httpx.AsyncClient(transport=transport) as client:
            with pytest.raises(_Unreachable):
                await lane._post(client, message, "/")
    for status, path in ((202, "/receipts"), (202, "/")):
        transport = httpx.MockTransport(lambda request, status=status: httpx.Response(status))
        async with httpx.AsyncClient(transport=transport) as client:
            with pytest.raises(_Unreachable):
                await lane._post(client, message, path)
    transport = httpx.MockTransport(
        lambda request: httpx.Response(204, stream=httpx.ByteStream(b"")))
    async with httpx.AsyncClient(transport=transport) as client:
        assert await lane._post(client, message, "/") == b""


async def test_a_deadline_with_receipts_in_but_no_witness_established_is_short(box, pool, monkeypatch):
    """At toad means toad witnesses can serve the event (@2ulflkg3), so the deadline reports that."""
    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2, timeout=8.0)
    hab = box._hab(facet.aid)
    ticks = iter([0.0, 5.0])
    lanes = Lanes(box=box, now=lambda: next(ticks, 5.0))
    monkeypatch.setattr(Lanes, "_established", lambda self, hab, said, toad: 1)
    assert await lanes._await(hab, hab.kever.serder.saidb, toad=2, timeout=1.0) == 1
    lanes.close()


async def test_a_call_with_toad_in_hand_still_resumes_what_a_reopen_left_owed(box, pool):
    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2, timeout=8.0)
    hab = box._hab(facet.aid)
    lanes = Lanes(box=box)
    lanes._owed().pin(keys=(facet.aid,), val=hab.kever.serder.said)
    assert await lanes.receipted(hab, toad=2, timeout=1.0) >= 2
    assert lanes._loop is asyncio.get_running_loop()
    assert set(witnesses) <= set(lanes._lanes), "what was owed stayed dormant"
    lanes.close()


class _Running:
    """A loop in another thread, as far as the claim can tell: running, and not this one."""

    def is_running(self):
        return True


async def test_an_anchor_from_another_threads_loop_is_refused_before_writing(box, pool, raises_code):
    """Two real loops: this test's, using the lanes, and one a thread runs under asyncio.run."""
    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2, timeout=8.0)
    sn = facet.key_state.sn
    seal = {"d": box._hab(facet.aid).kever.serder.said}
    with box._lanes.using(), raises_code(errors.LOCKBOX_LOOP):  # a witnessed call under way here
        await asyncio.to_thread(lambda: asyncio.run(facet.anchor(seals=(seal,))))
    assert facet.key_state.sn == sn, "an event was written despite the refusal"
    assert (await facet.anchor(seals=(seal,))).sn == sn + 1, "the holding loop is unaffected"


async def test_lanes_held_by_another_running_loop_refuse_every_witnessed_entry(box, pool, raises_code):
    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2, timeout=8.0)
    plain = await box.mint(witnesses=(), toad=0)
    lanes = box._lanes
    home = lanes._loop
    lanes._loop = _Running()
    lanes._users += 1  # a call of that loop's is under way
    try:
        with raises_code(errors.LOCKBOX_LOOP):
            lanes.claim()
        with raises_code(errors.LOCKBOX_LOOP):
            with lanes.using():
                pass
        with raises_code(errors.LOCKBOX_LOOP):
            await facet.anchor(seals=({"d": box._hab(facet.aid).kever.serder.said},))
        with raises_code(errors.LOCKBOX_LOOP):
            await facet.rotate()
        before = len(box.facets())
        with raises_code(errors.LOCKBOX_LOOP):
            await box.mint(witnesses=witnesses, toad=2, timeout=1.0)
        assert len(box.facets()) == before, "an inception was written despite the refusal"
        assert await lanes.receipted(box._hab(plain.aid), toad=0, timeout=1.0) == 0, (
            "an unwitnessed call was refused for witnessed work it has nothing to do with")
    finally:
        lanes._users -= 1
        lanes._loop = home


async def test_receipts_at_toad_with_nobody_told_the_tally_are_not_yet_witnessed(box, pool):
    """W9's short cut is taken only when toad witnesses can already serve the event."""
    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2, timeout=8.0)
    hab = box._hab(facet.aid)
    lanes = Lanes(box=box)  # a fresh set, as after a reopen: it has told nobody anything
    assert lanes._established(hab, hab.kever.serder.saidb, 2) == 0
    assert await lanes.receipted(hab, toad=2, timeout=8.0) >= 2
    assert lanes._established(hab, hab.kever.serder.saidb, 2) >= 2
    lanes.close()


async def test_lanes_another_loop_merely_holds_move_to_this_one(box, pool):
    """A loop that is alive but has nothing of the lockbox's in flight gives the lanes up.

    The shape heti's own demo and TUI tests have: one loop serving, commands run in a thread
    under ``asyncio.run`` beside it.
    """
    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2, timeout=8.0)
    seal = {"d": box._hab(facet.aid).kever.serder.said}
    for _ in range(200):
        if box._lanes.idle():
            break
        await asyncio.sleep(0.02)
    state = await asyncio.to_thread(lambda: asyncio.run(facet.anchor(seals=(seal,))))
    assert state.sn == 1
    assert (await facet.anchor(seals=(seal,))).sn == 2, "and back again once that loop is done"


async def test_a_queue_busy_on_the_holding_loop_keeps_the_lanes_there(box, pool, raises_code):
    witnesses = await designate(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2, timeout=8.0)

    class Busy:
        _loop = _Running()

        def busy(self):
            return True

    lanes = box._lanes
    home = lanes._loop
    lanes._loop = Busy._loop
    box._anchorings["Eother"] = Busy()
    try:
        assert lanes._in_use()
        with raises_code(errors.LOCKBOX_LOOP):
            lanes.claim()
    finally:
        del box._anchorings["Eother"]
        lanes._loop = home


async def test_lanes_moved_off_a_loop_that_lives_on_leave_no_task_behind(box, pool):
    """Each move ends the lane's task on the loop it left, so moving back and forth cannot leak."""
    witnesses = await designate(box, pool)
    await box.mint(witnesses=witnesses, toad=2, timeout=8.0)
    for _ in range(200):
        if box._lanes.idle():
            break
        await asyncio.sleep(0.02)
    left = [lane._task for lane in box._lanes._lanes.values()]

    async def take():
        box._lanes.claim()

    await asyncio.to_thread(lambda: asyncio.run(take()))
    await asyncio.wait_for(asyncio.gather(*left, return_exceptions=True), 2.0)
    assert all(task.done() for task in left), "a moved lane's task was left running"


def test_a_loop_closing_while_lanes_move_off_it_does_not_stop_the_move():
    """The old loop may close between ``_call``'s check and its scheduling call."""
    from heti.anchored.produce import lanes as laning

    class Closing:
        def is_closed(self):
            return False  # still open when asked

        def call_soon_threadsafe(self, callback):
            raise RuntimeError("Event loop is closed")  # and closed by the time it is used

    laning._call(Closing(), lambda: None)
