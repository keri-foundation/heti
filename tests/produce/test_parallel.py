"""Concurrent anchoring, return at toad, and what a lockbox costs over its life (docs/history/parallel-tdd.md).

Three decisions in `this.i` are under test here. @69ln7vtw: concurrent anchors on one AID coalesce
into the next event, so no caller's seals are lost. @887nwptd: a witnessed verb returns at toad,
and stragglers are pursued over one long-lived lane per witness rather than a client per event.
@5y3q6g25: an idle lockbox costs no CPU, because nothing polls while nothing is in flight.

The rows marked [D] in the plan were demonstrated red against the code before the fix, the way
L1 was. Everything runs against real keripy witnesses behind relays (`witnesses.py`), never a
mock.
"""

import asyncio
import time

import pytest
from keri.core import coring

from heti.anchored import produce
from heti.anchored.produce import witnessing

from .witnesses import DROP, PASS, SLOW, Pool

TOAD = 2


def digest(label: str) -> str:
    """A distinct, well-formed digest per seal, so every seal can be found again by value."""
    return coring.Diger(ser=label.encode()).qb64


@pytest.fixture
async def pool():
    """Three real witnesses, so toad 2 leaves one free to be slow."""
    running = await Pool(count=3).start()
    try:
        yield running
    finally:
        await running.stop()


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0,
                                recovery=recovery) as opened:
        yield opened


async def witnessed(box, pool, toad: int = TOAD):
    witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    return await box.mint(witnesses=witnesses, toad=toad)


def events(box, aid: str):
    """Every event in this facet's KEL after inception, oldest first."""
    return list(box._hab(aid).db.getEvtLastPreIter(pre=aid, sn=1))


def carrying(box, aid: str, said: str):
    """The event whose seals include ``said``, or None."""
    for event in events(box, aid):
        if any(seal.get("d") == said for seal in event.sad.get("a") or ()):
            return event
    return None


def footprint(box) -> int:
    """What a lockbox keeps alive for receipting: hio doers, plus lane tasks and connections.

    Read without assuming which mechanism is in place, so the same row measures the old shape (a
    client per event, enlisted in the bridge's scheduler and never removed) and the new one.
    """
    doist = getattr(getattr(box, "_bridge", None), "_doist", None)
    doers = len(doist.doers) if doist is not None else 0
    lanes = getattr(box, "_lanes", None)
    return doers + (lanes.live() if lanes is not None else 0)


# --- L10 [D]: concurrent anchors on one facet ---

async def test_eight_callers_anchoring_one_facet_lose_no_seal(box, pool):
    """L10. 8 callers x 5 anchors: every seal lands exactly once, each only after toad.

    Red before @69ln7vtw: 5 or 6 events, every call returning success. A caller that found another
    caller's event short of toad took the "this is my retry" branch and wrote nothing.
    """
    facet = await witnessed(box, pool)
    hab = box._hab(facet.aid)
    late = []

    async def caller(who: int) -> None:
        for each in range(5):
            said = digest(f"caller {who} seal {each}")
            await facet.anchor(seals=({"d": said},))
            event = carrying(box, facet.aid, said)
            if event is None or witnessing.receipts(hab, event.saidb) < TOAD:
                late.append(said)

    await asyncio.gather(*(caller(who) for who in range(8)))

    anchored = [seal["d"] for event in events(box, facet.aid)
                for seal in event.sad.get("a") or ()]
    wanted = {digest(f"caller {who} seal {each}") for who in range(8) for each in range(5)}
    assert sorted(anchored) == sorted(wanted), "a seal was lost or written twice"
    assert late == [], "a call returned before the event carrying its seal reached toad"


# --- W11 [D]: one slow witness ---

async def test_a_slow_third_witness_does_not_hold_the_verb_past_toad(box, pool):
    """W11. Three witnesses, toad 2, the third answering after 5 s: return within 1 s.

    Red before @887nwptd: 5.19 s. Row W1 passed all along because its witness was unreachable,
    and an unreachable witness never leaves a request queued behind an unanswered one.
    """
    facet = await witnessed(box, pool)
    pool.set(pool.aids[2], SLOW, delay=5.0)

    started = time.monotonic()
    await facet.anchor(seals=({"d": digest("slow")},))
    elapsed = time.monotonic() - started

    assert witnessing.receipts(box._hab(facet.aid)) >= TOAD
    assert elapsed < 1.0, f"anchor waited {elapsed:.2f}s for a witness toad did not need"


# --- P1 [D]: what a lockbox keeps alive ---

async def test_what_receipting_keeps_alive_is_bounded_by_witnesses_not_events(box, pool):
    """P1. Sequential witnessed anchors leave behind state bounded by the witness count.

    Red before @887nwptd: three doers per event, enlisted and never removed, so CPU per anchor
    grew from 30 ms to 230 ms over 400 events (tick 5h3j).
    """
    facet = await witnessed(box, pool)
    for each in range(40):
        await facet.anchor(seals=({"d": digest(f"p1 {each}")},))
    early = footprint(box)
    for each in range(40, 120):
        await facet.anchor(seals=({"d": digest(f"p1 {each}")},))

    assert footprint(box) <= len(pool.aids) * 2, "receipting state grew with events"
    assert footprint(box) <= early, "receipting state kept growing"


# --- P3: idle is free ---

async def test_an_idle_lockbox_with_witnesses_spends_no_cpu(box, pool):
    """P3. Under 50 ms of CPU in 10 s with nothing in flight, which proves nothing polls.

    The witnesses run in this process and their scheduler polls, so they are stopped first:
    what is left on the clock is heti's alone. Green before the fix too (the old bridge was pumped
    only inside a call), and kept as the guard that the lanes did not start polling.
    """
    facet = await witnessed(box, pool)
    await facet.anchor(seals=({"d": digest("idle")},))
    for _ in range(100):
        lanes = getattr(box, "_lanes", None)
        if lanes is None or lanes.idle():
            break
        await asyncio.sleep(0.1)
    await pool.stop()
    pool.stop = _already_stopped

    started = time.process_time()
    await asyncio.sleep(10)
    spent = time.process_time() - started

    assert spent < 0.05, f"an idle lockbox spent {spent * 1000:.1f} ms of CPU in 10 s"


async def _already_stopped() -> None:
    """Stand-in for the fixture's teardown once a test has stopped the pool itself."""


async def eventually(condition, *, within: float = 15.0) -> bool:
    """Poll ``condition`` until it holds or ``within`` seconds pass. The test waits; heti does not."""
    deadline = time.monotonic() + within
    while time.monotonic() < deadline:
        if condition():
            return True
        await asyncio.sleep(0.05)
    return condition()


# --- W12, W13: what happens after the caller has gone ---

async def test_a_late_receipt_is_recorded_with_no_caller_waiting(box, pool):
    """W12. The slow witness's receipt lands in the lockbox in the background."""
    facet = await witnessed(box, pool)
    pool.set(pool.aids[2], SLOW, delay=1.0)
    await facet.anchor(seals=({"d": digest("late")},))
    hab = box._hab(facet.aid)
    assert witnessing.receipts(hab) == TOAD, "the verb waited for the slow witness after all"

    assert await eventually(lambda: witnessing.receipts(hab) == 3)


async def test_every_witness_ends_up_holding_every_receipt(box, pool):
    """W13. Propagation reaches the slow witness, and the slow witness's receipt reaches the rest.

    Asserted in each witness's own database, which is the only evidence from outside heti.
    """
    facet = await witnessed(box, pool)
    pool.set(pool.aids[2], SLOW, delay=1.0)
    state = await facet.anchor(seals=({"d": digest("tally")},))
    said = box._hab(facet.aid).kever.serder.said

    assert await eventually(lambda: all(
        pool.wigs_seen_by(witness, controller=state.aid, said=said) == 3
        for witness in pool.aids
    )), "a witness never learned the full tally"


# --- W14: a witness that was away ---

async def test_a_witness_back_after_several_events_catches_up_once(box, pool):
    """W14. Down for five events, then back: it reaches the latest state, and what it was owed
    stayed one entry per identifier rather than a message per missed event."""
    facet = await witnessed(box, pool)
    away = pool.aids[2]
    pool.set(away, DROP)
    for each in range(5):
        await facet.anchor(seals=({"d": digest(f"away {each}")},))
    lane = box._lanes._lanes[away]
    assert list(lane._owed) == [facet.aid], "the backlog held more than the latest state"

    pool.relays[away].served = 0
    pool.set(away, PASS)
    hab = box._hab(facet.aid)
    latest = hab.kever.sner.num
    assert await eventually(lambda: pool.receipts_seen_by(away, controller=facet.aid) == latest + 1)
    assert await eventually(lambda: pool.wigs_seen_by(
        away, controller=facet.aid, said=hab.kever.serder.said) == 3)
    # Four missed events, the latest for its receipt, its tally, and one spare for timing.
    assert pool.relays[away].served <= 7, "the catch-up replayed more than the missing history"


# --- W15: close and reopen ---

async def test_close_is_prompt_and_a_reopen_resumes(home, passcode, recovery, pool):
    """W15. Close with a delivery in flight: it returns at once, writes nothing more, and a reopen
    picks up exactly what was owed."""
    box = produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery)
    facet = await witnessed(box, pool)
    slow = pool.aids[2]
    pool.set(slow, SLOW, delay=1.0)
    await facet.anchor(seals=({"d": digest("reopen")},))

    started = time.monotonic()
    box.close()
    assert time.monotonic() - started < 0.5, "close waited on background work"
    await asyncio.sleep(1.5)  # the slow witness answers now, to a lockbox that is gone

    reopened = produce.Lockbox.open(path=home, passcode=passcode, timeout=8.0)
    try:
        hab = reopened._hab(facet.aid)
        assert witnessing.receipts(hab) == TOAD, "a receipt was written after close"
        assert await eventually(lambda: witnessing.receipts(hab) == 3)
        assert await eventually(lambda: pool.wigs_seen_by(
            slow, controller=facet.aid, said=hab.kever.serder.said) == 3)
        assert await eventually(reopened._lanes.idle)
        assert list(reopened._lanes._owed().getTopItemIter()) == [], "owed work was never cleared"
    finally:
        reopened.close()


# --- W16, W17, P5: a witness that stays dead (@3lpr76cd) ---

class _Work:
    """What one task asks of the KEL: receipts held looked up, under the AID lock or not, and events
    cloned. Counted only for the task that switched it on, so a lane running beside a test's own
    direct delivery does not pollute the count."""

    def __init__(self, box, aid, monkeypatch):
        from keri.db import basing

        self.task = None
        self.held = self.locked = self.cloned = 0
        lock = box._locks.for_aid(aid)
        held, clone = witnessing.held, basing.Baser.cloneEvtMsg
        work = self

        def counted_held(hab, said):
            if asyncio.current_task() is work.task:
                work.held += 1
                work.locked += lock._is_owned()
            return held(hab, said)

        def counted_clone(baser, *args, **kwargs):
            if asyncio.current_task() is work.task:
                work.cloned += 1
            return clone(baser, *args, **kwargs)

        monkeypatch.setattr(witnessing, "held", counted_held)
        monkeypatch.setattr(basing.Baser, "cloneEvtMsg", counted_clone)

    async def deliver(self, lane, aid):
        """One delivery attempt by hand, against a witness that is down, and what it cost."""
        import httpx

        from heti.anchored.produce import lanes as laning

        self.task = asyncio.current_task()
        self.held = self.locked = self.cloned = 0
        try:
            async with httpx.AsyncClient(timeout=2.0) as client:
                with pytest.raises(laning._Unreachable):
                    await lane._deliver(client, aid)
            return self.held, self.locked, self.cloned
        finally:
            self.task = None


async def test_a_dead_witness_is_retried_on_its_backoff_not_at_the_anchor_rate(box, pool):
    """W16 [D]. Toad is still met, so nobody needs the dead witness; new anchors do not wake its lane.

    Measured before the fix: every anchor woke the lane at once, 784 attempts a minute against a
    dead host (witness-kel-growth-2 finding 3).
    """
    facet = await witnessed(box, pool)
    dead = pool.aids[2]
    pool.set(dead, DROP)
    pool.relays[dead].served = 0
    anchors = 40
    for each in range(anchors):
        await facet.anchor(seals=({"d": digest(f"dead {each}")},))

    assert pool.relays[dead].served < anchors // 2, (
        f"{pool.relays[dead].served} attempts on a dead witness over {anchors} anchors")


async def test_an_attempt_on_a_dead_witness_costs_the_same_however_long_it_has_been_dead(
        box, pool, monkeypatch):
    """P5 [D]. One attempt reads one event and no walk, at a gap of 10 and at a gap of 40.

    Measured before the fix: an attempt cloned every event since the witness died before its first
    POST failed, and walked back from the head to find where it stopped, both under the AID lock.
    """
    facet = await witnessed(box, pool)
    dead = pool.aids[2]
    pool.set(dead, DROP)
    work = _Work(box, facet.aid, monkeypatch)
    lane = box._lanes._lanes[dead]

    for each in range(10):
        await facet.anchor(seals=({"d": digest(f"short {each}")},))
    short = await work.deliver(lane, facet.aid)
    for each in range(30):
        await facet.anchor(seals=({"d": digest(f"long {each}")},))
    long = await work.deliver(lane, facet.aid)

    assert long == short, f"an attempt cost {long} after 40 events and {short} after 10"
    held, locked, cloned = long
    assert cloned <= 1, f"an attempt cloned {cloned} events before its first POST failed"
    assert held <= 2, f"an attempt looked up receipts {held} times"


async def test_finding_where_a_dead_witness_stopped_walks_once_and_off_the_aid_lock(
        home, passcode, recovery, pool, monkeypatch):
    """P5 [D]. A reopen forgets where the witness stopped; the walk that finds it again runs once,
    holding no AID lock, and the attempts after it cost what they did before the reopen."""
    box = produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery)
    facet = await witnessed(box, pool)
    dead = pool.aids[2]
    pool.set(dead, DROP)
    for each in range(30):
        await facet.anchor(seals=({"d": digest(f"reopen dead {each}")},))
    box.close()

    reopened = produce.Lockbox.open(path=home, passcode=passcode, timeout=8.0)
    try:
        work = _Work(reopened, facet.aid, monkeypatch)
        hab = reopened._hab(facet.aid)
        lane = reopened._lanes._lane(hab, dead)
        lane.stop()  # before its task first runs, so the attempt counted is the one made here
        held, locked, cloned = await work.deliver(lane, facet.aid)
        assert held >= 30, "the first attempt after a reopen did not walk back to where it stopped"
        assert locked <= 1, f"the walk held the AID lock for {locked} lookups"
        assert cloned <= 1
        again = await work.deliver(lane, facet.aid)
        assert again[0] <= 2, f"the second attempt walked again: {again[0]} lookups"
    finally:
        reopened.close()


async def test_a_witness_back_after_a_long_outage_is_caught_up_from_where_it_stopped(box, pool):
    """W17. Down for thirty events with every attempt cheap, then back: it holds the whole KEL and
    the full tally for the latest event, so what made each attempt cheap lost nothing."""
    facet = await witnessed(box, pool)
    away = pool.aids[2]
    pool.set(away, DROP)
    for each in range(30):
        await facet.anchor(seals=({"d": digest(f"long away {each}")},))

    pool.set(away, PASS)
    hab = box._hab(facet.aid)
    latest = hab.kever.sner.num
    assert await eventually(lambda: pool.receipts_seen_by(away, controller=facet.aid) == latest + 1,
                            within=40.0)
    assert await eventually(lambda: pool.wigs_seen_by(
        away, controller=facet.aid, said=hab.kever.serder.said) == 3)


async def test_a_witness_back_after_a_reopen_is_caught_up_from_where_it_stopped(
        home, passcode, recovery, pool, monkeypatch):
    """W17. The same after a reopen, where where it stopped is found by walking rather than
    remembered, here in slices of four so the walk crosses several before it finds it."""
    from heti.anchored.produce import lanes as laning

    monkeypatch.setattr(laning, "WALK", 4)
    box = produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery)
    facet = await witnessed(box, pool)
    away = pool.aids[2]
    pool.set(away, DROP)
    for each in range(12):
        await facet.anchor(seals=({"d": digest(f"reopen away {each}")},))
    box.close()

    pool.set(away, PASS)
    reopened = produce.Lockbox.open(path=home, passcode=passcode, timeout=8.0)
    try:
        hab = reopened._hab(facet.aid)
        latest = hab.kever.sner.num
        await reopened.facet(aid=facet.aid).publish(timeout=8.0)
        assert await eventually(
            lambda: pool.receipts_seen_by(away, controller=facet.aid) == latest + 1)
    finally:
        reopened.close()


async def test_a_witness_that_missed_a_recovery_is_caught_up_with_the_recovered_kel(box, pool):
    """W17. Read by sequence number, not first-seen ordinal: once a recovery has superseded
    interactions the two differ, and the missing events a witness is sent must be the KEL as it now
    stands, recovery included, rather than whatever was first seen at that ordinal."""
    from .test_recheck_after_recovery import _recover

    facet = await witnessed(box, pool)
    await facet.anchor(seals=({"d": digest("before")},))
    away = pool.aids[2]
    pool.set(away, DROP)
    for each in range(2):
        await facet.anchor(seals=({"d": digest(f"stolen {each}")},))
    await _recover(box, facet, at=2)
    for each in range(2):
        await facet.anchor(seals=({"d": digest(f"after {each}")},))

    pool.set(away, PASS)
    hab = box._hab(facet.aid)
    environment = next(held for held in pool._closers if away in held.habs)
    assert await eventually(lambda: facet.aid in environment.kevers and (
        environment.kevers[facet.aid].serder.said == hab.kever.serder.said), within=40.0), (
        "the witness never reached the recovered head")


async def test_a_walk_across_a_rotation_reads_each_event_once(
        home, passcode, recovery, pool, monkeypatch):
    """P5 (land p1.1). Below the latest establishment event keripy's witness-state lookup walks
    back to the one before, so a walk that asked it at every sequence number cost the square of
    the distance; the walk reads each event once and takes the witness set where it is stored."""
    from keri.db import subing

    box = produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery)
    facet = await witnessed(box, pool)
    dead = pool.aids[2]
    pool.set(dead, DROP)
    for each in range(30):
        await facet.anchor(seals=({"d": digest(f"before rot {each}")},))
    await facet.rotate()
    for each in range(10):
        await facet.anchor(seals=({"d": digest(f"after rot {each}")},))
    box.close()

    reopened = produce.Lockbox.open(path=home, passcode=passcode, timeout=8.0)
    try:
        hab = reopened._hab(facet.aid)
        lane = reopened._lanes._lane(hab, dead)
        lane.stop()
        mine, reads = asyncio.current_task(), []
        original = subing.SerderSuber.get

        def counted(komer, *args, **kwargs):
            if asyncio.current_task() is mine:
                reads.append(komer)
            return original(komer, *args, **kwargs)

        monkeypatch.setattr(subing.SerderSuber, "get", counted)
        await _Work(reopened, facet.aid, monkeypatch).deliver(lane, facet.aid)
        head = hab.kever.sner.num
        assert len(reads) <= 2 * head, f"{len(reads)} event reads to walk {head} events"
    finally:
        reopened.close()


async def test_a_witness_that_starts_failing_prompts_a_backing_off_one_toad_now_needs(
        box, pool, monkeypatch):
    """W16 (land p1.2, ~36ra). When the call began, two lanes were healthy and toad 2 did not need
    the third, which was backing off; then one of the two failed. The witness backing off is back,
    and toad needs it now, so it must not sleep out a backoff longer than the caller's deadline."""
    from heti.anchored.produce import lanes as laning

    monkeypatch.setattr(laning, "BACKOFF_FLOOR", 60.0)
    monkeypatch.setattr(laning, "BACKOFF_CEILING", 60.0)
    facet = await witnessed(box, pool)
    back, failing = pool.aids[0], pool.aids[1]
    pool.set(back, DROP)
    await facet.anchor(seals=({"d": digest("first failure")},))
    assert await eventually(lambda: box._lanes._lanes[back].failing)
    pool.set(back, PASS)

    original = laning._Lane._deliver

    async def slow_failure(self, client, aid):
        if self.witness == failing:
            await asyncio.sleep(1.0)  # after the healthy one's receipt, so that cannot prompt
            raise laning._Unreachable()
        return await original(self, client, aid)

    monkeypatch.setattr(laning._Lane, "_deliver", slow_failure)
    await facet.anchor(seals=({"d": digest("second failure")},), timeout=5.0)


# --- P2, P4: cost that must not grow ---

async def test_cpu_per_anchor_stays_flat(box, pool):
    """P2. Over 400 events the last 50 cost no more than 1.5x the first 50 in process CPU.

    A coarse guard, not a benchmark: the measured leak took the last 50 to nearly 8x the first.
    """
    facet = await witnessed(box, pool)
    spent = []
    for each in range(400):
        started = time.process_time()
        await facet.anchor(seals=({"d": digest(f"p2 {each}")},))
        spent.append(time.process_time() - started)

    first, last = sum(spent[:50]), sum(spent[-50:])
    assert last <= 1.5 * first, f"the last 50 cost {last:.2f}s against {first:.2f}s for the first"


async def test_waiters_do_not_multiply_the_work(box, pool, monkeypatch):
    """P4. Sixteen callers waiting on one pending event cost the lanes what one caller does."""
    from heti.anchored.produce import lanes as laning

    facet = await witnessed(box, pool)
    for witness in pool.aids:
        pool.set(witness, DROP)
    with pytest.raises(produce.errors.BakoboError):
        await facet.anchor(seals=({"d": digest("p4")},), timeout=0.5)

    deliveries = []
    original = laning._Lane._deliver

    async def counted(self, client, aid):
        deliveries.append(aid)
        return await original(self, client, aid)

    monkeypatch.setattr(laning._Lane, "_deliver", counted)

    async def waiting(count: int) -> int:
        deliveries.clear()
        await asyncio.gather(*(facet.publish(timeout=2.0) for _ in range(count)))
        return len(deliveries)

    alone = await waiting(1)
    crowded = await waiting(16)
    assert crowded <= alone + len(pool.aids), f"16 waiters cost {crowded} deliveries, 1 cost {alone}"


# --- L11-L18: how coalescing behaves ---

async def held_open(box, pool, facet, *, delay: float = 0.5):
    """Start an anchor whose event is slow to reach toad, so others queue behind it.

    Two of the three witnesses are slow, so toad 2 waits on one of them; the task is returned
    with its event already written and being receipted.
    """
    for witness in pool.aids[:2]:
        pool.set(witness, SLOW, delay=delay)
    first = asyncio.create_task(facet.anchor(seals=({"d": digest("first")},)))
    for _ in range(100):
        if carrying(box, facet.aid, digest("first")) is not None:
            break
        await asyncio.sleep(0.01)
    for witness in pool.aids[:2]:
        pool.set(witness, PASS)
    return first


async def queued(facet, *seal_lists, timeout=None):
    """Start one anchor per list, in that order, each already queued when the next starts."""
    tasks = []
    for seals in seal_lists:
        tasks.append(asyncio.create_task(facet.anchor(
            seals=tuple({"d": digest(label)} for label in seals), timeout=timeout)))
        await asyncio.sleep(0)
    return tasks


def labels_of(box, facet, sn: int):
    """The seals of the event at ``sn``, as the labels a test gave them."""
    event = next(box._hab(facet.aid).db.getEvtLastPreIter(pre=facet.aid, sn=sn))
    return [seal["d"] for seal in event.sad.get("a") or ()]


async def test_seals_queued_during_receipting_ride_the_next_event_in_arrival_order(box, pool):
    """L11. One event for everything queued, in arrival order, each call's seals contiguous."""
    facet = await witnessed(box, pool)
    first = await held_open(box, pool, facet)
    tasks = await queued(facet, ["b1", "b2", "b3"], ["c1"], ["d1", "d2"])
    await asyncio.gather(first, *tasks)

    assert facet.key_state.sn == 2, "the queued anchors were not coalesced into one event"
    assert labels_of(box, facet, 2) == [digest(label) for label in
                                        ("b1", "b2", "b3", "c1", "d1", "d2")]


async def test_a_coalesced_event_short_of_toad_fails_every_rider_and_a_retry_resumes(box, pool):
    """L12. Every caller on the short event is told pending; any one's retry resumes it."""
    facet = await witnessed(box, pool)
    first = await held_open(box, pool, facet)
    tasks = await queued(facet, ["b"], ["c"], timeout=1.0)
    await first
    for witness in pool.aids[:2]:
        pool.set(witness, DROP)
    outcomes = await asyncio.gather(*tasks, return_exceptions=True)

    assert all(isinstance(outcome, produce.errors.BakoboError)
               and outcome.code == produce.errors.PENDING_WITNESS.code for outcome in outcomes)
    assert facet.key_state.sn == 2 and labels_of(box, facet, 2) == [digest("b"), digest("c")]

    for witness in pool.aids[:2]:
        pool.set(witness, PASS)
    state = await facet.anchor(seals=({"d": digest("c")},))
    assert state.sn == 2, "a retry wrote a second event instead of resuming the first"
    assert witnessing.receipts(box._hab(facet.aid)) >= TOAD


async def test_a_caller_cancelled_while_queued_writes_nothing(box, pool):
    """L13. Its seals never appear; the others' do."""
    facet = await witnessed(box, pool)
    first = await held_open(box, pool, facet)
    kept, dropped = await queued(facet, ["kept"], ["dropped"])
    dropped.cancel()
    await asyncio.gather(first, kept)
    with pytest.raises(asyncio.CancelledError):
        await dropped

    assert carrying(box, facet.aid, digest("kept")) is not None
    assert carrying(box, facet.aid, digest("dropped")) is None


async def test_a_caller_cancelled_after_its_seals_were_written_leaves_the_event_standing(
        box, pool):
    """L14. The event stands, and the callers queued behind it are unaffected."""
    facet = await witnessed(box, pool)
    first = await held_open(box, pool, facet)
    (after,) = await queued(facet, ["after"])
    first.cancel()
    await after
    with pytest.raises(asyncio.CancelledError):
        await first

    assert carrying(box, facet.aid, digest("first")) is not None
    assert carrying(box, facet.aid, digest("after")) is not None


async def test_a_queue_past_the_cap_splits_across_events(box, pool, monkeypatch):
    """L15. No event grows past the cap by coalescing; one call is never split."""
    from heti.anchored.produce import coalescing

    monkeypatch.setattr(coalescing, "SEALS_PER_EVENT", 3)
    facet = await witnessed(box, pool)
    first = await held_open(box, pool, facet)
    tasks = await queued(facet, ["b1", "b2"], ["c1", "c2"], ["d1"], ["e1", "e2", "e3", "e4"])
    await asyncio.gather(first, *tasks)

    assert labels_of(box, facet, 2) == [digest("b1"), digest("b2")]
    assert labels_of(box, facet, 3) == [digest("c1"), digest("c2"), digest("d1")]
    assert labels_of(box, facet, 4) == [digest(label) for label in ("e1", "e2", "e3", "e4")]


async def test_a_queued_rotation_is_never_coalesced_or_reordered(box, pool):
    """L16. Seals queued before the rotation go first, the rotation alone, then the rest."""
    facet = await witnessed(box, pool)
    first = await held_open(box, pool, facet)
    (before,) = await queued(facet, ["before"])
    rotating = asyncio.create_task(facet.rotate())
    await asyncio.sleep(0)
    (after,) = await queued(facet, ["after"])
    await asyncio.gather(first, before, rotating, after)

    ilks = [event.ked["t"] for event in events(box, facet.aid)]
    assert ilks == ["ixn", "ixn", "rot", "ixn"]
    assert labels_of(box, facet, 2) == [digest("before")]
    assert labels_of(box, facet, 4) == [digest("after")]


async def test_concurrent_issues_on_one_facet_all_land(box, pool):
    """L17. The registries path: every credential's TEL events are sealed and accepted."""
    from .test_registries import ATTRS, SCHEMA_RAW

    issuer = await witnessed(box, pool)
    holder = await box.mint(witnesses=(), toad=0)
    schema = box.learn_schema(raw=SCHEMA_RAW)

    issued = await asyncio.gather(*(issuer.issue(schema=schema, attributes=ATTRS,
                                                 issuee=holder.aid) for _ in range(4)))

    assert len({issuance.said for issuance in issued}) == 4
    assert {entry.said for entry in issuer.credentials(role="issued")} >= {
        issuance.said for issuance in issued}


async def test_coalescing_does_not_group_by_caller(box, pool):
    """L18. Interleaved callers land in arrival order, never regrouped (the interview's Q1 note)."""
    facet = await witnessed(box, pool)
    first = await held_open(box, pool, facet)
    tasks = await queued(facet, ["x1"], ["y1"], ["x2"], ["y2"])
    await asyncio.gather(first, *tasks)

    assert labels_of(box, facet, 2) == [digest(label) for label in ("x1", "y1", "x2", "y2")]
