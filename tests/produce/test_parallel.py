"""Concurrent anchoring, return at toad, and what a lockbox costs over its life (docs/parallel-tdd.md).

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

from .witnesses import SLOW, Pool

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
