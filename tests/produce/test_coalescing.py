"""The coalescing leader on its own, against a facet whose writes and witnessing a test controls.

Rows L10-L18 in ``test_parallel.py`` drive coalescing through real witnesses. What they cannot reach
on demand is the instant a caller is cancelled — while queued, while its event is written, in the
moment its turn is granted — so those edges are pinned here, with no network at all (@69ln7vtw).
"""

import asyncio

import pytest

from heti.anchored.produce.coalescing import Anchoring


class Facet:
    """Writes count up from sn 1; witnessing waits on ``gate`` when one is set, then may fail."""

    def __init__(self) -> None:
        self.sn = 0
        self.written = []
        self.gate: asyncio.Event | None = None
        self.failure: BaseException | None = None

    async def _settle_stale(self, timeout) -> bool:
        return False

    async def _write_interaction(self, seals) -> int:
        self.sn += 1
        self.written.append(seals)
        return self.sn

    async def _demand_witnessed(self, timeout) -> None:
        if self.gate is not None:
            await self.gate.wait()
        if self.failure is not None:
            raise self.failure


def anchoring(facet: Facet) -> Anchoring:
    return Anchoring(facet_for=lambda: facet, loop=asyncio.get_running_loop())


def gated(facet: Facet) -> asyncio.Event:
    """Hold every event's witnessing until the returned gate opens."""
    facet.gate = asyncio.Event()
    return facet.gate


async def test_anchors_queued_behind_a_receipting_event_share_the_next_one():
    facet = Facet()
    queue = anchoring(facet)
    gate = gated(facet)
    first = asyncio.create_task(queue.anchor(("a",), None))
    await asyncio.sleep(0)
    riders = [asyncio.create_task(queue.anchor((seal,), None)) for seal in "bc"]
    await asyncio.sleep(0)
    assert queue.busy() and queue.receipting
    gate.set()
    assert await first == 1
    assert await asyncio.gather(*riders) == [2, 2]
    assert facet.written == [("a",), ("b", "c")]
    assert not queue.busy()


async def test_anchors_cancelled_while_queued_are_never_written():
    """Row L13 at its edge: every queued caller gone, so the leader's next batch is empty."""
    facet = Facet()
    queue = anchoring(facet)
    gate = gated(facet)
    first = asyncio.create_task(queue.anchor(("a",), None))
    await asyncio.sleep(0)
    gone = [asyncio.create_task(queue.anchor((seal,), None)) for seal in "bc"]
    await asyncio.sleep(0)
    for task in gone:
        task.cancel()
    gate.set()
    assert await first == 1
    for task in gone:
        with pytest.raises(asyncio.CancelledError):
            await task
    await asyncio.sleep(0)
    assert facet.written == [("a",)]
    assert not queue.busy()


async def test_a_failed_event_fails_every_rider_still_waiting():
    facet = Facet()
    queue = anchoring(facet)
    gate = gated(facet)
    first = asyncio.create_task(queue.anchor(("a",), None))
    await asyncio.sleep(0)
    gate.set()
    assert await first == 1

    facet.gate = asyncio.Event()
    facet.failure = RuntimeError("short of toad")
    riders = [asyncio.create_task(queue.anchor((seal,), 1.0)) for seal in "bc"]
    while len(facet.written) < 2:
        await asyncio.sleep(0)
    riders[0].cancel()  # gone after its seal was written: the event stands, its outcome is moot
    await asyncio.sleep(0)
    facet.gate.set()
    with pytest.raises(asyncio.CancelledError):
        await riders[0]
    with pytest.raises(RuntimeError, match="short of toad"):
        await riders[1]
    assert facet.written == [("a",), ("b", "c")]


async def test_a_leader_cancelled_mid_event_cancels_its_riders_and_the_next_caller_leads():
    facet = Facet()
    queue = anchoring(facet)
    gate = gated(facet)
    rider = asyncio.create_task(queue.anchor(("a",), None))
    while not queue.receipting:
        await asyncio.sleep(0)
    queue._leader.cancel()
    with pytest.raises(asyncio.CancelledError):
        await rider
    facet.gate = None
    gate.set()
    assert await queue.anchor(("b",), None) == 2


async def test_a_leader_cancelled_before_it_ran_strands_nobody():
    """What a loop shutting down does: every pending task cancelled, a fresh leader among them."""
    facet = Facet()
    queue = anchoring(facet)
    rider = asyncio.create_task(queue.anchor(("a",), None))
    await asyncio.sleep(0)  # queued, and a leader created that has not run yet
    queue._leader.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(rider, 1.0)
    assert facet.written == []


async def test_a_turn_queued_when_the_leader_is_cancelled_is_cancelled_too():
    facet = Facet()
    queue = anchoring(facet)
    exclusive = queue.turn()
    entering = asyncio.create_task(exclusive.__aenter__())
    await asyncio.sleep(0)
    queue._leader.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(entering, 1.0)


async def test_a_turn_waits_for_what_queued_first_and_holds_off_what_queues_after():
    facet = Facet()
    queue = anchoring(facet)
    gate = gated(facet)
    first = asyncio.create_task(queue.anchor(("a",), None))
    await asyncio.sleep(0)
    order = []

    async def rotating():
        async with queue.turn():
            order.append("turn")
            await asyncio.sleep(0.01)
            order.append("turn done")

    turn = asyncio.create_task(rotating())
    await asyncio.sleep(0)
    after = asyncio.create_task(queue.anchor(("b",), None))
    await asyncio.sleep(0)
    facet.gate = None
    gate.set()
    await asyncio.gather(first, turn)
    assert await after == 2
    assert order == ["turn", "turn done"]
    assert facet.written == [("a",), ("b",)]


async def test_a_turn_cancelled_while_waiting_is_skipped():
    facet = Facet()
    queue = anchoring(facet)
    gate = gated(facet)
    first = asyncio.create_task(queue.anchor(("a",), None))
    await asyncio.sleep(0)

    async def rotating():
        async with queue.turn():
            pytest.fail("a cancelled turn was granted")

    turn = asyncio.create_task(rotating())
    await asyncio.sleep(0)
    turn.cancel()
    with pytest.raises(asyncio.CancelledError):
        await turn
    facet.gate = None
    gate.set()
    assert await first == 1
    assert await queue.anchor(("b",), None) == 2


async def test_a_turn_cancelled_in_the_instant_it_is_granted_hands_the_aid_back():
    facet = Facet()
    queue = anchoring(facet)
    exclusive = queue.turn()
    entering = asyncio.create_task(exclusive.__aenter__())
    await asyncio.sleep(0)  # queued, and the leader is about to grant it
    while not exclusive._turn.go.done():
        await asyncio.sleep(0)
    entering.cancel()  # granted, not yet resumed
    with pytest.raises(asyncio.CancelledError):
        await entering
    assert await asyncio.wait_for(queue.anchor(("a",), None), 1.0) == 1


async def test_a_rider_gone_after_its_seal_was_written_leaves_the_others_their_outcome():
    facet = Facet()
    queue = anchoring(facet)
    gate = gated(facet)
    riders = [asyncio.create_task(queue.anchor((seal,), None)) for seal in "ab"]
    while not queue.receipting:
        await asyncio.sleep(0)
    riders[0].cancel()
    await asyncio.sleep(0)
    gate.set()
    with pytest.raises(asyncio.CancelledError):
        await riders[0]
    assert await riders[1] == 1
    assert facet.written == [("a", "b")]
