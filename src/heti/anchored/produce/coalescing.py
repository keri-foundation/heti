"""Concurrent anchors on one AID coalesce into the next event (`this.i` @69ln7vtw).

An AID's KEL is a sequential log, and an event short of toad has not occurred (@0wrjurj0), so its
natural rate is one event per witness round trip. Before this, a second caller anchoring while the
first caller's event was being receipted found that event short of toad, took the "this is my
retry" branch, and returned success without writing its seals: eight callers anchoring five times
each wrote five or six events, and every call succeeded (tick 6ajo).

**The rule.** While an AID's latest event is being receipted, further anchors on it queue. When it
settles, one leader writes a single interaction event carrying every queued seal in arrival order,
each caller's own seals contiguous and in the order given, and every caller awaits that event's
receipts and sees its outcome. Seals are never grouped by caller on purpose: co-location in one
event is public, and a mixed batch widens the anonymity set rather than narrowing it.

**A rotation is never coalesced and never overtakes.** It queues as a barrier: the leader writes
the seals queued before it, then hands the AID to the rotating caller and waits for it to finish.

**A size bound splits the queue.** A batch stops at :data:`SEALS_PER_EVENT` seals or
:data:`BYTES_PER_EVENT` bytes of seal JSON, and the rest go in the next event. One caller's seals
are never split, so a single call larger than the bound still gets its own event, as before.

Coalescing applies to witnessed AIDs, the only ones whose events wait on anything. An unwitnessed
anchor is written at once under the per-AID lock, as it always was, and stays safe from threads.
"""

from __future__ import annotations

import asyncio
import json
from collections import deque
from dataclasses import dataclass, field

SEALS_PER_EVENT = 1000
"""The most seals heti puts in one coalesced event. Measured 2026-10-15: 1,000 seals per event ran
at 2,214 seals/s on loopback against 4.5 seals/s at one per event, at 95 ms CPU per event."""

BYTES_PER_EVENT = 256 * 1024
"""The most seal JSON heti puts in one coalesced event, so a queue of large seals stays bounded."""


@dataclass
class _Seals:
    seals: tuple
    timeout: float | None
    outcome: asyncio.Future
    size: int = field(init=False)

    def __post_init__(self) -> None:
        self.size = len(json.dumps(list(self.seals), separators=(",", ":")))


@dataclass
class _Turn:
    """A caller that needs the AID to itself: a rotation, an abandonment."""

    go: asyncio.Future
    done: asyncio.Future


class Anchoring:
    """One AID's queue of anchors and the leader that drains it."""

    def __init__(self, *, facet_for, loop) -> None:
        self._facet_for = facet_for
        self._loop = loop
        self._queue: deque = deque()
        self._leader: asyncio.Task | None = None
        self.receipting = False
        """Whether a coalesced event of this AID is being receipted right now."""

    async def anchor(self, seals: tuple, timeout: float | None) -> int:
        """Queue ``seals`` and return the sequence number of the event that carried them.

        Raises what that event's witnessing raised: ``e.state.pending.witness.r`` when it fell short
        of toad, with the event standing in the KEL. Cancelled while still queued, the seals are not
        written; cancelled after, the event stands and the others' outcomes are unaffected.
        """
        request = _Seals(seals=seals, timeout=timeout, outcome=self._loop.create_future())
        self._queue.append(request)
        self._lead()
        return await request.outcome

    def busy(self) -> bool:
        """Whether anything of this AID's is queued, being written, or being receipted."""
        return bool(self._queue) or self.receipting or (
            self._leader is not None and not self._leader.done())

    def turn(self) -> _Exclusive:
        """An async context in which this caller has the AID to itself, after what queued first."""
        return _Exclusive(self)

    def _lead(self) -> None:
        if self._leader is None or self._leader.done():
            self._leader = self._loop.create_task(self._drain())
            self._leader.add_done_callback(self._abandoned)

    def _abandoned(self, leader: asyncio.Task) -> None:
        """A leader cancelled, even before it ran, cancels what it left queued rather than strand it.

        A loop shutting down cancels every pending task, a leader that never started among them, and
        a caller awaiting an outcome nobody will set would wait forever.
        """
        if leader is not self._leader or not leader.cancelled():
            return
        while self._queue:
            head = self._queue.popleft()
            (head.outcome if isinstance(head, _Seals) else head.go).cancel()

    async def _drain(self) -> None:
        while self._queue:
            head = self._queue[0]
            if isinstance(head, _Turn):
                self._queue.popleft()
                if head.go.cancelled():
                    continue
                head.go.set_result(None)
                await asyncio.shield(head.done)
                continue
            batch = self._batch()
            if batch:
                await self._write(batch)

    def _batch(self) -> list:
        batch, seals, size = [], 0, 0
        while self._queue and isinstance(self._queue[0], _Seals):
            request = self._queue[0]
            if request.outcome.done():  # cancelled while queued (row L13)
                self._queue.popleft()
                continue
            if batch and (seals + len(request.seals) > SEALS_PER_EVENT
                          or size + request.size > BYTES_PER_EVENT):
                break
            batch.append(self._queue.popleft())
            seals += len(request.seals)
            size += request.size
        return batch

    async def _write(self, batch: list) -> None:
        facet = self._facet_for()
        timeouts = [request.timeout for request in batch if request.timeout is not None]
        timeout = max(timeouts) if len(timeouts) == len(batch) else None
        try:
            # An event left short of toad by an earlier attempt is settled first: nothing may be
            # built on an event that has not occurred (@0wrjurj0). Falling short again fails the
            # batch with nothing of it written, so a retry writes it.
            await facet._settle_stale(timeout)
            sn = await facet._write_interaction(
                tuple(seal for request in batch for seal in request.seals))
            self.receipting = True
            try:
                await facet._demand_witnessed(timeout)
            finally:
                self.receipting = False
        except Exception as failure:
            for request in batch:
                if not request.outcome.done():
                    request.outcome.set_exception(failure)
            return
        except BaseException:
            for request in batch:
                request.outcome.cancel()
            raise
        for request in batch:
            if not request.outcome.done():
                request.outcome.set_result(sn)


class _Exclusive:
    def __init__(self, anchoring: Anchoring) -> None:
        self._anchoring = anchoring
        self._turn = None

    async def __aenter__(self) -> None:
        loop = self._anchoring._loop
        self._turn = _Turn(go=loop.create_future(), done=loop.create_future())
        self._anchoring._queue.append(self._turn)
        self._anchoring._lead()
        try:
            await self._turn.go
        except asyncio.CancelledError:
            # Cancelled while waiting, or granted in the same instant: either way hand the AID
            # back, or a leader that granted it would wait on this turn forever.
            self._turn.done.set_result(None)
            raise

    async def __aexit__(self, kind, value, traceback) -> bool:
        self._turn.done.set_result(None)
        return False

