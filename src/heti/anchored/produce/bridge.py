"""The hio↔asyncio bridge (`this.i` @8hxytgpm), which witnessing is the first caller of.

@y3f6nk booked this debt long before there was anything behind it: heti's public surface is
``async``, keripy's networking is a co-operative scheduler of generators, and something has to sit
between them. Submitting an event to a witness is the first operation that cannot avoid it — the
consume half got away without one because @pskhoz found an unauthenticated HTTP read endpoint, and
the produce direction has no such luck.

The shape is one ``Doist`` per lockbox, entered lazily, driven from a coroutine that calls
``recur()`` and then awaits a tock. Every wait is a predicate over heti's own database — has the
receipt count reached toad — never a keripy cue, because keripy's completion cue arrives only when
*every* witness has answered and heti returns at toad. Every loop is bounded by a deadline read
from an injected clock, so a timeout is reachable in a test without a real wait and without
patching ``datetime``.

Measured on the loopback harness: the longest single ``recur()`` was 10ms against a 31ms tock, so
the scheduler is idle most of the time. Running it in a thread instead would keep the event loop
perfectly free and put every keripy structure the Doers touch — the LMDB environment, the Kevery,
the manager's key state — across a thread boundary, which is exactly the sharing @6gd83l6k measured
the cost of. Keeping the scheduler on the calling thread means the per-AID lock is the whole story.

Nothing from this module crosses heti's public boundary, which the structural test enforces.
"""

from __future__ import annotations

import asyncio
import time

TOCK = 0.03125
"""hio's own default cycle, and the interval this yields the event loop for."""


class Bridge:
    """One hio scheduler, owned by a lockbox and driven from whatever loop calls into it.

    Lazy on purpose. A lockbox that only signs — which is most of them, most of the time — never
    starts a scheduler at all, so the cost of the bridge is paid by the callers that need the
    network and by nobody else.
    """

    def __init__(self, *, tock: float = TOCK, now=time.monotonic) -> None:
        self._tock = tock
        self._now = now
        self._doist = None

    def enlist(self, doers) -> None:
        """Add Doers to the scheduler, starting it if this is the first time."""
        from hio.base import doing  # local: nothing above this line should import hio

        if self._doist is None:
            self._doist = doing.Doist(tock=self._tock, doers=list(doers))
            self._doist.enter()
            return
        self._doist.extend(list(doers))

    async def until(self, ready, *, timeout: float) -> bool:
        """Pump the scheduler until ``ready()`` or the deadline, and say which happened.

        ``ready`` is called before the first turn as well as after each one, so a condition that is
        already satisfied costs no round trip at all — which is what keeps a retry cheap when the
        receipts arrived while nobody was looking (plan row W9).
        """
        deadline = self._now() + timeout
        while True:
            if ready():
                return True
            if self._now() >= deadline:
                return False
            self._doist.recur()
            await asyncio.sleep(self._tock)

    def close(self) -> None:
        """Stop the scheduler, if one was ever started."""
        if self._doist is not None:
            self._doist.exit()
            self._doist = None
