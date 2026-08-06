"""A watcher that answers however a test needs it to.

The port is one async method, so the double is a few lines and a hand-written class is clearer than
a mocking library — and typed, so it fails when the port changes rather than when a test runs.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

from heti.anchored.consume import Segment


@dataclass
class FakeWatcher:
    """A scripted source. Its behaviours are the ones a real watcher can actually exhibit.

    ``material`` is what it replays; ``silent`` makes it decline; ``delay`` makes it hang. A
    watcher that withholds a rotation is not a separate behaviour — it is simply one whose material
    stops earlier than another's, which is exactly why omission is invisible from one source.
    """

    aid: str
    material: object = None
    silent: bool = False
    delay: float = 0.0

    async def key_state(self, *, aid: str) -> Segment:
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.silent or self.material is None:
            raise RuntimeError(f"{self.aid} has nothing to say about {aid}")
        return self.material.segment(source_aid=self.aid)
