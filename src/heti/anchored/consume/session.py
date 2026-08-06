"""The session a normal caller touches: the watcher set, the cache, and the lock.

The module-level functions stay pure and synchronous over evidence the caller already holds —
which is what a third party re-verifying from bytes alone needs, and what a test suite can drive
with no I/O whatsoever. A :class:`Verifier` is the other entry: same verbs, same answers, and it
gathers first (``this.i`` @wklziv).

Two entry shapes are a real risk of drift, so the session does not reimplement anything. It fetches,
then calls exactly the same functions a pure caller would.
"""

from __future__ import annotations

import threading
import time

from . import resolve as _pure
from .types import Evidence
from .watching import DEFAULT_TIMEOUT, gather


class Verifier:
    """A configured verifier: which sources to ask, how stale an answer may be, and one lock.

    Safe to call from any thread (@vpttan). The lock guards the *replay*, which is synchronous and
    never awaits inside — so the event loop is never held, and two threads sharing this session
    cannot observe each other's half-built key state, which returns stale sequence numbers with no
    error at all rather than failing loudly.
    """

    def __init__(self, *, watchers, max_age: float | None = None,
                 timeout: float = DEFAULT_TIMEOUT, now=time.monotonic) -> None:
        self._watchers = list(watchers)
        self._max_age = max_age
        self._timeout = timeout
        self._now = now
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[float, Evidence]] = {}

    # --- fetching ---

    async def gather(self, *, aid: str) -> Evidence:
        """Ask the watcher set for ``aid``'s key history, reusing a recent answer when allowed.

        With no ``max_age`` nothing is reused: a freshness the caller did not ask for is not one
        heti should assume on their behalf (@j5r4mt).
        """
        if self._max_age is not None:
            cached = self._cache.get(aid)
            if cached is not None and self._now() - cached[0] <= self._max_age:
                return cached[1]

        evidence = await gather(aid=aid, watchers=self._watchers, timeout=self._timeout)
        if self._max_age is not None:
            self._cache[aid] = (self._now(), evidence)
        return evidence

    # --- judging, which is the part that must not interleave ---

    def judge(self, *, aid, evidence, as_of=None, threshold=None):
        """Replay evidence under the session's lock.

        Public because it is the honest way to reuse a session's serialization for evidence you
        gathered yourself, and because the concurrency test needs to exercise exactly this.
        """
        with self._lock:
            return _pure.resolve_key_state(
                aid=aid, evidence=evidence, as_of=as_of, threshold=threshold,
            )

    # --- the same verbs as the pure surface ---

    async def resolve_key_state(self, *, aid: str, as_of=None, threshold=None):
        return self.judge(
            aid=aid, evidence=await self.gather(aid=aid), as_of=as_of, threshold=threshold,
        )

    async def verify(self, *, aid: str, data: bytes, signature, as_of=None, threshold=None):
        evidence = await self.gather(aid=aid)
        with self._lock:
            return _pure.verify(
                aid=aid, data=data, signature=signature, evidence=evidence,
                as_of=as_of, threshold=threshold,
            )

    async def verify_request(self, *, method: str, path: str, headers, as_of=None,
                             threshold=None):
        aid = _pure.read_signed_request(headers)[3]
        evidence = await self.gather(aid=aid)
        with self._lock:
            return _pure.verify_request(
                method=method, path=path, headers=headers, evidence=evidence,
                as_of=as_of, threshold=threshold,
            )
