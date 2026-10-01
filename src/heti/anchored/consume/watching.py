"""The watcher port: a source of materials, never a source of answers.

A watcher amortizes *fetching*, never judgment (``this.i`` @lg5q7y). heti replays everything it
returns, so pooling buys no second opinion — what it buys is the only defence against **omission**,
which replay can never catch, because the materials a source withholds from are perfectly
consistent with the ones it hands over (@oiuds2).

Nothing here touches hio. Driving keripy's own witness-querying posture does, and that lands with
``InProcessWatcher`` alone (@y3f6nk).
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable
from typing import Protocol, runtime_checkable

from heti.anchored import errors

from .types import Evidence, Segment

DEFAULT_TIMEOUT = 10.0
"""Seconds to wait on a source before treating it as silent."""


@runtime_checkable
class Watcher(Protocol):
    """Something heti can ask for an identifier's key history.

    One watcher answers with one :class:`Segment` — its own replay — so the source→bytes binding is
    never lost in transit and omission stays a set difference over parts (@4ixjgb).
    """

    aid: str

    async def key_state(self, *, aid: str) -> Segment: ...


async def gather(*, aid: str, watchers: Iterable[Watcher],
                 timeout: float = DEFAULT_TIMEOUT) -> Evidence:
    """Ask every watcher for ``aid``'s key history and collect what comes back.

    Silence is **recorded, not fatal**. A source that does not answer is exactly what a second
    source is for, and raising on the first one would let any single unavailable source deny
    service — so who stayed quiet travels on the evidence and the caller's threshold decides what
    it means. The one case with nothing to decide is nobody answering at all.
    """
    watchers = tuple(watchers)  # walked twice below: once to ask, once to name who stayed quiet
    answers = await asyncio.gather(
        *(_ask(watcher, aid, timeout) for watcher in watchers), return_exceptions=False,
    )
    parts = tuple(segment for segment in answers if segment is not None)
    silent = tuple(
        watcher.aid for watcher, segment in zip(watchers, answers) if segment is None
    )
    if not parts:
        raise errors.WATCHER_TIMEOUT(source=", ".join(silent) or "no source", timeout=timeout)
    return Evidence(parts=parts, silent=silent)


async def _ask(watcher, aid, timeout):
    """One source's answer, or ``None`` if it declined, failed, or ran out of time."""
    try:
        return await asyncio.wait_for(watcher.key_state(aid=aid), timeout=timeout)
    except Exception:
        # Every way of not answering is the same fact to a verifier: this source contributed
        # nothing. Which way it failed is a diagnostic, and belongs in the caller's logs.
        return None
