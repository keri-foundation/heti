"""A watcher whose materials come from one witness, over plain HTTP.

keripy's witness server exposes ``GET /query?typ=kel&pre=<AID>`` on a bare app with no
authenticator, returning ``clonePreIter`` bytes as ``application/cesr`` (``this.i`` @pskhoz). That
is everything heti needs and nothing it does not: no keystore, no AID of its own, no party code —
so the keystore-free posture holds as literally written (@r5w4np) — and no hio, because plain HTTP
is asyncio natively.

**One witness per watcher.** A component that queried several and merged them would destroy the
source-to-bytes binding the segmented shape exists for (@4ixjgb), so the in-process *posture* is a
set of these that :func:`gather` pools, which is @oiuds2's point stated in code.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import httpx

from .resolve import genusify
from .types import Segment, Source

CESR_CONTENT_TYPE = "application/cesr"
"""What keripy's witness serves a key history as."""


@dataclass
class WitnessWatcher:
    """A client for one witness's key-state endpoint."""

    aid: str
    """The witness's AID, which is what a source is attributed to."""

    url: str
    """Base URL of the witness's HTTP server, e.g. ``http://witness.example:5631``."""

    timeout: float = 10.0
    client: httpx.AsyncClient | None = field(default=None, repr=False)
    """An existing client to reuse. One is made per request when this is ``None``."""

    async def key_state(self, *, aid: str) -> Segment:
        """Fetch ``aid``'s key history, or raise — which :func:`gather` reads as silence.

        Two routes on the same server, asked in order (@9ffgeyjj). The OOBI route serves
        ``hab.replay``, which begins with a recursive ``db.cloneDelegation`` and so is the only one
        that can establish a delegated identifier at all. It also refuses — 404 — whenever the
        latest event is not yet fully witnessed, which is an ordinary transient state, so the query
        route stands behind it.

        One source, one segment, two attempts to get it. Never two segments: the binding between a
        source and the bytes it supplied is what makes omission answerable at all (@4ixjgb).
        """
        base = self.url.rstrip("/")
        response = await self._get(f"{base}/oobi/{aid}/witness/{self.aid}", None)
        if response.status_code == 404:
            response = await self._get(f"{base}/query", {"typ": "kel", "pre": aid})

        response.raise_for_status()
        return Segment(stream=genusify(response.content), source=Source(
            aid=self.aid, first_hand=True, fn=0, observed_at="",
        ))

    async def _get(self, endpoint: str, params):
        if self.client is not None:
            return await self.client.get(endpoint, params=params, timeout=self.timeout)
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            return await client.get(endpoint, params=params)
