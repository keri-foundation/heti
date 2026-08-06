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

from keri.core.counting import Counter
from keri.kering import Version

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
        """Fetch ``aid``'s key history, or raise — which :func:`gather` reads as silence."""
        params = {"typ": "kel", "pre": aid}
        endpoint = f"{self.url.rstrip('/')}/query"

        if self.client is not None:
            response = await self.client.get(endpoint, params=params, timeout=self.timeout)
        else:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.get(endpoint, params=params)

        response.raise_for_status()
        return Segment(stream=_genusify(response.content), source=Source(
            aid=self.aid, first_hand=True, fn=0, observed_at="",
        ))


def _genusify(stream: bytes) -> bytes:
    """Prefix the genus-version code keripy's own replay does not carry.

    ``messagize`` defaults ``genusify=False`` and no call site in the fork passes ``True``, so a
    witness serves ungenused bytes — while heti requires every segment to state which count-code
    table frames its attachments, precisely so a consumer rejects rather than mis-frames (@4ixjgb).
    heti states it, because heti is the one that knows what it just asked for.
    """
    return stream if stream.startswith(b"-_A") else bytes(Counter.makeGVC(version=Version)) + stream
