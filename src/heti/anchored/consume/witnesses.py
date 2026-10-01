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

from .. import errors
from .resolve import genusify
from .types import Segment, Source

CESR_CONTENT_TYPE = "application/cesr"
"""What keripy's witness serves a key history as."""

ANSWER_CAP = 32 * 1024 * 1024
"""The most heti reads from one witness answer (`this.i` @43yrwwmz): a flood guard, not an opinion.

The produce half's OOBI fetch carries the same number for the same reason — the largest legitimate
answer either takes is one identifier's whole key history with its receipts — and a test holds the
two together, since the consume half may not import the produce half to share it (@r5w4np)."""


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

    async def _get(self, endpoint: str, params) -> httpx.Response:
        """One GET, its body read in chunks and stopped at :data:`ANSWER_CAP` (@43yrwwmz).

        Never a ``Content-Length`` check: the witness chooses that header, may lie in it, and
        leaves it off a chunked answer altogether. Stopping while reading is what means heti never
        holds more than the bound, whatever the far end sends. And only identity encoding, read
        raw: decoding a compressed answer would count bytes heti manufactured rather than bytes
        that arrived, so one small gzip could expand far past the bound before it was checked.
        """
        if self.client is not None:
            return await self._read(self.client, endpoint, params)
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            return await self._read(client, endpoint, params)

    async def _read(self, client, endpoint: str, params) -> httpx.Response:
        async with client.stream("GET", endpoint, params=params, timeout=self.timeout,
                                 headers={"Accept-Encoding": "identity"}) as answer:
            if answer.status_code >= 400:
                # A refusal's body is never used, so it is never read and its encoding cannot
                # matter; a gzipped 404 must still reach the /query fallback.
                return httpx.Response(answer.status_code, request=answer.request)
            if answer.headers.get("Content-Encoding", "identity").lower() != "identity":
                raise httpx.DecodingError("heti reads only identity-encoded answers",
                                          request=answer.request)
            held = bytearray()
            async for chunk in answer.aiter_raw():
                # Measured before it is kept: one transport chunk may be far larger
                # than what is left of the bound, and appending first would hold all of
                # it (Copilot on #25).
                if len(held) + len(chunk) > ANSWER_CAP:
                    raise errors.KEL_OVERSIZE(source=self.aid, cap=str(ANSWER_CAP))
                held += chunk
            return httpx.Response(answer.status_code, content=bytes(held),
                                  request=answer.request)
