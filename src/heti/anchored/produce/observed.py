"""A verifier's source of current registry state: its own local Observer (@347crmn4, @9xdqkfzx).

The Observer is a separate process the verifier runs; this module is the verifier's side of it.
It asks one question, "what do you hold for this registry?", with the registry SAID and nothing
else, so the Observer never sees the credential being checked. It asks only the Observer.

Loopback is not authentication: anything that takes the port while the Observer is down could
answer. So each read carries a fresh nonce, the Observer signs its answer and that nonce with its
own AID, and the source is pinned to that AID (@9xdqkfzx).
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import secrets
from dataclasses import dataclass
from urllib.parse import urlsplit

import fiki
import httpx
from cryptography.exceptions import InvalidSignature

from . import errors

READ_TIMEOUT = 5.0
"""Seconds to wait for the local Observer. It is on loopback and answers from its own store."""

MAX_ANSWER = 16 * 1024 * 1024
"""The largest Observer answer read. A registry chain is a handful of events."""

_DOMAIN = b"heti-observer-read-v1\n"
"""Prefixed to what an Observer signs, so its signature over a read answer cannot be taken for
its signature over anything else."""


def sign_answer(key, document: dict) -> dict:
    """The Observer's side: an answer as signed JSON, ``{"answer": b64, "signature": b64}``."""
    answer = json.dumps(document, sort_keys=True).encode()
    return {"answer": base64.b64encode(answer).decode(),
            "signature": base64.b64encode(key.sign(_DOMAIN + answer)).decode()}


@dataclass(frozen=True)
class ObservedTel:
    """What the Observer holds for one registry, and when its last batch arrived."""

    chain: bytes
    arrived: float
    gap: bool


class RegistrySource:
    """A local Observer, reached over loopback HTTP, whose answers are signed by ``aid``."""

    def __init__(self, *, url: str, aid: str) -> None:
        try:
            parts = urlsplit(url)
            host = parts.hostname
        except ValueError as failure:  # a malformed bracketed host, which urlsplit refuses
            raise errors.OBSERVER_NOT_LOCAL(url=url) from failure
        if parts.scheme != "http" or host not in ("127.0.0.1", "localhost", "::1"):
            raise errors.OBSERVER_NOT_LOCAL(url=url)
        self.url, self.aid = url.rstrip("/"), aid
        self._key = fiki.verifying_key(aid)  # a malformed AID fails here, not at the first read

    async def read(self, *, regid: str) -> ObservedTel:
        """The Observer's held chain for ``regid``. Refuses by name; never falls back."""
        nonce = secrets.token_urlsafe(24)
        try:
            async with httpx.AsyncClient(timeout=READ_TIMEOUT) as client:
                status, body = await _bounded(client, f"{self.url}/v1/observer/registry/{regid}",
                                              {"nonce": nonce})
        except httpx.HTTPError as failure:
            raise errors.OBSERVER_UNAVAILABLE(url=self.url, cause=type(failure).__name__)
        if status == 404:
            raise errors.OBSERVED_REGISTRY_UNKNOWN(regid=regid)
        if status != 200:
            raise errors.OBSERVER_UNAVAILABLE(url=self.url, cause=f"it answered {status}")
        if body is None:
            raise errors.OBSERVER_UNAVAILABLE(
                url=self.url, cause=f"its answer ran past the {MAX_ANSWER}-byte bound")
        return _observed(self._verified(body), regid, nonce, self)

    def _verified(self, body: bytes) -> bytes:
        """The signed answer's bytes, or a refusal: unsigned, or signed by any other key."""
        try:
            envelope = json.loads(body)
            answer = base64.b64decode(envelope["answer"], validate=True)
            self._key.verify(base64.b64decode(envelope["signature"], validate=True),
                             _DOMAIN + answer)
        except (ValueError, KeyError, TypeError, binascii.Error, InvalidSignature):
            raise errors.OBSERVER_UNAUTHENTICATED(url=self.url, aid=self.aid) from None
        return answer


async def _bounded(client, url: str, params) -> tuple[int, bytes | None]:
    """One GET, its body read raw in chunks and stopped at :data:`MAX_ANSWER` (tick 4jvf).

    The status, and the body or None when it ran past the bound. The Observer is on loopback, but
    a buggy or compromised local process is exactly what the bound is for, so the body is counted
    as it arrives rather than taken whole and measured afterwards. A refusal's body is never read.
    Identity encoding only: a compressed body would be counted after heti expanded it.
    """
    async with client.stream("GET", url, params=params,
                             headers={"Accept-Encoding": "identity"}) as answer:
        if answer.status_code != 200:
            return answer.status_code, b""
        if answer.headers.get("Content-Encoding", "identity").lower() != "identity":
            raise httpx.DecodingError("heti reads only identity-encoded answers",
                                      request=answer.request)
        held = bytearray()
        async for chunk in answer.aiter_raw():
            # Measured before it is kept: one transport chunk may be far larger
            # than what is left of the bound, and appending first would hold all of
            # it (Copilot on #25).
            if len(held) + len(chunk) > MAX_ANSWER:
                return answer.status_code, None
            held += chunk
        return answer.status_code, bytes(held)


def current_age(observed: ObservedTel, *, freshness, now: float, url: str) -> float:
    """How old the Observer's state is, refusing it unless it is within ``freshness``.

    The one comparison every Observer-sourced verify makes (@347crmn4, @4y3slxc2). A batch stamped
    after ``now`` is refused rather than read as brand new: the Observer shares this device's
    clock, so a future instant means a malformed answer or a clock stepped backwards, and taking a
    negative age as fresh would let any old state through.
    """
    age = now - observed.arrived
    if age < 0:
        raise errors.OBSERVER_UNAVAILABLE(
            url=url, cause=f"its last batch is stamped {round(-age, 3)} seconds in the future")
    if age > freshness:
        raise errors.OBSERVER_STALE(age=round(age, 3), freshness=freshness)
    return age


def _observed(body: bytes, regid: str, nonce: str, source: RegistrySource) -> ObservedTel:
    try:
        document = json.loads(body)
        if not isinstance(document, dict) or document.get("registry") != regid:
            raise ValueError("the answer is not about that registry")
        arrived, gap = document["arrived"], document["gap"]
        if isinstance(arrived, bool) or not isinstance(arrived, (int, float)) or \
                not isinstance(gap, bool):
            raise ValueError("arrived must be a finite number and gap a boolean")
        # An int too large for a float overflows here rather than later (a ds seat on #40).
        arrived = float(arrived)
        if not math.isfinite(arrived):
            # json.loads reads NaN and Infinity, and a NaN age compares false with every bound,
            # so a non-finite instant would pass any freshness check (hostile pass on #40).
            raise ValueError("arrived must be a finite number and gap a boolean")
        chain = base64.b64decode(document["chain"], validate=True)
    except (ValueError, KeyError, TypeError, OverflowError, binascii.Error) as failure:
        raise errors.OBSERVER_UNAVAILABLE(url=source.url, cause=f"a malformed answer ({failure})")
    if document.get("nonce") != nonce:  # signed, but for some other read: a replay
        raise errors.OBSERVER_UNAUTHENTICATED(url=source.url, aid=source.aid)
    return ObservedTel(chain=chain, arrived=arrived, gap=gap)
