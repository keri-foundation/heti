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

    def __init__(self, url: str, *, aid: str) -> None:
        parts = urlsplit(url)
        if parts.scheme != "http" or parts.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("A RegistrySource is a local Observer: an http URL on loopback.")
        self.url, self.aid = url.rstrip("/"), aid
        self._key = fiki.verifying_key(aid)  # a malformed AID fails here, not at the first read

    async def read(self, regid: str) -> ObservedTel:
        """The Observer's held chain for ``regid``. Refuses by name; never falls back."""
        nonce = secrets.token_urlsafe(24)
        try:
            async with httpx.AsyncClient(timeout=READ_TIMEOUT) as client:
                answer = await client.get(f"{self.url}/v1/observer/registry/{regid}",
                                          params={"nonce": nonce})
        except httpx.HTTPError as failure:
            raise errors.OBSERVER_UNAVAILABLE(url=self.url, cause=type(failure).__name__)
        if answer.status_code == 404:
            raise errors.OBSERVED_REGISTRY_UNKNOWN(regid=regid)
        if answer.status_code != 200 or len(answer.content) > MAX_ANSWER:
            raise errors.OBSERVER_UNAVAILABLE(url=self.url,
                                              cause=f"it answered {answer.status_code}")
        return _observed(self._verified(answer.content), regid, nonce, self)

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


def _observed(body: bytes, regid: str, nonce: str, source: RegistrySource) -> ObservedTel:
    try:
        document = json.loads(body)
        if not isinstance(document, dict) or document.get("registry") != regid:
            raise ValueError("the answer is not about that registry")
        arrived, gap = document["arrived"], document["gap"]
        if isinstance(arrived, bool) or not isinstance(arrived, (int, float)) or \
                not isinstance(gap, bool):
            raise ValueError("arrived must be a number and gap a boolean")
        chain = base64.b64decode(document["chain"], validate=True)
    except (ValueError, KeyError, TypeError, binascii.Error) as failure:
        raise errors.OBSERVER_UNAVAILABLE(url=source.url, cause=f"a malformed answer ({failure})")
    if document.get("nonce") != nonce:  # signed, but for some other read: a replay
        raise errors.OBSERVER_UNAUTHENTICATED(url=source.url, aid=source.aid)
    return ObservedTel(chain=chain, arrived=float(arrived), gap=gap)
