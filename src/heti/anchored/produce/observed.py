"""A verifier's source of current registry state: its own local Observer (@347crmn4, @9xdqkfzx).

The Observer is a separate process the verifier runs; this module is the verifier's side of it.
It asks one question, "what do you hold for this registry?", with the registry SAID and nothing
else, so the Observer never sees the credential being checked. It asks only the Observer.
"""

from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

from . import errors

READ_TIMEOUT = 5.0
"""Seconds to wait for the local Observer. It is on loopback and answers from its own store."""

MAX_ANSWER = 16 * 1024 * 1024
"""The largest Observer answer read. A registry chain is a handful of events."""


@dataclass(frozen=True)
class ObservedTel:
    """What the Observer holds for one registry, and when its last batch arrived."""

    chain: bytes
    arrived: float
    gap: bool


class RegistrySource:
    """A local Observer, reached over loopback HTTP."""

    def __init__(self, url: str) -> None:
        parts = urlsplit(url)
        if parts.scheme != "http" or parts.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("A RegistrySource is a local Observer: an http URL on loopback.")
        self.url = url.rstrip("/")

    async def read(self, regid: str) -> ObservedTel:
        """The Observer's held chain for ``regid``. Refuses by name; never falls back."""
        try:
            async with httpx.AsyncClient(timeout=READ_TIMEOUT) as client:
                answer = await client.get(f"{self.url}/v1/observer/registry/{regid}")
        except httpx.HTTPError as failure:
            raise errors.OBSERVER_UNAVAILABLE(url=self.url, cause=type(failure).__name__)
        if answer.status_code == 404:
            raise errors.OBSERVED_REGISTRY_UNKNOWN(regid=regid)
        if answer.status_code != 200 or len(answer.content) > MAX_ANSWER:
            raise errors.OBSERVER_UNAVAILABLE(url=self.url,
                                              cause=f"it answered {answer.status_code}")
        return _observed(answer.content, regid, self.url)


def _observed(body: bytes, regid: str, url: str) -> ObservedTel:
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
        raise errors.OBSERVER_UNAVAILABLE(url=url, cause=f"a malformed answer ({failure})")
    return ObservedTel(chain=chain, arrived=float(arrived), gap=gap)
