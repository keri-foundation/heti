"""A watcher that is a service: the enterprise's own bakobo/watcher, read over its v1 API.

@58m9nwx0, @w3r5nk's phase 2. The watcher polls witnesses on its own schedule and answers a
verifier from what it already holds, so asking it tells the issuer's witnesses nothing. What a
verifier must check is that the answer is the watcher's: every read is signed by the verifier's
own fiki key (RFC 9421, the watcher allow-lists its clients), carries a fresh nonce, and is
accepted only when the response is signed by the watcher AID pinned at construction over the
request it answers and the body's Content-Digest (watcher @05q2kqc4). A recorded answer therefore
cannot serve a later read, and an answer about another identifier is refused before it is parsed.

The answer carries ages, not timestamps (watcher @8zlvnr79), so no clock agreement is needed: the
round trip heti measured is added to them, which can only make an observation look older than it
is. The material is replayed like any other segment; the watcher is trusted for when it last
looked, never for what the key state is (@lg5q7y).
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import secrets
import time
from dataclasses import dataclass, field
from urllib.parse import quote

import fiki
import httpx

from .. import errors
from .resolve import genusify
from .types import Segment, Source
from .witnesses import ANSWER_CAP

BODY_CAP = ANSWER_CAP * 4 // 3 + 64 * 1024
"""The most heti reads of one watcher answer: :data:`ANSWER_CAP` of key history, base64-encoded
inside a JSON body, plus room for the rest of the document (@43yrwwmz)."""

_DIGESTED = (*fiki.RESPONSE_MINIMUM, "content-digest")
"""What a watcher answer must be signed over: the profile's minimum, which binds it to this
request and its nonce, plus the body's digest, without which the signature says nothing about the
key history it carries (watcher @05q2kqc4)."""

_REFUSALS = {
    "e.state.missing.watch.f": errors.UNWATCHED,
    "e.state.pending.poll.r": errors.POLL_PENDING,
}


@dataclass(kw_only=True)
class RemoteWatcher:
    """One enterprise watcher, pinned to its AID, read with this verifier's fiki key."""

    url: str
    """Base URL of the watcher's HTTP service."""

    aid: str
    """The watcher's own AID, which every answer must be signed by."""

    key: fiki.Key = field(repr=False)
    """This verifier's client key, which the watcher allow-lists."""

    timeout: float = 10.0
    client: httpx.AsyncClient | None = field(default=None, repr=False)
    """An existing client to reuse. One is made per read when this is ``None``."""

    def __post_init__(self) -> None:
        fiki.verifying_key(self.aid)  # a malformed pin fails here, not at the first read
        self.url = self.url.rstrip("/")

    async def key_state(self, *, aid: str) -> Segment:
        """The watcher's held history for ``aid``, with its ages, or a refusal by name."""
        url = f"{self.url}/v1/watcher/kel/{quote(aid, safe='')}?nonce={secrets.token_urlsafe(24)}"
        headers = fiki.sign_request(key=self.key, method="GET", url=url)
        started = time.monotonic()
        try:
            if self.client is not None:
                status, answer, body = await self._read(self.client, url, headers)
            else:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    status, answer, body = await self._read(client, url, headers)
        except httpx.HTTPError as failure:
            raise errors.WATCHER_UNAVAILABLE(url=self.url, cause=type(failure).__name__)
        elapsed = time.monotonic() - started
        if body is None:
            raise errors.WATCHER_UNAVAILABLE(
                url=self.url, cause=f"its answer ran past the {BODY_CAP}-byte bound")
        try:
            fiki.verify_response(status=status, headers=answer, body=body, max_age=60,
                                 request=fiki.Request(method="GET", url=url, headers=headers),
                                 expected_aid=self.aid, minimum=_DIGESTED,
                                 # Declined, and said so (fiki @524c8qgv). expected_aid already
                                 # binds the signer's key to the pinned AID, and a watcher signs
                                 # with fiki's default keyid, the raw key, so requiring the AID's
                                 # spelling would refuse every real watcher (@5gs7jyj9).
                                 expected_keyid=None)
        except fiki.FikiError:
            raise errors.WATCHER_UNAUTHENTICATED(url=self.url, aid=self.aid) from None
        if status != 200:
            raise self._refusal(status, body, aid)
        return self._segment(body, aid, elapsed)

    async def _read(self, client, url, headers):
        """One GET, its body read raw in chunks and stopped at :data:`BODY_CAP` (tick 4jvf).

        A refusal's body is read too, under the same bound, because it is signed and its code is
        what tells a plan whether to go on. Identity encoding only: a compressed body would be
        counted after heti expanded it, and its digest would not be the one signed.
        """
        async with client.stream("GET", url, headers={**headers, "Accept-Encoding": "identity"},
                                 timeout=self.timeout) as answer:
            if answer.headers.get("Content-Encoding", "identity").lower() != "identity":
                raise httpx.DecodingError("heti reads only identity-encoded answers",
                                          request=answer.request)
            held = bytearray()
            async for chunk in answer.aiter_raw():
                # Measured before it is kept (Copilot on #25).
                if len(held) + len(chunk) > BODY_CAP:
                    return answer.status_code, dict(answer.headers), None
                held += chunk
            return answer.status_code, dict(answer.headers), bytes(held)

    def _refusal(self, status, body, aid):
        """A signed refusal, as the code it names. One heti does not know is the watcher failing."""
        try:
            code = json.loads(body).get("code")
        except (ValueError, AttributeError):
            code = None
        if not isinstance(code, str):
            code = None  # signed, but not a code: the watcher failing, never a key to look up
        if code == errors.DUPLICITY.code:
            # The watcher holds two valid versions of one event: the same fact heti names.
            return errors.DUPLICITY(aid=aid, sn="unknown")
        if code in _REFUSALS:
            return _REFUSALS[code](url=self.url, aid=aid)
        return errors.WATCHER_UNAVAILABLE(url=self.url, cause=f"it answered {status} {code}")

    def _segment(self, body, aid, elapsed) -> Segment:
        """The 200 document, checked before anything in it is used."""
        try:
            document = json.loads(body)
            answered = document["aid"]
            kel = base64.b64decode(document["kel"], validate=True)
            age, attempt = document["age"], document["attempt_age"]
        except (ValueError, KeyError, TypeError, binascii.Error):
            raise errors.WATCHER_UNAVAILABLE(url=self.url, cause="its answer is malformed") \
                from None
        if answered != aid:
            raise errors.WATCHER_UNAUTHENTICATED(url=self.url, aid=self.aid)
        if age is None:
            raise errors.POLL_PENDING(url=self.url, aid=aid)
        if not all(_an_age(value) for value in (age, attempt)):
            raise errors.WATCHER_UNAVAILABLE(
                url=self.url, cause="its answer carries an age that is not a finite, "
                                    "non-negative number of seconds")
        return Segment(stream=genusify(kel),
                       source=Source(aid=self.aid, first_hand=True, fn=0, observed_at=""),
                       age=age + elapsed, attempt_age=attempt + elapsed)


def _an_age(value) -> bool:
    return (isinstance(value, (int, float)) and not isinstance(value, bool)
            and math.isfinite(value) and value >= 0)
