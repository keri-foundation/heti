"""The Observer's side of its subscription (@4fgkgc3t; witness this.i @o64bkgtl).

Every request is signed by the Observer's own key, whose AID is the subscription's identity. A
subscription names one callback, the URL the Registrar posts batches to. Subscribing again is
idempotent at the Registrar; only an unsubscribe followed by a subscribe restarts the numbering at
a full batch 1, which is how the Observer closes a gap.
"""

from __future__ import annotations

import json
from urllib.parse import urlsplit

import fiki
import httpx

from heti.anchored.produce import errors

PAGE_SIZE = 16 * 1024 * 1024
"""The largest body the Observer reads, declared on subscribe so the Registrar sends any larger
batch in pages (@8n6c2cl4; bakobo/witness @9665wt3d)."""

TIMEOUT = 10.0
"""Seconds to wait for the Registrar, which checks the callback before it answers."""

_PATH = "/v1/registrar/subscription"

ANSWER_CAP = 64 * 1024
"""The most heti reads from one Registrar answer (tick 4jvf). A subscription answer, or a coded
refusal, is a few hundred bytes of JSON; the Registrar is remote, so this is a flood guard."""


class RegistrarClient:
    def __init__(self, url: str, *, key: fiki.Key, callback: str, transport=None) -> None:
        if urlsplit(url).scheme not in ("http", "https"):
            raise ValueError("A Registrar is reached over http or https.")
        self.url, self.key, self.callback = url.rstrip("/"), key, callback
        self._transport = transport

    async def _send(self, method: str, body: bytes | None) -> tuple[int, object]:
        """The status, and the answer's JSON (None when it is not JSON). Read raw and stopped at
        :data:`ANSWER_CAP`, so an answer is counted as it arrives rather than held whole."""
        url = f"{self.url}{_PATH}"
        headers = fiki.sign_request(key=self.key, method=method, url=url, body=body)
        headers["Accept-Encoding"] = "identity"
        if body is not None:
            headers["Content-Type"] = "application/json"
        try:
            async with httpx.AsyncClient(timeout=TIMEOUT, transport=self._transport) as client:
                async with client.stream(method, url, content=body, headers=headers) as answer:
                    if answer.headers.get("Content-Encoding", "identity").lower() != "identity":
                        if answer.status_code != 200:  # unread, so judged by its status alone
                            return answer.status_code, None
                        raise httpx.DecodingError("heti reads only identity-encoded answers",
                                                  request=answer.request)
                    held = bytearray()
                    async for chunk in answer.aiter_raw():
                        # Measured before it is kept: one transport chunk may be far larger
                        # than what is left of the bound, and appending first would hold all of
                        # it (Copilot on #25).
                        if len(held) + len(chunk) > ANSWER_CAP:
                            if answer.status_code == 200:  # only a 200 needs its body
                                raise errors.REGISTRAR_UNAVAILABLE(
                                    url=self.url,
                                    cause=f"its answer ran past the {ANSWER_CAP}-byte bound")
                            # Any other status is judged by its code alone, as it would be
                            # with a short body: a refusal still refuses, a 204 still succeeds.
                            return answer.status_code, None
                        held += chunk
                    status = answer.status_code
        except httpx.HTTPError as failure:
            raise errors.REGISTRAR_UNAVAILABLE(url=self.url, cause=type(failure).__name__)
        try:
            return status, json.loads(held)
        except ValueError:
            return status, None

    def _refused(self, status: int, document):
        if status >= 500:
            return errors.REGISTRAR_UNAVAILABLE(url=self.url, cause=f"it answered {status}")
        code = str(document.get("code", "")) if isinstance(document, dict) else ""
        return errors.REGISTRAR_REFUSED(url=self.url, status=status, code=code)

    async def subscribe(self, nonce: str) -> dict:
        """Subscribe under ``nonce``, which the Registrar puts in every batch it signs for this
        subscription and nothing else. It declares :data:`PAGE_SIZE`, so a batch larger than that
        arrives in pages; a Registrar that predates pages refuses this, by name (@8n6c2cl4)."""
        body = json.dumps({"callback": self.callback, "nonce": nonce,
                           "pages": PAGE_SIZE}).encode()
        status, document = await self._send("POST", body)
        if status != 200:
            raise self._refused(status, document)
        if document is None:
            raise errors.REGISTRAR_UNAVAILABLE(url=self.url, cause="a malformed answer")
        return document

    async def unsubscribe(self) -> None:
        status, document = await self._send("DELETE", None)
        if status not in (204, 404):  # no subscription is what we wanted anyway
            raise self._refused(status, document)
