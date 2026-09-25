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

TIMEOUT = 10.0
"""Seconds to wait for the Registrar, which checks the callback before it answers."""

_PATH = "/v1/registrar/subscription"


class RegistrarClient:
    def __init__(self, url: str, *, key: fiki.Key, callback: str, transport=None) -> None:
        if urlsplit(url).scheme not in ("http", "https"):
            raise ValueError("A Registrar is reached over http or https.")
        self.url, self.key, self.callback = url.rstrip("/"), key, callback
        self._transport = transport

    async def _send(self, method: str, body: bytes | None) -> httpx.Response:
        url = f"{self.url}{_PATH}"
        headers = fiki.sign_request(key=self.key, method=method, url=url, body=body)
        if body is not None:
            headers["Content-Type"] = "application/json"
        try:
            async with httpx.AsyncClient(timeout=TIMEOUT, transport=self._transport) as client:
                return await client.request(method, url, content=body, headers=headers)
        except httpx.HTTPError as failure:
            raise errors.REGISTRAR_UNAVAILABLE(url=self.url, cause=type(failure).__name__)

    def _refused(self, answer: httpx.Response):
        if answer.status_code >= 500:
            return errors.REGISTRAR_UNAVAILABLE(url=self.url,
                                                cause=f"it answered {answer.status_code}")
        try:
            code = str(answer.json().get("code", ""))
        except (ValueError, AttributeError):
            code = ""
        return errors.REGISTRAR_REFUSED(url=self.url, status=answer.status_code, code=code)

    async def subscribe(self, nonce: str) -> dict:
        """Subscribe under ``nonce``, which the Registrar puts in every batch it signs for this
        subscription and nothing else."""
        body = json.dumps({"callback": self.callback, "nonce": nonce}).encode()
        answer = await self._send("POST", body)
        if answer.status_code != 200:
            raise self._refused(answer)
        try:
            return answer.json()
        except ValueError:
            raise errors.REGISTRAR_UNAVAILABLE(url=self.url, cause="a malformed answer") from None

    async def unsubscribe(self) -> None:
        answer = await self._send("DELETE", None)
        if answer.status_code not in (204, 404):  # no subscription is what we wanted anyway
            raise self._refused(answer)
