"""The Observer's one loopback listener: the Registrar's batch callback and a verifier's
registry read (@9xdqkfzx).

Request threads never touch the lockbox: they hand the Observer's coroutines to the event loop the
lockbox lives on and wait for the answer.
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import fiki

from heti.anchored.produce import errors
from heti.anchored.produce.observed import sign_answer

from .registrar import PAGE_SIZE
from .service import _REGID, MalformedBatch

MAX_BATCH = PAGE_SIZE
"""The largest body read, a batch or one page of one; the subscription declares it, so a larger
batch arrives in pages (@8n6c2cl4)."""

ACCEPT_TIMEOUT = 5.0
"""The callback waits for bounded admission, never for KEL gathering or TEL judgment."""

_BATCH_PATH = "/v1/observer/batch"
_REGISTRY_PATH = "/v1/observer/registry/"

LOOPBACK = ("127.0.0.1", "::1", "localhost")
"""The only hosts the Observer listens on: its read answers a verifier on the same machine."""

_NONCE = re.compile(r"[A-Za-z0-9_-]{16,64}")
# _REGID: a registry identifier is a qb64 SAID: base64url, and 128 characters covers the longest
# digest code. Bounded and shaped before the store sees it, as the nonce beside it is (@43yrwwmz).
# Defined beside the Observer's retry, which holds names to the same shape.


class ObserverServer:
    def __init__(self, *, observer, registrar_aid: str, host: str, port: int, max_age: int,
                 clock=time.time) -> None:
        if host not in LOOPBACK:
            raise ValueError(f"The Observer listens on loopback only ({', '.join(LOOPBACK)}), "
                             f"not {host!r}.")
        self.observer, self.registrar_aid, self.max_age = observer, registrar_aid, max_age
        self.host, self.port, self.clock = host, port, clock
        self._server = None

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def callback(self) -> str:
        """The URL the Registrar posts batches to, which is also what they are signed for."""
        return f"{self.url}{_BATCH_PATH}"

    def start(self) -> None:
        """Serve on a thread; the calling coroutine's loop runs the Observer's work."""
        loop = asyncio.get_running_loop()
        self._server = ThreadingHTTPServer((self.host, self.port), _handler(self, loop))
        self.port = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, daemon=True,
                         name="observer-http").start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def _handler(owner: ObserverServer, loop):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:  # the Observer logs outcomes, not requests
            return

        def _reply(self, status: int, document: dict | None = None) -> None:
            body = b"" if document is None else json.dumps(document).encode()
            self.send_response(status)
            if document is not None:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _refuse(self, status: int, entry) -> None:
            self._reply(status, {"code": entry.code, "error": entry.title})

        def send_error(self, code, message=None, explain=None) -> None:
            """Refusals the HTTP layer makes itself are coded JSON too."""
            self.close_connection = True
            if code == 501:  # a method the Observer does not serve
                self.send_response(405)
                self.send_header("Allow", "GET, POST")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._reply(code, {"code": errors.BATCH_MALFORMED.code, "error": "unreadable"})

        def do_POST(self) -> None:
            if self.path != _BATCH_PATH:
                return self._reply(404, {"code": "e.state.missing.route.f"})
            try:
                length = int(self.headers.get("Content-Length") or "")
            except ValueError:
                length = -1
            if not 0 < length <= MAX_BATCH:
                return self._refuse(400, errors.BATCH_MALFORMED)
            body = self.rfile.read(length)
            try:
                # authorities=None, stated rather than omitted (fiki @524c8qgv): the URL verified
                # is this observer's own configured callback, never the received Host, so the
                # signed @authority is bound to it by construction and a batch signed for another
                # service fails the signature (@5gs7jyj9).
                fiki.verify_request(method="POST", url=owner.callback, headers=dict(self.headers),
                                    body=body, max_age=owner.max_age, authorities=None,
                                    expected_aid=owner.registrar_aid)
            except fiki.FikiError:
                return self._refuse(401, errors.BATCH_UNAUTHENTICATED)
            try:
                batch = json.loads(body)
                report = asyncio.run_coroutine_threadsafe(
                    owner.observer.enqueue(batch, now=owner.clock(), size=len(body)), loop,
                ).result(ACCEPT_TIMEOUT)
            except (ValueError, MalformedBatch):
                return self._refuse(400, errors.BATCH_MALFORMED)
            if report.get("ignored") == "old":
                return self._refuse(409, errors.BATCH_OLD)
            if report.get("ignored") in ("foreign", "superseded"):
                return self._refuse(409, errors.BATCH_FOREIGN)
            if report.get("busy"):
                return self._refuse(503, errors.BATCH_BACKLOG)
            return self._reply(204)

        def do_GET(self) -> None:
            parts = urlsplit(self.path)
            if not parts.path.startswith(_REGISTRY_PATH):
                return self._reply(404, {"code": "e.state.missing.route.f"})
            nonces = parse_qs(parts.query).get("nonce", [])
            regid = parts.path[len(_REGISTRY_PATH):]
            if len(nonces) != 1 or not _NONCE.fullmatch(nonces[0]) or not _REGID.fullmatch(regid):
                return self._refuse(400, errors.READ_MALFORMED)
            snapshot = owner.observer.store.snapshot(regid)
            if snapshot is None:
                return self._refuse(404, errors.OBSERVED_REGISTRY_UNKNOWN)
            chain, arrived, gap = snapshot
            return self._reply(200, sign_answer(owner.observer.store.key(), {
                "registry": regid, "chain": base64.b64encode(chain).decode(),
                "arrived": arrived, "gap": gap, "nonce": nonces[0]}))

    return Handler
