"""The Observer's one loopback listener: the Registrar's batch callback and a verifier's
registry read (@9xdqkfzx).

Request threads never touch the lockbox: they hand the Observer's coroutines to the event loop the
lockbox lives on and wait for the answer.
"""

from __future__ import annotations

import asyncio
import base64
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import fiki

from heti.anchored.produce import errors

from .service import MalformedBatch

MAX_BATCH = 16 * 1024 * 1024
"""The largest batch read. A full batch carries every head the Registrar holds."""

RECEIVE_TIMEOUT = 120.0
"""How long a batch may take to judge: one KEL gather per issuer, within the recency bound."""

_BATCH_PATH = "/v1/observer/batch"
_REGISTRY_PATH = "/v1/observer/registry/"


class ObserverServer:
    def __init__(self, *, observer, registrar_aid: str, host: str, port: int, max_age: int,
                 clock=time.time) -> None:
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
                fiki.verify_request(method="POST", url=owner.callback, headers=dict(self.headers),
                                    body=body, max_age=owner.max_age,
                                    expected_aid=owner.registrar_aid)
            except fiki.FikiError:
                return self._refuse(401, errors.BATCH_UNAUTHENTICATED)
            try:
                batch = json.loads(body)
                report = asyncio.run_coroutine_threadsafe(
                    owner.observer.receive(batch, now=owner.clock()), loop,
                ).result(RECEIVE_TIMEOUT)
            except (ValueError, MalformedBatch):
                return self._refuse(400, errors.BATCH_MALFORMED)
            if report.get("ignored") == "old":
                return self._refuse(409, errors.BATCH_OLD)
            return self._reply(204)

        def do_GET(self) -> None:
            if not self.path.startswith(_REGISTRY_PATH):
                return self._reply(404, {"code": "e.state.missing.route.f"})
            regid = self.path[len(_REGISTRY_PATH):]
            chain = owner.observer.store.held(regid)
            if chain is None:
                return self._refuse(404, errors.OBSERVED_REGISTRY_UNKNOWN)
            _, arrived, gap = owner.observer.store.sequence()
            return self._reply(200, {"registry": regid, "chain": base64.b64encode(chain).decode(),
                                     "arrived": arrived, "gap": gap})

    return Handler
