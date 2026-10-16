"""A stand-in for an enterprise's bakobo/watcher, speaking its v1 client read (@58m9nwx0).

bakobo/watcher is built on heti, so heti's suite cannot run the real service without a cycle. This
double serves the one route a verifier reads, with the contract the watcher's own design fixes
(watcher @05q2kqc4, @8zlvnr79): ``GET /v1/watcher/kel/{aid}?nonce=…``, the request signed by an
allow-listed client with fiki (RFC 9421, REQUEST_MINIMUM), and every answer, refusals included,
signed by the watcher's own key over the request it answers, covering RESPONSE_MINIMUM plus the
body's Content-Digest. The 200 body carries ``aid``, ``kel`` (base64 of a genus-pinned replay),
``state``, ``age``, ``attempt_age`` and ``witnesses``.

What it holds changes only when a test says so: :meth:`poll` fetches from the witnesses it was
given, standing in for a polling round; :meth:`hold` sets material and ages directly. A read never
fetches, which is the property the real watcher is built around (watcher @0r08wyf9).
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import fiki

from heti.anchored.consume import WitnessWatcher
from heti.anchored.consume.resolve import genusify

_NONCE = re.compile(r"[A-Za-z0-9_-]{16,64}")
_PROBLEM = {
    401: "e.id.invalid.request.sig.f",
    403: "e.grant.missing.client.f",
    404: "e.state.missing.watch.f",
}


@dataclass
class _Record:
    witnesses: tuple = ()
    """(witness AID, base URL) pairs a poll asks."""
    kel: bytes | None = None
    polled: float | None = None
    attempted: float | None = None


@dataclass
class WatcherDouble:
    """One watcher. ``clients`` are the fiki AIDs allowed to read; empty refuses every read."""

    clients: tuple = ()
    key: fiki.Key = field(default_factory=fiki.Key.generate)
    records: dict = field(default_factory=dict)
    refusals: dict = field(default_factory=dict)
    """aid -> (status, code): a refusal a test wants this AID's read to get instead."""
    tamper: str | None = None
    """How to spoil each answer: None, or ``"unsigned"``, ``"wrong-key"``, ``"stale-nonce"``,
    ``"other-aid"`` or ``"no-digest"``."""
    asked: list = field(default_factory=list)
    """Every AID a client read, in order — how a test sees that the watcher was asked."""
    clock: object = time.time
    poll_on_read: bool = False
    """Poll an enrolled AID before answering each read: a watcher whose interval is zero.

    The real watcher never does this (watcher @0r08wyf9). It is for rows that test what a verifier
    concludes from fresh material, not when the material arrives; the timing has rows of its own.
    """

    @property
    def aid(self) -> str:
        return self.key.aid

    # --- what a test does to it ---

    def enrol(self, aid: str, witnesses=()) -> None:
        self.records.setdefault(aid, _Record()).witnesses = tuple(witnesses)

    def hold(self, aid: str, stream: bytes, *, age: float | None = 0.0,
             attempt_age: float | None = None) -> None:
        """Hold ``stream`` for ``aid`` as though a poll succeeded ``age`` seconds ago."""
        now = self.clock()
        record = self.records.setdefault(aid, _Record())
        record.kel = genusify(stream)
        record.polled = None if age is None else now - age
        attempt = age if attempt_age is None else attempt_age
        record.attempted = None if attempt is None else now - attempt

    async def poll(self, aid: str) -> bool:
        """One polling round for ``aid``: ask each witness it was enrolled with, keep the union."""
        record = self.records[aid]
        record.attempted = self.clock()
        answers = []
        for witness, url in record.witnesses:
            asking = WitnessWatcher(aid=witness, url=url, timeout=2.0)
            try:
                answers.append((await asking.key_state(aid=aid)).stream)
            except Exception:
                continue
        if not answers:
            return False
        record.kel = b"".join(answers)
        record.polled = self.clock()
        return True

    def fail(self, aid: str) -> None:
        """A round that tried and got nothing: the attempt is newer than the success."""
        self.records[aid].attempted = self.clock()

    # --- serving ---

    def start(self) -> WatcherDouble:
        double = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                double._answer(self)

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def stop(self) -> None:
        self._server.shutdown()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}"

    def _answer(self, handler) -> None:
        url = f"{self.url}{handler.path}"
        parts = urlsplit(handler.path)
        headers = {name: value for name, value in handler.headers.items()}
        status, document = self._read(parts, headers, url)
        body = json.dumps(document, separators=(",", ":")).encode()
        nonce_url = url
        if self.tamper == "stale-nonce":
            nonce_url = re.sub(r"nonce=[^&]*", "nonce=" + "A" * 24, url)
        signer = fiki.Key.generate() if self.tamper == "wrong-key" else self.key
        out = {"Content-Type": "application/json" if status == 200
               else "application/problem+json"}
        if self.tamper != "unsigned":
            # A signature that leaves the body out: fiki will not sign a body it is not told to
            # digest, so the forger signs as though there were none and sends one anyway.
            signed = None if self.tamper == "no-digest" else body
            out |= fiki.sign_response(
                key=signer, status=status, headers=dict(out), body=signed,
                request=fiki.Request(method="GET", url=nonce_url, headers=headers),
                minimum=fiki.RESPONSE_MINIMUM)
        handler.send_response(status)
        for name, value in out.items():
            handler.send_header(name, value)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    def _read(self, parts, headers, url):
        segments = [part for part in parts.path.split("/") if part]
        if segments[:3] != ["v1", "watcher", "kel"] or len(segments) != 4:
            return 404, {"code": "e.state.missing.route.f"}
        aid = segments[3]
        nonce = parse_qs(parts.query).get("nonce", [""])[0]
        if not _NONCE.fullmatch(nonce):
            return 400, {"code": "e.input.format.nonce.f"}
        try:
            # A double serves whatever port it was given, so it declines the authority check.
            verdict = fiki.verify_request(method="GET", url=url, headers=headers, max_age=60,
                                          minimum=fiki.REQUEST_MINIMUM, authorities=None)
        except fiki.FikiError:
            return 401, {"code": _PROBLEM[401]}
        if verdict.aid not in self.clients:
            return 403, {"code": _PROBLEM[403]}
        self.asked.append(aid)
        if aid in self.refusals:
            status, code = self.refusals[aid]
            return status, {"code": code}
        record = self.records.get(aid)
        if record is not None and self.poll_on_read and record.witnesses:
            asyncio.run(self.poll(aid))
        if record is None:
            return 404, {"code": _PROBLEM[404]}
        if record.kel is None:
            return 409, {"code": "e.state.pending.poll.r"}
        now = self.clock()
        return 200, {
            "aid": "E" + "x" * 43 if self.tamper == "other-aid" else aid,
            "kel": base64.b64encode(record.kel).decode(),
            "state": {},
            "age": None if record.polled is None else now - record.polled,
            "attempt_age": None if record.attempted is None else now - record.attempted,
            "witnesses": {},
        }
