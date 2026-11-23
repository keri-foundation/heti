"""Real witnesses, in process — the whole investment of this tranche.

Not a mock. keripy's ``indirecting.setupWitness`` stands up a genuine witness — real HTTP, real
receipts, real escrow — as hio Doers, and keripy's own ``test_agenting`` drives three of them that
way. Measured on this box: two witnesses on loopback, a controller designating both at toad 2,
inception receipted 2 of 2 and a rotation receipted 2 of 2, in under a second with no daemon and no
container. Docker stays available and unused; a container earns its place only when a witness must
outlive a test process, which nothing here needs.

A mock would be a second implementation of keripy, and a bug shared between the mock and heti's
expectations would hide in both (`this.i` @4zqk7d). So the only thing here that is not keripy is a
**relay**: a transparent TCP forwarder in front of each witness, which is how a test makes one slow,
absent or broken without asking keripy to pretend. Every posture the plan needs — all up, one down,
slow, none designated — is a relay mode, so the witnesses themselves are always genuine and always
correct.

The relay also solves the endpoint problem honestly. A real witness advertises its own URL through
its config file, and heti learns it by resolving the OOBI (@6rhk39t8); here the URL the witness
advertises is the relay's, so the discovery path under test is the production one and nothing is
seeded behind heti's back.
"""

from __future__ import annotations

import asyncio
import socket
import threading
import time
from dataclasses import dataclass, field

from hio.base import doing
from keri.app import configing, habbing, indirecting, storing
from keri.core import signing
from keri.help import helping

PASS = "pass"
"""Forward everything, promptly. What a healthy witness looks like."""

DROP = "drop"
"""Accept the connection and close it. A witness that is down, from the client's point of view."""

SLOW = "slow"
"""Forward after a delay, so a driver's timeout is reachable without a real wait."""

REFUSE = "refuse"
"""Answer every request 503. A witness that is up and declining (plan row W5)."""

GARBAGE = "garbage"
"""Answer 200 with bytes that are not CESR at all (plan row W6)."""

CANNED = "canned"
"""Answer 200 with whatever ``Relay.body`` holds — for material no real witness would serve."""

_REFUSAL = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
_NONSENSE_BODY = b"this is not CESR and never was"
_NONSENSE = (b"HTTP/1.1 200 OK\r\nContent-Type: application/cesr\r\n"
             b"Content-Length: " + str(len(_NONSENSE_BODY)).encode() + b"\r\n"
             b"Connection: close\r\n\r\n" + _NONSENSE_BODY)


def _served(body: bytes, stamp: str | None = None) -> bytes:
    """One HTTP 200 carrying ``body`` as CESR, for the cases a real witness cannot produce.

    ``stamp`` writes a ``Date`` header verbatim, which is the only way a test can hand the courier
    a host whose clock is wrong. A real witness always sends one — hio's WSGI responder fills it in
    from its own clock when the application did not (``hio/core/http/serving.py:355``) — and it is
    always right, because it is this process's clock. Omitting it is a posture too: a response with
    no ``Date`` at all is what an intermediary that strips headers looks like.
    """
    dated = b"Date: " + stamp.encode() + b"\r\n" if stamp is not None else b""
    return (b"HTTP/1.1 200 OK\r\nContent-Type: application/cesr\r\n" + dated +
            b"Content-Length: " + str(len(body)).encode() + b"\r\n"
            b"Connection: close\r\n\r\n" + body)


_HANDED_OUT: set[int] = set()
_PORTS = threading.Lock()


def free_port() -> int:
    """A port nobody is using, released immediately so the caller can bind it.

    Never the same port twice in one process. Asking the OS for port 0 and then closing leaves a
    window in which a second caller can be handed the number the first has not bound yet — which
    with enough pools in one run stops being theoretical and starts being a suite that fails
    somewhere different every time. Remembering what was handed out closes the window for the case
    that actually happens, which is one pytest process spinning up many witnesses.
    """
    with _PORTS:
        while True:
            probe = socket.socket()
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
            probe.close()
            if port not in _HANDED_OUT:
                _HANDED_OUT.add(port)
                return port


ATTEMPTS = 8
"""How many times a witness tries for a pair of ports before giving up.

A retry is what makes the suite survive contention it does not control (tick 52jp). ``free_port``
asks the OS for a port and closes the socket so the caller can bind it, which leaves a window
somebody else can take it in — and the somebody else is usually another xdist worker in the same
run, since ``-n auto`` means every invocation is several processes and ``free_port`` only
remembers what it handed out within one of them. Eight is far more than the observed rate needs
and still fails rather than looping if a box is genuinely out of ports."""


def _witness_doers(name, environment, mailbox, relay):
    """Stand one witness up, retrying the port race rather than dying of it.

    ``setupWitness`` raises ``RuntimeError`` when it cannot bind, which is the whole signal
    needed: try again with fresh numbers. Retrying here rather than partitioning ports per worker
    covers the cases partitioning does not — a second pytest run, a worktree, anything else on the
    box — and those are the ones that produced the confusing failures, because the error surfaces
    at fixture setup naming a port and reads like a broken test rather than contention.

    The relay is repointed only on success, so what a test talks to is always a witness that
    really bound. One honest cost: if the TCP listener bound and the HTTP one did not, the first
    is left open for the life of the process, because ``setupWitness`` hands nothing back to close
    on the way out. That leaks a port per retry in a harness that retries almost never.
    """
    for attempt in range(ATTEMPTS):
        http = free_port()
        try:
            doers = indirecting.setupWitness(alias=name, hby=environment, mbx=mailbox,
                                             tcpPort=free_port(), httpPort=http)
        except RuntimeError:
            if attempt == ATTEMPTS - 1:
                raise
            continue
        relay.target = http
        return doers
    raise AssertionError("unreachable: the last attempt either returns or raises")


@dataclass
class Relay:
    """A transparent TCP forwarder in front of one witness, with a switch on it.

    It stays listening in every mode, including ``DROP``. A witness that accepts a connection and
    then says nothing is a real failure — it is what a hung process or a black-holing firewall looks
    like — and it keeps the port stable, so a test can bring a witness back up for a retry without
    racing to rebind.
    """

    target: int
    mode: str = PASS
    delay: float = 0.5
    body: bytes = b""
    stamp: str | None = None
    """The ``Date`` a ``CANNED`` answer carries, or ``None`` to send none at all.

    A witness in this process shares the test's clock, so the only way to observe a host whose
    clock is adrift is to say what it claims the time is.
    """

    port: int = 0
    server: object = None
    fail_after: int | None = None
    """Connections to serve before going dark, or ``None`` to keep serving.

    Models a host that disappears part-way through an exchange, which is the only way to reach the
    branches that run *between* two fetches to the same place — a bootstrap that succeeded followed
    by a follow-up that cannot.
    """

    handlers: set = field(default_factory=set)
    """The connections being served, so stopping does not wait out a slow one's delay."""

    served: int = 0
    """Connections handled since a test last zeroed it — how a test sees *who was asked*.

    Corroboration is about reaching a set rather than reaching one endpoint, and nothing in a
    resolution's return value says which witnesses were consulted. Counting at the relay observes
    that from outside heti, without heti having to report on itself.
    """

    async def start(self) -> Relay:
        self.server = await asyncio.start_server(self._serve, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def stop(self) -> None:
        self.server.close()
        for handler in list(self.handlers):
            handler.cancel()
        await self.server.wait_closed()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/"

    async def _serve(self, reader, writer) -> None:
        handler = asyncio.current_task()
        self.handlers.add(handler)
        try:
            await self._handle(reader, writer)
        except asyncio.CancelledError:
            writer.close()
        finally:
            self.handlers.discard(handler)

    async def _handle(self, reader, writer) -> None:
        self.served += 1
        if self.mode == DROP or (self.fail_after is not None and self.served > self.fail_after):
            writer.close()
            return
        if self.mode in (REFUSE, GARBAGE, CANNED):
            await reader.read(65536)  # let the client finish sending before answering it
            if self.mode == CANNED:
                writer.write(_served(self.body, self.stamp))
            else:
                writer.write(_REFUSAL if self.mode == REFUSE else _NONSENSE)
            await writer.drain()
            writer.close()
            return
        if self.mode == SLOW:
            await asyncio.sleep(self.delay)

        try:
            upstream_reader, upstream_writer = await asyncio.open_connection("127.0.0.1",
                                                                            self.target)
        except OSError:  # pragma: no cover — the witness is in this process and is always up
            writer.close()
            return

        await asyncio.gather(
            self._pump(reader, upstream_writer),
            self._pump(upstream_reader, writer),
            return_exceptions=True,
        )

    @staticmethod
    async def _pump(reader, writer) -> None:
        try:
            while chunk := await reader.read(65536):
                writer.write(chunk)
                await writer.drain()
        finally:
            writer.close()


@dataclass
class Pool:
    """A set of real witnesses, each behind its own relay, under one hio scheduler.

    The scheduler runs on a background asyncio task for the lifetime of the pool, so the witnesses
    keep serving while the code under test drives a scheduler of its own. That is the shape of the
    real world too: heti's Doist and a witness's Doist are different processes there, and different
    tasks here.
    """

    count: int = 2
    seeds: tuple[str, ...] | None = None
    relays: dict = field(default_factory=dict)
    aids: list = field(default_factory=list)
    _closers: list = field(default_factory=list)
    _mailboxes: list = field(default_factory=list)
    _doist: object = None
    _pump: object = None

    async def start(self) -> Pool:
        names = [f"wit{which}" for which in range(self.count)]
        relays = {name: await Relay(target=0).start() for name in names}

        doers = []
        for index, name in enumerate(names):
            configuration = configing.Configer(name=name, base="", temp=True, reopen=True,
                                               clear=False)
            configuration.put({name: {"dt": helping.nowIso8601(),
                                      "curls": [relays[name].url]}})
            environment = habbing.Habery(
                name=name, base="", temp=True, cf=configuration,
                salt=signing.Salter(raw=name.encode().ljust(16, b"-")).qb64,
            )
            self._closers.append(environment)
            if self.seeds is not None:
                # Keep this seed import in the test harness. Production mint has no seed API.
                environment.makeHab(name=name, transferable=False,
                                    secrecies=[[self.seeds[index]]])
            # setupWitness builds its own Mailboxer when none is given, keeps it behind a
            # ForwardHandler and a Respondant, and never hands it back — so nothing the pool can
            # reach would ever clear its temp directory. Owning it here is what `mbx=` is for.
            mailbox = storing.Mailboxer(name=name, base=environment.base, temp=True)
            self._mailboxes.append(mailbox)
            doers.extend(_witness_doers(name, environment, mailbox, relays[name]))
            self.aids.append(environment.habByName(name).pre)
            self.relays[environment.habByName(name).pre] = relays[name]

        self._doist = doing.Doist(tock=0.03125, doers=doers)
        self._doist.enter()
        self._pump = asyncio.create_task(self._serve())
        await asyncio.sleep(0.2)  # let the HTTP servers finish binding before anyone asks
        return self

    async def _serve(self) -> None:
        while True:
            self._doist.recur()
            await asyncio.sleep(self._doist.tock)

    async def stop(self) -> None:
        self._pump.cancel()
        try:
            await self._pump
        except asyncio.CancelledError:
            pass
        self._doist.exit()
        for relay in self.relays.values():
            await relay.stop()
        for environment in self._closers:
            environment.close(clear=True)
        for mailbox in self._mailboxes:
            mailbox.close(clear=True)

    # --- what a test says to it ---

    def oobi(self, aid: str) -> str:
        """The OOBI a caller would be handed out of band, pointing at the relay."""
        return f"{self.relays[aid].url}oobi/{aid}/controller"

    def set(self, aid: str, mode: str, *, delay: float = 0.5, body: bytes = b"",
            stamp: str | None = None, fail_after: int | None = None) -> None:
        """Change one witness's posture. Takes effect on the next connection."""
        self.relays[aid].mode = mode
        self.relays[aid].delay = delay
        self.relays[aid].body = body
        self.relays[aid].stamp = stamp
        self.relays[aid].fail_after = fail_after

    def declare(self, aid: str, tags) -> None:
        """Have one witness sign a ``/decl/tags`` declaration about itself.

        Through the witness's own parser rather than by writing its database, because that is the
        path a real declaration takes: the reply is signed, verified against the witness's own
        key and stored under BADA, and only then does the witness have anything to replay to
        whoever resolves it. Writing the record directly would prove that heti can read a store
        rather than that a witness can make a statement.
        """
        environment = next(held for held in self._closers if aid in held.habs)
        hab = environment.habs[aid]
        hab.psr.parse(bytearray(hab.makeDeclTags(tags=list(tags))))

    def receipts_seen_by(self, aid: str, *, controller: str) -> int:
        """How many of ``controller``'s events this witness accepted, from its own database.

        A witness receipts an event by accepting it into first-seen order, so replaying that
        controller's first-seen log out of *this witness's* database counts what the witness
        actually did. ``witnessing.receipts`` answers a different question — how many receipts the
        controller gathered onto its own KEL — and only this one is evidence from outside heti.

        Scoped to a controller. The earlier shape took the witness alone and counted every
        first-seen event in its database, which included the witness's own inception, and it called
        ``Baser.getFelItemAllPreIter``, which the pinned keripy no longer has: any caller got an
        ``AttributeError`` rather than a count. ``clonePreIter`` is the replay keripy documents.
        """
        environment = next(
            held for held in self._closers if aid in held.habs
        )
        return sum(1 for _ in environment.db.clonePreIter(pre=controller))

    def wigs_seen_by(self, aid: str, *, controller: str, said: str) -> int:
        """How many witness receipts this witness holds for one of ``controller``'s events.

        Read from the witness's own database, so it is evidence of propagation from outside heti:
        a witness that holds every co-witness's receipt is one that considers the event fully
        witnessed and will serve it.
        """
        environment = next(held for held in self._closers if aid in held.habs)
        return len(environment.db.wigs.get(keys=(controller.encode(), said.encode())))


async def settle(seconds: float = 0.4) -> None:
    """Give the witnesses' scheduler a few turns, for the rare test that must wait on them."""
    await asyncio.sleep(seconds)


def deadline_clock(*stops):
    """A clock that reports the times given, then stays at the last one.

    Receipting is bounded by a timeout, so the timeout has to be reachable without a real wait.
    Passing ``now()`` in is what the consume half's ``Verifier`` already does, and it is why nothing
    here patches ``datetime`` (plan §2.2).
    """
    remaining = list(stops)

    def clock():
        return remaining.pop(0) if len(remaining) > 1 else remaining[0]

    return clock


def real_clock():
    return time.monotonic()
