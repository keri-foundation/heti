"""Real witnesses, in process, for as long as a script, a test or a demo holds them.

Not a mock and not a fake. ``indirecting.setupWitness`` stands up genuine witnesses — real HTTP,
real receipts, real escrow — as hio Doers under one scheduler, which is the same investment the
produce suite already made and for the same reason: a mock would be a second implementation of
keripy, and a bug shared between the mock and heti's expectations would hide in both
(`this.i` @4zqk7d).

**Why this is public.** A lockbox will not mint against a witness it has no address for
(@6rhk39t8), so a first script against the anchored bundle needs a real witness before it can
make an identifier worth anything. This module used to live in ``heti.demo``, where nobody writing
that script would look; @5qnlx0wr made it a supported, test-only export of ``heti.testing`` under
a name that says what it is. The demo and the TUI's ``temp-witness`` (@0xdmh6tv) use this same
class, and ``heti.demo.witnesses`` re-exports it for the callers outside heti that import it there.

**What is deliberately not here.** The produce suite's harness puts a relay in front of every
witness so a test can make one slow, absent or broken. None of that belongs in a supported surface,
and it would arrive with unhappy paths that only tests exercise — carried into a package whose
every branch has to be covered. So the fault machinery stays in ``tests/produce/witnesses.py``
(tick 2rpm is not discharged by this module).
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import os
import secrets
import socket
import threading
from dataclasses import dataclass, field

from hio.base import doing
from keri.app import configing, habbing, indirecting, keeping, storing
from keri.core import signing
from keri.db import basing
from keri.help import helping
from keri.vdr import eventing as vdr_eventing

from heti.anchored import stores
from heti.anchored.produce import declaring
from heti.anchored.produce import errors as holder_errors

__all__ = ["TemporaryWitnesses", "free_port", "open_witness_stores"]

_HANDED_OUT: set[int] = set()
_PORTS = threading.Lock()


def open_witness_stores(*, name: str, cf, salt: str, temp: bool = True, head: str | None = None):
    """One witness's keystore, database and mailbox, mapped as heti maps every store (@990l7xgs).

    A witness keeps every event of every controller it witnesses, so its database fills at about
    the count that fills an issuer's own stores, and keripy's 100 MiB map stalled keri-bench's
    witnesses at 40,000 credentials. Its own function, rather than inline in
    :meth:`TemporaryWitnesses.start`, so that a copy of that loop which changes the port or the home still
    opens its stores here. ``head`` is the home of a witness that must survive a restart; without
    it the stores are keripy's temporary ones.
    """
    with stores.opening(basing.Baser, keeping.Keeper, storing.Mailboxer,
                        where=head or "a demo witness") as size:
        environment = habbing.Habery(name=name, base="", temp=temp, cf=cf, headDirPath=head,
                                     salt=salt)
        mailbox = None
        try:
            mailbox = storing.Mailboxer(name=name, base=environment.base, temp=temp,
                                        headDirPath=head)
            if head is not None:
                _demand_inside(head, environment.db, environment.ks, mailbox)
            for store in (environment.db, environment.ks, mailbox):
                stores.held(store, size)
        except BaseException:
            if mailbox is not None:
                mailbox.close(clear=temp)
            environment.close(clear=temp)
            raise
    return environment, mailbox


def _demand_inside(head: str, *opened) -> None:
    """Refuse stores keripy opened anywhere but where it puts them for ``head``.

    hio falls back to another directory when the one asked for is unusable, and a restartable
    witness that wrote there would not find its own state on the next start. Each store must be at
    exactly the path keripy composes for that home, ``~`` expanded and links resolved, and that path
    must stay inside the home, because a fallback can also land inside it and a name can climb out.
    """
    home = os.path.realpath(os.path.expanduser(head))
    for store in opened:
        expected = os.path.realpath(os.path.expanduser(
            os.path.join(head, type(store).TailDirPath, store.base, store.name)))
        if (os.path.realpath(store.path) != expected
                or os.path.commonpath([home, expected]) != home):
            raise holder_errors.FILESYSTEM_REFUSED(
                path=head, cause=f"a witness store would have been relocated to {store.path}")


def free_port() -> int:
    """A port nobody is using, released immediately so the caller can bind it.

    Never the same number twice in one process. Asking the OS for port 0 and closing leaves a
    window in which a second caller is handed a number the first has not bound yet, which with
    enough pools in one run stops being theoretical. Remembering what went out closes it for the
    case that happens, which is one process standing up several witnesses at once.
    """
    with _PORTS:
        while (port := _probe()) in _HANDED_OUT:
            pass
        _HANDED_OUT.add(port)
        return port


def _probe() -> int:
    """One port the OS says is free right now.

    Split out so the retry above is reachable in a test. The loop guards against the OS handing
    back a number a previous caller has not bound yet, which cannot be provoked on demand — and
    an unreachable branch is either untested or a pragma, neither of which is better than a seam.
    """
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


@dataclass
class TemporaryWitnesses:
    """Throwaway keripy witnesses, in this process, handing out the OOBIs a lockbox learns.

    Usage::

        async with TemporaryWitnesses(count=2) as witnesses:
            with Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
                designated = [await box.learn_witness(oobi=o) for o in witnesses.oobis]
                facet = await box.mint(witnesses=designated, toad=len(witnesses.oobis))
                ...

    Entering starts them and leaving stops them, including when the block raises. A caller that
    cannot use ``async with`` awaits :meth:`start` and :meth:`stop` itself. :attr:`oobis` is one
    OOBI per witness, in the order they were started.

    **These die with the process.** They are not a deployment, and an identifier designating one
    is bound to something that will not exist tomorrow: its witness set is written into its
    inception event permanently, so it can never be receipted again once these stop
    (@0xdmh6tv, @5qnlx0wr). Use them for tests, experiments and demos; designate a witness that
    somebody operates (``bakobo/witness``) for anything that has to outlive the run.

    Args:
        count: how many witnesses to stand up.

    The scheduler runs on a background asyncio task, so the witnesses keep answering while the
    caller does its own work on the same loop, or on a thread of its own. That is the shape of
    the real world too: a witness and a wallet are different processes there, and different
    schedulers here.
    """

    count: int = 2

    seed: bytes = field(default_factory=lambda: secrets.token_bytes(14))
    """This pool's own key material, from which each witness's salt is derived.

    Fresh per pool, and that is correctness rather than hygiene. The salt used to be derived
    from the witness's *name* alone — ``wit0`` padded out to sixteen bytes — so every pool in
    every process stood the same witness identity up on a different port. That was invisible
    while the only caller was a demo standing up one pool per run, and it stopped being
    invisible the moment a person could stand one up from a session: two sessions side by side
    were one identity at two addresses, and a lockbox that resolved both kept only the endpoint
    it learned last (found 2026-08-22, running `temp-witness` twice).

    Fourteen bytes here and two for the index below, which is exactly the sixteen a
    :class:`~keri.core.signing.Salter` takes — distinct *between* pools because the seed is,
    and distinct *within* one because the index is. Injectable, so a caller that genuinely
    wants the same witnesses twice can ask for them; nothing in heti does.
    """

    aids: list[str] = field(default_factory=list)
    urls: dict[str, str] = field(default_factory=dict)

    chatter: object = field(default_factory=io.StringIO)
    """Where whatever the witnesses say for themselves goes, which is not part of the story.

    keripy announces each witness from a Doer of its own — ``print("Witness", name, ":", pre)``
    in ``indirecting.WitnessStart.start`` — so those lines are written straight to stdout,
    outside the transcript machinery, and never pass the scrub (tick `4wg3`). That was harmless
    while the transcript was buffered and printed after the run: the lines landed before it and
    nothing compared them. The moment a run streams to a live console they land in the *middle*
    of the story carrying raw identifiers the rest of the transcript is careful to place.

    So the pool takes them. Unconditionally, in both modes, because they never reached the
    transcript in either — one path that keeps keripy's stdout out of heti's is worth more than
    a mode that has to remember to.

    A named seam rather than a private field, since 2026-08-22. ``heti.tui.throwaway`` passes a
    sink of its own here, which routes by thread so that the ``redirect_stdout`` below — a swap
    of a global, seen by every thread — cannot swallow a prompt a person is waiting at. Anything
    that answers ``write``, ``flush`` and ``getvalue`` will do; the default keeps the lines in a
    buffer, which is what :attr:`overheard` reads.
    """

    _closers: list = field(default_factory=list)
    _mailboxes: list = field(default_factory=list)
    _doist: object = None
    _pump: object = None

    @property
    def overheard(self) -> str:
        """What the witnesses printed, for whoever wants to look at it."""
        return self.chatter.getvalue()

    @property
    def oobis(self) -> tuple[str, ...]:
        """One OOBI per witness, in the order they were started; empty until :meth:`start`."""
        return tuple(self.oobi(aid) for aid in self.aids)

    async def __aenter__(self) -> TemporaryWitnesses:
        return await self.start()

    async def __aexit__(self, kind, value, traceback) -> None:
        await self.stop()

    async def start(self) -> TemporaryWitnesses:
        """Stand them up, wait for their HTTP servers to bind, and return this pool."""
        stores.map_size()  # a size that is not one refuses before anything is opened (@990l7xgs)
        for which in range(self.count):
            name = f"wit{which}"
            port = free_port()
            url = f"http://127.0.0.1:{port}/"
            configuration = configing.Configer(name=name, base="", temp=True, reopen=True,
                                               clear=False)
            # A real witness advertises its own address through its config, and heti learns it
            # by resolving the OOBI — so nothing is seeded behind heti's back here either.
            configuration.put({name: {"dt": helping.nowIso8601(), "curls": [url]}})
            environment, mailbox = open_witness_stores(
                name=name, cf=configuration,
                salt=signing.Salter(raw=self.seed + which.to_bytes(2, "big")).qb64)
            self._closers.append(environment)
            # setupWitness builds its own Mailboxer when it is not given one and never hands it
            # back, so nothing here could ever clear it. Owning it is what `mbx=` is for.
            self._mailboxes.append(mailbox)
            self._doers(alias=name, environment=environment, mailbox=mailbox, port=port)
            hab = environment.habByName(name)
            # A witness that dies with this process is laboratory infrastructure by
            # construction, so it says so on the wire rather than leaving heti to know it out of
            # band (@0uq4v4fg). Parsed through the witness's own parser, which is what stores the
            # signed reply it will replay to anybody who resolves it.
            hab.psr.parse(bytearray(hab.makeDeclTags(tags=[declaring.TESTNET])))
            self.aids.append(hab.pre)
            self.urls[hab.pre] = url
        self._doist = doing.Doist(tock=0.03125, doers=self._pending)
        with contextlib.redirect_stdout(self.chatter):
            self._doist.enter()
        self._pump = asyncio.create_task(self._serve())
        await asyncio.sleep(0.2)
        return self

    _pending: list = field(default_factory=list)

    def _doers(self, *, alias: str, environment, mailbox, port: int) -> None:
        # setupWitness opens a registry store of its own, so it is sized while it opens and held
        # once the doer that owns it is in hand (@990l7xgs).
        with stores.opening(vdr_eventing.Reger, where=environment.base or alias) as size:
            doers = indirecting.setupWitness(
                alias=alias, hby=environment, mbx=mailbox, tcpPort=free_port(), httpPort=port,
            )
        for doer in doers:
            if isinstance(getattr(doer, "baser", None), vdr_eventing.Reger):
                stores.held(doer.baser, size)
        self._pending.extend(doers)

    async def _serve(self) -> None:
        """Turn the scheduler, with whatever the witnesses print going into `chatter`.

        Around the ``recur`` rather than around the whole run: ``redirect_stdout`` swaps a
        global, and the window it is swapped for should be exactly the code that is not heti's.
        Nothing of heti's writes through ``sys.stdout`` by name — a console holds the stream it
        was built over — so the swap cannot reach a screen even during that window.
        """
        while True:
            with contextlib.redirect_stdout(self.chatter):
                self._doist.recur()
            await asyncio.sleep(self._doist.tock)

    def oobi(self, aid: str) -> str:
        """The address a party would be handed out of band for one witness."""
        return f"{self.urls[aid]}oobi/{aid}/controller"

    async def stop(self) -> None:
        """Take them down, and leave nothing on disk that was only ever temporary.

        Each store is cleared by what it is, not by one flag for the pool: a temporary one goes,
        and one opened under a home the caller supplied stays, because that home is what lets the
        witness restart holding what it held. keri-bench's restartable witnesses subclass this
        pool, and while this cleared everything a witness stopped gracefully came back empty
        (bench-stock-2, keri-bench tick ``~5thx``). ``Habery.close`` already clears its temporary
        stores whatever it is told, so it is told nothing.
        """
        self._pump.cancel()
        try:
            await self._pump
        except asyncio.CancelledError:
            pass
        self._doist.exit()
        for environment in self._closers:
            environment.close()
        for mailbox in self._mailboxes:
            mailbox.close(clear=mailbox.temp)
