"""Real witnesses, in process, for the length of a demo.

Not a mock and not a fake. ``indirecting.setupWitness`` stands up genuine witnesses — real HTTP,
real receipts, real escrow — as hio Doers under one scheduler, which is the same investment the
produce suite already made and for the same reason: a mock would be a second implementation of
keripy, and a bug shared between the mock and heti's expectations would hide in both
(`this.i` @4zqk7d).

**Why the demo needs them at all.** Parties learn each other by resolving an OOBI, and a witness
is what serves one. Three lockboxes that cannot resolve each other's identifiers cannot exchange
a credential, so there is no witnessless version of this story.

**What is deliberately not here.** The produce suite's harness puts a relay in front of every
witness so a test can make one slow, absent or broken. None of that belongs in a demo, and it
would arrive with unhappy paths that only tests exercise — carried into a package whose every
branch has to be covered. So the fault machinery stays in ``tests/produce/witnesses.py``, which
takes :func:`free_port` from here rather than keeping a second copy of it.
"""

from __future__ import annotations

import asyncio
import socket
import threading
from dataclasses import dataclass, field

from hio.base import doing
from keri.app import configing, habbing, indirecting, storing
from keri.core import signing
from keri.help import helping

__all__ = ["Witnesses", "free_port"]

_HANDED_OUT: set[int] = set()
_PORTS = threading.Lock()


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
class Witnesses:
    """A set of real witnesses under one hio scheduler, serving for as long as they are held.

    The scheduler runs on a background asyncio task, so the witnesses keep answering while the
    demo drives the screens on a thread of its own. That is the shape of the real world too: a
    witness and a wallet are different processes there, and different schedulers here.
    """

    count: int = 2
    aids: list[str] = field(default_factory=list)
    urls: dict[str, str] = field(default_factory=dict)
    _closers: list = field(default_factory=list)
    _mailboxes: list = field(default_factory=list)
    _doist: object = None
    _pump: object = None

    async def start(self) -> Witnesses:
        """Stand them up and wait for their HTTP servers to bind."""
        for which in range(self.count):
            name = f"wit{which}"
            port = free_port()
            url = f"http://127.0.0.1:{port}/"
            configuration = configing.Configer(name=name, base="", temp=True, reopen=True,
                                               clear=False)
            # A real witness advertises its own address through its config, and heti learns it
            # by resolving the OOBI — so nothing is seeded behind heti's back here either.
            configuration.put({name: {"dt": helping.nowIso8601(), "curls": [url]}})
            environment = habbing.Habery(
                name=name, base="", temp=True, cf=configuration,
                salt=signing.Salter(raw=name.encode().ljust(16, b"-")).qb64,
            )
            self._closers.append(environment)
            # setupWitness builds its own Mailboxer when it is not given one and never hands it
            # back, so nothing here could ever clear it. Owning it is what `mbx=` is for.
            mailbox = storing.Mailboxer(name=name, base=environment.base, temp=True)
            self._mailboxes.append(mailbox)
            self._doers(alias=name, environment=environment, mailbox=mailbox, port=port)
            aid = environment.habByName(name).pre
            self.aids.append(aid)
            self.urls[aid] = url
        self._doist = doing.Doist(tock=0.03125, doers=self._pending)
        self._doist.enter()
        self._pump = asyncio.create_task(self._serve())
        await asyncio.sleep(0.2)
        return self

    _pending: list = field(default_factory=list)

    def _doers(self, *, alias: str, environment, mailbox, port: int) -> None:
        self._pending.extend(indirecting.setupWitness(
            alias=alias, hby=environment, mbx=mailbox, tcpPort=free_port(), httpPort=port,
        ))

    async def _serve(self) -> None:
        while True:
            self._doist.recur()
            await asyncio.sleep(self._doist.tock)

    def oobi(self, aid: str) -> str:
        """The address a party would be handed out of band for one witness."""
        return f"{self.urls[aid]}oobi/{aid}/controller"

    async def stop(self) -> None:
        """Take them down, and leave nothing of theirs on disk."""
        self._pump.cancel()
        try:
            await self._pump
        except asyncio.CancelledError:
            pass
        self._doist.exit()
        for environment in self._closers:
            environment.close(clear=True)
        for mailbox in self._mailboxes:
            mailbox.close(clear=True)
