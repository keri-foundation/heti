"""A witness of one's own, serving for the length of a session and no longer.

A first experiment with heti needs a witness to point at, and there was nowhere to get one:
`mint` refuses a designated witness with no known endpoint (`this.i` @6rhk39t8), so an
identifier worth anything needs a real witness before it can exist at all. ``heti.demo``
already stands one up — real HTTP, real receipts, real escrow — so the capability was present
and unreachable except by running the whole demo. This module is what makes it reachable from
a session (`this.i` @0xdmh6tv).

**It is not a deployment, and the screen says so.** What it produces is an address to resolve,
and a warning: designating a witness is permanent, so an identifier minted against this one is
bound for the rest of its life to something that will not exist tomorrow.

**The lifetime is the hard part.** ``heti.tui.commands._finish`` bridges to the library's async
verbs with ``asyncio.run`` on the calling thread, so a loop — and everything scheduled on it —
lasts exactly as long as one typed line. A pool made inside a command dies with it. The demo
gets around this by owning the loop for the length of the run and pushing each act onto a
thread; a session cannot, because the person owns the foreground. So the arrangement is
inverted here: the session keeps the foreground, and the witness gets a thread with a loop of
its own that nothing else ever drives. Two schedulers, which is the shape the real world has
anyway — a witness and a wallet are different processes there.

Nothing in this module is imported by ``heti.demo``, and it imports ``heti.demo`` only from
inside a function: ``heti.demo``'s package body imports ``heti.tui.commands``, and
``heti.tui.commands`` imports this module, so a module-scope import would close a cycle.
"""

from __future__ import annotations

import asyncio
import atexit
import io
import sys
import threading
from typing import TextIO

from heti.tui import errors

__all__ = ["Witness"]

_SETTLING = 30.0
"""Seconds to let keripy spend binding a port before giving up on it.

Bounded on the witness's own thread rather than on the session's, which is the only place a
bound both ends the wait *and* winds the thread down. A timeout enforced by the waiting side
would hand a person their prompt back while leaving a wedged thread and no witness behind."""

_LEAVING = 10.0
"""Seconds to let it shut down in, on the way out."""

_NAMED = "heti-throwaway-witness"
"""The thread's name, so a stranded one is identifiable by anybody looking."""


def _pool():
    """keripy's witnesses, imported at the moment one is wanted rather than at import time.

    A seam as well as a lazy import: a test that needs a pool which refuses to start, or one
    that never binds, substitutes it here rather than binding a real socket to prove a
    refusal.
    """
    from heti.testing import TemporaryWitnesses

    return TemporaryWitnesses


class _Chatter:
    """Where keripy's announcements about itself go, and where nobody else's writing goes.

    ``TemporaryWitnesses._serve`` turns its scheduler inside ``contextlib.redirect_stdout``,
    which swaps ``sys.stdout`` for every thread rather than for one. In the demo the other thread was only
    ever the story's; in a session it is a person's. ``heti.tui.console``'s open prompt is
    ``input(prompt)``, which resolves ``sys.stdout`` at the instant it is called, so a prompt
    written inside one of those windows would land in the buffer and somebody would sit at a
    question nothing had ever shown them. That is not hypothetical — it happened to the demo's
    own hold prompt on 2026-08-22 (``heti/demo/delivery.py``).

    So the sink routes by thread. What the witness's own thread writes is keripy talking about
    itself, and is kept; what any other thread writes is heti talking to a person, and goes to
    the screen. Kept rather than dropped, because a line nobody can get back afterwards is a
    different bug from a line that was never on the screen.
    """

    def __init__(self, whose: int, through: TextIO) -> None:
        self._whose = whose
        self._through = through
        self._said = io.StringIO()

    def write(self, text: str) -> int:
        if threading.get_ident() == self._whose:
            return self._said.write(text)
        return self._through.write(text)

    def flush(self) -> None:
        """The screen's, always: nothing kept here is waiting on a flush to be readable."""
        self._through.flush()

    def getvalue(self) -> str:
        """What keripy said for itself — the shape ``TemporaryWitnesses.overheard`` reads."""
        return self._said.getvalue()


class Witness:
    """One real keripy witness, serving from a thread of its own until it is stopped.

    One rather than several: each costs a port, a temporary directory and an identifier, and
    a session experimenting with a single designation needs exactly one. Somebody who wants
    two wants a witness that outlives the session, which is a different thing to run.
    """

    def __init__(self) -> None:
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._ending: asyncio.Event | None = None
        self._settled = threading.Event()
        self._refusal: str | None = None
        self._witnesses = None
        self._through: TextIO | None = None

    # --- what a screen asks it ---

    @property
    def serving(self) -> bool:
        """Whether there is still a witness answering — the thread, which is the honest test."""
        return self._thread is not None

    @property
    def aid(self) -> str:
        """The witness's identifier: what `mint --witness` designates, permanently."""
        return self._witnesses.aids[0]

    @property
    def oobi(self) -> str:
        """The address a person hands to `witness`, which is what learns where it lives."""
        return self._witnesses.oobi(self.aid)

    @property
    def overheard(self) -> str:
        """Whatever keripy printed about itself, for whoever wants to look at it."""
        return self._witnesses.overheard

    # --- the two ends of its life ---

    def start(self) -> Witness:
        """Stand it up and wait for it to bind, or refuse with something a person can read.

        Registered with ``atexit`` on the way up, as a **backstop** rather than as the
        teardown. The teardown is :meth:`heti.tui.session.Session.close`, which both of the
        REPL's loops end at and which decides the order this comes down in. What
        ``atexit`` still covers is everything that never reaches a session teardown at all —
        an embedder driving ``run_line`` itself, above all — and it costs nothing to keep:
        :meth:`stop` unregisters it and is idempotent, so the explicit path and the process's
        own can both happen, in either order.
        """
        self._through = sys.stdout
        self._thread = threading.Thread(target=self._life, name=_NAMED, daemon=True)
        self._thread.start()
        self._settled.wait()
        if self._refusal is not None:
            # It has already returned by the time the refusal is readable — the join is what
            # makes "no thread was stranded" true rather than merely likely.
            self._thread.join(_LEAVING)
            self._thread = None
            raise errors.THROWAWAY_WITNESS_UNAVAILABLE(cause=self._refusal)
        atexit.register(self.stop)
        return self

    def stop(self) -> None:
        """Take it down and wait for it to go. Doing this twice is not an error.

        Idempotent on purpose: an explicit stop and the process's own teardown can both
        happen, in either order, and neither should have to know about the other.
        """
        atexit.unregister(self.stop)
        thread, self._thread = self._thread, None
        if thread is None:
            return
        self._loop.call_soon_threadsafe(self._ending.set)
        thread.join(_LEAVING)

    # --- the thread ---

    def _life(self) -> None:
        """The thread's whole job: one loop, held open from the first witness to the last.

        A daemon thread, so a keripy that wedges can never keep a person's terminal from
        exiting. :meth:`stop` joins it, so the ordinary path is still a complete teardown
        rather than an abandonment the interpreter tidies up.
        """
        asyncio.run(self._serving())

    async def _serving(self) -> None:
        """Bind, hand the result back across the thread, then serve until told to stop."""
        self._loop = asyncio.get_running_loop()
        self._ending = asyncio.Event()
        chatter = _Chatter(threading.get_ident(), self._through)
        try:
            self._witnesses = await asyncio.wait_for(
                _pool()(count=1, chatter=chatter).start(), _SETTLING
            )
        except TimeoutError:
            self._refusal = (f"nothing had finished binding after {_SETTLING:.0f} seconds, "
                             f"so heti stopped waiting for it")
        except Exception as failure:
            self._refusal = f"keripy would not stand one up ({failure})"
        finally:
            # Whatever happened, the session is waiting on this and must never wait forever.
            self._settled.set()
        if self._witnesses is None:
            return
        await self._ending.wait()
        await self._witnesses.stop()
