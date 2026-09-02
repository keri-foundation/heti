"""Holding a grant short of its threshold, and the replay protection that makes holding safe.

The seam @029hw48g opens. A group signing on separate devices produces a grant one member at a
time, and refusing the first one made the normal path an exception path — so heti holds it and
accumulates the rest onto it. What makes that safe rather than credulous is that an ``exn`` has no
self-ordering: a key event carries a sequence number, a prior digest and first-seen order, and an
exchange message carries none of it, which is the stated reason KRAM exists (keripy#934). So an
escrowed exn needs a monotonic timeliness cache, and this module is where heti gets one.

**It is keripy's ``Kramer``, not a second implementation.** It already holds the three tables this
job needs — ``kramPMKM`` for the message, ``kramPMKS`` for the signatures gathered so far, and
``kramPMSK`` for the sender's key state — and it drops the escrow if the sender rotates part-way
through. Writing heti's own monotonic cache was rejected: KRAM's specification is still moving, and
a second implementation is a divergence heti would own forever. The price of the choice is that
heti depends on KRAM being right, and it was not — two defects had to be fixed upstream before this
worked at all (WebOfTrust/keripy#1658 and #1661).

**Nothing runs between calls, still.** ``Kramer`` ships a ``Pruner``, an hio ``Doer`` on a
one-second period, and adopting it would put a background loop inside a library that has refused
one since `@8vhr5458`. The Doer's whole body is a clock read and two method calls, so
:func:`prune` makes them here, driven by the calls that already touch the escrow and by a verb a
caller can drive on whatever schedule it owns. Pruning late is safe in the direction that matters:
the whitepaper is explicit that monotonicity is what defeats replay and the window only bounds
memory, so an entry left unpruned refuses more rather than less.

**Held and refused both come back as ``None``, and they are not the same fact.** ``intake``
answers with the message when the threshold is met and ``None`` for everything else — escrowed,
too old, or dropped because the sender rotated part-way through. heti has to tell those apart,
because the first is a receipt waiting to happen and the rest are refusals. :func:`offer` reads
``kramPMKS`` afterwards to find out: signatures on file mean the message is being collected, and
nothing on file means this delivery bought nothing.
"""

from __future__ import annotations

import dataclasses

from keri.core.kraming import Kramer
from keri.help import helping

from . import errors

__all__ = ["RETENTION"]

RETENTION = 7200.0
"""Seconds a grant short of its threshold is held before it lapses.

Two hours, taken from the KRAM whitepaper's own long lag rather than invented, because that is the
number sized for people signing on separate devices rather than for machines. It is a security
parameter — how long this receiver will keep an unfinished exchange alive — so it belongs to the
caller, and a lockbox takes it at open.
"""

_DRIFT = 100
"""Milliseconds of clock drift the receiver allows ahead of itself."""

_SHORT = 2000
"""Milliseconds of lag for what cannot need to wait — a single-key sender, or a seal reference.
Only the multi-key path collects signatures, so only it uses the retention window."""

_EXCHANGE = 172800000
"""Milliseconds an exchange may stay open, the whitepaper's 48 hours. The outer bound on a
transaction rather than on one message, and a grant opens its own."""


class _Settings:
    """What ``Kramer`` reads its configuration from.

    keripy hands its own ``Configer`` here, which is a file. heti's settings are not a file and
    have no reason to become one: they are two constants and a number the caller passed, so this
    supplies them directly rather than writing them to disk to be read back.
    """

    def __init__(self, table: dict) -> None:
        self._table = table

    def get(self) -> dict:
        return self._table


def _caches(retention: float) -> dict:
    """The one cache type heti configures, as ``(d, sl, ll, xl, psl, pll, pxl)`` in milliseconds.

    A single catchall rather than a table per route, because heti offers ``Kramer`` exactly one
    kind of message and a per-route table would be configuration nobody could act on. The accept
    and prune lags are equal: they differ only to make reconfiguration safe, and a lockbox that
    never reconfigures mid-flight has nothing to stage.

    ``Kramer`` requires ``0 < sl <= ll <= xl``, so a retention shorter than the short lag is
    raised to it rather than refused — asking to hold a multi-key grant for less time than a
    single-key one is a contradiction, and clamping says so without a refusal nobody could act on.
    """
    held = max(int(retention * 1000), _SHORT)
    exchange = max(held, _EXCHANGE)
    return {"~": [_DRIFT, _SHORT, held, exchange, _SHORT, held, exchange]}


def _kramer(lockbox, retention: float) -> Kramer:
    """This lockbox's cache, built once and kept for the life of the lockbox.

    The tables live in the lockbox's own LMDB environment, so the cache is per home rather than
    per process — an escrow survives closing and reopening, which is the whole point when the
    other signer is a person who has gone home for the evening.
    """
    if lockbox._kramer is None:
        lockbox._kramer = Kramer(
            db=lockbox._hby.db,
            cf=_Settings({"kram": {"enabled": True, "caches": _caches(retention)}}),
            cues=[],
        )
    return lockbox._kramer


@dataclasses.dataclass(frozen=True)
class Offered:
    """What one delivery of a grant did to the escrow.

    ``complete`` is the only thing a caller branches on. The rest is what a held grant reports.
    """

    complete: bool
    """Whether the sender's threshold is now met, so the grant can be judged and receipted."""

    signed: tuple[str, ...]
    """The sender AID once anything of theirs is on file, empty when nothing accumulated. A tuple
    rather than a count because :class:`~heti.anchored.produce.ipex.HeldGrant` reports who signed,
    and for a group that is one AID however many members are behind it."""


def offer(*, lockbox, dom, sender: str, retention: float) -> Offered:
    """Give one delivery of a grant to the cache, and say what it did.

    Two preconditions, both established by ``admit`` before this is called and neither rechecked
    here: at least one signature by the sender verifies against key state gathered under the
    caller's recency, and that key state is on file. They are what make ``Kramer``'s own
    missing-attachment and missing-key-state failures unreachable from this seam, so there are no
    handlers for them — a grant signed by nobody is refused as a forgery before it gets here.

    So one delivery has exactly three outcomes. The threshold is met and the grant can be judged;
    it is short and now held; or the cache would not take it at all, which at this point can only
    mean it is older than the window is willing to hold, since everything else was settled above.
    """
    kramer = _kramer(lockbox, retention)
    kramer.reconcileConfig()
    prune(lockbox=lockbox, retention=retention)

    fields = {field.name: getattr(dom, field.name) for field in dataclasses.fields(dom)}
    fields.pop("serder")
    released = kramer.intake(dom.serder, fields)
    if released is not None:
        return Offered(complete=True, signed=(sender,))

    gathered = lockbox._hby.db.kramPMKS.get((sender, dom.serder.said))
    if gathered:
        return Offered(complete=False, signed=(sender,))
    raise errors.GRANT_TOO_OLD(aid=sender, seconds=round(retention))


def prune(*, lockbox, retention: float) -> None:
    """Release what has lapsed, on this call rather than on a timer (@029hw48g).

    ``Kramer.Pruner`` is an hio ``Doer`` on a one-second period and heti will not start one, so
    this is its body: the receiver's clock, and the two sweeps. Calling it more often than a timer
    would costs a pair of cursor scans over caches that are empty in the ordinary case.
    """
    kramer = _kramer(lockbox, retention)
    now = int(helping.nowUTC().timestamp() * 1000)
    kramer._pruneMessages(rdt_ms=now)
    kramer._pruneExchanges(rdt_ms=now)
