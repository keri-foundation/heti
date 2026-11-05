"""heti's own receipting protocol, because neither of keripy's drivers will do (`this.i` @0wrjurj0).

Two things had to be true and neither is true of ``WitnessReceiptor`` or ``Receiptor``.

**It must complete at toad.** keripy accepts its own inception with witnesses designated and zero
receipts collected — measured: ``accepted`` true, ``wigs`` empty — so *incepted* and *witnessed* are
genuinely separate states, and once toad is satisfied the event HAS occurred and every external
party sees a valid event. What never arrives is keripy's notification: ``WitnessReceiptor.receiptDo``
loops until ``len(wigers) == len(wits)`` before it pushes its completion cue, with no threshold in
it. Waiting on that cue would make one unreachable witness look like a failed inception.

**It must be bounded in time.** ``Receiptor.receipt`` blocks per witness on
``while not client.responses: yield``, one witness at a time and forever. heti asks every witness at
once and stops at a deadline read from an injected clock.

This module holds what is said to a witness and how its answers are read. *When* it is said, and
the stragglers pursued after the caller has gone, belong to the lanes (`lanes.py`, @887nwptd,
@2895dm2h), which call into here.
"""

from __future__ import annotations

from keri.app import agenting
from keri.app.httping import CESR_ATTACHMENT_HEADER, CESR_CONTENT_TYPE, CESR_DESTINATION_HEADER
from keri.core import serdering
from keri.kering import MissingEntryError, SerializeError

DEFAULT_TIMEOUT = 30.0
"""Seconds to spend collecting receipts for one event before reporting it still pending.

Generous rather than tight. Missing the deadline is not a failure of the event — the KEL holds it
either way — so the cost of waiting longer is a slow call, while the cost of waiting too little is
a caller who believes an event is stuck when it was seconds from done.
"""


def receipts(hab, said: bytes | None = None) -> int:
    """How many witness receipts are held for one of this facet's events."""
    said = said if said is not None else hab.kever.serder.saidb
    return len(hab.db.wigs.get(keys=(hab.kever.prefixer.qb64b, said)))


def held(hab, said: bytes) -> dict:
    """The witness receipts held for one event, by the receipting witness's index."""
    return {wiger.index: wiger for wiger in hab.db.wigs.get(keys=(hab.kever.prefixer.qb64b, said))}


def submission(hab, sn: int) -> bytes:
    """One event with its signatures, as posted to a witness's ``/receipts``."""
    return bytes(hab.msgOwnEvent(sn=sn, framed=True))


def tally(hab, designated, said: bytes, *, to: str) -> tuple[bytes, frozenset]:
    """Every other witness's receipt for one event, for one witness, and their indices.

    Not an optimisation, and found the hard way. A witness that holds only its own receipt does not
    consider the event fully witnessed, and keripy's OOBI endpoint refuses to serve an identifier
    whose latest event is not — so a party whose receipts were never propagated is one nobody can
    be introduced to, however correct its KEL is. The controller is the only participant who sees
    every receipt, so distributing them is the controller's job.

    Returns empty bytes when there is nothing to tell. Best effort by construction: the receipts
    already establish the event, and a witness that misses this round is behind on somebody else's
    signature, not on the event itself.

    The receipt names the event at ``said``, never the latest. Under coalescing the next event can
    be written while a lane is between a witness's own receipt and this tally; labelling one event's
    signatures with the next one's sequence number sent a witness receipts for an event it did not
    hold yet, which keripy escrows and, once that event arrives by another path, never clears
    (found by row P2: the escrow walk grew with every such event).
    """
    from keri.core import eventing

    by_index = held(hab, said)
    others = {index: wiger for index, wiger in by_index.items()
              if index < len(designated) and designated[index] != to}
    if not others:
        return b"", frozenset()
    serder = hab.db.evts.get(keys=(hab.pre, said))
    message = bytearray()
    if serder.ked["t"] in ("icp", "dip"):
        message.extend(agenting.schemes(hab.db, eids=[designated[index] for index in others]))
    message.extend(eventing.messagize(
        serder=eventing.receipt(pre=hab.pre, sn=serder.sn, said=serder.said,
                                version=serder.pvrsn, kind=serder.kind),
        wigers=list(others.values()), framed=True, gvrsn=serder.pvrsn,
    ))
    return bytes(message), frozenset(others)


class Walk:
    """Find where a witness stopped: one past the latest event it receipted, a slice at a time.

    A witness designated mid-life has seen none of the KEL, and one that was down for a while has
    missed what happened meanwhile. An event that builds on history it does not hold is one it
    cannot validate and will not receipt, so toad would never be met and the cause would look like
    an unreachable witness. keripy's own drivers send history too, which is the reminder that it is
    a requirement of the protocol and not a nicety.

    Each event is read once, walking down. Which receipt index is this witness's depends on the
    witness set in force, which keripy stores only at establishment events, and its own lookup
    walks back to the prior one from every sequence number asked, so asking it at each step cost
    the square of the distance below a rotation (land p1.1). Instead the indices held for each
    event are kept until the walk reaches the establishment event that governs them, whose stored
    witness set says which index to look for. Walking down, only the newest event holding each
    index can be the answer, so that is all it keeps: memory bounded by the witnesses, never by
    the gap (land p2.1). Every step is O(1), so a lane can walk in slices of bounded cost off the
    AID lock (@3lpr76cd).

    Above the latest establishment event the set in force is the key state's own, so there the
    walk knows this witness's index from the start and stops at the first event holding it. That
    makes the walk cost the gap rather than the distance to the last rotation. It was the second:
    an issuer that had never rotated read its whole KEL, 40,000 events, in each of three lanes
    after every restart, and its first credential afterwards waited 25 s to be witnessed
    (bench-stock-2, @4jwqdpn2). The key state is trusted for this only from its own head down,
    never above it, where events after a recovery may belong to a superseded branch; only while it
    still names the establishment event it named when the walk began; and never past an
    unreadable event, which withdraws it as it withdraws everything read above it.
    """

    def __init__(self, witness: str, *, top: int) -> None:
        self.witness = witness
        self._top = top
        self.below = top
        """Every event from here up to ``top`` has been read."""
        self.found: tuple[int, bytes] | None = None
        self._latest: dict[int, tuple[int, bytes]] = {}
        """Per receipt index, one past the newest event read since the last establishment event
        that holds it, and that event's SAID."""
        self._seeded = False
        self._index: int | None = None
        """This witness's receipt index while the walk is above the latest establishment event
        and the key state vouches for what it reads, else ``None``."""
        self._vouched = None
        """The key state's latest establishment event when the walk began. A walk runs in slices
        off the AID lock, so a recovery can move it between two of them, and then nothing read
        before is attributable: the walk starts again from its top (land p1.1, p2.1)."""

    @property
    def done(self) -> bool:
        return self.found is not None or self.below == 0

    @property
    def result(self) -> tuple[int, bytes | None]:
        """One past the latest event receipted and its SAID as read with the receipt, or
        ``(0, None)`` when it receipted none. The SAID comes from the same reading as the receipt,
        so a lane that remembers the pair holds what the witness verifiably receipted."""
        return self.found or (0, None)

    def _restart(self) -> None:
        """Forget everything read, so the next step reads again from the top under a new seed."""
        self._seeded, self.below, self._latest, self._index = False, self._top, {}, None

    def step(self, hab, budget: int) -> None:
        """Read at most ``budget`` more events, walking down, stopping early on a find."""
        preb = hab.kever.prefixer.qb64b
        if self._seeded and hab.kever.lastEst != self._vouched:
            self._restart()
        if not self._seeded:
            self._seeded = True
            self._vouched = hab.kever.lastEst
            self._index = _seed(hab, self.witness, below=self.below)
        for sn in range(self.below - 1, max(self.below - budget, 0) - 1, -1):
            self.below = sn
            said = hab.db.kels.getLast(keys=preb, on=sn)
            serder = hab.db.evts.get(keys=(preb, said)) if said is not None else None
            if serder is None:
                # Unreadable, so possibly the rotation that governs the receipts read above it:
                # those can no longer be attributed to a witness and are dropped, which finds an
                # earlier point and resends history rather than omitting any (land p2.3, p3.1).
                self._latest = {}
                self._index = None
                continue
            said = _bytes(said)
            indices = held(hab, said)
            if hab.kever.lastEst != self._vouched:
                self._restart()  # moved mid-slice: the next step starts again from the top
                return
            if not serder.estive and self._index is not None and self._index in indices:
                self.found = (sn + 1, said)
                return
            for index in indices:
                self._latest.setdefault(index, (sn + 1, said))
            if not serder.estive:
                continue
            self._index = None
            designated = [prefixer.qb64 for prefixer in hab.db.wits.get(keys=(preb, said))]
            index = designated.index(self.witness) if self.witness in designated else None
            self.found = self._latest.get(index)
            self._latest = {}
            if self.found is not None:
                return


def _seed(hab, witness: str, *, below: int) -> int | None:
    """This witness's index in the set in force above the latest establishment event, when the
    walk starts no higher than one past the key state's head and that event reads, in full, as the
    key state records it; ``None`` when the walk must find the governing event for itself."""
    kever = hab.kever
    latest = kever.lastEst
    preb, said = kever.prefixer.qb64b, latest.d.encode()
    if below > kever.sner.num + 1 or latest.s >= below or said_at(hab, latest.s) != said:
        return None
    body = hab.db.evts.get(keys=(preb, said))
    if body is None or body.said != latest.d or body.sn != latest.s or not body.estive:
        return None  # land p1.2, p2.2: a pointer to the event, or another body, is not the event
    designated = [prefixer.qb64 for prefixer in hab.db.wits.get(keys=(preb, said))]
    return designated.index(witness) if witness in designated else None


def said_at(hab, sn: int) -> bytes | None:
    """The SAID of this facet's last event at ``sn``, or ``None`` when there is none."""
    said = hab.db.kels.getLast(keys=hab.kever.prefixer.qb64b, on=sn) if sn >= 0 else None
    return None if said is None else _bytes(said)


def _bytes(value) -> bytes:
    return value.encode() if isinstance(value, str) else bytes(value)


def event(hab, sn: int) -> bytes:
    """This facet's last event at ``sn`` with its attachments, read by itself.

    One at a time rather than the whole stretch a witness is missing, so an attempt against a
    witness that is down reads one event before its first POST fails, however long it has been
    down (@3lpr76cd). Found by sequence number and cloned at its own first-seen ordinal, which
    differs from the sequence number once a recovery has superseded anything. Empty when there is
    none, or when it cannot be cloned, which posts nothing.
    """
    said = said_at(hab, sn)
    fn = hab.db.fons.get(keys=(hab.pre, said)) if said is not None else None
    try:
        return bytes(hab.db.cloneEvtMsg(pre=hab.pre, fn=fn.num, dig=said)) if fn is not None else b""
    except (MissingEntryError, SerializeError):
        # keripy's own replay skips an event it cannot clone, missing or unserializable, and so
        # does this: an exception escaping here would end the lane's task for good (land p1.3,
        # p2.2).
        return b""


def requests(stream: bytes, *, dest: str):
    """Split a CESR stream into the HTTP requests keripy's witness endpoints take: one per message.

    The shape of keripy's ``httping.streamCESRRequests``, rebuilt because that helper writes into a
    hio client: the message body as JSON, its attachments in a header, and the destination named.
    """
    remaining = bytearray(stream)
    while remaining:
        serder = serdering.SerderKERI(raw=remaining)
        del remaining[:serder.size]
        attachment = bytearray()
        while remaining and remaining[0] != 0x7b:  # the next message's opening brace
            attachment.append(remaining[0])
            del remaining[:1]
        yield bytes(serder.raw), {
            "Content-Type": CESR_CONTENT_TYPE,
            CESR_ATTACHMENT_HEADER: attachment.decode("utf-8"),
            CESR_DESTINATION_HEADER: dest,
        }


def absorb(hab, body: bytes) -> None:
    """Parse whatever a witness answered, keeping the receipts and dropping everything else.

    Everything that is not a receipt is dropped on the floor without comment, and that is the
    contract rather than laziness: a witness answering 200 with nonsense has contributed nothing to
    the tally and there is nothing for a caller to do about it. The event is short of toad or it is
    not, and another honest witness settles that — which is the same reasoning that retired a code
    for an unverifiable receipt (@2mvzoq).
    """
    try:
        hab.psr.parseOne(bytearray(body))
    except Exception:
        # Measured at this pin: keripy's parser absorbs a malformed stream rather than raising,
        # which is the same property the consume half's replay already depends on. The guard
        # stays anyway, because "no exception escapes the driver" is a promise heti makes to its
        # callers and not one it should hold on somebody else's behaviour staying put.
        return
