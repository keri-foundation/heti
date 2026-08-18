"""The opt-in courier: a transport adapter, and every act is a call the caller made (@2lgh9zx2).

Optional, off by default, and constructed by the caller rather than held by a lockbox
(`@3k0l2kdk`). **Nothing polls, nothing runs between calls, and closing a lockbox stops nothing
because nothing was started** — which is why there is no ``start``, no ``stop`` and no ``close``
here. The absence of a lifecycle is the statement, and `tests/produce/test_courier.py` guards it
three ways at once: a relay's connection counter across real wall-clock, this module's own source,
and its import graph. A negative invariant guarded one way rots.

**A delivery is exactly as trusted as a file, and that is the load-bearing decision.** The courier
checks that a frame off a mailbox is a message and nothing more — not its route, not a roster, not a
signature — because anybody whose key history a witness knows can leave bytes in your mailbox, and
the ``/fwd`` envelope is signed by its own sender rather than vouching for what it carries. So what
comes back is bytes, and ``review``, ``join`` and ``assemble`` do every check they already do for
bytes a caller carried by hand. A courier that checked routes or rosters would become a privileged
path by increments: arriving through it would come to mean something arriving by hand did not, and
`@3k0l2kdk`'s "anything reachable only through it would be a design error" would be violated in
spirit while the bytes still matched.

**The bytes are the same bytes.** What goes on the wire is exactly what the ceremony verb returned,
and what comes off it is exactly what the manual path reads — the artifact rides whole inside the
envelope and is recovered whole, so the only thing the courier adds is the genus pin every heti
artifact opens with (@4ixjgb). Measured 2026-08-18 end to end against a real witness.

**No retry and no scheduling on the caller's behalf.** A failed delivery is a fact the caller must
see; hiding it is how a courier becomes the loop `@8vhr5458` refused, one convenience at a time. So
a witness that does not answer raises, once, and the caller decides what to do about it.

Three measurements shaped what is here, and each of them is a way this could have shipped broken.

**A forwarding envelope must be v1 in the body and v2 in its counters.** ``specialExchange`` is
v1-only and endorses with v1 attachment groups, while the fork's default protocol is v2 and a
witness stood up by ``indirecting.setupWitness`` therefore runs a v2 parser. A v1-coded stream
reaches ``HttpEnd`` and is answered 204 and then silently dropped, because the parser never routes
it to the ``Exchanger`` at all. So :func:`_enveloped` takes the v1 body ``specialExchange`` builds
and puts v2 signature and pathed-material groups around it, and builds the pathed group itself
rather than taking the v1 one that comes back.

**A witness verifies a forwarding envelope against the SENDER's key state, and escrows what it
cannot verify.** A party whose witnesses differ from the recipient's is a stranger to the mailbox it
is writing to, and its first send answers 204 and delivers nothing. keripy's own ``Poster`` prepends
``introduce`` for this reason. So :meth:`Courier.send` puts the sender's own key history in front of
the envelope — which is ``kel()``, an artifact heti already publishes, so the introduction is not a
second wire format either.

**Sending is a PUT and reading is a POST, and the asymmetry is not arbitrary.** ``HttpEnd.on_put``
extends the witness's parser stream with the request body **verbatim**, so one request carries the
introduction and the envelope as a single genus-pinned stream, in order, with nothing reassembled
from a header. ``on_post`` rebuilds the message from a JSON body plus a ``CESR-ATTACHMENT`` header,
which drops anything ahead of the body and puts the whole attachment stream inside one HTTP header.
Only ``on_post`` answers the mailbox query as an event stream, so the read has no such choice.
`@2lgh9zx2` recorded sending as a POST; this is the same plain HTTP it measured, one verb over.

**The read is bounded three ways and closed explicitly.** ``MailboxIterable.TimeoutMBX`` is thirty
million seconds, so the answer is a stream that does not end — the bound IS how a read finishes, and
reaching it with nothing there is an ordinary outcome rather than a failure. Waiting on somebody
else is the normal state of a multi-step ceremony, so raising would make the normal path an
exception path, which is the same reading of `@8vhr5458` that made minting a delegated facet return
an unapproved one rather than raise. A deadline alone would not bound anything, either: a fast host
can stream megabytes inside a generous one, so there is a byte cap as well, and a frame limit over
how many artifacts one call hands back.

**The cursor is the caller's.** ``since`` is a parameter and heti persists nothing, because a cursor
would be state between calls and a courier that silently consumed would lose an artifact whenever a
caller dropped a result — unrecoverably, since the mailbox has moved on. Re-reading from nought is
therefore the default, and it is safe rather than lazy: folding an artifact already on file adds
nothing to the tally, because keripy accumulates controller signatures under ``(pre, said)`` and a
signature already there changes nothing (see ``grouping._fold``).
"""

from __future__ import annotations

import asyncio
import dataclasses

import httpx
from keri.core import Counter, Pather, serdering
from keri.core.counting import Codens
from keri.kering import Kinds, Version, Vrsn_1_0
from keri.peer.exchanging import specialExchange

from .errors import (
    MAILBOX_UNANSWERED,
    MALFORMED_DELIVERY,
    MISSING_KEL,
    NO_MAILBOX,
    NOT_MINE_TO_SEND,
)

__all__ = ["CREDENTIAL", "Courier", "DELEGATE", "Delivery", "MULTISIG"]

MULTISIG = "multisig"
"""Where a group ceremony's artifacts wait. `kli`'s own spelling, so a heti member and a `kli`
member can sit in one group in either direction."""

CREDENTIAL = "credential"
"""Where an IPEX artifact waits — `kli` names this one for its cargo rather than its protocol."""

DELEGATE = "delegate"
"""Where a delegation request or approval waits: ordinary KEL bytes, and no exchange message."""

CAP = 4 << 20
"""Bytes one read will take off a mailbox before it stops.

A security control rather than a nicety. The answer is a stream that does not end, so a deadline
alone bounds only how long a hostile or broken host has to fill memory, not how much it can put
there.
"""

BOUND = 2.0
"""Seconds one read will wait. Generous enough for a witness that has something, short enough that
a caller asking a quiet mailbox is not kept."""

LIMIT = 16
"""Artifacts one read will hand back. A caller that gets its limit knows to ask again."""

TIMEOUT = 10.0
"""Seconds one send will wait on a witness."""

_CESR = "application/cesr"
_FRAME = b"\n\n"
_DATA = b"data: "
_INDEX = b"id: "
_EVENT = b"event: "

TOPICS = {
    ("exn", "/multisig/icp"): MULTISIG,
    ("exn", "/multisig/rot"): MULTISIG,
    ("exn", "/multisig/rip"): MULTISIG,
    ("exn", "/multisig/iss"): MULTISIG,
    ("exn", "/multisig/rev"): MULTISIG,
    ("exn", "/ipex/grant"): CREDENTIAL,
    ("exn", "/ipex/admit"): CREDENTIAL,
    ("exn", "/ipex/spurn"): CREDENTIAL,
    ("icp", ""): DELEGATE,
    ("dip", ""): DELEGATE,
    ("rot", ""): DELEGATE,
    ("drt", ""): DELEGATE,
    ("ixn", ""): DELEGATE,
}
"""Which mailbox each artifact heti produces belongs in, by its ilk and its route.

A **lookup rather than a test**, exactly as ``grouping._open`` reads a route: an artifact heti does
not carry has no entry, and the ``KeyError`` lands beside every other unreadable one in
:func:`_classified`. So failing closed needs no branch of its own, and there is no branch here that
no test could reach.
"""


def _genus() -> bytes:
    """The CESR genus-version code every heti artifact opens with (@4ixjgb)."""
    return bytes(Counter.makeGVC(version=Version))


@dataclasses.dataclass(frozen=True)
class Delivery:
    """One artifact taken off a mailbox, and where in that mailbox it sat.

    Frozen for :class:`~heti.anchored.produce.pending.Pending`'s reason: a caller holds these while
    the mailbox moves underneath, and a row edited in place would be a stale fact wearing the
    confidence of a fresh one.
    """

    index: int
    """The mailbox ordinal this sat at, so a caller can carry its own cursor forward."""

    topic: str
    """Which mailbox it came from, as a sender writes it — never with the reader's leading slash."""

    artifact: bytes
    """The bytes, genus-pinned, byte-identical to what the sender's ceremony verb returned.

    Trusted exactly as far as a file is: this says the bytes are a message, and nothing about what
    they claim. Hand them to the ceremony verb that judges them.
    """


class Courier:
    """A thing the caller constructs and drives, never a thread that idles.

    Constructing one contacts nobody. There is no lifecycle to manage because there is nothing to
    manage: every act is one call, and between calls this object does nothing at all.
    """

    def __init__(self, *, lockbox) -> None:
        self._lockbox = lockbox

    async def send(self, *, facet, recipient: str, artifact: bytes,
                   timeout: float = TIMEOUT) -> tuple[str, ...]:
        """Leave one artifact in a party's mailboxes, and return the witnesses that took it.

        One request per witness, carrying this facet's own key history in front of the envelope, so
        that a witness meeting this sender for the first time can verify what follows.

        Fans out to every witness the recipient designates that this lockbox has an address for.
        That is **one act addressed to a set**, which is the shape ``witnessing.witness`` already
        uses, and not a retry — a retry is the same act twice, and the only thing that tells them
        apart from outside is the connection count, which is what the tests assert on.

        Answering 204 means a witness accepted the bytes, never that the recipient received them.
        The ceremony completing is the only evidence of that, and this deliberately reports the
        first fact rather than implying the second.
        """
        lockbox = self._lockbox
        lockbox._open_or_raise()
        topic, body = _classified(artifact)
        if body.ked["i"] != facet.aid:
            raise NOT_MINE_TO_SEND(aid=facet.aid, named=body.ked["i"])
        if recipient not in lockbox._hby.kevers:
            raise MISSING_KEL(aid=recipient)
        mailboxes = _mailboxes(lockbox, recipient)
        if not mailboxes:
            raise NO_MAILBOX(aid=recipient)

        stream = bytearray(facet.kel())
        stream.extend(_enveloped(lockbox._hab(facet.aid), facet.aid, recipient, topic, artifact))
        accepted, refused = [], ["no address answered"]
        async with httpx.AsyncClient(timeout=timeout) as client:
            for witness, url in mailboxes:
                # ~26cy — this URL comes from a loc-scheme reply the witness signed for itself, so
                # the host is chosen by whoever controls that witness AID and never by heti, and a
                # send POSTs a body of the caller's choosing where OOBI resolution only GETs. The
                # analysis and the seam that would serve both paths are on that tick; do not
                # re-derive them, and do not solve it here.
                try:
                    answer = await client.put(url, content=bytes(stream),
                                              headers={"Content-Type": _CESR,
                                                       "connection": "close"})
                    answer.raise_for_status()
                    accepted.append(witness)
                except httpx.HTTPError as failure:
                    refused.append(type(failure).__name__)
        if not accepted:
            raise MAILBOX_UNANSWERED(aid=recipient, cause=refused[-1])
        return tuple(accepted)

    async def fetch(self, *, facet, topic: str, witness: str | None = None, since: int = 0,
                    bound: float = BOUND, limit: int = LIMIT,
                    cap: int = CAP) -> tuple[Delivery, ...]:
        """Take whatever is waiting in one mailbox, under an explicit bound, and close the stream.

        One witness per call, named or the first this lockbox has an address for, because mailbox
        ordinals are per-witness and merging them would make ``since`` mean nothing.

        ``topic`` is required and has no default. Which mailbox to listen on is not something heti
        can derive — a sender knows what it is sending and a reader has only what it is waiting for
        — and inventing a default would be heti taking a posture it does not have (@0wrjurj0).

        An empty answer is a return value. Nothing is waiting is the ordinary state of a ceremony
        that is somebody else's move, and a caller learns it from an empty tuple without having to
        catch anything.
        """
        lockbox = self._lockbox
        lockbox._open_or_raise()
        mailboxes = dict(_mailboxes(lockbox, facet.aid))
        chosen = witness if witness is not None else next(iter(mailboxes), None)
        if chosen not in mailboxes:
            raise NO_MAILBOX(aid=facet.aid)

        # The reader's topic carries a leading slash and the sender's does not: `ForwardHandler`
        # stores at `<recipient>/<topic>` and `MailboxIterable` reads `<recipient> + <topic>`.
        # Measured 2026-08-18, and getting it wrong returns `retry:` lines for ever, which looks
        # exactly like a mailbox nobody has written to.
        # Built once and split once. A query carries its own timestamp, so asking twice would
        # produce two different messages and pair one message's body with the other's signature.
        signed = bytes(lockbox._hab(facet.aid).query(
            pre=facet.aid, src=chosen, route="mbx",
            query=dict(pre=facet.aid, topics={f"/{topic}": since}), kind=Kinds.json,
        ))
        asked = serdering.SerderKERI(raw=signed)
        headers = {"Content-Type": _CESR,
                   "CESR-ATTACHMENT": signed[asked.size:].decode("utf-8"),
                   "CESR-DESTINATION": chosen}

        async with httpx.AsyncClient(timeout=httpx.Timeout(bound, read=bound)) as client:
            try:
                answer = await client.send(
                    client.build_request("POST", mailboxes[chosen], content=asked.raw,
                                         headers=headers),
                    stream=True,
                )
                answer.raise_for_status()
            except httpx.HTTPError as failure:
                raise MAILBOX_UNANSWERED(aid=facet.aid,
                                         cause=type(failure).__name__) from failure
            try:
                stream = await _read(answer, bound=bound, cap=cap, limit=limit)
            finally:
                # The explicit close `@2lgh9zx2` asks for. The answer is a response that never
                # completes, so nothing else would ever end it.
                await answer.aclose()
        return _delivered(stream, cap=cap, limit=limit)


def _classified(artifact) -> tuple[str, object]:
    """Which mailbox an artifact belongs in, or the one refusal every unreadable thing earns."""
    if not isinstance(artifact, (bytes, bytearray)):
        raise TypeError(f"an artifact is bytes, not {type(artifact).__name__}")
    try:
        body = serdering.SerderKERI(raw=bytes(artifact)[len(_genus()):])
        return TOPICS[(body.ked["t"], body.ked.get("r", ""))], body
    except Exception as failure:
        raise MALFORMED_DELIVERY(cause=type(failure).__name__) from failure


def _mailboxes(lockbox, aid: str) -> tuple[tuple[str, str], ...]:
    """One address per witness this identifier designates, for those heti knows where to reach.

    The same read ``mint`` makes before it will designate a witness, asked one artifact along: an
    AID is not an address, and a witness heti has only been named cannot hold anybody's post.
    """
    return tuple(
        (witness, url)
        for witness in lockbox._hby.kevers[aid].wits
        for url in lockbox._reachable_at(witness)[:1]
    )


def _enveloped(hab, sender: str, recipient: str, topic: str, artifact) -> bytes:
    """keripy's own forwarding envelope, with the artifact riding whole inside it.

    The body is v1 because ``specialExchange`` builds no other, and the counters around it are v2
    because that is what a v2 witness parser reads — see this module's docstring for what a
    v1-coded stream does instead, which is to be answered 204 and dropped.
    """
    payload = bytes(artifact)[len(_genus()):]
    forward, _ = specialExchange(
        sender=sender, route="/fwd", modifiers=dict(pre=recipient, topic=topic),
        attributes={}, embeds=dict(evt=bytearray(payload)), version=Vrsn_1_0, kind=Kinds.json,
    )
    carried = bytearray(Pather(parts=["e", "evt"]).qb64b)
    carried.extend(payload[serdering.SerderKERI(raw=payload).size:])
    counted = len(carried) // 4
    code = Codens.PathedMaterialCouples if counted < 4096 else Codens.BigPathedMaterialCouples
    envelope = bytearray(hab.endorse(serder=forward, last=False, framed=True, gvrsn=Version))
    envelope.extend(Counter(code, count=counted, version=Version).qb64b)
    envelope.extend(carried)
    return bytes(envelope)


async def _read(answer, *, bound: float, cap: int, limit: int) -> bytes:
    """Take bytes off the answer until one of the three bounds says stop.

    Reaching a bound is how a read ends, not a failure: the response is a stream keripy never
    terminates. Every way it can stop arriving therefore means the same thing here, which is why
    one handler covers the deadline and the transport alike.
    """
    chunks = bytearray()
    try:
        async with asyncio.timeout(bound):
            async for chunk in answer.aiter_bytes():
                chunks.extend(chunk)
                if len(chunks) >= cap or chunks.count(_FRAME) > limit:
                    break
    except (TimeoutError, httpx.HTTPError):
        pass
    return bytes(chunks)


def _delivered(stream: bytes, *, cap: int, limit: int) -> tuple[Delivery, ...]:
    """The whole frames in what arrived, as deliveries.

    Cut to the cap **before** anything is read out of it, so a frame straddling the boundary is
    incomplete and is therefore not a frame: dropping the unterminated tail is what makes the cap
    a bound on what is accepted rather than only on when reading stopped.
    """
    blocks = stream[:cap].split(_FRAME)[:-1]
    return tuple(_delivery(block) for block in blocks if _DATA in block)[:limit]


def _delivery(block: bytes) -> Delivery:
    """One frame as a delivery, or the refusal that it was not one.

    The frame's shape is keripy's — ``id``, ``event``, ``retry``, then ``data`` — and everything
    that could be wrong with it lands in one handler, because a caller can do exactly one thing
    about a frame it cannot read whatever was wrong with it.
    """
    head, _, payload = block.partition(_DATA)
    try:
        lines = head.split(b"\n")
        index = int(lines[0][len(_INDEX):])
        topic = lines[1][len(_EVENT):].decode("utf-8").lstrip("/")
        serdering.SerderKERI(raw=bytes(payload))
    except Exception as failure:
        raise MALFORMED_DELIVERY(cause=type(failure).__name__) from failure
    return Delivery(index=index, topic=topic, artifact=_genus() + bytes(payload))
