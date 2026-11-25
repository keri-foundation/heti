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

**An empty answer is ordinary, and a clock heti can prove is wrong makes it a refusal (@5s6ch03u).**
KRAM — keripy's replay protection for everything that is not a key event — already governs what the
courier sends: heti's mailbox query is a v2 ``qry``, and the pinned fork routes every v2 ``qry``,
``rpy`` and ``exn`` through a ``Kevery`` that ``indirecting.setupWitness`` builds with KRAM
constructed. It does nothing today only because the witness's own config leaves it switched off, and
that config belongs to whoever runs the witness. When it is on, a message whose datetime falls
outside the *receiver's* window is dropped in silence — so a host whose clock is adrift reads an
empty mailbox for ever, and the paragraph above is exactly what makes that invisible. So a fetch
that came back with nothing asks whether the two clocks can both be right, using the ``Date`` on the
answer it is already holding, and refuses by name when they cannot. **Only when the answer was
empty**: a read that returned artifacts demonstrably passed whatever the far end enforces, so heti
says nothing and cannot break it. And **only skew that must exist** — see :func:`_skew`.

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
import time
from email.utils import parsedate_to_datetime

import httpx
from keri.core import Counter, Pather, serdering
from keri.core.counting import Codens
from keri.kering import Kinds, Version, Vrsn_1_0
from keri.peer.exchanging import specialExchange

from .errors import (
    CLOCK_SKEWED,
    EGRESS_REFUSED,
    MAILBOX_UNANSWERED,
    MALFORMED_DELIVERY,
    MISSING_KEL,
    NO_MAILBOX,
    NOT_MINE_TO_SEND,
    BakoboError,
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

SKEW = 2.0
"""Seconds two clocks may provably differ by before an empty answer stops meaning "nothing waiting".

Read off the KRAM whitepaper's own defaults rather than chosen: a receiver running the short window
accepts a datetime up to its short lag behind its clock and its drift allowance ahead of it, which
the whitepaper puts at two seconds and a hundred milliseconds. A gap wider than that is wide enough
to have the query refused at the far end. It is a per-call parameter for the reason every bound here
is one — heti is reading somebody else's configuration and cannot do better than its default.

~6tlv holds what this does NOT cover, and the trigger to widen it: the send path is unchecked
because its ``/fwd`` body is v1 and only v2 reaches KRAM at all, so a v2 ``specialExchange`` would
give sending the same exposure with no signal whatever. The tick also records that the clock read
here is the witness's, which is the deciding one for a query and not for an artifact riding onward.
"""

_GRAIN = 1.0
"""Seconds an HTTP date leaves unsaid. RFC 9110 stamps whole seconds, so a header naming one names
the interval starting there, and this is the width of it."""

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
        lockbox._demand_held(facet.aid, "a courier send")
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
        accepted, refused, barred = [], ["no address answered"], []
        # heti's own policy pins each connection to the address it checked (@2pzupjyw).
        pinned = lockbox._pinned()
        async with httpx.AsyncClient(timeout=timeout, **pinned) as client:
            for witness, url in mailboxes:
                # This URL comes from a loc-scheme reply the witness signed for itself, so the host
                # is chosen by whoever controls that witness AID and never by heti, and a send puts
                # a body of the caller's choosing on the wire. So the deployment's egress policy is
                # asked first, and a refused mailbox is passed over like a silent one (@7kp370s5).
                try:
                    await lockbox._permitted(url)
                except BakoboError as refusal:
                    if refusal.code != EGRESS_REFUSED.code:
                        raise  # the policy's own failure, which is the deployment's to see
                    barred.append(refusal)
                    continue
                try:
                    # Streamed and never read: a send learns only the status, so the witness's
                    # body is left on the wire rather than taken whole (tick 4jvf).
                    async with client.stream("PUT", url, content=bytes(stream),
                                             headers={"Content-Type": _CESR,
                                                      "connection": "close"}) as answer:
                        answer.raise_for_status()
                    accepted.append(witness)
                except httpx.HTTPError as failure:
                    refused.append(type(failure).__name__)
                except BakoboError as refusal:
                    # The pinned transport's refusal at connect time, which is the same refusal
                    # as the policy's and is passed over the same way (@2pzupjyw).
                    barred.append(refusal)
        if len(barred) == len(mailboxes):
            raise barred[0]
        if not accepted:
            raise MAILBOX_UNANSWERED(aid=recipient, cause=refused[-1])
        return tuple(accepted)

    async def fetch(self, *, facet, topic: str, witness: str | None = None, since: int = 0,
                    bound: float = BOUND, limit: int = LIMIT, cap: int = CAP,
                    skew: float = SKEW) -> tuple[Delivery, ...]:
        """Take whatever is waiting in one mailbox, under an explicit bound, and close the stream.

        One witness per call, named or the first this lockbox has an address for, because mailbox
        ordinals are per-witness and merging them would make ``since`` mean nothing.

        ``topic`` is required and has no default. Which mailbox to listen on is not something heti
        can derive — a sender knows what it is sending and a reader has only what it is waiting for
        — and inventing a default would be heti taking a posture it does not have (@0wrjurj0).

        An empty answer is a return value. Nothing is waiting is the ordinary state of a ceremony
        that is somebody else's move, and a caller learns it from an empty tuple without having to
        catch anything — unless the two clocks provably disagree by more than ``skew``, which is
        the one case where an empty mailbox is not evidence of an empty mailbox (@5s6ch03u).
        """
        lockbox = self._lockbox
        lockbox._open_or_raise()
        lockbox._demand_held(facet.aid, "a courier fetch")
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
                   "CESR-DESTINATION": chosen,
                   "Accept-Encoding": "identity"}

        await lockbox._permitted(mailboxes[chosen])
        pinned = lockbox._pinned()
        async with httpx.AsyncClient(timeout=httpx.Timeout(bound, read=bound), **pinned) as client:
            try:
                # The bracket the witness stamped its clock inside, closed the moment the headers
                # land rather than when the body finishes — the answer is a stream that never ends,
                # so waiting for it would widen the bracket to the whole read and accuse nobody.
                asking = time.time()
                answer = await client.send(
                    client.build_request("POST", mailboxes[chosen], content=asked.raw,
                                         headers=headers),
                    stream=True,
                )
                answered = time.time()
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
            stamped = answer.headers.get("date")
        delivered = _delivered(stream, cap=cap, limit=limit)
        if not delivered:
            drift = _skew(stamped, asking, answered)
            if abs(drift) > skew:
                raise CLOCK_SKEWED(witness=chosen, seconds=round(drift, 1), tolerated=skew)
        return delivered


def _skew(stamped: str | None, before: float, after: float) -> float:
    """Seconds the far clock provably differs from this one, signed, or nought when it may not.

    Two intervals, never two instants. The header names a whole second, so what it can mean is
    ``[named, named + _GRAIN)``; it was written at some unknowable point between the request leaving
    and the answer's headers arriving, so what it *should* have said lies in ``[before, after]``.
    Where those overlap there is a reading of events in which both clocks agree, and heti reports
    nothing. Where they do not, the distance between them is a gap that exists under every reading
    — a floor rather than an estimate, which is what makes it safe to refuse on.

    That is the whole reason a bound as tight as :data:`SKEW` carries no false positives. Comparing
    instants would fold a second of truncation and the entire round trip into the measurement, so
    an honest bound would then have to be wider than the very skew it exists to catch.

    A clock that cannot be read is not a clock that is wrong. A missing header, an unparseable one
    and one naming no zone all mean the time was not learned, which is no grounds to refuse anybody
    — and reading a zoneless stamp as local time would invent a skew out of the reader's own offset
    from UTC.
    """
    if stamped is None:
        return 0.0
    try:
        named = parsedate_to_datetime(stamped)
    except (TypeError, ValueError):
        return 0.0
    if named.tzinfo is None:
        return 0.0
    stated = named.timestamp()
    if stated >= after:
        return stated - after
    if stated + _GRAIN <= before:
        return stated + _GRAIN - before
    return 0.0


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

    Identity encoding only, read raw: the cap counts bytes that arrived, and decoding a compressed
    answer would count bytes heti manufactured, so an answer that ignores the request delivers
    nothing — the same as one that stops arriving.
    """
    chunks = bytearray()
    if answer.headers.get("Content-Encoding", "identity").lower() != "identity":
        return b""
    try:
        async with asyncio.timeout(bound):
            async for chunk in answer.aiter_raw():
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
