"""heti's own receipting driver, because neither of keripy's will do (`this.i` @0wrjurj0).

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

What it does *not* do is chase stragglers. Once toad is met the controller is accountable for the
event and may legitimately go on pursuing the rest through escrow forever; that pursuit is not
something a caller waits for, so this returns and the escrow does the rest.
"""

from __future__ import annotations

from keri.app import agenting
from keri.app.httping import streamCESRRequests
from keri.kering import MissingEntryError

from . import errors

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


async def witness(*, hab, bridge, toad: int, timeout: float = DEFAULT_TIMEOUT) -> int:
    """Submit this facet's latest event to its witnesses and return the receipt count reached.

    Returns rather than raises, even short of toad, because the caller is the one who knows whether
    falling short matters: a mutator refuses, while a retry that was already complete simply carries
    on. Reporting a count keeps both readings available from one call.
    """
    designated = hab.kever.wits
    if not designated:
        return 0  # nothing to ask, and toad 0 is already satisfied (plan row W7)

    said = hab.kever.serder.saidb
    if receipts(hab, said) >= toad:
        return receipts(hab, said)  # already there; no round trip (plan row W9)

    clients = _reach(hab, designated)
    bridge.enlist(client[1] for client in clients.values())

    joining = set(hab.kever.serder.ked.get("ba") or ())
    message = hab.msgOwnEvent(sn=hab.kever.sner.num, framed=True)
    for witness_aid, (client, _) in clients.items():
        if witness_aid in joining:
            _catch_up(hab, client, witness_aid)
        streamCESRRequests(client=client, dest=witness_aid, ims=bytearray(message),
                           path="/receipts")

    def collected() -> bool:
        for client, _ in clients.values():
            _absorb(hab, client)
        return receipts(hab, said) >= toad

    reached = await bridge.until(collected, timeout=timeout)
    if reached:
        _propagate(hab, clients, designated, said)
        await bridge.until(lambda: not any(client.requests for client, _ in clients.values()),
                           timeout=timeout)
    return receipts(hab, said)


def _propagate(hab, clients, designated, said: bytes) -> None:
    """Tell each witness what the others said, so every one of them holds the full tally.

    Not an optimisation, and found the hard way. A witness that holds only its own receipt does not
    consider the event fully witnessed, and keripy's OOBI endpoint refuses to serve an identifier
    whose latest event is not — so a party whose receipts were never propagated is one nobody can
    be introduced to, however correct its KEL is. The controller is the only participant who sees
    every receipt, so distributing them is the controller's job.

    Best effort by construction. The receipts already establish the event; if a witness misses this
    round it is behind on somebody else's signature, not on the event itself.
    """
    from keri.core import eventing

    held = hab.db.wigs.get(keys=(hab.kever.prefixer.qb64b, said))
    by_witness = {designated[wiger.index]: wiger for wiger in held
                  if wiger.index < len(designated)}
    serder = hab.kever.serder

    for witness_aid, (client, _) in clients.items():
        others = [other for other in designated if other != witness_aid and other in by_witness]
        if not others:
            continue
        message = bytearray()
        if serder.ked["t"] in ("icp", "dip"):
            message.extend(agenting.schemes(hab.db, eids=others))
        message.extend(eventing.messagize(
            serder=eventing.receipt(pre=hab.pre, sn=hab.kever.sner.num, said=serder.said,
                                    version=serder.pvrsn, kind=serder.kind),
            wigers=[by_witness[other] for other in others], framed=True, gvrsn=serder.pvrsn,
        ))
        streamCESRRequests(client=client, dest=witness_aid, ims=message)


def _catch_up(hab, client, witness_aid: str) -> None:
    """Send the whole key history to a witness this event is adding.

    A witness designated mid-life has seen none of the KEL, and an event that builds on history it
    does not hold is one it cannot validate and will not receipt — so toad would never be met and
    the cause would look like an unreachable witness. keripy's own drivers do this too, which is
    the reminder that it is a requirement of the protocol and not a nicety.
    """
    for event in hab.db.clonePreIter(pre=hab.pre):
        streamCESRRequests(client=client, dest=witness_aid, ims=bytearray(event), path="/")


def _reach(hab, designated):
    """An HTTP client per witness, or a refusal naming the one heti has no address for.

    An AID is not an address. Minting checks this before an event exists (@6rhk39t8), so reaching
    it here means a witness that was reachable when it was designated and is not now — which is a
    different fact, and still not something to guess around.
    """
    clients = {}
    for witness_aid in designated:
        try:
            clients[witness_aid] = agenting.httpClient(hab, witness_aid)
        except MissingEntryError as failure:
            raise errors.NO_ENDPOINT(aid=witness_aid) from failure
    return clients


def _absorb(hab, client) -> None:
    """Take whatever this witness has said and parse the receipts out of it.

    Everything that is not a receipt is dropped on the floor without comment, and that is the
    contract rather than laziness: a witness answering 503, or answering 200 with nonsense, has
    contributed nothing to the tally and there is nothing for a caller to do about it. The event is
    short of toad or it is not, and another honest witness settles that — which is the same
    reasoning that retired a code for an unverifiable receipt (@2mvzoq).
    """
    while client.responses:
        answer = client.respond()
        if answer.status != 200:
            continue
        try:
            hab.psr.parseOne(bytearray(answer.body))
        except Exception:
            # Measured at this pin: keripy's parser absorbs a malformed stream rather than raising,
            # which is the same property the consume half's replay already depends on. The guard
            # stays anyway, because "no exception escapes the driver" is a promise heti makes to
            # its callers and not one it should hold on somebody else's behaviour staying put.
            continue
