"""What waits: a read model over the escrows keripy already keeps (`this.i` @3k0l2kdk).

Its absence is why `kli` blocks with "leave this script running" instead of showing a queue. So
this needs **no transport and no background loop** — it reads the store as it stands, and there is
no code path from here to a courier, which is what "the pending view must never depend on it"
looks like in an implementation rather than in a promise.

Built **heti-wide rather than multisig-only**, because an unapproved delegated identifier is the
same shape of fact as an unsigned group event. Two kinds this tranche: an establishment event
waiting on a delegator's seal, and an event short of its witness threshold. Group rows read
``db.gpse``, ``db.gdee``, ``db.gpwe`` and ``db.cgms`` and arrive next; :data:`Pending.act` is a
plain ``str`` and each kind is built by its own function, so a third kind is an addition here
rather than a rewrite of anything.

**Only this party's own facets.** heti cannot publish for somebody else and cannot approve on
their behalf, so a contact's key state — however incomplete it looks from here — is never
somebody's queue. That is why this walks ``habs`` rather than ``kevers``.
"""

from __future__ import annotations

import dataclasses

from . import witnessing
from .facets import OwnFacet

__all__ = ["DELEGATION_APPROVAL", "Pending", "WITNESS_RECEIPTS", "waiting"]

DELEGATION_APPROVAL = "delegation-approval"
"""An establishment event a delegator has not yet sealed. Somebody else's move, usually."""

WITNESS_RECEIPTS = "witness-receipts"
"""An event short of its own toad. Always this party's move: ``publish()`` finishes it."""


@dataclasses.dataclass(frozen=True)
class Pending:
    """One thing in flight, as a display line — a read model, never an authority.

    Frozen because a screen holds these while the store moves underneath it, and a row edited in
    place would be a stale fact wearing the confidence of a fresh one. Read it again instead;
    reading is cheap and consults nobody.
    """

    aid: str
    """The identifier the event in flight belongs to."""

    alias: str | None
    """Its local nickname, or ``None``. Never a key, never a wire value (papers/oia.md)."""

    act: str
    """What kind of act is waiting — :data:`DELEGATION_APPROVAL` or :data:`WITNESS_RECEIPTS`.

    A plain string rather than an enum closed over today's two values, so a later kind is a new
    row and not a breaking change to a type every caller has already matched on.
    """

    sn: int
    said: str
    """Which event is in flight. For a delegation this is the latest *establishment* event, which
    is the only kind a delegator seals; for receipts it is the latest event of any kind."""

    waiting_on_me: bool
    """Whether the next move belongs to this party — which is about **custody, not work**.

    A delegation row is true here only when the delegator's own keys are in this same lockbox,
    which is an explicitly supported deployment rather than a curiosity (@8vhr5458): two AIDs in
    one process share memory, and heti carries bytes precisely so that arrangement needs no
    transport. Nothing in the KEL decides this — the same delegation, read from the delegatee's
    lockbox and from the delegator's, honestly answers differently.
    """

    held: int
    needed: int
    """How much is in hand and how much is required. The two kinds count different things: for
    receipts, signatures collected against the threshold the controller declared; for a
    delegation, ``needed`` is 1 because one party owes one seal, and it is not a threshold."""

    missing: tuple[str, ...]
    """The AIDs from whom something is still owed.

    For receipts this is derived from the designations the event carries, while :attr:`held`
    counts the receipts on file — two answers to slightly different questions, which is why a
    receipt indexed outside the designated set can leave the two disagreeing by one.
    """


def waiting(*, lockbox) -> tuple[Pending, ...]:
    """The body of :meth:`Lockbox.pending`: everything in flight, ordered the same way twice.

    Sorted by ``(aid, sn, act)`` ascending, so two machines holding the same facts list them the
    same way and a screen does not reshuffle between refreshes. The act is part of the key because
    one facet can genuinely be waiting two ways at one sequence number — a delegated inception
    short of its own toad is owed receipts *and* a seal, and the receipts are what unblock the
    seal (spec-body.md:1777). Reporting one and dropping the other would hide a fact the queue
    exists to show.
    """
    rows = []
    for aid in lockbox._hby.habs:
        # "Exists" and "has key state" are different questions, and a proposed group is the first
        # place in heti they came apart. A group whose members' signatures have not met its
        # threshold is in ``habs`` with an identifier and is in ``kevers`` with nothing, because
        # its inception is still in escrow (@7eqlgph8) — and every row below reads through to key
        # state, so without this the queue raised ``KeyError`` and took down a published verb that
        # has nothing to do with groups. Group rows read ``db.gpse`` and arrive in a later tranche;
        # answering rather than crashing is this one's business.
        if aid not in lockbox._hby.kevers:
            continue
        facet = OwnFacet(lockbox=lockbox, aid=aid)
        rows.extend(_approval(lockbox, facet))
        rows.extend(_receipts(lockbox, facet))
    return tuple(sorted(rows, key=lambda row: (row.aid, row.sn, row.act)))


def _approval(lockbox, facet: OwnFacet) -> tuple[Pending, ...]:
    """The row for an establishment event no delegator has sealed yet.

    One test covers both ways of having nothing to wait for, because ``approved`` is true for a
    root identifier by construction — nothing above it, so nothing to wait for (@8vhr5458) — and
    true for a delegated one whose latest establishment event carries its seal. So a facet that
    reaches the row below is delegated, unapproved, and genuinely stuck: keripy accepts a
    delegatee's own event locally, so it has a key state and looks ready, and no validator would
    establish it at all (spec-body.md:1779).
    """
    if facet.approved:
        return ()
    kever = lockbox._hab(facet.aid).kever
    return (Pending(
        aid=facet.aid,
        alias=facet.alias,
        act=DELEGATION_APPROVAL,
        # The last ESTABLISHMENT event, not the latest one. An interaction event needs nobody's
        # approval, so a delegated facet that anchors is not thereby waiting on anything.
        sn=kever.lastEst.s,
        said=kever.lastEst.d,
        waiting_on_me=kever.delpre in lockbox._hby.habs,
        held=0,
        needed=1,
        missing=(kever.delpre,),
    ),)


def _receipts(lockbox, facet: OwnFacet) -> tuple[Pending, ...]:
    """The row for an event that has not reached the threshold its controller declared.

    Short of toad is ``held < needed``, strictly: at toad the event has occurred and every
    external party sees a valid event, so listing it would be asking somebody to finish something
    finished (@0wrjurj0). A facet designating no witnesses has a toad of zero and is never here.

    The tally is the same one every mutator compares against, so the queue and ``_settle_prior``
    cannot disagree about whether something is short.
    """
    hab = lockbox._hab(facet.aid)
    kever = hab.kever
    held = witnessing.receipts(hab)
    needed = kever.toader.num
    if held >= needed:
        return ()

    # A receipt carries the index of its witness in the designated set, which is how the tally
    # names who is still owed rather than merely counting. keripy's own `_propagate` reads them
    # the same way.
    receipted = {
        wiger.index
        for wiger in hab.db.wigs.get(keys=(kever.prefixer.qb64b, kever.serder.saidb))
    }
    return (Pending(
        aid=facet.aid,
        alias=facet.alias,
        act=WITNESS_RECEIPTS,
        sn=kever.sner.num,
        said=kever.serder.said,
        waiting_on_me=True,
        held=held,
        needed=needed,
        missing=tuple(
            witness for index, witness in enumerate(kever.wits) if index not in receipted
        ),
    ),)
