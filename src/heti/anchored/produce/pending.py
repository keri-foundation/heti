"""What waits: a read model over the escrows keripy already keeps (`this.i` @3k0l2kdk).

Its absence is why `kli` blocks with "leave this script running" instead of showing a queue. So
this needs **no transport and no background loop** — it reads the store as it stands, and there is
no code path from here to a courier, which is what "the pending view must never depend on it"
looks like in an implementation rather than in a promise.

Built **heti-wide rather than multisig-only**, because an unapproved delegated identifier is the
same shape of fact as an unsigned group event. Three kinds: an establishment event waiting on a
delegator's seal, an event short of its witness threshold, and a multisig short of its
signatures. :data:`Pending.act` is a plain ``str`` and each kind is built by its own
function, so a fourth kind is an addition here rather than a rewrite of anything.

**Not** ``db.gpse``, ``db.gdee``, ``db.gpwe`` or ``db.cgms``, which is what `@3k0l2kdk` planned
the multisig rows over. Those are keripy's ``Counselor`` escrows, and heti does not run the
``Counselor`` — `@8vhr5458` refused its whole stack. Measured 2026-08-17: they stay empty however
many ceremonies are in flight, so a queue built on them would have reported nothing, forever, while
looking correct. See :func:`_inception` for what heti's own path leaves behind instead.

**Only this party's own facets.** heti cannot publish for somebody else and cannot approve on
their behalf, so a contact's key state — however incomplete it looks from here — is never
somebody's queue. That is why this walks ``habs`` rather than ``kevers``.
"""

from __future__ import annotations

import dataclasses
import fractions
import itertools

from keri.core import serdering

from . import witnessing
from .facets import OwnFacet

__all__ = ["DELEGATION_APPROVAL", "MULTISIG_ANCHOR", "MULTISIG_INCEPTION",
           "MULTISIG_ROTATION", "Pending", "WITNESS_RECEIPTS", "waiting"]

DELEGATION_APPROVAL = "delegation-approval"
"""An establishment event a delegator has not yet sealed. Somebody else's move, usually."""

WITNESS_RECEIPTS = "witness-receipts"
"""An event short of its own toad. Always this party's move: ``publish()`` finishes it."""

MULTISIG_ROTATION = "multisig-rotation"
"""A multisig rotation its members have not finished signing.

Somebody else's move, for the same reason an inception is: deriving the event is what signs
it, so a party holding one has already contributed (@7eqlgph8).
"""

MULTISIG_ANCHOR = "multisig-anchor"
"""A TEL act a group is committing to — a registry, an issuance or a revocation — whose members
have not finished signing the interaction event that anchors it.

A fourth kind rather than a widened rotation, because the two are built from different places. A
rotation is an establishment event and carries its own key list and threshold; an interaction
event carries neither, so how many signatures are needed and who still owes one have to come from
the group's key state as it stands.

Somebody else's move, for the reason every group row is: deriving the act is what signs it, so a
party holding one has already contributed (@7eqlgph8).
"""

MULTISIG_INCEPTION = "multisig-inception"
"""A multisig whose members' signatures have not yet met its threshold.

Somebody else's move: deriving the group is what signs it, so a party holding one has already
contributed, and what is missing is the other members' (@7eqlgph8).
"""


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
    """What kind of act is waiting — :data:`DELEGATION_APPROVAL`, :data:`WITNESS_RECEIPTS` or
    :data:`MULTISIG_INCEPTION`.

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
    """How much is in hand and how much is required. The kinds count different things: for
    receipts, signatures collected against the threshold the controller declared; for a
    delegation, ``needed`` is 1 because one party owes one seal, and it is not a threshold; for a
    multisig, members who have signed against the fewest that could still satisfy its threshold,
    which for a weighted one is not the roster size."""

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
        # "Exists" and "has key state" are different questions, and a multisig is the place in
        # heti they come apart: one whose members' signatures have not met its threshold is in
        # ``habs`` with an identifier and in ``kevers`` with nothing, because its inception is
        # still short (@7eqlgph8). Every row below reads through to key state, so this branch is
        # what keeps the queue answering — and what it now answers with is the multisig itself.
        if aid not in lockbox._hby.kevers:
            rows.extend(_inception(lockbox, aid))
            continue
        facet = OwnFacet(lockbox=lockbox, aid=aid)
        rows.extend(_approval(lockbox, facet))
        rows.extend(_receipts(lockbox, facet))
        rows.extend(_rotation(lockbox, aid))
        rows.extend(_anchoring(lockbox, aid))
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


def _inception(lockbox, aid: str) -> tuple[Pending, ...]:
    """The row for a multisig whose members' signatures have not met its threshold.

    **Not read off the escrows this module's design named.** `@3k0l2kdk` planned group rows over
    ``db.gpse``, ``db.gdee`` and ``db.gpwe``, which are keripy's ``Counselor`` escrows — and heti
    does not run the ``Counselor``, whose whole stack `@8vhr5458` refused. Measured 2026-08-17:
    those three stay empty however many ceremonies are in flight, so a row built on them would
    have reported an empty queue forever. What heti's own path leaves behind is this hab, absent
    from ``kevers``, and ``db.sigs`` holding one indexed signature per member who has signed.

    Roster order comes from ``smids`` and the threshold from the inception's own ``kt``, so a
    signature's index names the member who made it — which is what lets the row say *who* is
    still owed rather than only how many.
    """
    hab = lockbox._hab(aid)
    body = serdering.SerderKERI(
        raw=bytes(hab.msgOwnInception(allowPartiallySigned=True, framed=True))
    )
    signed = {siger.index for siger in lockbox._hby.db.sigs.get(keys=(aid, body.said))}
    return (Pending(
        aid=aid,
        alias=lockbox._alias_of(aid),
        act=MULTISIG_INCEPTION,
        sn=0,  # an inception, always, since a multisig with key state is past this row
        said=body.said,
        # Deriving a multisig is what signs it, so a party holding one has already contributed and
        # what remains is somebody else's (@7eqlgph8). There is no shape here where the answer is
        # yes, which is why this is a constant rather than a test.
        waiting_on_me=False,
        held=len(signed),
        needed=_fewest(body.ked["kt"]),
        missing=tuple(
            member for index, member in enumerate(hab.smids) if index not in signed
        ),
    ),)


def _fewest(sith) -> int:
    """How few signatures could still satisfy this threshold.

    An unweighted threshold is already that number — and hex, per KERI, which is why it is read
    as base 16 rather than counted. A weighted one is not a count at all: it is satisfied when the
    weights of the signing members reach unity, so the fewest is what you get by taking the
    heaviest first. Reporting the roster size instead would be right only by accident, and wrong
    for exactly the weightings that make a weighted threshold worth having.
    """
    if not isinstance(sith, (list, tuple)):
        return int(sith, 16)
    heaviest = sorted(map(fractions.Fraction, sith), reverse=True)
    running = itertools.accumulate(heaviest)
    return sum(1 for reached in running if reached < 1) + 1


_ESTABLISHMENT = ("rot", "drt")
"""The event kinds a rotation row may be built from — the two that carry  and .

Written as the ilk strings rather than taken from , to match how this module already reads
events: it goes through  by key everywhere else, and one import for two constants would be
the only place it did otherwise."""


def _escrowed(lockbox, aid: str):
    """The partially-signed event this identifier is stuck on, or ``None``.

    Detection is keripy's own. An event that has not met its signing threshold waits in
    ``db.pses`` at one past the accepted sequence number, which is where ``getEscrowedEvent``
    looks for it (``app/grouping.py:780``). A facet that is not a group never has one, so the
    empty answer costs no test of its own.
    """
    waiting_at = lockbox._hby.kevers[aid].sner.num + 1
    said = lockbox._hby.db.pses.getLast(keys=aid, on=waiting_at)
    if said is None:
        return None
    return (
        waiting_at,
        said,
        lockbox._hby.db.evts.get(keys=(aid, said.encode("utf-8"))),
        {siger.index for siger in lockbox._hby.db.sigs.get(keys=(aid, said))},
    )


def _anchoring(lockbox, aid: str) -> tuple[Pending, ...]:
    """The row for a TEL act the group is anchoring and has not finished signing.

    Everything a rotation reads off the event has to come from key state here, because an
    interaction event carries no key list and no threshold — which is exactly why reading it as
    a rotation raised `KeyError` and took a REPL session down with it .
    """
    found = _escrowed(lockbox, aid)
    if found is None:
        return ()
    waiting_at, said, body, signed = found
    if body.ked["t"] in _ESTABLISHMENT:
        return ()
    kever = lockbox._hby.kevers[aid]
    return (Pending(
        aid=aid,
        alias=lockbox._alias_of(aid),
        act=MULTISIG_ANCHOR,
        sn=waiting_at,
        said=said,
        waiting_on_me=False,
        held=len(signed),
        needed=_fewest(kever.tholder.sith),
        missing=_unsigned(lockbox, aid, [verfer.qb64 for verfer in kever.verfers], signed),
    ),)


def _rotation(lockbox, aid: str) -> tuple[Pending, ...]:
    """The row for an establishment event this identifier's members have not finished signing.

    :func:`_inception` keys on the group having **no** key state. A group that is rotating has key
    state — the accepted event is the previous one, with its receipts complete and its delegator
    satisfied — so every row above it stays silent, and the queue went quiet at exactly the moment
    a person most needs it: the ceremony that changes who can act as their identifier.

    Which event is waiting is :func:`_escrowed`'s question. Not everything partially signed at
    that sequence number is an establishment event — a group anchors a TEL act with an INTERACTION
    event, which carries neither ``kt`` nor ``k``, and reading them off one raised `KeyError` and
    took a whole REPL session down with it. Those belong to :func:`_anchoring`.
    """
    found = _escrowed(lockbox, aid)
    if found is None:
        return ()
    waiting_at, said, body, signed = found
    if body.ked["t"] not in _ESTABLISHMENT:
        return ()
    return (Pending(
        aid=aid,
        alias=lockbox._alias_of(aid),
        act=MULTISIG_ROTATION,
        sn=waiting_at,
        said=said,
        # Deriving the rotation is what signs it, so a party holding one has already contributed
        # and what remains is the other members' (@7eqlgph8) — the same reasoning as an inception.
        waiting_on_me=False,
        held=len(signed),
        needed=_fewest(body.ked["kt"]),
        missing=_unsigned(lockbox, aid, body.ked["k"], signed),
    ),)


def _unsigned(lockbox, aid: str, keys, signed) -> tuple[str, ...]:
    """The members still owed, named by resolving the event's own keys back to identifiers.

    A rotation may change the roster, so the roster in force is not the one the event commits, and
    naming from the hab would name the wrong people. The keys in the event are the answer: each is
    some party's current signing key, and this party holds the key state of everyone it needed in
    order to derive the event at all. A key that resolves to nobody is left unnamed rather than
    guessed at — the count in :attr:`Pending.needed` still tells the truth.
    """
    # Groups are excluded, and that is the whole correctness of this map. A group's own current
    # keys ARE its members' keys, so a group in here maps a member's key to the group and the
    # queue says an identifier owes itself a signature. Which member it misnames depends on
    # insertion order, so the defect appears about half the time — it shipped, and the live smoke
    # is what caught it. A group this lockbox holds is known by its ``mhab``; one it does not hold
    # carries no such mark, so a party names a key only when that key is its whole key list, and a
    # key two parties hold (a remote group cut to one member) goes to the one on the roster in
    # force, or to nobody.
    # Read off the stored key-state records, not ``kevers``: the records are every party this
    # lockbox has learned, restart or no (a member a rotation adds need not be a contact), and
    # reading one rebuilds no kever (hostile passes on the land, p1.1, p1.2, p2.1, p2.2).
    hab = lockbox._hab(aid)
    roster = {*hab.smids, *(hab.rmids or ())}
    owners = {}
    for (known,), state in lockbox._hby.db.states.getTopItemIter():
        if len(state.k) == 1 and getattr(lockbox._hby.habs.get(known), "mhab", None) is None:
            owners.setdefault(state.k[0], []).append(known)
    mine = {}
    for key, parties in owners.items():
        named = parties if len(parties) == 1 else [party for party in parties if party in roster]
        if len(named) == 1:
            mine[key] = named[0]
    return tuple(
        mine[key] for index, key in enumerate(keys)
        if index not in signed and key in mine
    )
