"""The group ceremony: circulate a configuration, return a signature, assemble locally.

A group identifier is a shared identifier **of mine** (`this.i` @7eqlgph8), and its ceremony is
symmetric — which follows from a fact about KERI rather than from a preference. A group identifier
is the SAID of its inception event, and that event is a pure function of the configuration, so
every member holding the same configuration derives the *same* identifier and the *same* event, and
only the signatures differ. There is therefore **no cryptographic lead**: no role flag, no
lead-versus-join asymmetry, and no ``kli multisig continue``, because resuming is just assembling
again with whatever signatures are now in hand.

**One ceremony, instantiated per event kind.** ``review``, ``join`` and ``assemble`` are one
implementation each and dispatch on the route the artifact carries (:class:`Rite`, :data:`RITES`),
because a member handed bytes should not have to know in advance whether they describe an
inception or a rotation. Only ``propose`` differs per kind, because only the configuration does.

Every verb acts *as a particular member* — which is also how keripy models it, since
``makeGroupHab`` takes an ``mhab``, ``multisigInceptExn`` takes a ``hab``, and even
``multisigRotateExn``, which takes the *group*, sends as ``ghab.mhab.pre``. So the three verbs a
received artifact drives live on :class:`~heti.anchored.produce.facets.OwnFacet`, where a member
can reach them before any group exists; ``propose_rotation`` lives on :class:`GroupFacet`, because
a rotation's configuration is *about* a group that already exists and there is nothing to name for
an inception's. Whichever handle a caller passes, the acting member is resolved from the group's
own ``mhab``, so nobody has to choose one.

**A group cannot rotate until its members have rotated their own AIDs.** Measured 2026-08-17:
``extractMerfersMigers`` reads each member's *current* signing key, while the group's prior next
commitment is over each member's *next* key. See :func:`_demand_prior_next`, which is the most
safety-critical thing in this module.

**The artifacts are keripy's own message, both ways.** A proposal and a join are the identical
shape: a genus-pinned ``/multisig/icp`` exchange message carrying ``gid``, the ordered rosters, the
delegator when there is one, and the inception event embedded with its CESR attachments, endorsed
by whichever member signed that copy. That is byte-for-byte what ``kli multisig join`` emits
(`cli/commands/multisig/join.py:246`), so a heti member and a `kli` member can sit in one group in
either direction — and propose and join being ONE artifact type is @7eqlgph8's symmetry made
literal, since proposing is joining with a configuration instead of a proposal. heti invents no
second format (@0zv3wt9w), and the bytes an optional courier would put on a mailbox are exactly
the bytes the manual path produces (@3k0l2kdk).

**A proposed group has an identifier and no key state.** Measured 2026-08-17 against the pinned
fork: straight after the local derivation ``hab.pre`` is populated, ``hab.kever`` is ``None``, and
``hab.iserder`` raises ``ConfigurationError: Missing inception event in KEL`` — because the
singly-signed inception is in escrow rather than in the KEL. *Exists* and *has key state* are
different questions, and this is the first place in heti they came apart. :class:`GroupFacet`
answers the second one honestly rather than crashing.

**The roster is canonical on the way out and faithful on the way in** (@0zv3wt9w). heti sorts
lexicographically when it proposes, so the identifier is a pure function of the member *set* plus
the policy rather than of who proposed first — which completes the symmetry instead of merely
asserting it. review, join and assemble honour whatever order the artifact carries, because a group
incepted through `kli` has the order its proposer chose and re-sorting on receipt would derive a
different identifier than the group heti is trying to join. Weights move with their members, since
a weighted threshold binds by index.
"""

from __future__ import annotations

import dataclasses
import secrets
import typing

from keri.app.grouping import multisigInceptExn, multisigRotateExn
from keri.core import Counter, coring, eventing, parsing, serdering
from keri.kering import Kinds, Version

from . import designation, errors
from .facets import OwnFacet

__all__ = ["GroupFacet", "GroupMember", "GroupProposal", "GroupRotation", "assemble", "join",
           "own_facet", "propose", "propose_rotation", "review"]


@dataclasses.dataclass(frozen=True)
class Rite:
    """One event kind's half of the ceremony — everything that differs, and nothing that does not.

    ``review``, ``join`` and ``assemble`` are **one implementation each**, and they dispatch on the
    route the artifact carries rather than on a caller's say-so, because a member handed bytes
    should not have to know in advance what kind of act they describe. What genuinely varies per
    kind lives here as five functions, so a new kind is an entry in :data:`RITES` rather than a
    fourth copy of the four verbs.

    **What is deliberately NOT a hook.** Folding a peer's copy into the store and settling the
    result are identical for an inception and a rotation, so they stay as plain module functions.
    A registry inception or an issuance folds into a **TEL** rather than a KEL and asks its
    "did it land" question of a TEL, which is where this will need to widen — and widening it then
    is a smaller act than inheriting hooks shaped for a case nobody has run. A hook invented from
    imagination is worse than a seam named in a docstring, because the next worker has to unpick it
    before they can use it, and they will not know which parts of it were measured.
    """

    route: str
    embed: str
    """The payload key the event rides under, which is also its ilk — ``icp``, ``rot``."""

    described: typing.Callable
    """``(facet, envelope, payload, body)`` → the read model a screen renders. Reads only."""

    demanded: typing.Callable
    """``(facet, described, body)`` → ``None``, or the reason this member will not sign."""

    derived: typing.Callable
    """``(facet, described, body)`` → this member's own copy of the event, signed. Idempotent."""

    enveloped: typing.Callable
    """``(hab, roster, rotators, sn)`` → keripy's own exchange message and its attachments.

    The signing and rotation lists travel as two arguments rather than one roster. They are equal
    in everything heti proposes today; a cooperative departure is what makes them differ.
    """

    landed: typing.Callable
    """``(lockbox, described)`` → whether the event is now in the key history.

    Not a pure predicate for a rotation, and named rather than hidden: keripy writes the proposed
    roster onto the hab before the event is accepted (``habbing.py:3851``), so the moment heti
    learns the answer is exactly the moment it must decide which roster the facet reports.
    """


INCEPTION = "/multisig/icp"
ROTATION = "/multisig/rot"


def _genus() -> bytes:
    """The CESR genus-version code every heti artifact is pinned with (@4ixjgb)."""
    return bytes(Counter.makeGVC(version=Version))


# --- what a proposal says, as data a screen can render and a test can assert on ---


@dataclasses.dataclass(frozen=True)
class GroupMember:
    """One member of a proposed group, as the configuration commits it."""

    aid: str
    alias: str | None
    """This party's local nickname for the member, or ``None``. Never a key, never a wire value."""

    is_me: bool
    key: str
    """The signing key this member contributes, taken from the inception event itself.

    The event pins key state more directly than a digest reference would, because it carries the
    members' actual public keys — the very material the identifier derives from — so drift is
    detected by comparing against this with no second lookup (@0zv3wt9w).
    """

    moved: bool | None
    """Whether this member's keys have moved off :attr:`key`, or ``None`` for "I cannot tell".

    ``None`` where this party holds no key history for the member, which is an honest answer rather
    than a guess: a proposal names members a reviewer may never have been introduced to.
    """


@dataclasses.dataclass(frozen=True)
class GroupProposal:
    """What joining a proposed group would commit this member to.

    vlei-qvi's participant-and-configuration table, returned as *data* rather than printed, so a
    screen renders it and a test asserts on it. Frozen because a screen holds one while the store
    moves underneath it, and a row edited in place would be a stale fact wearing the confidence of
    a fresh one.
    """

    gid: str
    members: tuple[GroupMember, ...]
    """Every member, in the order the artifact carries — never re-sorted (@0zv3wt9w)."""

    threshold: str | tuple[str, ...]
    next_threshold: str | tuple[str, ...]
    """Signing and next thresholds: a string for m-of-n, a tuple for flat weights."""

    witnesses: tuple[str, ...]
    witness_threshold: int
    delegator: str | None
    proposer: str
    """Whoever endorsed *this* copy — the proposer of a proposal, the joiner of a join."""

    is_mine: bool
    """Whether this facet is in the roster at all.

    Reported rather than refused, because review derives nothing and writes nothing, so a refusal
    here would protect nobody and leave a screen with nothing to render. Joining is where absence
    matters, and joining refuses.
    """


@dataclasses.dataclass(frozen=True)
class GroupRotation:
    """What joining a proposed **rotation** would commit this member to.

    A sibling of :class:`GroupProposal` rather than the same type, and the reason is in the event:
    a ``rot`` carries no ``b`` field at all. It carries ``br`` and ``ba``, the witness *delta*. A
    ``witnesses`` tuple here would therefore be either the delta dressed up as a set, or a
    projection only a party holding the group's prior state could compute — and a field that means
    nothing honest is worse than an absent one, because a screen will render it anyway.

    It also carries what an inception has no need to name. A rotation does not change the
    identifier, so :attr:`gid` does not say *which* act this is; :attr:`said`, :attr:`sn` and
    :attr:`prior` do.
    """

    gid: str
    said: str
    """The rotation event's own SAID — what identifies this act, since the identifier does not."""

    sn: int
    prior: str
    """Where in the group's key history this belongs: the sequence number, and the event before."""

    members: tuple[GroupMember, ...]
    """Who holds SIGNING authority after this rotation, in the order the artifact carries.

    The ``smids`` list, paired with the event's current key list. Kept separate from
    :attr:`rotators` rather than collapsed into one roster, because the two lists are not the same
    question and a departure will make them differ: a member leaving cooperatively appears here at
    weight zero — exposing its prior-next commitment, which is what satisfies the rotation *out* —
    and is absent from :attr:`rotators`, so it holds no authority going forward. Read no assumption
    into their being equal today, and none into every entry here carrying a nonzero weight.
    """

    rotators: tuple[str, ...]
    """Who holds ROTATION authority after this rotation: the ``rmids`` list, carried verbatim."""

    threshold: str | tuple[str, ...]
    next_threshold: str | tuple[str, ...]
    witness_cuts: tuple[str, ...]
    witness_adds: tuple[str, ...]
    """The witness change as a delta, which is the only shape the event actually carries."""

    witness_threshold: int
    proposer: str
    is_mine: bool
    """Whether the member this lockbox holds for the group is in the roster this rotation sets.

    Reported rather than refused, for :class:`GroupProposal`'s reason: review derives nothing and
    writes nothing, so a refusal here would protect nobody (@9m5urzxh).
    """


class GroupFacet(OwnFacet):
    """A jointly controlled identifier of this party's: one of mine that I happen to share.

    It belongs in :meth:`~heti.anchored.produce.lockbox.Lockbox.facets` beside the rest, because
    that is what it is (@7eqlgph8) — and it is a distinct type rather than a flag on ``OwnFacet``
    because it genuinely answers differently: before its members' signatures meet the threshold it
    has an identifier and no key state at all.

    **:meth:`sign` returns ONE member's indexed signature, not a group signature.** A caller
    holding a group facet cannot produce anything a verifier will accept without collecting the
    other members' signatures too, and the shape of the return value will not tell them so — it is
    the same ``bytes`` a single-signature facet returns. Signing *as* a group is its own ceremony
    and is not built yet.
    """

    @property
    def members(self) -> tuple[str, ...]:
        """The roster, in the order the identifier was derived from. Order is part of the pin."""
        self._lockbox._open_or_raise()
        return tuple(self._lockbox._hab(self._aid).smids)

    @property
    def complete(self) -> bool:
        """Whether the members' signatures have met the threshold, so the group has key state.

        Read against the store rather than against heti's own arithmetic: the question is whether
        keripy *accepted* the inception, never whether heti folded enough artifacts to think it
        should have.
        """
        self._lockbox._open_or_raise()
        return self._aid in self._lockbox._hby.kevers

    def _kever(self):
        """Key state, or a coded refusal — never the ``KeyError`` the base class would raise.

        keripy holds nothing in ``kevers`` for a group whose signing threshold is unmet, so every
        property that reads through to key state — ``key_state``, ``approved``, and behind it
        ``sign``, ``rotate``, ``anchor`` and ``abandon`` — would be a crash where a refusal
        belongs. One override, so all of them inherit the right answer from one place.
        """
        self._lockbox._open_or_raise()
        if self._aid not in self._lockbox._hby.kevers:
            raise errors.PENDING_SIGNATURES(aid=self._aid)
        return self._lockbox._hby.kevers[self._aid]

    def propose_rotation(self, *, members=None, isith=None, nsith=None,
                         cuts=None, adds=None, toad: int | None = None) -> bytes:
        """Propose a rotation of this group, and return it as the bytes a courier would carry.

        The one verb of the ceremony that differs per event kind, because it is the one that names
        a configuration rather than reading one. It lives here rather than on ``OwnFacet`` for the
        plainest of reasons: a rotation's configuration is *about* a group that already exists, and
        an inception's cannot be, because nothing exists yet to name.

        **Silence means "as before".** Every argument omitted carries the roster, both thresholds
        and the whole witness designation forward untouched — never "as heti would have chosen",
        because heti has no posture of its own to fall back on (@0wrjurj0). ``members`` is the
        roster the rotation *sets*, sorted on the way out so that two members proposing the same
        rotation converge instead of forking, with weights reordered as pairs (@0zv3wt9w).

        **Every member must have rotated its own AID first.** A group's new keys are its members'
        current keys and its prior next commitment is over their next keys, so until a member
        rotates, it offers a key the group never committed to. Refused by name and retryably —
        see :func:`_demand_prior_next`, and note that keripy will not refuse it at all.
        """
        return propose_rotation(facet=self, members=members, isith=isith, nsith=nsith,
                                cuts=cuts, adds=adds, toad=toad)


def own_facet(*, lockbox, aid: str):
    """A facet for one of this party's own AIDs, jointly controlled or not.

    keripy's own tell is ``mhab``: only a group hab carries a local member hab inside it, and it
    carries one whether or not the group has been assembled yet.
    """
    if getattr(lockbox._hby.habs[aid], "mhab", None) is None:
        return OwnFacet(lockbox=lockbox, aid=aid)
    return GroupFacet(lockbox=lockbox, aid=aid)


# --- propose ---


def propose(*, facet, members, isith, nsith, witnesses, toad, delegator) -> bytes:
    """Build this member's copy of a group inception, sign it, and return the proposal bytes."""
    lockbox = facet._lockbox
    lockbox._open_or_raise()
    roster, signing, rotating = _canonical(members, isith, nsith)
    _demand_member(facet.aid, roster)
    _demand_derivable(lockbox, roster, signing, rotating)
    designated, threshold = designation.designate(witnesses=witnesses, toad=toad)
    for witness_aid in designated:
        # The set goes into the inception event permanently, so a witness heti has no address for
        # is a defect fixable in one line now and never afterwards without a rotation (@6rhk39t8).
        if not lockbox._reachable_at(witness_aid):
            raise errors.NO_ENDPOINT(aid=witness_aid)

    hab = _derive(
        lockbox, mine=facet.aid, roster=roster, isith=signing, nsith=rotating,
        witnesses=designated, toad=threshold, delegator=delegator,
        establishment_only=False, do_not_delegate=False, kind=Kinds.json, version=Version,
    )
    return _artifact(RITES[INCEPTION], hab, roster=tuple(hab.smids),
                     rotators=tuple(hab.rmids), sn=0)


# --- propose, the rotation instantiation ---


def propose_rotation(*, facet, members, isith, nsith, cuts, adds, toad) -> bytes:
    """Build this member's copy of a group rotation, sign it, and return the proposal bytes.

    The mirror of :func:`propose` over a different event, and it differs only where the
    configuration does: it reads what to carry forward off the group's own key state, and it
    changes a witness designation rather than establishing one.
    """
    lockbox = facet._lockbox
    lockbox._open_or_raise()
    kever = facet._kever()  # PENDING_SIGNATURES when the group has no key state to rotate from
    facet._demand_approved()

    given = facet.members if members is None else members
    roster, signing, rotating = _canonical(
        given, kever.tholder.sith if isith is None else isith, nsith,
    )
    _demand_member(lockbox._hab(facet.aid).mhab.pre, roster)
    _demand_derivable(lockbox, roster, signing, rotating)
    _, threshold = designation.redesignate(
        current=tuple(kever.wits), current_toad=kever.toader.num,
        cuts=cuts, adds=adds, toad=toad,
    )
    for witness_aid in _resulting(kever.wits, cuts, adds):
        # Same reasoning as an inception's, one artifact along: the resulting set goes into the
        # event permanently, and is fixable in one line now and never afterwards without another
        # rotation (@6rhk39t8).
        if not lockbox._reachable_at(witness_aid):
            raise errors.NO_ENDPOINT(aid=witness_aid)

    # One roster is proposed for both lists today, and they are still passed as two: a
    # cooperative departure keeps the leaver in the signing list at weight zero and drops it from
    # the rotation list, so these are two questions that happen to have one answer here.
    serder = _rotation(lockbox, facet.aid, roster=roster, rotators=roster, isith=signing,
                       nsith=rotating, cuts=cuts, adds=adds, toad=threshold)
    hab = _rotated(lockbox, facet.aid, serder, roster, roster)
    return _artifact(RITES[ROTATION], hab, roster=roster, rotators=roster, sn=serder.sn)


def _resulting(current, cuts, adds) -> tuple[str, ...]:
    """The witness set a rotation would leave behind, for the reachability check to judge.

    ``redesignate`` has already refused everything decidable from the request alone, so this only
    has to say *which* AIDs end up designated.
    """
    kept = tuple(aid for aid in current if aid not in (cuts or ()))
    return kept + tuple(aid for aid in (adds or ()) if aid not in kept)


def _rotation(lockbox, gid: str, *, roster, rotators, isith, nsith, cuts, adds, toad):
    """The rotation event this configuration derives, built the way keripy builds its own.

    Everything the event commits comes from the group's current key state and the members' current
    key state, so two members holding one configuration derive the identical event and only the
    signatures differ — which is @7eqlgph8's symmetry, unchanged by the event kind.

    ``roster`` and ``rotators`` are the signing and rotation lists, and they are two arguments
    rather than one on purpose. They are equal in everything heti proposes today, and a cooperative
    **departure** is exactly the case that makes them differ: the leaver stays in ``roster`` at
    weight zero so its prior-next exposure still counts, and leaves ``rotators`` so it holds no
    authority afterwards.
    """
    kever = lockbox._hby.kevers[gid]
    merfers, migers = lockbox._hby.extractMerfersMigers(list(roster), list(rotators))
    _demand_prior_next(gid, kever, merfers, roster, tuple(lockbox._hab(gid).rmids))
    return eventing.rotate(
        pre=gid, keys=[verfer.qb64 for verfer in merfers], dig=kever.serder.said,
        sn=kever.sner.num + 1, isith=_asked(isith), nsith=_asked(nsith),
        ndigs=[diger.qb64 for diger in migers], toad=toad, wits=kever.wits,
        cuts=list(cuts or ()), adds=list(adds or ()), data=None,
        kind=kever.serder.kind, version=kever.serder.pvrsn,
    )


def _demand_prior_next(gid, kever, merfers, roster, committed) -> None:
    """Refuse a rotation the group's own prior commitment cannot carry — **the fail-open one**.

    A group's new keys are its members' CURRENT signing keys (``extractMerfersMigers``,
    ``habbing.py:694``) and its prior next commitment is over its members' NEXT keys, so a member
    that has not rotated its own AID offers a key the group never committed to. Enough of them must
    have moved to satisfy the prior next threshold.

    **keripy checks this on one path and not on the other, and heti must use the other.**
    ``BaseHab.rotate`` refuses it at ``habbing.py:1349``, but the pre-built-serder path —
    ``GroupHab.rotate(serder=…)``, ``habbing.py:3782``, which is the only path a *symmetric*
    ceremony can use, because it is what lets every member drive the identical event — skips the
    check entirely. Measured 2026-08-17: an unsatisfiable rotation on that path raises **nothing at
    all**, escrows, and stays there forever, with no symptom anybody could report. Do not delete
    this as redundant with keripy; it is not.

    The refusal names a member still offering its old key rather than only the fact, because
    "somebody has not rotated" is unactionable in a group of five. It names ONE and counts the
    rest, which is the registry's 80-character argument cap making the decision: two AIDs do not
    fit in one argument, and an AID truncated mid-string is worse than an honest count because
    nobody can act on it. Rotating the one named and retrying names the next, which is a remedy a
    person can actually follow.

    Members being deliberately dropped are not named. They are not lagging, they are leaving, and
    a member absent from the new **current** key list exposes no commitment whatever it signs —
    "any Rotation event's current public key list MUST include both a satisfiable subset of the
    prior-next key list concerning the prior next threshold and a satisfiable set of public keys
    concerning its current threshold" (`kswg-keri-specification` spec/spec-body.md:1487). That is a
    spec obligation rather than a keripy choice, and it is why this arithmetic bounds who may be
    ejected in a single rotation. It is *not* a bound on a cooperative departure, where the leaver
    stays in the current list at weight zero precisely so that its own exposure still counts.
    """
    revealed = []
    for index, diger in enumerate(kever.ndigers):
        digests = {coring.Diger(ser=verfer.qb64b, code=diger.code).qb64 for verfer in merfers}
        if diger.qb64 in digests:
            revealed.append(index)
    if kever.ntholder.satisfy(revealed):
        return
    lagging = [
        aid for index, aid in enumerate(committed) if index not in revealed and aid in roster
    ]
    raise errors.MEMBERS_NOT_ROTATED(gid=gid, count=len(lagging), lagging=", ".join(lagging[:1]))


def _rotated(lockbox, gid: str, serder, roster, rotators):
    """This member's own copy of the rotation: signed once, and reused ever after.

    Signing is what deriving *does*, so a second call must not sign again — which is what makes
    assembling idempotent and re-runnable, and re-runnable is what removes ``kli multisig
    continue`` entirely (@7eqlgph8).
    """
    hab = lockbox._hab(gid)
    with lockbox._locks.environment:
        if not _signed_by_me(lockbox, hab, serder.said, roster):
            # The roster ALREADY IN FORCE goes in here, not the one being proposed. keripy writes
            # smids onto the hab and pins the record before the event is accepted
            # (habbing.py:3851), so passing the new roster would make `members` report a roster
            # this identifier has not adopted while `key_state` still reports the old keys — a
            # property lying about the identifier's own state. Measured 2026-08-17. The new roster
            # is taken up by `_adopted`, once the key history actually carries it.
            hab.rotate(serder=serder, smids=list(hab.smids), rmids=list(hab.rmids), framed=True)
        _adopted(lockbox, gid, serder.said, roster, rotators)
    return hab


def _signed_by_me(lockbox, hab, said: str, roster) -> bool:
    """Whether this member's own signature is already on that event.

    Asked at this member's own index rather than "are there any signatures", because folding a
    peer's copy puts *their* signature on file and would otherwise read as "already done" — and
    the artifact this member then emitted would carry somebody else's endorsement and not its own.
    """
    signed = {siger.index for siger in lockbox._hby.db.sigs.get(keys=(hab.pre, said))}
    return tuple(roster).index(hab.mhab.pre) in signed


def _adopted(lockbox, gid: str, said: str, roster, rotators) -> bool:
    """Whether the rotation is in the key history — and the roster this facet reports either way.

    keripy's own bookkeeping (``habbing.py:3849``), moved to the moment its answer is true. The
    question and the write belong together: the instant heti learns the event was accepted is the
    instant ``members`` must start reporting the roster it sets, and not one call earlier.
    """
    if lockbox._hby.kevers[gid].serder.said != said:
        return False
    hab = lockbox._hab(gid)
    record = lockbox._hby.db.habs.get(keys=(gid,))
    hab.smids = record.smids = list(roster)
    hab.rmids = record.rmids = list(rotators)
    lockbox._hby.db.habs.pin(keys=(gid,), val=record)
    return True


def _canonical(members, isith, nsith):
    """Sort the roster lexicographically, carrying each member's weight along with it.

    Sorting is what makes the identifier a pure function of the member *set* plus the policy rather
    than of who proposed first, so two members independently proposing the same group converge
    instead of forking (@0zv3wt9w). Weights are reordered as **pairs**, because a weighted
    threshold binds by index: ``["1/2","1/4","1/4"]`` against ``[B,A,C]`` means something different
    once sorted. Equal weights hide this and unequal weights would silently reassign voting power.
    """
    given = _demand_roster(members)
    nsith = isith if nsith is None else nsith
    _demand_flat(isith)
    _demand_flat(nsith)
    order = sorted(range(len(given)), key=lambda index: given[index])
    roster = tuple(given[index] for index in order)
    return roster, _reordered(isith, order, roster), _reordered(nsith, order, roster)


def _reordered(sith, order, roster):
    """One threshold, permuted to match the sorted roster. A scalar has no per-member parts."""
    if isinstance(sith, (list, tuple)):
        weights = tuple(sith)
        if len(weights) != len(roster):
            raise errors.BAD_SITH(sith=list(weights), count=len(roster))
        return tuple(weights[index] for index in order)
    return str(sith)


def _demand_roster(members):
    """The roster a caller named, checked for the mistake keripy does not catch.

    Measured 2026-08-17: keripy derives an identifier for a roster naming the same AID twice
    without complaining, so this refusal is heti's — and the reasoning is ``DUPLICATE_WITNESS``'s,
    one artifact along. Counted twice, one key-holder meets a threshold it cannot meet alone.
    """
    if isinstance(members, (str, bytes)) or not isinstance(members, (list, tuple)):
        raise TypeError(
            f"members must be a sequence of AIDs, not {type(members).__name__}."
        )
    roster = tuple(members)
    seen = set()
    for aid in roster:
        if aid in seen:
            raise errors.DUPLICATE_MEMBER(aid=aid)
        seen.add(aid)
    return roster


def _demand_flat(sith) -> None:
    """Refuse a nested threshold by name, because keripy will not (@8se38kck).

    ``Tholder`` accepts an unweighted numeric string, a flat list of fractions, **or** nested lists
    and weight maps — and measured 2026-08-17 it derives an identifier for
    ``[["1/2","1/2"],["1"]]`` over three members and serialises ``kt`` as that nested list. So the
    refusal is heti's own. Flat weights stay, because they are not sophistication: vlei-qvi's own
    QVI group config writes a two-of-two as ``["1/2","1/2"]``, and since the identifier is the SAID
    of the event, a heti that wrote ``"2"`` there could not join a real vLEI group at all.
    """
    if isinstance(sith, (list, tuple)) and any(not isinstance(part, str) for part in sith):
        raise errors.NESTED_THRESHOLD(threshold=repr(list(sith)))


def _demand_member(aid: str, roster) -> None:
    if aid not in roster:
        raise errors.NOT_IN_ROSTER(aid=aid, roster=", ".join(roster))


def _demand_derivable(lockbox, roster, signing, rotating) -> None:
    """Everything the identifier derives from, checked before anything is written.

    The group's keys are read out of each member's latest establishment event, so a member this
    party has never resolved contributes nothing and there is no event to derive at all. Exactly
    one key each, which is what refuses a group inside a group.
    """
    for aid in roster:
        if aid not in lockbox._hby.kevers:
            raise errors.MISSING_KEL(aid=aid)
        keys = lockbox._hby.kevers[aid].verfers
        if len(keys) != 1:
            raise errors.MULTI_KEY_MEMBER(aid=aid, count=len(keys))
    for sith in (signing, rotating):
        _demand_satisfiable(sith, len(roster))


def _demand_satisfiable(sith, size: int) -> None:
    """A group that can never sign can never rotate out of it either.

    Weighted thresholds are satisfiable by construction once there is one weight per member, which
    :func:`_reordered` has already established, so only the m-of-n form has arithmetic left to do.
    """
    if isinstance(sith, tuple):
        return
    if not 1 <= int(sith, 16) <= size:
        raise errors.BAD_SITH(sith=sith, count=size)


# --- review ---


def review(*, facet, proposal):
    """Describe a proposal without deriving, writing or deciding anything.

    Serves every event kind, because it dispatches on the route the artifact carries: what comes
    back is a :class:`GroupProposal` for an inception and a :class:`GroupRotation` for a rotation,
    and a caller that only wants to show a person what they are being asked to sign needs to know
    which only in order to name the fields.
    """
    facet._lockbox._open_or_raise()
    return _described(facet, proposal)[0]


def _described(facet, proposal):
    """A proposal as data, the event it was read off, and the rite that knows how to read it."""
    envelope, payload, event, rite = _open(proposal)
    body = serdering.SerderKERI(raw=event)
    return rite.described(facet, envelope, payload, body), body, rite


def _described_inception(facet, envelope, payload, body) -> GroupProposal:
    """An inception proposal as data."""
    lockbox = facet._lockbox
    roster = tuple(payload["smids"])
    return GroupProposal(
        # The event's own identifier rather than the payload's `gid` copy of it. An inception
        # event is self-addressing, so this one cannot be wrong about itself.
        gid=body.pre,
        members=tuple(
            GroupMember(aid=aid, alias=lockbox._alias_of(aid), is_me=aid == facet.aid,
                        key=key, moved=_moved(lockbox, aid, key))
            # Strict, so a roster and a key list of different lengths is a refusal rather than a
            # silent truncation that would drop a member out of the description.
            for aid, key in zip(roster, body.ked["k"], strict=True)
        ),
        threshold=_stated(body.ked["kt"]),
        next_threshold=_stated(body.ked["nt"]),
        witnesses=tuple(body.ked["b"]),
        witness_threshold=int(body.ked["bt"], 16),
        delegator=body.ked.get("di") or None,
        proposer=envelope.serder.ked["i"],
        is_mine=facet.aid in roster,
    )


def _described_rotation(facet, envelope, payload, body) -> GroupRotation:
    """A rotation proposal as data.

    The acting member is resolved from the group's own ``mhab`` wherever this lockbox holds the
    group, so a caller may hand in the group facet or the member facet and never has to choose.
    Where it does not hold the group at all — an outsider looking at bytes — the facet in hand is
    the only member there is to speak for, and everything below reports honestly from there.
    """
    lockbox = facet._lockbox
    roster = tuple(payload["smids"])
    gid = body.pre
    acting = lockbox._hby.habs[gid].mhab.pre if gid in lockbox._hby.habs else facet.aid
    return GroupRotation(
        gid=gid,
        said=body.said,
        sn=body.sn,
        prior=body.ked["p"],
        members=tuple(
            GroupMember(aid=aid, alias=lockbox._alias_of(aid), is_me=aid == acting,
                        key=key, moved=_moved(lockbox, aid, key))
            for aid, key in zip(roster, body.ked["k"], strict=True)
        ),
        rotators=tuple(payload["rmids"]),
        threshold=_stated(body.ked["kt"]),
        next_threshold=_stated(body.ked["nt"]),
        witness_cuts=tuple(body.ked["br"]),
        witness_adds=tuple(body.ked["ba"]),
        witness_threshold=int(body.ked["bt"], 16),
        proposer=envelope.serder.ked["i"],
        is_mine=acting in roster,
    )


def _open(proposal):
    """The exchange message, the event it embeds, and the rite that reads them — or a refusal.

    Fail closed on anything unrecognised. :data:`RITES` is a lookup rather than a test, so failing
    closed needs no branch of its own: a route heti does not read has no entry, and the ``KeyError``
    lands here beside every other unreadable proposal.

    At the v2 framing the payload carries the child's SAID and the event itself rides as one nested
    CESR substream, so the embedded event is recovered with its attachments intact — measured
    2026-08-17 for an inception and again for a rotation, ``messagize`` over the parsed nest
    reproduces the sender's bytes exactly in both.
    """
    if not isinstance(proposal, (bytes, bytearray)):
        raise TypeError(f"a proposal must be bytes, not {type(proposal).__name__}")
    try:
        body = bytes(proposal)[len(_genus()):]
        envelope = parsing.Parser(version=Version).parse(
            ims=bytearray(body), framed=True, processive=False,
        )[0]
        rite = RITES[envelope.serder.ked["r"]]
        nested = envelope.nests[0]
        event = bytes(eventing.messagize(serder=nested.serder, sigers=nested.sigers, framed=True))
        return envelope, envelope.serder.ked["a"], event, rite
    except Exception as failure:
        raise errors.MALFORMED_PROPOSAL(cause=type(failure).__name__) from failure


def _moved(lockbox, aid: str, pinned: str) -> bool | None:
    """Whether a member has rotated off the key this configuration committed for it.

    ``None`` rather than a guess where this party holds no key history for the member: a reviewer
    may be looking at a proposal naming people it has never been introduced to, and "I cannot tell"
    is the honest answer. Reported here and refused at join, which is where it can still be acted
    on (@8se38kck).
    """
    if aid not in lockbox._hby.kevers:
        return None
    return lockbox._hby.kevers[aid].verfers[0].qb64 != pinned


def _stated(sith):
    """A threshold as it travels: a string for m-of-n, a tuple for flat weights."""
    return tuple(sith) if isinstance(sith, list) else sith


# --- join ---


def join(*, facet, proposal) -> bytes:
    """Check what the proposal commits this member to, sign it, and return the same shape back.

    One implementation over every event kind, dispatching on the route the artifact carries rather
    than on a caller's say-so — a member handed bytes should not have to know in advance what they
    are.
    """
    facet._lockbox._open_or_raise()
    described, body, rite = _described(facet, proposal)
    rite.demanded(facet, described, body)
    hab = rite.derived(facet, described, body)
    return _artifact(rite, hab, roster=tuple(member.aid for member in described.members),
                     rotators=_rotators(described), sn=_sn(described))


def _sn(described) -> int:
    """Where in a key history the described event sits. An inception is always the nought."""
    return getattr(described, "sn", 0)


def _rotators(described) -> tuple[str, ...]:
    """Who holds rotation authority after the described event.

    An inception's rotators are its members, and an inception envelope reads them off the hab it
    was derived from, so there is nothing for this to say there. A rotation carries the two lists
    separately because a departure will make them differ.
    """
    return getattr(described, "rotators", ())


def _demand_rotatable(facet, described: GroupRotation, body) -> None:
    """What has to be true before this member signs a rotation of a group it already controls.

    A rotation proposal is a higher-stakes artifact than an inception proposal, because the group
    already holds authority and this changes who may exercise it. So this is where the ceremony
    earns its keep, and every check below has a positive test.

    The convergence check at the end is the one an inception does not need. A divergent inception
    derives a different *identifier* and announces itself; a divergent rotation keeps the identifier
    and merely scatters signatures across two events under one AID, which nothing else here would
    report.
    """
    lockbox = facet._lockbox
    if described.gid not in lockbox._hby.habs:
        raise errors.NO_SUCH_FACET(addressed=f"for the group {described.gid}")
    kever = lockbox._hby.kevers[described.gid]
    if kever.serder.said == described.said:
        # Already in the key history, so this is a resume rather than a fresh act: it converged
        # once, keripy accepted it, and there is nothing left to derive or to refuse (@7eqlgph8).
        return
    if described.prior != kever.serder.said or described.sn != kever.sner.num + 1:
        raise errors.WRONG_PRIOR(gid=described.gid, named=described.prior, sn=described.sn,
                                 current=kever.serder.said)

    roster = tuple(member.aid for member in described.members)
    _demand_roster(list(roster))
    _demand_derivable(lockbox, roster, described.threshold, described.next_threshold)
    _demand_joinable(facet, described, lockbox._hby.habs[described.gid].mhab.pre)

    mine = _rotation(lockbox, described.gid, roster=roster, rotators=described.rotators,
                     isith=described.threshold, nsith=described.next_threshold,
                     cuts=described.witness_cuts, adds=described.witness_adds,
                     toad=described.witness_threshold)
    if mine.said != described.said:
        raise errors.DIVERGED_ROTATION(gid=described.gid, named=described.said, mine=mine.said)


def _local_rotation(facet, described: GroupRotation, body):
    """This member's own copy of the rotation, derived from the configuration rather than adopted.

    `kli` has a joining member sign the proposer's bytes verbatim
    (``cli/commands/multisig/join.py:468``). heti derives its own event and signs that, because
    @7eqlgph8's symmetry is a claim about derivation and not about trust — and because deriving is
    what makes the convergence check in :func:`_demand_rotatable` possible at all.
    """
    lockbox = facet._lockbox
    roster = tuple(member.aid for member in described.members)
    if lockbox._hby.kevers[described.gid].serder.said == described.said:
        return lockbox._hab(described.gid)  # resuming: signed already, and accepted already
    return _rotated(lockbox, described.gid, _rotation(
        lockbox, described.gid, roster=roster, rotators=described.rotators,
        isith=described.threshold, nsith=described.next_threshold,
        cuts=described.witness_cuts, adds=described.witness_adds,
        toad=described.witness_threshold,
    ), roster, described.rotators)


def _demand_inception_joinable(facet, described: GroupProposal, body) -> None:
    """An inception's own preconditions: the acting member is the facet, because nothing else is."""
    _demand_joinable(facet, described, facet.aid)


def _demand_joinable(facet, described, acting: str) -> None:
    """What has to be true before this member puts its signature on somebody else's event.

    Drift is the one @8se38kck exists to close. A member who rotated since the proposal makes
    everybody else derive a *different* identifier, and the only symptom would be a signature that
    verifies against an event nobody can name — keripy goes on serving the stale escrowed event
    quite happily. Refusing here reports the same fact where it can still be acted on, and nothing
    can repair a configuration already in circulation: it has to be proposed again.

    Checking this member's own pinned key also closes a tampered roster, which is the same fact
    wearing a different hat: the keys are positional, so a reordered or substituted roster puts
    somebody else's key at this member's index and reads as drift.
    """
    if not described.is_mine:
        raise errors.NOT_IN_ROSTER(
            aid=acting, roster=", ".join(member.aid for member in described.members),
        )
    mine = [member for member in described.members if member.is_me][0]
    if mine.moved:
        raise errors.MEMBER_MOVED(
            aid=mine.aid, pinned=mine.key,
            current=facet._lockbox._hby.kevers[mine.aid].verfers[0].qb64,
        )


def _local_group(facet, described: GroupProposal, body):
    """This member's own copy of the group: derived once, and reused ever after.

    Deriving is what *signs* — keripy builds the event and signs it through the member hab in one
    step — so a second call must reuse the hab rather than write a second one. That is what makes
    assembling idempotent and re-runnable, and re-runnable is what removes ``kli multisig
    continue`` entirely (@7eqlgph8).

    Everything is taken from the received event rather than from the payload beside it, and in the
    order the artifact carries. Re-sorting on receipt would derive a different identifier than the
    group being joined, which is the exact silent fork @8se38kck exists to close.
    """
    lockbox = facet._lockbox
    if described.gid in lockbox._hby.habs:
        return lockbox._hby.habs[described.gid]
    traits = body.ked["c"]
    return _derive(
        lockbox, mine=facet.aid,
        roster=tuple(member.aid for member in described.members),
        isith=body.ked["kt"], nsith=body.ked["nt"],
        witnesses=tuple(body.ked["b"]), toad=int(body.ked["bt"], 16),
        delegator=described.delegator,
        establishment_only="EO" in traits, do_not_delegate="DND" in traits,
        kind=body.kind, version=body.pvrsn,
    )


def _derive(lockbox, *, mine, roster, isith, nsith, witnesses, toad, delegator,
            establishment_only, do_not_delegate, kind, version):
    """Build and sign this member's copy of the group inception, and remember it is a group.

    keripy's ``group`` name is an internal uniqueness token it insists on, never a nickname: an
    alias is set on the identifier like any other facet's. Random for the same reason ``mint``'s
    is.
    """
    # DO NOT add the derived identifier to `db.groups` here, however much it looks like the tidy
    # thing to do. keripy populates that set only when it reloads a store, and only for a group
    # that already has key state, so a freshly proposed one sits in `db.prefixes` and not in
    # `db.groups` — which makes keripy read it as exclusively locally owned. Measured 2026-08-17:
    # adding it makes `locallyOwned` false, which stops keripy short-circuiting `validateDelegation`
    # for a group's OWN delegated inception, so a delegated group's `dip` goes to `db.delegables`
    # and waits forever for a seal that assembly is not the place to collect. Leaving it alone
    # keeps the local acceptance @8vhr5458 documents — the delegatee's own event is accepted
    # locally and `approved` is what says it is not ready — and costs only a spent misfit-escrow
    # row that keripy repairs on the same pass.
    with lockbox._locks.environment:
        return lockbox._hby.makeGroupHab(
            group=secrets.token_urlsafe(9),
            mhab=lockbox._hby.habs[mine],
            smids=list(roster), rmids=list(roster),
            isith=_asked(isith), nsith=_asked(nsith),
            wits=list(witnesses), toad=toad, delpre=delegator,
            estOnly=establishment_only, DnD=do_not_delegate, kind=kind, version=version,
        )


def _asked(sith):
    """A threshold in the shape keripy's ``Tholder`` wants it: a string, or a list of weights."""
    return list(sith) if isinstance(sith, tuple) else sith


def _artifact(rite: Rite, hab, *, roster, rotators, sn: int) -> bytes:
    """One member's copy of the event, as the bytes a courier would carry.

    keripy's own exchange message for the kind, endorsed by this member, genus-pinned like
    everything else heti emits (@4ixjgb). ``allowPartiallySigned`` is what reaches the event while
    it is still in escrow, which is where an event short of its signatures lives.
    """
    exn, attachments = rite.enveloped(hab, roster, rotators, sn)
    return _genus() + bytes(exn.raw) + bytes(attachments)


def _envelope_inception(hab, roster, rotators, sn):
    """keripy's ``/multisig/icp``, endorsed by the member hab it is built from."""
    icp = bytes(hab.msgOwnInception(allowPartiallySigned=True, framed=True))
    return multisigInceptExn(
        hab.mhab, smids=hab.smids, rmids=hab.rmids, icp=icp,
        delegator=serdering.SerderKERI(raw=icp).ked.get("di") or None,
    )


def _envelope_rotation(hab, roster, rotators, sn):
    """keripy's ``/multisig/rot``, which takes the GROUP hab and still sends as ``mhab.pre``.

    The roster travels as an argument rather than being read off the hab, because the hab's own
    ``smids`` is deliberately still the roster in force until the rotation is accepted — see
    :func:`_rotated`.
    """
    return multisigRotateExn(
        hab, smids=list(roster), rmids=list(rotators),
        rot=bytes(hab.msgOwnEvent(sn=sn, allowPartiallySigned=True, framed=True)),
    )


# --- assemble ---


async def assemble(*, facet, proposal, signatures, alias=None, timeout=None) -> GroupFacet:
    """Fold the members' signatures into the event, then finish what is heti's to finish."""
    lockbox = facet._lockbox
    lockbox._open_or_raise()
    described, body, rite = _described(facet, proposal)
    rite.demanded(facet, described, body)
    rite.derived(facet, described, body)
    for signature in signatures:
        _fold(lockbox, described, signature)

    group = GroupFacet(lockbox=lockbox, aid=described.gid)
    if alias is not None:
        lockbox._set_alias(described.gid, alias)

    # Whether the event was ACCEPTED, asked of the store — never "heti folded enough artifacts, so
    # it must be done". And one escrow pass rather than a loop, deliberately: @3gx32zqn's fixed
    # point exists because a delegation CHAIN promotes one level per pass, so a leaf whose
    # delegator was promoted during a pass waits for the next one. A group escrow has no analogue
    # of that depth — nothing promoted during a pass unblocks a second group event in the same one
    # — and measured 2026-08-17 across four shapes, one pass sufficed every time: a 2-of-2 from
    # either side, a 3-of-3 folding artifacts one at a time and both at once, and a delegated
    # 2-of-2. If a shape neither of us imagined ever needs a second pass, it surfaces here as an
    # incomplete group rather than as a group heti wrongly believes in.
    if not rite.landed(lockbox, described):
        # Collecting signatures is somebody else's act and heti carries no transport, so its
        # absence is the normal outcome of a multi-step ceremony rather than a failure — the same
        # reading of @8vhr5458 that made minting a delegated facet return rather than raise.
        return group
    if not group.approved:
        # A delegated group owes its delegator's seal on top, and a delegatee's witnesses have not
        # seen an event nobody has sealed. keripy accepts the group's own `dip` locally, so this
        # facet looks ready and is not (@8vhr5458).
        return group
    await group._demand_witnessed(timeout)
    return group


def _fold(lockbox, described, signature) -> None:
    """Take one member's copy of the event into the store.

    Shared across every event kind rather than being a per-kind hook, because it genuinely does not
    vary: keripy accumulates controller signatures on one event under ``(pre, said)`` and promotes
    it the moment the signing threshold is met, so folding is parsing plus one escrow pass, for an
    inception and a rotation alike. Folding the same artifact twice is harmless — a signature
    already on file adds nothing to the tally. A ceremony that folds into a **TEL** is where this
    will have to become a hook.
    """
    _, _, event, _ = _open(signature)
    named = serdering.SerderKERI(raw=event).pre
    if named != described.gid:
        raise errors.WRONG_GROUP(gid=described.gid, named=named)
    from .lockbox import _absorb_replies

    with lockbox._locks.environment:
        _absorb_replies(lockbox._hby.db, _genus() + event)


def _landed_inception(lockbox, described: GroupProposal) -> bool:
    """Whether the members' signatures have met the threshold, asked of the store.

    Never "heti folded enough artifacts, so it must be done". And one escrow pass rather than a
    loop, deliberately: @3gx32zqn's fixed point exists because a delegation CHAIN promotes one
    level per pass, and a group escrow has no analogue of that depth.
    """
    return described.gid in lockbox._hby.kevers


def _landed_rotation(lockbox, described: GroupRotation) -> bool:
    """Whether the key history now carries *this* rotation — and the roster to report either way.

    A rotating group is in ``kevers`` throughout, so "is it there" is not the question an inception
    asks; the question is whether the latest accepted event is the one being assembled.
    """
    return _adopted(lockbox, described.gid, described.said,
                    tuple(member.aid for member in described.members), described.rotators)


RITES = {
    INCEPTION: Rite(
        route=INCEPTION, embed="icp", described=_described_inception,
        demanded=_demand_inception_joinable, derived=_local_group,
        enveloped=_envelope_inception, landed=_landed_inception,
    ),
    ROTATION: Rite(
        route=ROTATION, embed="rot", described=_described_rotation,
        demanded=_demand_rotatable, derived=_local_rotation,
        enveloped=_envelope_rotation, landed=_landed_rotation,
    ),
}
"""Every event kind this ceremony is instantiated for, by the route its artifact carries.

A lookup rather than a test, so failing closed needs no branch of its own (:func:`_open`).
Registry inception, issuance and revocation are later tranches: they are refused by name today
because they are simply absent, and each will be an entry here rather than a fourth copy of
``review``, ``join`` and ``assemble``.
"""
