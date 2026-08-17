"""The group ceremony: circulate a configuration, return a signature, assemble locally.

A group identifier is a shared identifier **of mine** (`this.i` @7eqlgph8), and its ceremony is
symmetric — which follows from a fact about KERI rather than from a preference. A group identifier
is the SAID of its inception event, and that event is a pure function of the configuration, so
every member holding the same configuration derives the *same* identifier and the *same* event, and
only the signatures differ. There is therefore **no cryptographic lead**: no role flag, no
lead-versus-join asymmetry, and no ``kli multisig continue``, because resuming is just assembling
again with whatever signatures are now in hand.

Four verbs, all on :class:`~heti.anchored.produce.facets.OwnFacet` because every one of them acts
*as a particular member* — which is also how keripy models it, since ``makeGroupHab`` takes an
``mhab`` and ``multisigInceptExn`` takes a ``hab``.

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

from keri.app.grouping import multisigInceptExn
from keri.core import Counter, eventing, parsing, serdering
from keri.kering import Kinds, Version

from . import designation, errors
from .facets import OwnFacet

__all__ = ["GroupFacet", "GroupMember", "GroupProposal", "assemble", "join", "own_facet",
           "propose", "review"]

READABLE = {"/multisig/icp": "icp"}
"""The exchange routes heti reads, and the artifact each one embeds.

A lookup rather than a test, so failing closed needs no branch: an exchange heti does not read has
no entry here, and the ``KeyError`` lands in :func:`_open`'s refusal beside every other unreadable
proposal. Rotation, interaction and registry ceremonies are later tranches and are refused by name
today because they are simply absent.
"""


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

    return _artifact(_derive(
        lockbox, mine=facet.aid, roster=roster, isith=signing, nsith=rotating,
        witnesses=designated, toad=threshold, delegator=delegator,
        establishment_only=False, do_not_delegate=False, kind=Kinds.json, version=Version,
    ))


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


def review(*, facet, proposal) -> GroupProposal:
    """Describe a proposal without deriving, writing or deciding anything."""
    facet._lockbox._open_or_raise()
    return _described(facet, proposal)[0]


def _described(facet, proposal):
    """A proposal as data, and the inception event it was read off."""
    envelope, payload, icp = _open(proposal)
    body = serdering.SerderKERI(raw=icp)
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
    ), body


def _open(proposal):
    """The exchange message and the inception event it embeds, or a refusal.

    Fail closed on anything unrecognised. At the v2 framing the payload carries the child's SAID
    and the event itself rides as one nested CESR substream, so the embedded inception is recovered
    with its attachments intact — measured 2026-08-17, ``messagize`` over the parsed nest
    reproduces the sender's bytes exactly.
    """
    if not isinstance(proposal, (bytes, bytearray)):
        raise TypeError(f"a proposal must be bytes, not {type(proposal).__name__}")
    try:
        body = bytes(proposal)[len(_genus()):]
        envelope = parsing.Parser(version=Version).parse(
            ims=bytearray(body), framed=True, processive=False,
        )[0]
        READABLE[envelope.serder.ked["r"]]
        nested = envelope.nests[0]
        icp = bytes(eventing.messagize(serder=nested.serder, sigers=nested.sigers, framed=True))
        return envelope, envelope.serder.ked["a"], icp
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
    """Check what the proposal commits this member to, sign it, and return the same shape back."""
    facet._lockbox._open_or_raise()
    described, body = _described(facet, proposal)
    _demand_joinable(facet, described)
    return _artifact(_local_group(facet, described, body))


def _demand_joinable(facet, described: GroupProposal) -> None:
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
            aid=facet.aid, roster=", ".join(member.aid for member in described.members),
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


def _artifact(hab) -> bytes:
    """One member's copy of the group inception, as the bytes a courier would carry.

    keripy's own ``/multisig/icp`` exchange message, endorsed by this member, genus-pinned like
    everything else heti emits (@4ixjgb). ``allowPartiallySigned`` is what reaches the event while
    it is still in escrow, which is where a proposed group's inception lives.
    """
    icp = bytes(hab.msgOwnInception(allowPartiallySigned=True, framed=True))
    exn, attachments = multisigInceptExn(
        hab.mhab, smids=hab.smids, rmids=hab.rmids, icp=icp,
        delegator=serdering.SerderKERI(raw=icp).ked.get("di") or None,
    )
    return _genus() + bytes(exn.raw) + bytes(attachments)


# --- assemble ---


async def assemble(*, facet, proposal, signatures, alias=None, timeout=None) -> GroupFacet:
    """Fold the members' signatures into the event, then finish what is heti's to finish."""
    lockbox = facet._lockbox
    lockbox._open_or_raise()
    described, body = _described(facet, proposal)
    _demand_joinable(facet, described)
    _local_group(facet, described, body)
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
    if not group.complete:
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


def _fold(lockbox, described: GroupProposal, signature) -> None:
    """Take one member's copy of the inception into the store.

    keripy accumulates controller signatures on one event under ``(pre, said)`` and promotes it the
    moment the signing threshold is met, so folding is parsing plus one escrow pass. Folding the
    same artifact twice is harmless: a signature already on file adds nothing to the tally.
    """
    _, _, icp = _open(signature)
    named = serdering.SerderKERI(raw=icp).pre
    if named != described.gid:
        raise errors.WRONG_GROUP(gid=described.gid, named=named)
    from .lockbox import _absorb_replies

    with lockbox._locks.environment:
        _absorb_replies(lockbox._hby.db, _genus() + icp)
