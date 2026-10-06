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

**Two ways a member stops being one.** *Ejection* leaves them out of the new roster, and is bounded
by the survivors' strength — their prior-next commitment goes unexposed, so what remains must
satisfy the rotation threshold alone. *Departure* is the cooperative case and is not bounded that
way: the leaver's key enters the new current key list **at weight 0**, exposing its own prior-next
commitment so that it counts toward the rotation, while carrying no signing authority, and it is
absent from the new next key list so it holds nothing onward. Exposed once, spent, gone.

That is the spec's partial-rotation pattern, and the analogue to read is **Reserve rotation event
(5)** (`kswg-keri-specification` spec/spec-body.md:1542) rather than Custodial rotation, where the
weight-0 party is the *owner* who keeps the new next keys and therefore retains everything. The
governing rule is at :1479, and the sentence departure turns on is at :1493 — "Actual satisfaction
means that the set of attached SIGNATURES MUST satisfy both prior-next and current thresholds as
applied to their respective key lists."

.. warning::

   **A GATHERED KEL CANNOT SHOW CONSENT, so nothing downstream may render "departed".** Read this
   before writing any screen, report or renderer over a group's key history. A departure is built
   entirely from public material — every member's current key is readable from its KEL — so a
   proposer can construct a well-formed departure naming somebody as leaving without their
   knowledge, and where the survivors alone satisfy the prior-next threshold they can assemble it
   too. **The accepted event is byte-identical whether the leaver signed or not**, and the
   signature set that told them apart is not preserved for a third party who gathers the KEL
   later. So a renderer reading a rotation out of a KEL knows only that a member **was removed**.
   It must never say that member *departed*, *left*, *resigned*, *agreed* or *consented*, however
   much the weight-0 shape looks like it. The only place consent is visible at all is
   :attr:`GroupRotation.consented`, which reads the signatures attached to a *ceremony artifact in
   hand* — and that fact does not survive into the key history (`tick 7qgq`).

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

import contextlib
import contextvars
import dataclasses
import secrets
import typing
from collections.abc import Mapping

from keri.acdc import ipexing, messaging
from keri.app.grouping import multisigInceptExn, multisigRotateExn
from keri.core import Counter, Number, coring, eventing, exchange, parsing, serdering
from keri.core.signing import Salter
from keri.help import nowIso8601
from keri.kering import Ilks, Kinds, MissingSignatureError, Version
from keri.peer.exchanging import serializeParsedSubstream

from . import designation, errors, fitness
from .facets import OtherFacet, OwnFacet, _demand_live

__all__ = ["GroupFacet", "GroupGrant", "GroupIssuance", "GroupMember", "GroupProposal",
           "GroupRegistry", "GroupRevocation", "GroupRotation", "JointGrant", "Membership",
           "assemble", "join", "own_facet", "propose", "propose_grant",
           "propose_issuance", "propose_registry", "propose_revocation", "propose_rotation",
           "review"]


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

    .. note::

       **The TEL tranche landed, and ``_fold`` did NOT have to become a hook.** The paragraph
       above is kept exactly as it was written, because its reasoning was sound and only its
       prediction was wrong — and a reader who finds the code disagreeing with it deserves to see
       both rather than a tidied history (the same courtesy `@9m5urzxh` extended one node up).

       What changed the answer is the measurement it could not have had. A v2 TEL event is
       **never signed** — ``Rever`` calls them "unsigned, anchor-authenticated events"
       (`keri/acdc/regeventing.py:515`) — so no member ever signs a ``rip`` or an ``upd``. What
       members sign is the group's **anchoring interaction event**, which is an ordinary KEL
       event under the group's own AID. Ordering the artifact's nested substreams anchor-first
       therefore leaves ``_fold``, :func:`_signed_by_me` and :func:`_artifact` reading exactly
       what they always read.

       That is a **security property rather than a convenience**, and it is what earns the
       override: the anchor's seal pins the TEL event's digest, so a joiner returning a matching
       anchor over a *different* registry event is impossible by construction. Folding the anchor
       folds the whole act. The property only holds because somebody checks that the anchor a
       proposal carries seals the TEL event that same proposal carries — see
       :func:`_demand_sealed` and ``errors.UNSEALED_PROPOSAL``, which is the row the rest of this
       design rests on.

       What genuinely did widen is :attr:`landed`, which now asks two stores in order, and one
       new field, :attr:`yielded`, because a registry ceremony must hand back a registry.
    """

    route: str
    embed: str
    """The payload key the event rides under, which is also its ilk — ``icp``, ``rot``."""

    opened: typing.Callable
    """``(envelope)`` → the thing this rite's other hooks reason about, out of the artifact.

    The second hook the grant rite forced, and it exists because :func:`_open` cannot go on
    assuming what it always assumed. Four rites embed a signed KEL event as their first nested
    substream, so this recovers it with its attachments and parses it. A grant embeds the
    **credential** there, and the thing being signed is the exchange message itself — so it
    answers with the envelope's own serder and nothing is messagized at all.
    """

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

    landed: typing.Callable | None = None
    """``(lockbox, described)`` → whether the event is now in the key history.

    ``None`` for the grant, which has no key history to land in and answers the question a
    recipient would ask instead, inside :func:`_assembled_grant` where the answer is used.

    Not a pure predicate for a rotation, and named rather than hidden: keripy writes the proposed
    roster onto the hab before the event is accepted (``habbing.py:3851``), so the moment heti
    learns the answer is exactly the moment it must decide which roster the facet reports.

    A TEL rite asks **two stores in order**: whether the anchoring interaction event is the
    group's latest accepted key event, and only then whether the registry event has drained out
    of the missing-anchor escrow into the acceptance markers. The order is not cosmetic — the
    second question cannot be answered before the first is true, because ``vetAnchor`` reads the
    issuer's KEL for the seal (`regeventing.py:139`).
    """

    assembled: typing.Callable | None = None
    """``(rite, facet, described, body, signatures, alias, timeout)`` → what assembling answers.

    The rite travels as an argument because these are plain functions in a field rather than
    methods, and :func:`_assembled_event` reaches three of its siblings.

    The hook that widened the ceremony rather than extending it, and it is here because the four
    event rites and the grant differ in the *shape* of assembling and not merely in its parts.
    An event rite folds peers' copies into the store, asks the store whether the event landed,
    settles witnesses and drains escrows — all four share :func:`_assembled_event`, which is that
    code unchanged. A grant has no store, no escrow and no witnesses: assembling it is merging
    attachments onto one message and asking the consume half whether a recipient would accept the
    result. Squeezing that through a flow built for events would have meant threading an
    accumulator through :attr:`landed` and :attr:`yielded` for every rite, to serve a question
    one of them asks.

    :attr:`derived`, :attr:`landed` and :attr:`yielded` stay, because :func:`join` and
    :func:`_assembled_event` both still want them.
    """

    yielded: typing.Callable | None = None
    """``(lockbox, described, alias)`` → what :func:`assemble` hands back.

    The one field the TEL tranche added. A group inception and a rotation both leave a
    :class:`GroupFacet` behind, so this was implicit until a ceremony existed whose whole point
    was to produce something else — a registry, an issuance, a revocation. It also owns the alias,
    because *which* identifier an alias names is the same per-kind question: an inception's names
    the group, a registry inception's names the registry, and applying a registry's alias to the
    group would quietly rename the group instead.
    """


INCEPTION = "/multisig/icp"
ROTATION = "/multisig/rot"
REGISTRY = "/multisig/rip"
ISSUANCE = "/multisig/iss"
REVOCATION = "/multisig/rev"
"""The three TEL routes. Distinct from keripy's own ``/multisig/vcp``, ``/multisig/iss`` and
``/multisig/rev`` handlers in everything but spelling: those builders are **v1 only** — they
hardcode ``version=Vrsn_1_0`` into ``specialExchange`` and have no v2 branch at all, unlike
``multisigInceptExn`` which does (`app/grouping.py:345`) — and they embed ``vcp``/``iss``/``rev``,
the v1 TEL ilks. heti is on the v2 ACDC TEL (``rip``/``upd``), so it builds its own envelope the
way :mod:`~heti.anchored.produce.ipex` already does and reads nothing keripy would emit here."""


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

    departing: tuple[str, ...]
    """Who is POSITIONED to leave: in the signing list at weight 0 and absent from the rotation
    list. Empty for an ordinary rotation and for an ejection, which removes somebody rather than
    letting them leave.

    Positioned, not proved. A departure is built from public material, so this is the proposer's
    claim about who is leaving and nothing more — :attr:`consented` is the only thing that speaks
    to agreement.
    """

    consented: tuple[str, ...]
    """Which of the :attr:`departing` have signed **this copy** of the event.

    **A fact about the bytes in hand, never about the world.** A leaver who has signed may simply
    not have reached you yet, so an empty tuple means "this copy does not carry it" and never
    "they refused" — heti has no way to learn a refusal and must not imply one. Folding the
    leaver's own artifact is what makes their AID appear here.

    It does not survive assembly. Once the rotation is in the key history the accepted event is
    byte-identical whether the leaver signed or not, so a party who gathers the KEL later cannot
    recover this and must not claim it — see the warning in this module's docstring (`tick 7qgq`).
    """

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


class _GroupActor(OwnFacet):
    """The group as the ceremony code acts on it: a hab in this lockbox, contributed to by one
    member. Internal, and never listed or returned — :class:`Membership` is the published door
    and :class:`GroupFacet` the published view (the node beneath @6z382ntl).

    It keeps the machinery the ceremony functions were written against (``_hab``, ``_kever``,
    ``approved``, retained credentials under the group's AID), and it names the member doing the
    contributing, so that :func:`_as_member` acts as that member rather than as whichever member
    keripy's cached hab happens to carry.

    **:meth:`sign` returns ONE member's indexed signature, not a group signature.** A verifier
    accepts nothing until the other members' signatures are collected too (tick `2qbd`).
    """

    def __init__(self, *, lockbox, aid: str, member=None) -> None:
        super().__init__(lockbox=lockbox, aid=aid)
        self._member = member

    def sign(self, *, data: bytes) -> bytes:
        with _as_member(self, self._aid):
            return super().sign(data=data)

    @property
    def members(self) -> tuple[str, ...]:
        """The roster, in the order the identifier was derived from. Order is part of the pin."""
        self._lockbox._open_or_raise()
        return tuple(self._lockbox._hab(self._aid).smids)

    @property
    def rotators(self) -> tuple[str, ...]:
        """The members holding ROTATION authority — who can take this identifier forward.

        Equal to :attr:`members` until somebody departs. After a departure the leaver's key is
        still in the signing list, at weight 0, because the current key list is what exposed its
        commitment on the way out; this is the list that says who actually continues, and it is
        what a further rotation carries forward.
        """
        self._lockbox._open_or_raise()
        return tuple(self._lockbox._hab(self._aid).rmids)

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


    def grant(self, *, recipient, issuance=None, acdc=None, tel=None, message: str = "") -> bytes:
        """Refused, and relocated to the ceremony that performs it.

        A grant carries the group's endorsement on the message itself, so a lone one would carry
        one member's signature where the identifier's threshold takes more — an artifact typed as
        a grant that no recipient could accept (tick `2qbd`). Refused rather than dispatched, for
        the reason @9fnfvyhh gives one layer up: letting a verb quietly become a ceremony would
        hide that other people are now needed.

        **``sign``, ``admit`` and ``spurn`` are deliberately NOT refused beside it**, and the
        asymmetry is evidence rather than oversight. A refusal was written for all four and the
        suite refuted it: `G17` has both members sign one payload with their own group facets and
        a keystore-free consumer accept the pair against the group's declared threshold, while one
        alone is refused — so signing as a group *works*, and the departure rows rest on it too.
        What tick `2qbd` actually names is narrower than "signing is unbuilt": a SINGLE call
        returns a partial signature whose type does not say so. Closing that means changing what
        a published method returns, which is a wire-shaped decision of its own; @7hdrt8ng narrowed
        this commission to the grant, and breaking a working capability is not what narrowing
        means. The residue stays on the tick.

        ~4nfp asks a larger question this refusal is one face of: whether demanding that multisig
        evidence be assembled locally, before anything goes on the wire, is right at all. It is
        what lets heti sidestep the escrow KRAM's long window exists to serve, and it is also what
        makes a group's coordination the caller's problem. Read the tick before revisiting.
        """
        raise errors.MUST_BE_PROPOSED(aid=self._aid, verb="grant", ceremony="propose_grant")


def own_facet(*, lockbox, aid: str):
    """The facet for an AID this lockbox holds a hab for: one of mine, or a group I take part in.

    keripy's own tell is ``mhab``: only a group hab carries a local member hab inside it, and it
    carries one whether or not the group has been assembled yet. A group's facet is a contact's,
    never one of mine (@6z382ntl), even though its hab lives here.
    """
    if _is_group(lockbox, aid):
        return GroupFacet(lockbox=lockbox, aid=aid)
    return OwnFacet(lockbox=lockbox, aid=aid)


def _is_group(lockbox, aid: str) -> bool:
    """Whether ``aid`` is a group this lockbox holds a hab for."""
    hab = lockbox._hby.habs.get(aid)
    return hab is not None and getattr(hab, "mhab", None) is not None


class GroupFacet(OtherFacet):
    """A group identifier, as every party sees it: a contact (@6z382ntl).

    A group has a meaning of its own, independent of any one party's membership, so it is listed
    among contacts before anybody here joins it, while somebody here is a member, and after they
    leave. It reads like any contact — alias, OOBIs, key state, key history — and adds the roster
    and whether the inception has been assembled. It has no mutators, by type: every act for a
    group is the group's act made of members' contributions, and a contribution goes through a
    :class:`Membership`, which names the member making it.
    """

    @property
    def members(self) -> tuple[str, ...]:
        """The signing roster, in the order the identifier was derived from (``smids``)."""
        return _GroupActor(lockbox=self._lockbox, aid=self._aid).members

    @property
    def rotators(self) -> tuple[str, ...]:
        """The members holding rotation authority (``rmids``)."""
        return _GroupActor(lockbox=self._lockbox, aid=self._aid).rotators

    @property
    def complete(self) -> bool:
        """Whether the members' signatures have met the threshold, so the group has key state."""
        self._lockbox._open_or_raise()
        return self._aid in self._lockbox._hby.kevers

    def _kever(self):
        """Key state, or the coded wait for an inception still collecting signatures."""
        self._lockbox._open_or_raise()
        if self._aid not in self._lockbox._hby.kevers:
            raise errors.PENDING_SIGNATURES(aid=self._aid)
        return self._lockbox._hby.kevers[self._aid]

    @property
    def approved(self) -> bool:
        """Whether a delegated group's latest establishment event has its delegator's seal
        behind it. A fact about the group, so it reads the same whoever asks."""
        return _GroupActor(lockbox=self._lockbox, aid=self._aid).approved

    def credentials(self, *, role: str | None = None) -> tuple:
        """What this group issued and holds, as far as this lockbox keeps it: the record, never
        a door to act on it."""
        return _GroupActor(lockbox=self._lockbox, aid=self._aid).credentials(role=role)

    async def refresh(self, *, timeout: float = 10.0):
        """Ask the group's own witnesses what its key history is now.

        A member's lockbox holds the group's history because it took part in making it, so it
        never resolved an OOBI for the group and has none on record; the designated witnesses it
        learned while assembling are where a rotation it was not party to can be found (tick
        `6sad`). Everything a contact refresh checks still holds.
        """
        return await self._lockbox._resolve_other(aid=self._aid, timeout=timeout)


class Membership:
    """One of my identifiers taking part in a group: the pair a contribution comes from.

    A group event is the group's act, made of members' contributions, each signed at the
    member's own index under the member's own key (`kswg-keri-specification`
    spec/spec-body.md:10, §Fractionally weighted threshold). This is the door to contributing.

    **Authority is two spans, read off the group's key history** (the node beneath @6z382ntl).
    :attr:`signing` is whether the group's current key list holds this member's key with a weight
    that counts; :attr:`rotating` is whether the group's prior-next commitment covers this
    member's next key. Neither is stored: a refresh that brings in a rotation removing the member
    closes both, and :attr:`current` goes false with nothing to update. A membership whose spans
    have closed is history — every contributing verb refuses by name — and is still listed, since
    it is true that the member took part.
    """

    def __init__(self, *, member, group: GroupFacet) -> None:
        self.member = member
        self.group = group

    def __repr__(self) -> str:
        return f"Membership(member={self.member.aid!r}, group={self.group.aid!r})"

    def __eq__(self, other) -> bool:
        return (isinstance(other, Membership) and other.member.aid == self.member.aid
                and other.group.aid == self.group.aid)

    def __hash__(self) -> int:
        return hash((self.member.aid, self.group.aid))

    # --- the two spans ---

    @property
    def signing(self) -> bool:
        """Whether this member's key counts toward the group's current signing threshold."""
        return _spans(self.member, self.group).signing

    @property
    def rotating(self) -> bool:
        """Whether the group's latest prior-next commitment covers this member's next key."""
        return _spans(self.member, self.group).rotating

    @property
    def current(self) -> bool:
        """Whether this member can contribute to anything the group does next."""
        spans = _spans(self.member, self.group)
        return spans.signing or spans.rotating

    @property
    def since(self) -> int | None:
        """The sequence number of the first establishment event this member took part in, or
        None while the group's inception is still collecting signatures."""
        return _spans(self.member, self.group).since

    @property
    def until(self) -> int | None:
        """The sequence number of the establishment event that ended both spans, or None while
        either is open."""
        return _spans(self.member, self.group).until

    # --- contributing ---

    def _actor(self, *, needs: str | None) -> _GroupActor:
        if needs is not None and self.group.complete:
            spans = _spans(self.member, self.group)
            if not getattr(spans, needs):
                raise errors.NOT_A_CURRENT_MEMBER(member=self.member.aid, gid=self.group.aid)
        return _GroupActor(lockbox=self.member._lockbox, aid=self.group.aid, member=self.member)

    def propose_rotation(self, *, members=None, isith=None, nsith=None, departing=None,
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
        ``isith`` and ``nsith`` say what they mean by their type, as on ``propose_group``: an int
        is a count, a str is KERI's hexadecimal ``kt`` form, a list is weights (@5r0q6m9l).

        **Every member must have rotated its own AID first.** A group's new keys are its members'
        current keys and its prior next commitment is over their next keys, so until a member
        rotates, it offers a key the group never committed to. Refused by name and retryably —
        see :func:`_demand_prior_next`, and note that keripy will not refuse it at all.

        ``departing`` names members **leaving cooperatively**, and they do not belong in
        ``members``, which is who remains. Their keys are added to the signing list here, at
        weight 0, so that their own prior-next commitment counts toward the rotation while they
        carry no signing authority, and they are left out of the rotation list so they hold
        nothing onward (spec-body.md:1542). That is what lets a group shed a member its rotation
        threshold could not otherwise spare — but it takes the leaver's signature, so a departure
        is a ceremony they join like any other member rather than something done to them.

        A departure needs **weighted** thresholds, because "two of these three, and that one
        counts for nothing" has no m-of-n form. heti splices the zeros and will not invent the
        survivors' weights, which are a security decision it has no posture on (@0wrjurj0).
        """
        actor = self._actor(needs="rotating")
        with _as_member(actor, actor.aid):
            return propose_rotation(facet=actor, members=members, isith=isith, nsith=nsith,
                                    departing=departing, cuts=cuts, adds=adds, toad=toad)

    def propose_registry(self, *, nonce: str | None = None, stamp: str | None = None,
                         alias: str | None = None) -> bytes:
        """Propose opening a registry under this group, as the bytes a courier would carry.

        Lives here rather than on ``OwnFacet`` for :meth:`propose_rotation`'s reason: the
        configuration is *about* a group that already exists, and a group still collecting its
        inception signatures has no key history to anchor a registry into — which is why this
        refuses with ``e.state.pending.signatures.r`` rather than deriving something unusable.

        **``nonce`` and ``stamp`` are both the pin, and heti mints both when they are omitted.**
        A registry identifier is the SAID of its ``rip``, and the spec's field order puts ``dt``
        inside it alongside ``u`` (`kswg-acdc-specification` spec/spec-body.md:1985) — so agreement
        between members comes from this proposal carrying the event, never from two callers
        choosing the same nonce. ``stamp`` exists so a caller can reproduce a derivation
        deliberately; it is not something a ceremony needs.
        """
        actor = self._actor(needs="signing")
        with _as_member(actor, actor.aid):
            return propose_registry(facet=actor, nonce=nonce, stamp=stamp, alias=alias)

    def propose_grant(self, *, recipient: str, said: str, message: str = "") -> bytes:
        """Propose handing a credential this group issued to somebody outside it.

        :meth:`OwnFacet.grant`'s ceremony form. The pair exist because the credential does not
        change when its issuer is a group — only the act of conveying it does, since a grant is an
        ``exn`` nothing anchors and the group's endorsement therefore has to travel on the message
        itself (@7hdrt8ng).

        Synchronous, because proposing is building and endorsing: heti carries no transport, so
        conveying the bytes is the caller's (@8vhr5458).
        """
        actor = self._actor(needs="signing")
        with _as_member(actor, actor.aid):
            return propose_grant(facet=actor, recipient=recipient, said=said, message=message)

    def registries(self) -> tuple:
        """The group's registries, as handles that propose issuances and revocations as this
        member. Listing needs no authority; proposing through a handle does."""
        from . import registries

        return registries.owned(lockbox=self.member._lockbox, aid=self.group.aid,
                                member=self.member)

    def credentials(self, *, role: str | None = None) -> tuple:
        """What the group issued and holds, as far as this lockbox keeps it."""
        return self.group.credentials(role=role)

    async def publish(self, *, timeout: float | None = None) -> int:
        """Send the group's latest key event to its witnesses again, and report how many have
        receipted it. Re-sending what is already signed needs no authority."""
        actor = _GroupActor(lockbox=self.member._lockbox, aid=self.group.aid, member=self.member)
        return await actor.publish(timeout=timeout)

    def forget(self, *, said: str) -> None:
        """Stop keeping this lockbox's copy of a credential the group holds. Local, and revokes
        nothing, so it needs no authority (@368skmjs)."""
        _GroupActor(lockbox=self.member._lockbox, aid=self.group.aid).forget(said=said)

    async def recheck(self, *, said: str, recency, timeout: float | None = None):
        """Re-verify a credential the group holds, against what its registry says now."""
        actor = _GroupActor(lockbox=self.member._lockbox, aid=self.group.aid)
        return await actor.recheck(said=said, recency=recency, timeout=timeout)

    def sign(self, *, data: bytes) -> bytes:
        """This member's indexed signature over ``data`` for the group: one contribution, which a
        verifier accepts only once enough members' contributions satisfy the threshold."""
        return self._actor(needs="signing").sign(data=data)

    def review(self, *, proposal: bytes):
        """Describe what joining ``proposal`` would commit this member to. Refuses an artifact
        about any other group: a membership speaks for one group only."""
        described = self.member.review_group(proposal=_frozen(proposal))
        self._demand_ours(described)
        return described

    def join(self, *, proposal: bytes) -> bytes:
        """Contribute this member's signature to ``proposal``, which must be this group's.

        The proposal is copied once, and the check and the signature both read that copy: a
        mutable buffer could otherwise show this group to the check and another to the signing
        (hostile pass on bakobo/heti#34)."""
        proposal = _frozen(proposal)
        self.review(proposal=proposal)
        return self.member.join_group(proposal=proposal)

    async def assemble(self, *, proposal: bytes, signatures, alias: str | None = None,
                       timeout: float | None = None):
        """Fold the members' contributions into ``proposal``, as this member, checking and
        folding one immutable copy of it."""
        proposal = _frozen(proposal)
        self.review(proposal=proposal)
        return await self.member.assemble_group(proposal=proposal, signatures=signatures,
                                                alias=alias, timeout=timeout)

    def _demand_ours(self, described) -> None:
        if described.gid != self.group.aid:
            raise errors.WRONG_GROUP(gid=self.group.aid, named=described.gid)


def _frozen(proposal):
    """One immutable copy of a proposal's bytes, as a plain ``bytes``; anything else passes
    through to be refused by the parser in its own words.

    Taken through the buffer rather than ``bytes()``: a ``bytes`` subclass can answer
    ``__bytes__`` with itself and slice differently on every read, and the buffer is the one
    thing it cannot lie about (hostile pass on bakobo/heti#34)."""
    if isinstance(proposal, (bytes, bytearray, memoryview)):
        return memoryview(proposal).tobytes()
    return proposal


@dataclasses.dataclass(frozen=True)
class _Spans:
    signing: bool
    rotating: bool
    since: int | None
    until: int | None


def _establishments(lockbox, aid: str):
    """The establishment events in ``aid``'s key history, in order, as serders."""
    for message in lockbox._hby.db.clonePreIter(pre=aid):
        serder = serdering.SerderKERI(raw=bytes(message))
        if serder.ilk in (Ilks.icp, Ilks.rot, Ilks.dip, Ilks.drt):
            yield serder


def _counts(serder, index: int, *, threshold: str = "kt") -> bool:
    """Whether the entry at ``index`` carries weight under ``threshold`` (``kt`` for the current
    keys, ``nt`` for the next-key digests): a weight of 0 in a weighted threshold is present in
    the list and counts for nothing, which is how a departing member's exposed key sits in a
    rotation (spec-body.md §Custodial Rotation)."""
    stated = serder.ked.get(threshold)
    if not isinstance(stated, list):
        return True  # an m-of-n count weighs every key alike
    weights = _leaf_weights(stated)
    return index < len(weights) and weights[index] > 0


def _leaf_weights(stated) -> list:
    """Each key's effective weight in a weighted threshold, in key-list order: its own weight
    times the weight of every nested group it sits in (spec-body.md §Fractionally weighted
    threshold). A flat list is one clause; a list of lists is several clauses, concatenated."""
    from fractions import Fraction

    clauses = stated if stated and isinstance(stated[0], list) else [stated]
    leaves = []

    def walk(entries, scale):
        for entry in entries:
            if isinstance(entry, dict):
                (outer, inner), = entry.items()
                walk(inner, scale * Fraction(outer))
            else:
                leaves.append(scale * Fraction(entry))

    for clause in clauses:
        walk(clause, Fraction(1))
    return leaves


def _spans(member, group) -> _Spans:
    """Read both spans off the group's key history against the member's own.

    The member's every signing key and every next-key digest are collected from its own
    establishment events, so a key it has since rotated away from still identifies it in the
    group's older events.
    """
    lockbox = member._lockbox
    lockbox._open_or_raise()
    keys, digests = set(), set()
    for serder in _establishments(lockbox, member.aid):
        keys.update(serder.ked.get("k") or ())
        digests.update(serder.ked.get("n") or ())
    since = until = None
    signing = rotating = False
    for serder in _establishments(lockbox, group.aid):
        listed = serder.ked.get("k") or ()
        signing = any(key in keys and _counts(serder, index) for index, key in enumerate(listed))
        committed = serder.ked.get("n") or ()
        rotating = any(digest in digests and _counts(serder, index, threshold="nt")
                       for index, digest in enumerate(committed))
        if signing or rotating:
            since = serder.sn if since is None else since
            until = None
        elif since is not None and until is None:
            until = serder.sn
    return _Spans(signing=signing, rotating=rotating, since=since, until=until)


def _memberships(member) -> tuple[Membership, ...]:
    """Every group this member takes part in or took part in, as far as this lockbox knows.

    A group counts when its key history names one of the member's keys, or, before its inception
    is assembled, when its roster names the member. Ordered by group AID.
    """
    lockbox = member._lockbox
    lockbox._open_or_raise()
    found = []
    for gid in sorted(lockbox._hby.habs):
        if not _is_group(lockbox, gid):
            continue
        group = GroupFacet(lockbox=lockbox, aid=gid)
        hab = lockbox._hby.habs[gid]
        named = member.aid in (hab.smids or ()) or member.aid in (hab.rmids or ())
        if named or _spans(member, group).since is not None:
            found.append(Membership(member=member, group=group))
    return tuple(found)


# --- propose ---


def propose(*, facet, members, isith, nsith, witnesses, toad, delegator) -> bytes:
    """Build this member's copy of a group inception, sign it, and return the proposal bytes."""
    lockbox = facet._lockbox
    lockbox._open_or_raise()
    roster, signing, rotating = _canonical(members, isith, nsith)
    _demand_member(facet.aid, roster)
    _demand_derivable(lockbox, roster, roster, signing, rotating)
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


def propose_rotation(*, facet, members, isith, nsith, departing, cuts, adds, toad) -> bytes:
    """Build this member's copy of a group rotation, sign it, and return the proposal bytes.

    The mirror of :func:`propose` over a different event, and it differs only where the
    configuration does: it reads what to carry forward off the group's own key state, and it
    changes a witness designation rather than establishing one.
    """
    lockbox = facet._lockbox
    lockbox._open_or_raise()
    kever = facet._kever()  # PENDING_SIGNATURES when the group has no key state to rotate from
    facet._demand_approved()

    leaving = _demand_departable(facet, members, isith, departing)
    # ROTATORS carry forward, not members: after a departure the leaver is still in the signing
    # list at weight 0, and it is not a member of anything any more.
    given = tuple(aid for aid in facet.rotators if aid not in leaving) if members is None \
        else members
    rotators, signing, rotating = _canonical(
        given, kever.tholder.sith if isith is None else isith, nsith,
    )
    roster, signing = _with_leavers(rotators, signing, leaving)
    _demand_member(lockbox._hab(facet.aid).mhab.pre, roster)
    _demand_derivable(lockbox, roster, rotators, signing, rotating)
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

    # The signing and rotation lists are equal for an ordinary rotation and differ by exactly the
    # leavers for a departure, which is the whole of the difference between the two.
    serder = _rotation(lockbox, facet.aid, roster=roster, rotators=rotators, isith=signing,
                       nsith=rotating, cuts=cuts, adds=adds, toad=threshold)
    hab = _rotated(lockbox, facet.aid, serder, roster, rotators)
    return _artifact(RITES[ROTATION], hab, roster=roster, rotators=rotators, sn=serder.sn)


def _demand_departable(facet, members, isith, departing) -> tuple[str, ...]:
    """Check who is being asked to leave before anything is derived, and return them.

    Every refusal here is decidable from the request alone, which is why they are ``input`` codes
    and why they are answered before the group's key state is consulted at all.
    """
    if departing is None:
        return ()
    leaving = tuple(departing)
    if leaving and not isinstance(isith, (list, tuple)):
        # The same shape of refusal `designate` makes for a missing toad, and for the same reason:
        # the weights heti would have to invent are a security decision (@0wrjurj0). A departure
        # cannot be written as m-of-n, because weight 0 has no m-of-n form.
        raise TypeError(
            "a departure needs weighted thresholds, because a leaver carries weight 0 and "
            "m-of-n cannot express that; name one weight per remaining member and heti will "
            "splice the zeros in",
        )
    staying = () if members is None else tuple(members)
    for aid in leaving:
        if aid in staying:
            raise errors.CONTRADICTORY_DEPARTURE(aid=aid)
        if aid not in facet.rotators:
            raise errors.NOT_A_MEMBER(gid=facet.aid, aid=aid)
    if not [aid for aid in facet.rotators if aid not in leaving] and not staying:
        raise errors.NOBODY_REMAINS(gid=facet.aid)
    return leaving


def _with_leavers(rotators, signing, leaving):
    """Splice the leavers into the signing list at weight 0, in sorted position.

    Weight 0 IS the mechanism rather than a flag beside the threshold: the leaver's key goes into
    the current key list so that its prior-next commitment is exposed and counts toward the
    rotation, and its weight is nought so it carries no signing authority (spec-body.md:1542).
    Sorted position, like everything else heti proposes, so that two survivors naming the roster
    in opposite orders still derive one event (@0zv3wt9w).
    """
    if not leaving:
        return rotators, signing
    roster = tuple(sorted(rotators + leaving))
    _demand_roster(list(roster))
    return roster, tuple(
        "0" if aid in leaving else signing[rotators.index(aid)] for aid in roster
    )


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

    **Two causes, and they need different remedies**, which is why the same arithmetic raises two
    codes. A member IN the new signing list whose commitment is unexposed has not rotated its own
    AID yet, and rotating is the remedy. A member left OUT of it has nothing unexposed by accident
    — it was ejected, and the threshold cannot spare it. Telling that second caller to go and
    rotate would send them to do a thing that cannot help, and they would do it, and it still
    would not work; what they need is to propose a DEPARTURE, where the leaver's key is exposed at
    weight zero and its own commitment counts on the way out.

    The bound is the spec's, not keripy's: "any Rotation event's current public key list MUST
    include both a satisfiable subset of the prior-next key list concerning the prior next
    threshold and a satisfiable set of public keys concerning its current threshold"
    (`kswg-keri-specification` spec/spec-body.md:1479). A member absent from the new current key
    list exposes no commitment whatever it signs, which is exactly why ejection is bounded by the
    survivors' strength and departure is not.
    """
    revealed = []
    for index, diger in enumerate(kever.ndigers):
        digests = {coring.Diger(ser=verfer.qb64b, code=diger.code).qb64 for verfer in merfers}
        if diger.qb64 in digests:
            revealed.append(index)
    if kever.ntholder.satisfy(revealed):
        return
    unexposed = [aid for index, aid in enumerate(committed) if index not in revealed]
    lagging = [aid for aid in unexposed if aid in roster]
    if lagging:
        raise errors.MEMBERS_NOT_ROTATED(
            gid=gid, count=len(lagging), lagging=", ".join(lagging[:1]),
        )
    raise errors.CANNOT_EJECT(
        gid=gid, count=len(unexposed), absent=", ".join(unexposed[:1]),
    )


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
    isith = _wire_sith(isith)
    nsith = isith if nsith is None else _wire_sith(nsith)
    _demand_flat(isith)
    _demand_flat(nsith)
    order = sorted(range(len(given)), key=lambda index: given[index])
    roster = tuple(given[index] for index in order)
    return roster, _reordered(isith, order, roster), _reordered(nsith, order, roster)


def _wire_sith(sith):
    """A threshold as the caller's datatype says, in the shape keripy reads (@5r0q6m9l).

    An int is a COUNT and is hex-encoded here; a str is KERI's own ``kt`` form, hex for m-of-n,
    and passes as written; a list is weights. A bool is an int to Python and a threshold to
    nobody, so it is refused rather than read as one signature or none.
    """
    if isinstance(sith, bool):
        raise TypeError(f"a threshold is a count, a kt string or weights, not {sith!r}.")
    if isinstance(sith, int):
        return format(sith, "x")
    return sith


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


def _demand_derivable(lockbox, roster, rotators, signing, rotating) -> None:
    """Everything the identifier derives from, checked before anything is written.

    The group's keys are read out of each member's latest establishment event, so a member this
    party has never resolved contributes nothing and there is no event to derive at all. Exactly
    one key each, which is what refuses a group inside a group.

    Each threshold is judged against the list it actually binds to. They are the same list for an
    inception and for an ordinary rotation, and they differ by exactly the leavers for a departure
    — where a next threshold measured against the signing list would count a member who is on
    their way out as able to satisfy it.
    """
    for aid in roster:
        if aid not in lockbox._hby.kevers:
            raise errors.MISSING_KEL(aid=aid)
        keys = lockbox._hby.kevers[aid].verfers
        if len(keys) != 1:
            raise errors.MULTI_KEY_MEMBER(aid=aid, count=len(keys))
    _demand_satisfiable(signing, len(roster))
    _demand_satisfiable(rotating, len(rotators))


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
    described = _described(facet, proposal)[0]
    with _as_member(facet, described.gid) as swapped:
        # Read again as this member, so `is_me` marks it rather than keripy's cached member.
        return _described(facet, proposal)[0] if swapped else described


def _described(facet, proposal):
    """A proposal as data, the thing it was read off, and the rite that knows how to read it."""
    envelope, payload, body, rite = _open(proposal)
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
        departing=_departing(roster, tuple(payload["rmids"]), body.ked["kt"]),
        consented=_consented(
            roster, _departing(roster, tuple(payload["rmids"]), body.ked["kt"]),
            envelope.nests[0].sigers,
        ),
        threshold=_stated(body.ked["kt"]),
        next_threshold=_stated(body.ked["nt"]),
        witness_cuts=tuple(body.ked["br"]),
        witness_adds=tuple(body.ked["ba"]),
        witness_threshold=int(body.ked["bt"], 16),
        proposer=envelope.serder.ked["i"],
        is_mine=acting in roster,
    )


def _open(proposal):
    """The exchange message, what it commits this member to signing, and the rite that reads them.

    Fail closed on anything unrecognised. :data:`RITES` is a lookup rather than a test, so failing
    closed needs no branch of its own: a route heti does not read has no entry, and the ``KeyError``
    lands here beside every other unreadable proposal.

    What the middle value *is* became a per-rite question when the grant arrived, so it comes from
    :attr:`Rite.opened` rather than from a line here — see that field. The recovery every event
    rite uses is unchanged and stays inside this ``try``, which is what keeps a malformed nest a
    :data:`~heti.anchored.produce.errors.MALFORMED_PROPOSAL` rather than a traceback.
    """
    if not isinstance(proposal, (bytes, bytearray)):
        raise TypeError(f"a proposal must be bytes, not {type(proposal).__name__}")
    try:
        raw = bytes(proposal)[len(_genus()):]
        envelope = parsing.Parser(version=Version).parse(
            ims=bytearray(raw), framed=True, processive=False,
        )[0]
        rite = RITES[envelope.serder.ked["r"]]
        return envelope, envelope.serder.ked["a"], rite.opened(envelope), rite
    except Exception as failure:
        raise errors.MALFORMED_PROPOSAL(cause=type(failure).__name__) from failure


def _opened_event(envelope):
    """The signed KEL event an event rite embeds, recovered with its attachments and parsed.

    At the v2 framing the payload carries the child's SAID and the event itself rides as one nested
    CESR substream, so ``messagize`` over the parsed nest reproduces the sender's bytes exactly —
    measured 2026-08-17 for an inception and again for a rotation.
    """
    return serdering.SerderKERI(raw=_messagized(envelope))


def _messagized(envelope) -> bytes:
    """The embedded event with its attachments, as bytes a store can absorb.

    Shared with :func:`_fold` rather than derived twice, because ``Serder.raw`` is the message and
    not the attachments — so a parsed event cannot be handed to the store and folding needs these
    bytes, signatures and all.
    """
    nested = envelope.nests[0]
    return bytes(eventing.messagize(serder=nested.serder, sigers=nested.sigers, framed=True))


def _opened_grant(envelope):
    """A grant rite signs the exchange message itself, so there is nothing nested to recover.

    The first nested substream here is the **credential**, not an event — which is precisely why
    :attr:`Rite.opened` had to exist rather than :func:`_open` going on assuming otherwise.
    """
    return envelope.serder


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


def _departing(roster, rotators, sith) -> tuple[str, ...]:
    """Who this event POSITIONS to leave: in the signing list at weight 0, out of the rotation one.

    Both halves are needed. Weight 0 alone is a member exposing a commitment without signing
    authority, which the spec's Reserve pattern uses for a member who stays; absence from the
    rotation list alone is a custodial agent, holding signing authority and no rotation authority.
    A leaver is the conjunction, and an unweighted threshold has no zeros, so an ejection and an
    ordinary rotation both answer nothing here.

    Positioned, not proved. Every key in this event is public, so this is the proposer's claim
    about who is leaving; :func:`_consented` is the only thing that speaks to agreement.
    """
    if not isinstance(sith, list):
        return ()
    return tuple(
        aid for index, aid in enumerate(roster)
        if aid not in rotators and sith[index] == "0"
    )


def _consented(roster, departing, sigers) -> tuple[str, ...]:
    """Which of the leavers have signed **this copy** of the event.

    Read off the signatures attached to the artifact in hand, so it grows as copies circulate and
    are folded. Absence is never a refusal: a leaver who has signed may simply not have reached
    this party yet, and heti has no way to learn a refusal at all. It does not survive assembly —
    see the warning in this module's docstring (`tick 7qgq`).
    """
    signed = {siger.index for siger in sigers}
    return tuple(aid for aid in departing if roster.index(aid) in signed)


# --- join ---


def join(*, facet, proposal) -> bytes:
    """Check what the proposal commits this member to, sign it, and return the same shape back.

    One implementation over every event kind, dispatching on the route the artifact carries rather
    than on a caller's say-so — a member handed bytes should not have to know in advance what they
    are.
    """
    facet._lockbox._open_or_raise()
    described, body, rite = _described(facet, proposal)
    with _as_member(facet, described.gid) as swapped:
        if swapped:  # read again as this member, so `is_me` and the acting member are its own
            described, body, rite = _described(facet, proposal)
        rite.demanded(facet, described, body)
        hab = rite.derived(facet, described, body)
        return _artifact(rite, hab, roster=_roster(described),
                         rotators=_rotators(described), sn=_sn(described))


@contextlib.contextmanager
def _as_member(facet, gid: str):
    """Act as the member ``facet`` is, even where the lockbox's group hab carries another one.

    keripy keys a group hab by its prefix, so one lockbox holds ONE hab per group, and that hab
    carries one member hab (``mhab``) — whichever local member derived it first. Everything that
    signs or endorses for the group goes through ``mhab``: ``GroupHab.sign`` walks its KEL to
    find its index, and every envelope is sent as ``mhab.pre``. So a second local member acting
    through the cached hab re-emitted the FIRST member's endorsement and a two-of-two never met
    its threshold (tick 6vtg). Two identifiers of one group in one lockbox is ordinary — facets
    accrete at password-manager scale — so for the duration of one verb the hab answers ``mhab``
    with the member actually acting.

    Without mutating the hab. It is shared by every thread and task in the process, so a swap
    written onto it would let a concurrent verb sign or envelope through the wrong member, and
    restore in the wrong order (Copilot on #26, twice). The hab's ``mhab`` is instead read through
    a context variable (:func:`_overridable`), which a thread or an asyncio task sees only for
    itself: another verb running meanwhile, on any thread or across any await, sees the hab's own
    member. Only a member facet overrides; a caller holding the GROUP facet speaks for whichever
    member the hab carries, exactly as before. Yields whether it overrode.
    """
    habs = facet._lockbox._hby.habs
    hab = habs.get(gid)
    # A group actor carries the member it contributes as; a member facet is that member itself.
    acting = getattr(facet, "_member", None) or facet
    if hab is None or acting.aid == gid or acting.aid not in habs or hab.mhab.pre == acting.aid:
        yield False
        return
    _overridable(hab)
    token = _ACTING.set({**_ACTING.get(), id(hab): habs[acting.aid]})
    try:
        yield True
    finally:
        _ACTING.reset(token)


_ACTING: contextvars.ContextVar[dict] = contextvars.ContextVar("_ACTING", default={})
"""Per thread and per task: which member hab a group hab should answer ``mhab`` with, keyed by
the group hab's identity. Empty everywhere :func:`_as_member` is not in force."""

_OVERRIDABLE: dict[type, type] = {}


def _overridable(hab) -> None:
    """Give one group hab an ``mhab`` that consults :data:`_ACTING` before its own value.

    Done to the instance, by moving it onto a subclass of its own class whose ``mhab`` is a
    property, so keripy's code reads it exactly as it always has. The stored member stays in the
    instance's ``__dict__`` and is what every context without an override sees.
    """
    cls = type(hab)
    if cls in _OVERRIDABLE.values():
        return
    if cls not in _OVERRIDABLE:
        def get(self):
            return _ACTING.get().get(id(self)) or self.__dict__["mhab"]

        def put(self, value):
            self.__dict__["mhab"] = value

        _OVERRIDABLE[cls] = type(cls.__name__, (cls,), {"mhab": property(get, put)})
    hab.__class__ = _OVERRIDABLE[cls]


def _sn(described) -> int:
    """Where in a key history the described event sits. An inception is always the nought."""
    return getattr(described, "sn", 0)


def _roster(described) -> tuple[str, ...]:
    """Who the described event's signatures are indexed against.

    A KEL rite names its roster in the artifact, because the members are what the event is
    *about*. A TEL rite does not: the act is about a registry, the roster is whatever the group
    already holds, and repeating it on the wire would invite an artifact whose stated roster and
    real one disagree. So this answers empty there, and the envelope reads the roster off the hab.
    """
    return tuple(member.aid for member in getattr(described, "members", ()))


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
    _demand_current(facet, described.gid, needs="rotating", joining=roster)
    _demand_roster(list(roster))
    _demand_derivable(lockbox, roster, described.rotators, described.threshold,
                      described.next_threshold)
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
        hab = lockbox._hby.habs[described.gid]
        roster = tuple(member.aid for member in described.members)
        if not _signed_by_me(lockbox, hab, body.said, roster):
            # A second local member (tick 6vtg): the hab exists because another member of this
            # lockbox derived it, so only that member signed. `_as_member` has made this one the
            # hab's `mhab`, and this is keripy's own `make` step — sign, then process, with a
            # short tally tolerated — taken again for it.
            with lockbox._locks.environment:
                sigers = hab.sign(ser=body.raw, verfers=body.verfers)
                try:
                    hab.kvy.processEvent(serder=body, sigers=sigers)
                except MissingSignatureError:
                    pass
        return hab
    traits = body.ked["c"]
    # This branch is LIVE even though heti cannot originate it: `propose` hardcodes
    # establishment_only=False, so heti never emits an `EO` group — but a `kli`-proposed one can
    # be joined here, and such a group can never open a registry, because a registry is anchored
    # in an interaction event and `EO` forbids those ("A Validator MUST invalidate, i.e., drop any
    # non-establishment events", `kswg-keri-specification` spec/spec-body.md:377). Today that
    # would surface from somewhere unnamed rather than as `TRAIT_FORBIDS`. Untested on purpose:
    # reaching it needs a hand-rolled inception, which @4zqk7d forbids for the same reason tick
    # `4onh` records against a different shape — heti builds valid material with keripy's own
    # builders and reaches adversarial cases by mutation, never by hand-rolling events.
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


async def assemble(*, facet, proposal, signatures, alias=None, timeout=None):
    """Take the members' signatures up, then finish what is heti's to finish.

    Two shapes rather than one, dispatched through :attr:`Rite.assembled`. Four rites fold copies
    into the store and ask it what landed; a grant merges attachments onto one message and asks
    the consume half whether a recipient would accept the result. What is shared is everything
    before the fork: reading the artifact, and the refusals that decide whether this member will
    have anything to do with it.
    """
    facet._lockbox._open_or_raise()
    described, body, rite = _described(facet, proposal)
    with _as_member(facet, described.gid) as swapped:
        if swapped:
            described, body, rite = _described(facet, proposal)
        rite.demanded(facet, described, body)
        result = await rite.assembled(rite, facet, described, body, signatures, alias, timeout)
    # A group registry handle remembers the member that assembled it, so a proposal through it
    # contributes as that member (the hostile pass and Copilot on bakobo/heti#34).
    from .registries import Registry

    acting = getattr(facet, "_member", None) or facet
    if (isinstance(result, Registry) and result._member is None and acting.aid != result._aid
            and _is_group(facet._lockbox, result._aid)):
        return Registry(lockbox=facet._lockbox, aid=result._aid, regid=result.regid,
                        member=acting)
    return result


async def _assembled_event(rite, facet, described, body, signatures, alias, timeout) -> GroupFacet:
    """Fold the members' signatures into the event, then finish what is heti's to finish."""
    lockbox = facet._lockbox
    rite.derived(facet, described, body)
    for signature in signatures:
        _fold(lockbox, described, signature)

    group = _GroupActor(lockbox=lockbox, aid=described.gid)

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
        return rite.yielded(lockbox, described, alias)
    if not group.approved:
        # A delegated group owes its delegator's seal on top, and a delegatee's witnesses have not
        # seen an event nobody has sealed. keripy accepts the group's own `dip` locally, so this
        # facet looks ready and is not (@8vhr5458).
        return rite.yielded(lockbox, described, alias)
    await group._demand_witnessed(timeout)
    # The anchor has settled at toad, so a TEL event that was waiting on it can be accepted now.
    # Harmless for a KEL rite, which has nothing escrowed to drain — and the reason this is here
    # rather than inside `landed` is that `landed` must stay a question: a predicate that also
    # drained would make "did it land" mean something different on its second call.
    lockbox._drain()
    return rite.yielded(lockbox, described, alias)


def _fold(lockbox, described, signature) -> None:
    """Take one member's copy of the event into the store.

    Shared across every event kind rather than being a per-kind hook, because it genuinely does not
    vary: keripy accumulates controller signatures on one event under ``(pre, said)`` and promotes
    it the moment the signing threshold is met, so folding is parsing plus one escrow pass, for an
    inception and a rotation alike. Folding the same artifact twice is harmless — a signature
    already on file adds nothing to the tally. A ceremony that folds into a **TEL** is where this
    will have to become a hook.
    """
    envelope, _, body, _ = _open(signature)
    if body.pre != described.gid:
        raise errors.WRONG_GROUP(gid=described.gid, named=body.pre)
    from .lockbox import _absorb_replies

    with lockbox._locks.environment:
        _absorb_replies(lockbox._hby.db, _genus() + _messagized(envelope))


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


def _yielded_group(lockbox, described, alias):
    """A KEL rite's answer, unchanged: the group facet, and the alias names the group."""
    if alias is not None:
        lockbox._set_alias(described.gid, alias)
    return GroupFacet(lockbox=lockbox, aid=described.gid)


RITES = {
    INCEPTION: Rite(
        route=INCEPTION, embed="icp", opened=_opened_event, assembled=_assembled_event,
        described=_described_inception,
        demanded=_demand_inception_joinable, derived=_local_group,
        enveloped=_envelope_inception, landed=_landed_inception, yielded=_yielded_group,
    ),
    ROTATION: Rite(
        route=ROTATION, embed="rot", opened=_opened_event, assembled=_assembled_event,
        described=_described_rotation,
        demanded=_demand_rotatable, derived=_local_rotation,
        enveloped=_envelope_rotation, landed=_landed_rotation, yielded=_yielded_group,
    ),
}
"""Every event kind this ceremony is instantiated for, by the route its artifact carries.

A lookup rather than a test, so failing closed needs no branch of its own (:func:`_open`).
Registry inception, issuance and revocation are later tranches: they are refused by name today
because they are simply absent, and each will be an entry here rather than a fourth copy of
``review``, ``join`` and ``assemble``.
"""


# --- the same ceremony over a TEL: registry inception, issuance, revocation (design §7.3) ---
#
# Three instantiations, and the four verbs are the ones above. What differs is what the artifact
# carries: a KEL rite embeds one signed event, and a TEL rite embeds the signed ANCHOR first and
# the unsigned registry events behind it. Anchor-first is the whole trick — see `Rite`'s note.


@dataclasses.dataclass(frozen=True)
class _TelAct:
    """The fields every TEL read model shares, so the three differ only where they differ."""

    gid: str
    """The issuer: the group whose key history this act is anchored in."""

    regid: str
    """The registry this act belongs to, read off the **event** rather than the payload."""

    claimed: str
    """The registry the **payload** names, kept separate so the two can be compared.

    Both copies are on the wire, and an artifact whose halves disagree is about a chain this
    ceremony was never about. Keeping them apart is what makes that a refusal rather than a
    coin-toss over which copy to believe.
    """

    said: str
    """The anchoring interaction event's own SAID: the event this member is asked to sign."""

    sn: int
    prior: str
    """Where the anchor sits in the group's key history."""

    sealed: tuple[str, ...]
    """Every digest the anchoring event seals, as it seals them.

    Carried so a refusal can name what was sealed *against* what was carried, and so a screen can
    show a person the discrepancy rather than only that there was one.
    """

    events: tuple
    """The registry events the artifact carries, as parsed bodies, in payload order.

    A TEL event is never signed, so these arrive as bare bodies bound to the act by the anchor's
    seal and by nothing else — which is why :func:`_demand_sealed` runs before anything reads them.
    """

    proposer: str
    is_mine: bool
    """Whether this party holds the group at all. An outsider holds no member hab for it, which
    is what being outside the roster means for a ceremony whose roster is not on the wire."""


@dataclasses.dataclass(frozen=True)
class GroupRegistry(_TelAct):
    """What opening a registry under this group would commit this member to.

    The sibling of :class:`GroupProposal` for a TEL, and it names no members at all. A registry
    ceremony is not *about* the roster — the group already has one, and the act's signatures are
    indexed against whatever it holds — so a roster on the wire would be a second copy of a fact
    that could then disagree with the first.
    """

    nonce: str = ""
    stamp: str = ""
    """The ``u`` and ``dt`` the registry identifier derives from — **both** of them.

    ``dt`` is in the SAID by the spec's own field order (`kswg-acdc-specification`
    spec/spec-body.md:1985), so a nonce alone does not make two members agree. Reported as a pair
    because they *are* the pin, and a screen showing only the nonce would imply the wrong thing.
    """


@dataclasses.dataclass(frozen=True)
class GroupIssuance(_TelAct):
    """What issuing this credential jointly would commit this member to."""

    said_acdc: str = ""
    """The credential's own SAID — the ``acm``'s ``d``, and what the update commits to."""

    schema: str = ""
    attributes: dict = dataclasses.field(default_factory=dict)
    upd: str = ""
    """The registry update event's SAID."""


@dataclasses.dataclass(frozen=True)
class GroupRevocation(_TelAct):
    """What revoking this credential jointly would commit this member to.

    No ``attributes`` and no ``schema``, for :class:`Revocation`'s reason one artifact along:
    revoking re-states nothing about the credential's content. The chain's head names its SAID and
    whoever holds it already has the bytes.
    """

    said_acdc: str = ""
    upd: str = ""


@dataclasses.dataclass(frozen=True)
class _Draft:
    """What deriving a TEL act produces: the signed anchor, and the events it seals.

    Returned where a KEL rite returns a hab, because :func:`_artifact` only ever passes what
    ``derived`` handed it straight through to ``enveloped`` — so widening this needed no change to
    either signature.
    """

    hab: typing.Any
    route: str
    payload: dict
    sn: int
    events: tuple


# --- reading a TEL artifact ---


def _nested(envelope, index: int):
    """One nested substream's body, or a refusal naming what was missing.

    :func:`_open` has already recovered ``nests[0]`` — the anchor — so anything past it is this
    ceremony's own business. A proposal short of the substreams its route requires is malformed
    rather than merely disagreed with, and fails closed here before anything is described.
    """
    nests = envelope.nests
    if len(nests) <= index:
        raise errors.MALFORMED_PROPOSAL(
            cause=f"{len(nests)} nested substreams where this route needs {index + 1}",
        )
    nest = nests[index]
    return nest["serder"] if isinstance(nest, dict) else nest.serder


def _shared(facet, envelope, payload, body, *, regid, events) -> dict:
    """The fields every TEL read model fills the same way."""
    return dict(
        gid=body.pre, regid=regid, claimed=payload.get("rd") or "", said=body.said,
        sn=body.sn, prior=body.ked["p"],
        sealed=tuple(seal["d"] for seal in (body.ked.get("a") or ())
                     if isinstance(seal, dict) and "d" in seal),
        events=tuple(events), proposer=envelope.serder.ked["i"],
        is_mine=body.pre in facet._lockbox._hby.habs,
    )


def _described_registry(facet, envelope, payload, body) -> GroupRegistry:
    """A registry-inception proposal as data. Reads only, and refuses nothing (@9m5urzxh)."""
    rip = _nested(envelope, 1)
    return GroupRegistry(
        **_shared(facet, envelope, payload, body, regid=rip.said, events=[rip]),
        nonce=rip.sad["u"], stamp=rip.sad["dt"],
    )


def _described_issuance(facet, envelope, payload, body) -> GroupIssuance:
    """An issuance proposal as data: the credential, the update, and the anchor over them."""
    acdc, upd = _nested(envelope, 1), _nested(envelope, 2)
    return GroupIssuance(
        **_shared(facet, envelope, payload, body, regid=upd.sad["rd"], events=[acdc, upd]),
        said_acdc=acdc.said, schema=acdc.sad["s"],
        attributes=dict(acdc.sad.get("a") or {}), upd=upd.said,
    )


def _described_revocation(facet, envelope, payload, body) -> GroupRevocation:
    """A revocation proposal as data. No credential rides along; the chain names its SAID."""
    upd = _nested(envelope, 1)
    return GroupRevocation(
        **_shared(facet, envelope, payload, body, regid=upd.sad["rd"], events=[upd]),
        said_acdc=upd.sad["td"], upd=upd.said,
    )


# --- what has to be true before this member signs a TEL act ---


def _demand_sealed(described, carried: str) -> None:
    """**The check the rest of this design rests on.**

    Every other verb here trusts that a matching anchor implies a matching registry event — that
    is what lets folding stay shared with the KEL rites, because the seal binds the TEL event to
    the group that issued it. A proposer chooses both halves of the artifact, so nothing else
    would notice them disagreeing, and a member that signed anyway would be endorsing a
    commitment to something the proposal never showed it.

    Named against the seal rather than the event, because the fact worth having in the refusal is
    *what was committed to instead*.
    """
    if carried not in described.sealed:
        raise errors.UNSEALED_PROPOSAL(
            sealed=", ".join(described.sealed[:1]) or "nothing", carried=carried,
        )


def _demand_group_member(facet, described) -> None:
    """An outsider holds no member hab for the group, so it has no index to sign at — and a
    former member holds one and has no key the group's current signing list counts.

    The second half is the one that matters: holding the group's hab only says this lockbox once
    took part, never that it still does (tick 6sad, @6z382ntl).
    """
    if not described.is_mine:
        raise errors.NOT_IN_ROSTER(aid=facet.aid, roster=described.gid)
    _demand_current(facet, described.gid, needs="signing")


def _demand_current(facet, gid: str, *, needs: str, joining=()) -> None:
    """Refuse a member whose span ``needs`` has closed. A member named in ``joining`` — the
    roster a rotation proposes — passes, since an added member has no span yet to read."""
    lockbox = facet._lockbox
    acting = getattr(facet, "_member", None) or facet
    if acting.aid == gid or gid not in lockbox._hby.kevers or acting.aid in joining:
        return
    group = GroupFacet(lockbox=lockbox, aid=gid)
    if not getattr(_spans(acting, group), needs):
        raise errors.NOT_A_CURRENT_MEMBER(member=acting.aid, gid=gid)


def _demand_anchorable(lockbox, described) -> None:
    """The anchor has to follow this group's latest accepted event, or it can never be accepted."""
    kever = lockbox._hby.kevers[described.gid]
    if kever.serder.said == described.said:
        return  # already in the key history: a resume, with nothing left to refuse (@7eqlgph8)
    if described.prior != kever.serder.said or described.sn != kever.sner.num + 1:
        raise errors.WRONG_PRIOR(gid=described.gid, named=described.prior, sn=described.sn,
                                 current=kever.serder.said)


def _demand_one_registry(described) -> None:
    """The payload's registry and the event's own have to be the same registry.

    Both copies travel, so this is decidable from the artifact alone — no store is consulted,
    which is why it runs before anything else that would.
    """
    if described.claimed and described.claimed != described.regid:
        raise errors.WRONG_REGISTRY(named=described.claimed, found=described.regid)


def _demand_fresh_registry(lockbox, gid: str, regid: str) -> None:
    """Never a second registry wearing an accepted one's name.

    keripy would allow it silently — ``processRip`` returns without complaining when the SAID is
    already accepted (`regeventing.py:562`), which is right for a replayed event and wrong for a
    second registry, because the caller comes away holding the first one believing it is new.
    """
    if lockbox._reger.tels.get(keys=regid, on=0) is not None:
        raise errors.REGISTRY_EXISTS(regid=regid)


def _demand_one_act(lockbox, gid: str, said: str) -> None:
    """One act in flight at a time under one group, **whatever kind of act it is**.

    This walks the group's own key history rather than its registries, and that widening is the
    whole point. An earlier form asked only whether another *registry inception* was in flight,
    which left a fork route wide open: a registry proposal and an issuance proposal built at the
    same moment sit at the same sequence number, and a member would sign both. The events differ,
    so nothing downstream reconciles them; the signatures simply scatter across two events under
    one identifier, which is the fault ``DIVERGED_ROTATION`` exists to prevent reached by another
    door.

    Detection is keripy's own, and it is the same escrow ``pending()`` reads: an event short of
    its signing threshold waits in ``db.pses`` at one past the accepted sequence number, which is
    where ``getEscrowedEvent`` looks for it (`app/grouping.py:780`). Measured 2026-08-18 that a
    partially-signed group **interaction** event lands there exactly as a rotation does, which is
    what lets one check serve every kind.

    A resume needs no special case: once the act is accepted the key history has advanced, so the
    slot this asks about is the next one and holds nothing.

    .. warning::

       **This is asked when ORIGINATING an act, and deliberately not when joining one.** The
       widening was written for both ends and measured 2026-08-18 to be wrong at the receiving
       end: a member holding its own proposal at a slot could then not join a peer's act at the
       same slot, so two members who each proposed independently — the ordinary way this arises —
       could neither proceed nor retreat, and in a two-of-two the group was stuck for good. That
       trades a liveness cost for a worse one.

       Refusing here is cheap and safe because the remedy is entirely local: the caller has not
       circulated anything yet, and originating a second act at an occupied slot is a mistake with
       no legitimate use. Accepting a peer's act is the opposite — it is how a member learns what
       the group actually did — so it stays open, and the scattering it permits is bounded by
       keripy, which accepts whichever event meets the threshold and escrows the other rather than
       admitting both.
    """
    waiting = lockbox._hby.db.pses.getLast(keys=gid, on=lockbox._hby.kevers[gid].sner.num + 1)
    if waiting is not None and waiting != said:
        raise errors.DIVERGED_ACT(gid=gid, mine=waiting, named=said)


def _prospective(lockbox, gid: str, seals):
    """The anchoring event this act *would* derive, built without signing anything.

    Separated from :func:`_anchored` so a refusal can be reached before this member's signature
    exists — checking after signing would leave the very fork being refused already half-made.
    """
    kever = lockbox._hby.kevers[gid]
    return eventing.interact(pre=gid, dig=kever.serder.said, sn=kever.sner.num + 1,
                             data=list(seals), version=kever.serder.pvrsn,
                             kind=kever.serder.kind)


def _resuming(lockbox, described) -> bool:
    """Whether this act is already in the group's key history, so there is nothing left to refuse.

    Assembling again with whatever signatures are now in hand IS resuming (@7eqlgph8), which is
    what removes ``kli multisig continue`` — so every check that would refuse a *fresh* act has to
    stand down once the act has landed. Without this a second assembly of a settled registry
    ceremony reports a collision with the registry it produced itself.
    """
    kever = lockbox._hby.kevers.get(described.gid)
    return kever is not None and kever.serder.said == described.said


def _demand_registry(facet, described: GroupRegistry, body) -> None:
    """A registry inception's own preconditions, cheapest and most decisive first."""
    _demand_group_member(facet, described)
    _demand_one_registry(described)
    _demand_sealed(described, described.regid)
    if _resuming(facet._lockbox, described):
        return
    _demand_anchorable(facet._lockbox, described)
    _demand_fresh_registry(facet._lockbox, described.gid, described.regid)


def _demand_issuance(facet, described: GroupIssuance, body) -> None:
    """An issuance's preconditions, including the one that is genuinely local.

    A member that has not learned the schema cannot check that the credential fits the shape it
    claims, and an issuer's endorsement of a credential it could not validate is exactly what
    @7wd9j4m4 forbids. The remedy is local and the refusal says so, which is why this is
    ``UNKNOWN_SCHEMA`` rather than something about the proposal.
    """
    lockbox = facet._lockbox
    _demand_group_member(facet, described)
    _demand_one_registry(described)
    _demand_sealed(described, described.upd)
    _demand_anchorable(lockbox, described)
    _demand_issuers_registry(lockbox, described)
    schemer = lockbox._schema(described.schema)
    try:
        fitness.fit(schemer, described.events[0].raw)
    except Exception as failure:
        raise errors.SCHEMA_MISMATCH(said=described.schema, cause=str(failure)) from failure


def _demand_revocation(facet, described: GroupRevocation, body) -> None:
    """A revocation's preconditions: the chain must actually attest what is being revoked."""
    lockbox = facet._lockbox
    _demand_group_member(facet, described)
    _demand_one_registry(described)
    _demand_sealed(described, described.upd)
    _demand_anchorable(lockbox, described)
    _demand_issuers_registry(lockbox, described)
    _demand_revocable(lockbox, described.regid, described.said_acdc)


def _demand_issuers_registry(lockbox, described) -> None:
    """The registry has to be one this group actually issued, not merely one it can name."""
    _demand_ours(lockbox, described.gid, described.regid)


def _demand_ours(lockbox, gid: str, regid: str) -> None:
    """One registry-ownership check, asked from both ends of the ceremony.

    Shared rather than duplicated because the proposer and the joiner are asking the identical
    question — is this a registry the group issued — and a caller can reach either end first: a
    ``Registry`` handle is constructible for any identifier at all, so proposing against one this
    group never incepted has to refuse rather than crash on an absent head.
    """
    rip = lockbox._reger.evts.get(keys=regid)
    if rip is None or rip.sad["i"] != gid:
        raise errors.WRONG_REGISTRY(named=regid, found=gid)


def _demand_revocable(lockbox, regid: str, said: str) -> None:
    """What the single-signature ``revoke`` demands, asked one artifact earlier."""
    from .registries import _demand_revocable as demand

    demand(lockbox, regid, said)


def _head_of(lockbox, regid: str):
    """The registry's settled head event, or ``None`` when nothing has been accepted yet."""
    reger = lockbox._reger
    saider = reger.heads.get(keys=regid)
    return None if saider is None else reger.evts.get(keys=saider.qb64)


# --- deriving this member's own copy ---


def _anchored(lockbox, gid: str, seals, proposed: str | None):
    """This member's own copy of the anchoring interaction event: signed once, reused ever after.

    An ``ixn`` is a pure function of the group's current key history and the seals it carries — no
    member keys enter it at all — so every member holding one proposal derives the identical event
    and only the signatures differ. Measured 2026-08-18: two lockboxes independently interacting
    over one seal produced the same SAID, and the event escrowed rather than advancing the key
    history until a peer's copy was folded.

    Idempotent for :func:`_rotated`'s reason: signing is what deriving *does*, so a second call
    must not sign again, and that is what makes assembling re-runnable (@7eqlgph8). Once the
    ``proposed`` anchor has landed it is the head (``None`` when proposing, before there is one), and a prospective event derived from that head
    would be a NEW interaction over the same seal one sequence number later — signed, escrowed,
    and accepted the moment every member resumed (tick 4wur). So a landed anchor is returned as
    it stands, the way :func:`_resuming` stands the refusals down.
    """
    hab = lockbox._hab(gid)
    kever = lockbox._hby.kevers[gid]
    if kever.serder.said == proposed:
        return hab, kever.serder
    serder = _prospective(lockbox, gid, seals)
    with lockbox._locks.environment:
        if not _signed_by_me(lockbox, hab, serder.said, tuple(hab.smids)):
            hab.interact(data=list(seals), version=kever.serder.pvrsn, kind=kever.serder.kind,
                         framed=True)
    return hab, serder


def _seal(serder) -> dict:
    """The ``{s, d}`` transaction event couple, in the spec's own field order (KERI :452)."""
    return {"s": serder.sad["n"], "d": serder.said}


def _drafted(lockbox, gid: str, route: str, payload: dict, carried, anchored,
             proposed: str | None) -> _Draft:
    """Ingest this member's own registry events, then anchor them — in that order.

    The order is @7wd9j4m4's and it is load-bearing: heti runs its own events through the verifier
    it ships *before* the anchoring act exists, so an event heti cannot verify is one it refuses
    to have issued. The missing anchor is therefore expected, the events sit in the store's
    escrow, and :meth:`Lockbox._drain` accepts them once the anchor has settled.

    ``carried`` and ``anchored`` are two lists because an issuance's are not the same list. The
    **credential** is carried and neither ingested nor sealed: it is not a registry event at all —
    ``Rever`` refuses an ``acm`` outright — and the single-signature path seals only the update
    too, because the update is what commits the registry to a state. What binds the credential to
    the act is the update naming its SAID, which the update's own seal then covers.
    """
    for event in anchored:
        lockbox._ingest(event)
    hab, anchor = _anchored(lockbox, gid, [_seal(event) for event in anchored], proposed)
    return _Draft(hab=hab, route=route, payload=dict(payload), sn=anchor.sn,
                  events=tuple(carried))


def _derived_registry(facet, described: GroupRegistry, body):
    """Rebuild the registry inception from the pins, then anchor it.

    Deriving rather than adopting is @7eqlgph8's symmetry applied to a TEL: the nonce and the
    stamp are the whole pin, so a member rebuilding from them reaches the same event or learns
    that it was handed something inconsistent.
    """
    rip = messaging.regcept(israid=described.gid, uuid=described.nonce, stamp=described.stamp)
    return _drafted(facet._lockbox, described.gid, REGISTRY,
                    {"gid": described.gid, "rd": rip.said,
                     "u": described.nonce, "dt": described.stamp}, [rip], [rip],
                    described.said)


def _derived_issuance(facet, described: GroupIssuance, body):
    """Adopt the credential and its update as the artifact carries them, then anchor.

    Adopted rather than rebuilt, and the difference from :func:`_derived_registry` is worth
    naming: an ``upd`` carries a ``dt`` this member has no way to derive, so rebuilding would
    produce a different event every time. What makes adopting safe is the seal — the anchor this
    member is about to sign commits to these exact digests, and :func:`_demand_sealed` has already
    established that they are the digests the artifact carries.
    """
    acdc, upd = described.events
    return _drafted(facet._lockbox, described.gid, ISSUANCE,
                    {"gid": described.gid, "rd": described.regid, "acdc": acdc.said,
                     "upd": upd.said}, [acdc, upd], [upd], described.said)


def _derived_revocation(facet, described: GroupRevocation, body):
    """The revocation's update, adopted and anchored. No credential rides along."""
    (upd,) = described.events
    return _drafted(facet._lockbox, described.gid, REVOCATION,
                    {"gid": described.gid, "rd": described.regid,
                     "acdc": described.said_acdc, "upd": upd.said}, [upd], [upd],
                    described.said)


# --- the envelope, and whether the act landed ---


def _envelope_tel(draft: _Draft, roster, rotators, sn):
    """keripy's own exchange machinery, driven the way :mod:`ipex` already drives it.

    Not ``multisigRegistryInceptExn`` and its siblings: those are **v1 only**, hardcoding
    ``version=Vrsn_1_0`` into ``specialExchange`` with no v2 branch — unlike ``multisigInceptExn``,
    which has one (`app/grouping.py:345`) — and they embed the v1 TEL ilks ``vcp``/``iss``/``rev``
    that heti never produces. Verified against the pinned fork before anything was built on them.

    The anchor goes in first and the registry events behind it, which is what leaves ``_fold``,
    :func:`_signed_by_me` and this function's callers reading exactly what they always read.
    """
    del roster, rotators, sn
    hab = draft.hab
    exn = exchange(sender=hab.mhab.pre, route=draft.route, attributes=dict(draft.payload),
                   pvrsn=Version, gvrsn=Version, kind=hab.kever.serder.kind)
    anchor = bytes(hab.msgOwnEvent(sn=draft.sn, allowPartiallySigned=True, framed=True))
    parsed = parsing.Parser(version=Version).parse(ims=bytearray(anchor), framed=True,
                                                   processive=False)[0]
    nests = [serializeParsedSubstream(parsed, gvrsn=Version)]
    nests += [ipexing._normalizeNestedStream(bytes(event.raw)) for event in draft.events]
    signed = bytearray(ipexing._sign(hab=hab.mhab, serder=exn, nests=nests))
    body = serdering.SerderKERI(raw=bytes(signed))
    return body, signed[body.size:]


def _landed_tel(lockbox, described) -> bool:
    """Two stores, in order: the anchor into the key history, then the event out of escrow.

    The order is forced rather than chosen. ``vetAnchor`` reads the issuer's KEL for the seal
    (`regeventing.py:139`), so a registry event cannot be accepted before its anchor is, and asking
    the TEL first would report "not yet" for a reason that says nothing about why.

    Not a pure predicate, which puts it in :attr:`Rite.landed`'s established company rather than
    breaking new ground: draining is how the second question gets asked at all, exactly as
    ``_landed_rotation`` writes the roster in the act of learning the rotation was accepted.
    """
    kever = lockbox._hby.kevers.get(described.gid)
    if kever is None or kever.serder.said != described.said:
        return False
    lockbox._drain()
    return lockbox._reger.tels.get(keys=described.regid, on=0) is not None


# --- what each ceremony hands back ---


def _yielded_registry(lockbox, described: GroupRegistry, alias):
    """The registry — and the alias names *it* rather than the group.

    Which identifier an alias names is a per-kind question, which is why it lives here: applying a
    registry's alias to the group would quietly rename the group instead, and the caller would
    have no way to tell from the return value.
    """
    from .registries import Registry

    if alias is not None:
        lockbox._set_alias(described.regid, alias)
    return Registry(lockbox=lockbox, aid=described.gid, regid=described.regid)


def _committed(lockbox, described, state: str) -> bool:
    """Whether the registry's settled head commits this act's credential to ``state``.

    What retention waits on, and it is asked of the store rather than of how many artifacts were
    folded — :attr:`Rite.landed`'s own discipline, one artifact along. :func:`assemble` hands back
    through ``yielded`` on two paths that are not an act at all: signatures short of the threshold,
    and a delegated group still owing its delegator's seal. A credential kept on either of those
    would be listed as issued by a group that has committed to nothing, attested by a chain that
    does not carry it, since :meth:`Registry.chain` returns settled events only (@8qjtuw68).

    A ``rip`` head answers ``False`` without a check of its own: it carries no ``td`` at all.
    """
    head = _head_of(lockbox, described.regid)
    return (head is not None and head.sad.get("td") == described.said_acdc
            and head.sad.get("ts") == state)


def _yielded_issuance(lockbox, described: GroupIssuance, alias):
    """The issuance in the shape the single-signature path hands back, and the group's own copy.

    Kept under the **group's** identifier rather than the acting member's (@8qjtuw68). There is no
    group lockbox to keep it in — a group is a hab inside each member's own store — so the only
    question was which AID to file under there, and the group is who issued it: ``use`` the group
    and ``credentials --issued`` shows it at either member's terminal, where a person looks for
    what an identifier issued. A member's own listing is what facet isolation keeps separate
    (@3v6pr7st). Each member therefore ends up with its own copy under the one shared identifier.
    """
    from . import credentials
    from .registries import ISSUED, Issuance, Registry

    del alias
    registry = Registry(lockbox=lockbox, aid=described.gid, regid=described.regid)
    facet = OwnFacet(lockbox=lockbox, aid=described.gid)
    issuance = Issuance(acdc=_pinned(described.events[0].raw), chain=registry.chain(),
                        kel=facet.kel(), said=described.events[0].said)
    if _committed(lockbox, described, ISSUED):
        credentials.keep(lockbox=lockbox, aid=described.gid, role=credentials.ISSUED,
                         acdc=issuance.acdc, tel=issuance.chain)
    return issuance


def _yielded_revocation(lockbox, described: GroupRevocation, alias):
    """The revocation: the grown chain and the KEL evidence behind it, and no credential.

    The group's retained chain is replaced by the one it grew into, for @7rq9hqn7's reason one
    artifact along — a joint revocation is more evidence about a credential the group already
    holds rather than a judgment about it, and an issuer re-checking against a chain that stopped
    short would be told its own credential still stands. A credential the group has forgotten
    stays forgotten, which is :func:`credentials.renew`'s own guarantee rather than a rule here.

    **No :func:`_committed` check, and its absence is the honest code rather than an omission.**
    The issuance path needs one because it would otherwise *add* a row for an act the group never
    committed to. Renewing cannot: :meth:`Registry.chain` returns settled events, so a revocation
    short of its signatures renews the retained chain with the chain that is already there. The
    guard was written, measured to change nothing a test could observe, and removed — a branch
    whose arms are indistinguishable is a claim about behaviour that the behaviour does not make.
    """
    from . import credentials
    from .registries import Registry, Revocation

    del alias
    registry = Registry(lockbox=lockbox, aid=described.gid, regid=described.regid)
    facet = OwnFacet(lockbox=lockbox, aid=described.gid)
    revocation = Revocation(chain=registry.chain(), kel=facet.kel())
    credentials.renew(lockbox=lockbox, aid=described.gid, role=credentials.ISSUED,
                      said=described.said_acdc, tel=revocation.chain)
    return revocation


def _pinned(raw: bytes) -> bytes:
    """Genus-pin a serialization, as everything heti emits is pinned (@4ixjgb)."""
    return _genus() + bytes(raw)


# --- propose, the three TEL instantiations ---


def propose_registry(*, facet, nonce, stamp, alias) -> bytes:
    """Build this member's copy of a registry inception, anchor it, and return the bytes."""
    lockbox = facet._lockbox
    lockbox._open_or_raise()
    facet._kever()  # PENDING_SIGNATURES while the group is still collecting signatures
    _demand_live(facet.key_state)
    facet._demand_approved()
    # NO `EO` GUARD HERE, deliberately, and the single-signature `create` does have one. heti
    # cannot originate an `EO` group — `propose` hardcodes establishment_only=False — so a guard
    # here would be a branch no test could ever reach, and "no branch you cannot exercise" is the
    # rule that keeps the 100% gate meaningful rather than decorative. The gap that remains is a
    # `kli`-proposed `EO` group joined through `_local_group`, which is commented there and
    # ticketed; reaching it needs a hand-rolled inception, which @4zqk7d forbids.
    if nonce is not None and not isinstance(nonce, str):
        raise TypeError(f"nonce must be a str or None, not {type(nonce).__name__}")
    if stamp is not None and not isinstance(stamp, str):
        raise TypeError(f"stamp must be a str or None, not {type(stamp).__name__}")

    rip = messaging.regcept(israid=facet.aid, uuid=nonce or Salter().qb64,
                            stamp=stamp or nowIso8601())
    _demand_fresh_registry(lockbox, facet.aid, rip.said)
    _demand_one_act(lockbox, facet.aid, _prospective(lockbox, facet.aid, [_seal(rip)]).said)
    draft = _drafted(lockbox, facet.aid, REGISTRY,
                     {"gid": facet.aid, "rd": rip.said,
                      "u": rip.sad["u"], "dt": rip.sad["dt"]}, [rip], [rip], None)
    if alias is not None:
        lockbox._set_alias(rip.said, alias)
    return _artifact(RITES[REGISTRY], draft, roster=(), rotators=(), sn=draft.sn)


def propose_issuance(*, registry, schema, attributes, issuee, rules, compact_rules,
                     stamp) -> bytes:
    """Propose a joint issuance through ``registry``, as the member the handle carries."""
    with _registry_member(registry):
        return _propose_issuance(registry=registry, schema=schema, attributes=attributes,
                                 issuee=issuee, rules=rules, compact_rules=compact_rules,
                                 stamp=stamp)


def propose_revocation(*, registry, said, stamp) -> bytes:
    """Propose a joint revocation through ``registry``, as the member the handle carries."""
    with _registry_member(registry):
        return _propose_revocation(registry=registry, said=said, stamp=stamp)


@contextlib.contextmanager
def _registry_member(registry):
    """Act as the member a group registry handle carries, refusing a former member by name."""
    member = getattr(registry, "_member", None)
    group = _is_group(registry._lockbox, registry._aid)
    if group and member is None:
        raise TypeError("a group's registry contributes through a member: take the handle from "
                        "a Membership's registries(), or from assembling the registry")
    if not group:
        yield  # a single signer's registry, refused by name inside
    else:
        actor = Membership(member=member,
                           group=GroupFacet(lockbox=registry._lockbox, aid=registry._aid)
                           )._actor(needs="signing")
        with _as_member(actor, actor.aid):
            yield


def _propose_issuance(*, registry, schema, attributes, issuee, rules, compact_rules,
                      stamp) -> bytes:
    """Build this member's copy of a joint issuance, anchor it, and return the bytes.

    ~5nto — ``attributes`` only. A group cannot jointly issue the ``acg`` a single issuer now
    can (@3fp05p2f), because this path never took an ``aggregate`` and does not take an ``edge``.
    Same shape as the half @6lqnrpkh widened for ``rules``, arrived at by omission again.

    The envelope this member fills comes from ``_minted``, the same function the lone issuer's
    path uses (@9qlhzd30). It had not, and the gap that hid there was wider than the missing
    block SAID: calling ``acdcmap`` directly meant a jointly issued credential received no nonces
    AT ALL, so @8znj834r's schema-directed rule had never reached a group and nothing said so.

    Only the PROPOSER mints, and that is what keeps the ceremony reproducible.
    :func:`_derived_issuance` adopts the credential as the artifact carries it rather than
    rebuilding it, so a random nonce never has to be derived twice by two members and never has
    to agree — the seal the joining member signs commits to these exact digests.
    """
    # Imported here rather than at module scope because `registries` reaches back into this module
    # from inside its own methods, and the deferral is what keeps that from being a cycle.
    from .registries import _demand_compact_flag, _minted, _ruled

    lockbox = registry._lockbox
    lockbox._open_or_raise()
    facet = _group_or_raise(lockbox, registry, verb="propose_issuance")
    facet._demand_approved()
    _demand_ours(lockbox, facet.aid, registry.regid)
    if not isinstance(attributes, Mapping):
        raise TypeError(f"attributes must be a mapping, not {type(attributes).__name__}")
    # Both rules doors, resolved by the same function the solo path uses (@6lqnrpkh). A group that
    # could not jointly issue what a single issuer can is the gap @9fnfvyhh names, and one copy of
    # the resolution is what keeps the two verbs from drifting apart over it.
    _demand_compact_flag(compact_rules)
    rule = _ruled(rules, compact_rules)
    schemer = lockbox._schema(schema)

    # ~3yuq — the third return is the `nonced` account, dropped because a ceremony verb
    # returns bytes and has nowhere to carry it; no member learns which slots were filled.
    uuid, attrs, _ = _minted(schemer, dict(attributes), None, None, issuee)
    acdc = messaging.acdcmap(israid=facet.aid, regid=registry.regid, schema=schema, uuid=uuid,
                             attribute=attrs, iseaid=issuee, rule=rule)
    try:
        # Before anything is ingested or anchored: an issuer that cannot validate its own
        # credential must not commit to it, and must not ask anybody else to (@7wd9j4m4).
        fitness.fit(schemer, acdc.raw)
    except Exception as failure:
        raise errors.SCHEMA_MISMATCH(said=schema, cause=str(failure)) from failure

    head = _head_of(lockbox, registry.regid)
    upd = messaging.update(regid=registry.regid, prior=head.said, acdc=acdc.said,
                           state=_issued(), sn=_after(head), stamp=stamp or nowIso8601())
    _demand_one_act(lockbox, facet.aid, _prospective(lockbox, facet.aid, [_seal(upd)]).said)
    draft = _drafted(lockbox, facet.aid, ISSUANCE,
                     {"gid": facet.aid, "rd": registry.regid, "acdc": acdc.said,
                      "upd": upd.said}, [acdc, upd], [upd], None)
    return _artifact(RITES[ISSUANCE], draft, roster=(), rotators=(), sn=draft.sn)


def _propose_revocation(*, registry, said, stamp) -> bytes:
    """Build this member's copy of a joint revocation, anchor it, and return the bytes."""
    lockbox = registry._lockbox
    lockbox._open_or_raise()
    facet = _group_or_raise(lockbox, registry, verb="propose_revocation")
    facet._demand_approved()
    _demand_ours(lockbox, facet.aid, registry.regid)
    if not isinstance(said, str):
        raise TypeError(f"said must be a str, not {type(said).__name__}")

    _demand_revocable(lockbox, registry.regid, said)
    head = _head_of(lockbox, registry.regid)
    upd = messaging.update(regid=registry.regid, prior=head.said, acdc=said,
                           state=_revoked(), sn=_after(head), stamp=stamp or nowIso8601())
    _demand_one_act(lockbox, facet.aid, _prospective(lockbox, facet.aid, [_seal(upd)]).said)
    draft = _drafted(lockbox, facet.aid, REVOCATION,
                     {"gid": facet.aid, "rd": registry.regid, "acdc": said,
                      "upd": upd.said}, [upd], [upd], None)
    return _artifact(RITES[REVOCATION], draft, roster=(), rotators=(), sn=draft.sn)


def _group_or_raise(lockbox, registry, *, verb: str) -> "_GroupActor":
    """The registry's own facet, refused by name when the ceremony does not apply to it.

    ``Registry`` is one type for a group and a single signer alike, because every existing
    question it answers — what its identifier is, what its chain holds, whose it is — answers the
    same way whoever controls the issuer. What differs is the *act*, so the refusal names the verb
    that does apply rather than only reporting that this one does not.
    """
    if not _is_group(lockbox, registry._aid):
        raise errors.SINGLY_CONTROLLED(
            regid=registry.regid, aid=registry._aid,
            verb="issue" if verb == "propose_issuance" else "revoke",
        )
    return _GroupActor(lockbox=lockbox, aid=registry._aid,
                       member=getattr(registry, "_member", None))


def _issued() -> str:
    from .registries import ISSUED

    return ISSUED


def _revoked() -> str:
    from .registries import REVOKED

    return REVOKED


def _after(head) -> int:
    """The sequence number after the head's: n = prior + 1 exactly (@89kk7cft)."""
    return Number(numh=head.sad["n"]).num + 1


RITES.update({
    REGISTRY: Rite(
        route=REGISTRY, embed="ixn", opened=_opened_event, assembled=_assembled_event,
        described=_described_registry,
        demanded=_demand_registry, derived=_derived_registry,
        enveloped=_envelope_tel, landed=_landed_tel, yielded=_yielded_registry,
    ),
    ISSUANCE: Rite(
        route=ISSUANCE, embed="ixn", opened=_opened_event, assembled=_assembled_event,
        described=_described_issuance,
        demanded=_demand_issuance, derived=_derived_issuance,
        enveloped=_envelope_tel, landed=_landed_tel, yielded=_yielded_issuance,
    ),
    REVOCATION: Rite(
        route=REVOCATION, embed="ixn", opened=_opened_event, assembled=_assembled_event,
        described=_described_revocation,
        demanded=_demand_revocation, derived=_derived_revocation,
        enveloped=_envelope_tel, landed=_landed_tel, yielded=_yielded_revocation,
    ),
})
"""``embed`` is ``ixn`` for all three, and that is the honest answer rather than a placeholder: a
TEL rite's *signed* event really is an interaction event under the group's own AID. The registry
events ride behind it, bound by its seal and by nothing else."""


# --- the same ceremony over an IPEX grant: handing a credential out (@7hdrt8ng) ---
#
# The fifth instantiation, and the only one whose output is an artifact for somebody OUTSIDE the
# group. Everything above commits an event and asks a store what landed; a grant commits nothing at
# all. It is an `exn` that exists only in flight between two parties, so the only thing that can
# bind it to the group is a signature carried on the message — which is why this rite collects
# ATTACHMENTS and why it is not, in any respect, how a group issues an ACDC. On that path nobody
# signs the credential or the registry events; the authority is the anchor in the group's KEL.


GRANT = "/ipex/grant"
"""keripy's own IPEX route, not a `/multisig/…` one, because the artifact IS the grant.

A single signer's grant carries this route too, so `review_group` will describe one — which is
right rather than an accident: a person handed bytes should not have to know what is in them, and
the refusals say what can be done about what they turn out to be."""


@dataclasses.dataclass(frozen=True)
class JointGrant:
    """A grant as far as its members have taken it: the bytes, and whether they are sendable yet.

    The sibling of :class:`~heti.anchored.produce.registries.Issuance` for a ceremony whose product
    leaves the group. ``complete`` is a *read* and never a stored verdict (@368skmjs's first
    ruling, one artifact along): it is recomputed by asking the consume half, at the moment it is
    asked for, about the bytes in hand.
    """

    grant: bytes
    """The grant, genus-pinned, with every endorsement collected so far merged onto one message.

    Sendable exactly when ``complete``. Handed back either way, because the ceremony is resumed by
    assembling again with these bytes plus whatever else has arrived (@7eqlgph8).
    """

    complete: bool
    """Whether a recipient would accept it — asked with ``resolve._check_signature`` against the
    group's current key state, which is literally the check ``admit`` runs at the far end. So heti
    never calls a grant finished except by the test the person receiving it applies."""

    signed: tuple[str, ...]
    """Which members' endorsements are on it, in roster order. Read off the ARTIFACT rather than a
    store, because for a detached signature there is no store and never will be."""


@dataclasses.dataclass(frozen=True)
class GroupGrant:
    """What handing this credential to this party, as the group, would commit this member to."""

    gid: str
    """The sender: the group whose endorsement this grant would carry."""

    recipient: str
    """Who it is being handed to, as the exchange message addresses them."""

    said_acdc: str
    """The credential the ``a`` section names. Spelled as :class:`GroupIssuance` spells it, so a
    screen that renders a credential renders this one with no per-kind branch."""

    schema: str
    regid: str
    attributes: dict = dataclasses.field(default_factory=dict)
    """Read off the carried credential rather than off the message, because the message names it
    and does not describe it. What they are FOR is the consent surface: a member is being asked to
    put the group's name to handing this to that party, and cannot judge it from a SAID."""

    carried: tuple[str, ...] = ()
    """What the nested substreams actually are, in the order they ride.

    Kept beside ``said`` for :class:`_TelAct`'s reason: both halves are on the wire, the proposer
    chose both, and keeping them apart is what makes a disagreement a refusal a screen can show
    rather than a coin-toss over which to believe.
    """

    message: str = ""
    signed: tuple[str, ...] = ()
    """The members whose endorsements this copy carries, in roster order — the grant's own
    equivalent of :attr:`GroupRotation.consented`, and a fact about the bytes in hand."""

    is_mine: bool = False
    """Whether this party holds the group at all. An outsider holds no member hab for it."""

    acdc: bytes = b""
    tel: bytes = b""
    """The credential and its registry chain as the grant carries them, genus-pinned — what a
    screen renders and what the recipient will judge."""

    nests: tuple = ()
    """The nested substreams as bytes, so a joiner can re-emit them under its own endorsement
    without rebuilding anything the proposer chose."""


@dataclasses.dataclass(frozen=True)
class _Endorsed:
    """What deriving a grant produces: the adopted message, this member's signature, the cargo."""

    hab: typing.Any
    exn: typing.Any
    sigers: tuple
    nests: tuple


def _described_grant(facet, envelope, payload, body) -> GroupGrant:
    """A grant as data. Reads only, and refuses nothing (@9m5urzxh).

    The recipient comes off ``ri`` and the credential off ``a.o``, because those are the fields a
    grant actually carries them in — heti's ``a`` section is the fork's, plus ``tel`` (@9su7b26h).
    ``a.o`` is read by ``ipex``'s own reader, so an ``o`` that is not #1643's one-item list names
    nothing here either, and ``_demand_carried`` refuses it (@2ezf0mns).
    """
    from . import ipex

    gid = body.ked["i"]
    nests = tuple(nest["serder"] if isinstance(nest, Mapping) else nest.serder
                  for nest in envelope.nests)
    credential = nests[0].sad if nests else {}
    block = credential.get("a")
    return GroupGrant(
        gid=gid,
        recipient=body.ked.get("ri") or "",
        said_acdc=ipex._origin(payload) or "",
        schema=credential.get("s") or "",
        regid=credential.get("rd") or "",
        attributes=dict(block) if isinstance(block, Mapping) else {},
        carried=tuple(nested.said for nested in nests),
        message=payload.get("m") or "",
        signed=_endorsers(facet._lockbox, gid, envelope),
        is_mine=gid in facet._lockbox._hby.habs,
        acdc=_pinned(nests[0].raw) if nests else _genus(),
        tel=_genus() + b"".join(bytes(nested.raw) for nested in nests[1:]),
        nests=tuple(ipexing._normalizeNestedStream(bytes(nested.raw)) for nested in nests),
    )


def _endorsers(lockbox, gid: str, envelope) -> tuple[str, ...]:
    """Which members signed THIS copy, by reading the indices their signatures occupy.

    Empty where this party does not hold the group, because the roster a signature index means
    something against is the group's own, and an outsider holds none. Absence is never a refusal —
    a member who signed may simply not have reached this party yet.
    """
    if gid not in lockbox._hby.habs:
        return ()
    roster = tuple(lockbox._hby.habs[gid].smids)
    signed = {siger.index for prefixer, _, _, sigers in envelope.tsgs
              if prefixer.qb64 == gid for siger in sigers}
    return tuple(aid for at, aid in enumerate(roster) if at in signed)


def _demand_grant(facet, described: GroupGrant, body) -> None:
    """What has to be true before this member endorses handing a credential out.

    Two checks beyond the roster, and both are here because a grant has no seal. For a TEL act the
    anchor's seal pins what was carried, so a joiner returning a matching anchor over different
    events is impossible by construction (`_demand_sealed`). Nothing plays that role here: the
    proposer chose the message AND the substreams behind it, so a member that signed whatever it
    was handed could be endorsing the group's conveyance of bytes it was never shown.
    """
    _demand_group_member(facet, described)
    _demand_carried(described)
    _demand_conveyable(facet._lockbox, described)


def _demand_carried(described: GroupGrant) -> None:
    """The nested substreams have to be the artifacts the ``a`` section named.

    The recipient's own structural check, run before signing rather than after sending — the outer
    signature covers the exchange body alone, so the SAIDs in that body are the only thing binding
    the cargo to it, and a member endorsing a mismatch would be vouching for a credential nobody
    showed it.
    """
    if not described.carried or described.carried[0] != described.said_acdc:
        raise errors.MALFORMED_GRANT(
            cause=f"the grant names {described.said_acdc} and carries "
                  f"{described.carried[0] if described.carried else 'nothing'}",
        )


def _demand_conveyable(lockbox, described: GroupGrant) -> None:
    """The group has to be able to present this credential honestly, which means it issued it.

    ``admit`` binds a presenter to the issuee or the issuer, so a group conveying a third party's
    credential is refused at the far end anyway — and a credential the group has since REVOKED is
    the case that matters, because the artifact was honest when it was proposed and is not any
    more. One condition rather than several, because what a person can act on is the same in every
    case: this is not a credential this group can hand over now.
    """
    from .registries import committed_state

    regid = described.regid
    rip = lockbox._reger.evts.get(keys=regid)
    if (rip is None or rip.sad["i"] != described.gid
            or committed_state(lockbox, regid, described.said_acdc) != _issued()):
        raise errors.NOT_ISSUED(regid=regid, said=described.said_acdc)


def _derived_grant(facet, described: GroupGrant, body):
    """This member's own endorsement, over the bytes the artifact carries and no others.

    Adopted rather than rebuilt, and unlike :func:`_derived_issuance` there is no seal that makes
    adopting safe. What makes it safe here is that there is nothing to bridge: the bytes this
    member signs are the bytes ``review`` showed them, so the consent and the commitment are the
    same object. Rebuilding is not merely unnecessary but impossible — ``exchange`` stamps a
    ``dt``, so a joiner deriving its own grant would sign a message the proposer never wrote.

    Idempotent for :func:`_anchored`'s reason reached differently: Ed25519 signing is
    deterministic, so a second call over the same bytes produces the same signature rather than a
    second one, which is what makes assembling re-runnable byte for byte.
    """
    hab = facet._lockbox._hab(described.gid)
    return _Endorsed(hab=hab, exn=body, sigers=tuple(hab.sign(ser=body.raw, indexed=True)),
                     nests=described.nests)


def _envelope_grant(endorsed: _Endorsed, roster, rotators, sn):
    """The adopted message with this member's endorsement merged onto it.

    Not ``ipexing._sign``, which would sign the message again from scratch — the signature is
    already in hand, and what this does is put it on the wire. The merge itself is keripy's own
    ``messagize``, the very call ``_sign`` makes, so heti hand-rolls no CESR: measured 2026-08-19
    that concatenating two members' attachments does not parse, while one signature group carrying
    both round-trips with the body byte-identical and the nested substreams intact.
    """
    del roster, rotators, sn
    signed = _merged(endorsed.hab, endorsed.exn, endorsed.sigers, endorsed.nests)
    body = serdering.SerderKERI(raw=signed)
    return body, signed[body.size:]


def _merged(hab, exn, sigers, nests) -> bytes:
    """One message carrying every endorsement in hand, in the shape a recipient reads."""
    return bytes(eventing.messagize(
        serder=exn,
        tsgs=[(hab.kever.prefixer, Number(sn=hab.kever.lastEst.s),
               coring.Diger(qb64=hab.kever.lastEst.d), list(sigers))],
        nests=list(nests), framed=False, gvrsn=Version,
    ))


async def _assembled_grant(rite, facet, described: GroupGrant, body, signatures, alias, timeout):
    """Merge the members' endorsements onto one message, and ask whether it can be sent.

    No store, no escrow and no witnesses, which is why this is a hook rather than a branch inside
    the event flow. Falling short is the normal outcome of a multi-step ceremony rather than a
    failure (@8vhr5458), so the bytes come back either way and ``complete`` says plainly whether
    anybody would accept them.
    """
    del alias, timeout
    lockbox = facet._lockbox
    endorsed = rite.derived(facet, described, body)
    collected = dict.fromkeys(endorsed.sigers, None)
    for signature in signatures:
        for siger in _endorsements(facet, described, signature):
            collected.setdefault(siger, None)

    sigers = sorted(collected, key=lambda siger: siger.index)
    grant = _pinned(_merged(endorsed.hab, endorsed.exn, sigers, described.nests))
    roster = tuple(lockbox._hby.habs[described.gid].smids)
    return JointGrant(
        grant=grant,
        complete=_satisfied(lockbox, described.gid, endorsed.exn, sigers),
        signed=tuple(aid for at, aid in enumerate(roster)
                     if at in {siger.index for siger in sigers}),
    )


def _endorsements(facet, described: GroupGrant, signature) -> tuple:
    """One peer's copy, read for the endorsements it carries and nothing else.

    The grant's answer to :func:`_fold`, and it takes rather than absorbs: there is no store for a
    detached signature to go into. What it does share with folding is the refusal — a copy about
    another group is not a copy of this act, and merging it would put a stranger's endorsement on
    this message.
    """
    peer, _, peers_body, _ = _open(signature)
    named = peers_body.ked["i"]
    if named != described.gid:
        raise errors.WRONG_GROUP(gid=described.gid, named=named)
    return tuple(siger for prefixer, _, _, sigers in peer.tsgs
                 if prefixer.qb64 == described.gid for siger in sigers)


def _satisfied(lockbox, gid: str, exn, sigers) -> bool:
    """Whether a recipient would accept this signature set — their check, not one of heti's own.

    ``resolve._check_signature`` is what ``ipex.admit`` runs at the far end (through
    ``_demand_currently_signed``), so running it here means heti never calls a grant finished
    except by the test the person receiving it applies. Its refusal is a coded error rather than a
    boolean, and this is the one place that answer is a question rather than a verdict.
    """
    from heti.anchored.consume.resolve import _check_signature, read_key_state

    try:
        _check_signature(read_key_state(lockbox._hby.kevers[gid].state()), bytes(exn.raw),
                         [siger.qb64 for siger in sigers])
    except errors.BakoboError:
        return False
    return True


def propose_grant(*, facet, recipient, said, message) -> bytes:
    """Build this member's copy of a joint grant, endorse it, and return the bytes."""
    lockbox = facet._lockbox
    lockbox._open_or_raise()
    facet._demand_approved()
    if not isinstance(recipient, str):
        raise TypeError(f"recipient is an AID, a str, not {type(recipient).__name__}")
    if not isinstance(said, str):
        raise TypeError(f"a credential is named by its SAID, a str, not {type(said).__name__}")
    if not isinstance(message, str):
        raise TypeError(f"message must be a str, not {type(message).__name__}")

    from . import credentials, ipex

    kept = [entry for entry in credentials.kept(lockbox=lockbox, aid=facet.aid,
                                                role=credentials.ISSUED)
            if entry.said == said]
    if not kept:
        # The bytes have to come from somewhere, and retention is where a group keeps what it
        # issued (@8qjtuw68) — which is why that had to land before this could be built at all.
        raise errors.NOT_RETAINED(aid=facet.aid, said=said)
    entry = kept[0]
    artifact = ipex.grant(facet=facet, recipient=recipient, issuance=None,
                          acdc=entry.acdc, tel=entry.tel, message=message)
    described, body, rite = _described(facet, artifact)
    _demand_conveyable(lockbox, described)
    del body, rite
    return artifact


RITES[GRANT] = Rite(
    route=GRANT, embed="acm", opened=_opened_grant, assembled=_assembled_grant,
    described=_described_grant, demanded=_demand_grant, derived=_derived_grant,
    enveloped=_envelope_grant,
)
"""``embed`` is ``acm`` and ``landed`` and ``yielded`` are absent, and both are the honest answer.

The first nested substream of a grant is the credential rather than an event, and there is no key
history for the act to land in — so the question every other rite asks of a store is asked here of
the consume half, at the moment ``_assembled_grant`` uses the answer."""
