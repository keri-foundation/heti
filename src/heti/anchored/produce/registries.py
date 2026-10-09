"""The registry lifecycle: rip/upd chains a facet anchors into its own key history (@7wd9j4m4).

Four choices from that node shape everything here. The API is facet-affine — credentials have
affinity for facets, so a registry belongs to exactly one and enumerates only there (@3v6pr7st).
The seal is the ``{s, d}`` transaction event couple, ridden through ``OwnFacet.anchor`` unchanged.
The store is keripy's ``RegBaser`` inside the lockbox's environment, written through the fork's
own ``Rever`` ingest, so every event heti issues is verified by the verifier heti ships before it
counts as issued — and the acceptance markers (``tels``/``heads``) are the settle state, which is
why ingest happens *before* anchoring and acceptance drains only after the anchor settles at toad.
The oracle for all of it is ``vet()`` from ``keri.acdc.regeventing``: the suite proves produce
output through the T2 core, never through bookkeeping kept here.

Two shapes live here while tick ``7vhf`` lands. ``OwnFacet.issue`` incepts a registry per
credential and publishes its state only as blinded ``bup`` updates, the salt in ``blinding``
(@7dcltme4). The older ``Registry.issue``/``revoke`` path, a person-chosen registry with public
``upd`` state, stays until group issuance moves to the new shape, and is then removed.

What a caller carries away is bytes — the ACDC, the TEL chain, the KEL evidence — genus-pinned
like everything heti emits, so the deployment's own transport serves and none is prejudged
(@8vhr5458, @4ixjgb).
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from keri.acdc import messaging
from keri.core import Counter, Noncer, Number, coring
from keri.core.mapping import Aggor, Compactor
from keri.core.signing import Salter
from keri.help import nowIso8601
from keri.kering import Ilks, Kinds, Version

from . import credentials, errors, fitness
from .facets import OwnFacet, _demand_live

__all__ = ["DirectIssuance", "Issuance", "Registry", "Revocation"]

ISSUED = "issued"
"""The transaction state an issuing update commits."""

REVOKED = "revoked"
"""And the one a revoking update commits. Terminal: the chain gains nothing after it."""


def _ruled(rules, compact: bool):
    """The ``rule`` value ``acdcmap`` should build with, from either form a caller may hold.

    The two forms are not text-versus-SAID (@6lqnrpkh): an expanded rules section carries *both*,
    its own ``d`` alongside the legal language, and what they differ in is whether the section
    travels expanded or compacted in this serialization. So a ``str`` is a section already
    compacted and rides through untouched; a ``Mapping`` is saidified and travels expanded unless
    ``compact`` asks for the reduction. A supplied ``d`` is checked in either form.

    Compaction goes through the fork's ``Saider`` alone and never through ``acdcmap``'s own
    ``compactify=``, which is a whole-message flag that collapses *every* section carrying a
    ``d`` — measured 2026-09-15, it turns a realistic ``{d, u, i, ...}`` attribute block into a
    bare SAID too, destroying the credential's contents.
    """
    if rules is None:
        if compact:
            raise TypeError(
                "compact_rules asks heti to reduce a rules section to its SAID, and there is no "
                "rules section here to reduce. Pass the rule block as `rules=`."
            )
        return None
    if isinstance(rules, str):
        if compact:
            raise TypeError(
                "compact_rules takes the rule block's text and derives its SAID, but `rules` is "
                f"already a SAID ({rules!r}) — there is nothing left to compact. Drop "
                "compact_rules, or pass the block itself if that is what you hold."
            )
        # heti cannot check what a SAID names and never tries (@3pszqp). That it IS a digest is
        # the whole of what is checkable here, and the schema will not do it: a schema declaring
        # `"r": {"type": "string"}` — the posture of every SEDI-family schema — accepts anything.
        try:
            coring.Diger(qb64=rules)
        except Exception as failure:
            raise errors.MALFORMED_RULES(rules=rules, cause=str(failure)) from failure
        return rules
    if not isinstance(rules, Mapping):
        raise TypeError(
            "rules is a mapping (the rule block) or a str (its SAID, the compacted section), "
            f"not {type(rules).__name__}."
        )
    # `Saider.saidify` raises when the mapping carries no `d`, so heti supplies the slot — the
    # structure the fork's machinery needs, never content heti invented (@8znj834r's posture). It
    # also OVERWRITES a `d` that disagrees, silently, which heti refuses to ship: a block whose
    # own SAID is not what its text derives means the caller has mistaken which document it holds.
    # `d` is a str when it is there at all, and `or ""` alone would have collapsed every falsy
    # value into the unfilled slot — `{"d": False}` or `{"d": 0}` would have been quietly derived
    # over as though the caller had left it empty, skipping the disagreement check below. Refusing
    # is the same posture the check itself takes: heti does not decide what a malformed `d` meant.
    declared = rules.get("d")
    if declared is not None and not isinstance(declared, str):
        raise TypeError(
            f"a rules block's `d` is its SAID, so it is a str; this one is a "
            f"{type(declared).__name__} ({declared!r}). Leave it empty or drop it and heti fills "
            "the slot."
        )
    declared = declared or ""
    # A supplied slot goes FIRST, because field order is part of what a SAID commits to and the
    # `d`-first block is the shape the spec, keripy and bakobo/schema's own rules documents all
    # write. Where the caller already has a `d`, its position is left exactly where they put it:
    # moving it would derive a SAID for a block ordered differently than the one they handed over.
    block = dict(rules) if "d" in rules else {"d": "", **rules}
    block["d"] = ""
    saider, _ = coring.Saider.saidify(sad=block, label="d")
    if declared and declared != saider.qb64:
        raise errors.MISSAIDED_RULES(declared=declared, derived=saider.qb64)
    return saider.qb64 if compact else {**block, "d": saider.qb64}


def _demand_compact_flag(compact) -> None:
    """``compact_rules`` is a plain bool, and nothing here coerces a truthy value into one."""
    if not isinstance(compact, bool):
        raise TypeError(
            f"compact_rules is True or False, not {type(compact).__name__}. It changes the shape "
            "of what gets issued, so heti will not guess at what a truthy value meant."
        )


@dataclass(frozen=True)
class Issuance:
    """What an issuer hands over: genus-pinned artifacts and their credential SAID.

    ``acdc`` is the credential itself (acm/JSON, ``rd`` present, most-compact SAID); ``said`` names
    that credential directly. ``chain`` is the registry's settled TEL from the rip to the head;
    ``kel`` is the issuer facet's key history with its receipts. Together the bytes are what a
    fresh consumer needs to establish issuer, chain, and state (@8vhr5458).
    """

    acdc: bytes
    chain: bytes
    kel: bytes
    said: str
    """The issued credential's SAID, available without parsing its pinned bytes."""

    regid: str = ""
    """The SAID of the registry this credential's state lives in — its own, under the
    one-registry-per-credential model (tick 7vhf)."""

    blinder: str = ""
    """The disclosure of the credential's issued state, qb64: what a verifier needs to read the
    blinded update. Derivable again from the registry's salt."""


    nonced: tuple[str, ...] = ()
    """Which nonce slots heti filled, by path — ``u`` for the top level, ``a.u`` for the attribute
    block (@8znj834r). Empty means heti minted nothing, which is what a schema offering no slot
    gets, and is the honest way to tell a caller that the credential it just issued is confirmable
    from its public ``td``. A slot the *caller* supplied is not listed: heti reports what it did,
    not what is present."""


@dataclass(frozen=True)
class DirectIssuance:
    """A credential sealed directly in its issuer's KEL, with no registry chain."""

    acdc: bytes
    kel: bytes
    said: str
    chain: None = None
    nonced: tuple[str, ...] = ()


def _direct_seal_said(event) -> str | None:
    """An event's one direct seal, when it is exactly that shape."""
    seals = event.sad.get("a", ())
    return seals[0]["d"] if len(seals) == 1 and set(seals[0]) == {"d"} else None


async def issue_direct(*, facet: OwnFacet, schema: str, attributes: Mapping,
                       issuee: str | None = None, edge=None, rules=None,
                       compact_rules: bool = False, nonce: str | bool | None = None,
                       timeout: float | None = None) -> DirectIssuance:
    """Build a registry-less ACDC, validate it, then seal its SAID in the issuer KEL."""
    lockbox = facet._lockbox
    lockbox._open_or_raise()
    _demand_live(facet.key_state)
    facet._demand_approved()
    if not isinstance(attributes, Mapping):
        raise TypeError(f"attributes must be a mapping, not {type(attributes).__name__}")
    _demand_compact_flag(compact_rules)
    rule = _ruled(rules, compact_rules)
    if not (nonce is None or nonce is False or isinstance(nonce, str)):
        raise TypeError("nonce must be a str, None, or False for a direct credential.")
    schemer = lockbox._schema(schema)

    def built(prior=None):
        edges, edged = _edged(edge, nonce, prior) if edge is not None else (None, ())
        uuid, attrs, nonced = _minted(schemer, dict(attributes), nonce, prior=prior,
                                     issuee=issuee)
        acdc = messaging.acdcmap(israid=facet.aid, schema=schema, uuid=uuid,
                                 attribute=attrs, iseaid=issuee, edge=edges, rule=rule)
        return acdc, nonced + edged

    acdc, nonced = built()
    try:
        fitness.fit(schemer, acdc.raw)
    except Exception as failure:
        raise errors.SCHEMA_MISMATCH(said=schema, cause=str(failure)) from failure
    hab = lockbox._hab(facet.aid)
    if await facet._settle_prior(timeout):
        prior_said = _direct_seal_said(hab.kever.serder)
        kept = (credentials.retained(lockbox=lockbox, aid=facet.aid,
                                     role=credentials.ISSUED, said=prior_said)
                if prior_said is not None else None)
        if kept is not None:
            acdc, nonced = built(credentials._read(kept).sad)
            if acdc.said == prior_said:
                return DirectIssuance(acdc=kept, kel=facet.kel(), said=acdc.said,
                                      nonced=nonced)
        raise errors.PRIOR_SETTLED(aid=facet.aid)
    before = hab.kever.sner.num
    try:
        await facet.anchor(seals=({"d": acdc.said},), timeout=timeout)
    finally:
        # The witness await permits another anchor to advance the KEL. Inspect the events
        # written since this call started, not the mutable latest-event pointer.
        sealed = any(_direct_seal_said(event) == acdc.said
                     for event in hab.db.getEvtLastPreIter(pre=facet.aid, sn=before + 1))
        if sealed:
            credentials.keep(lockbox=lockbox, aid=facet.aid, role=credentials.ISSUED,
                             acdc=_pinned(acdc.raw), tel=None)
    if not sealed:
        raise errors.UNANCHORED(said=acdc.said)
    return DirectIssuance(acdc=_pinned(acdc.raw), kel=facet.kel(), said=acdc.said,
                          nonced=nonced)


@dataclass(frozen=True)
class Revocation:
    """What a revocation leaves to convey: the grown chain and the KEL evidence behind it.

    No ``acdc`` field, because revoking re-states nothing about the credential's content — the
    chain's head names its SAID, and the holder already carries the bytes.
    """

    chain: bytes
    kel: bytes


class Registry:
    """One facet's credential registry: a handle over the lockbox, never a copy of its state.

    Like a facet, it holds an identifier and reads everything else through the lockbox on access,
    so a handle kept across a close says so and one kept across other mutations answers with what
    is true now.
    """

    def __init__(self, *, lockbox, aid: str, regid: str, member=None) -> None:
        self._lockbox = lockbox
        self._aid = aid
        self._regid = regid
        # For a group's registry, the member a proposal through this handle contributes as
        # (the node beneath @6z382ntl); None for a single signer's own registry.
        self._member = member

    def __repr__(self) -> str:
        return f"Registry(regid={self._regid!r})"

    @property
    def regid(self) -> str:
        """The registry's SAID — its rip event's ``d`` — which is its name everywhere."""
        return self._regid

    @property
    def alias(self) -> str | None:
        """The owner's local nickname for this registry, or ``None``. Never a key, never wire."""
        self._lockbox._open_or_raise()
        return self._lockbox._alias_of(self._regid)

    def chain(self) -> bytes:
        """The settled TEL, rip to head, as genus-pinned bytes a caller can convey.

        Settled means accepted through the fork's verifier after the anchor reached toad; an act
        still short of its receipts is not in here, because conveying it would hand a counterparty
        evidence its own issuer does not yet stand behind (@0wrjurj0's line, applied to TELs).
        """
        self._lockbox._open_or_raise()
        reger = self._lockbox._reger
        events, on = [], 0
        while (accepted := reger.tels.get(keys=self._regid, on=on)) is not None:
            events.append(reger.evts.get(keys=accepted.qb64).raw)
            on += 1
        return _pinned(b"".join(events))

    async def issue(self, *, schema: str, attributes=None, aggregate=None,
                    issuee: str | None = None, edge=None, rules=None,
                    compact_rules: bool = False, nonce: str | bool | None = None,
                    timeout: float | None = None) -> Issuance:
        """Issue a credential: build the ACDC, validate it, anchor the upd, hand back the bytes.

        The ACDC is JSON with ``rd`` always present (@2ce9tr0y, @89kk7cft), validated against the
        named schema **before anything anchors** — an issuer that cannot validate its own
        credential must not commit to it. The schema is named by SAID and must already be in the
        lockbox's immutable tier (:meth:`Lockbox.learn_schema`).

        A credential carries ``attributes`` or ``aggregate``, exactly one — ``a`` and ``A`` are an
        alternate pair and the fork's builders refuse both or neither, so heti mirrors that rule
        rather than inventing a second one. ``attributes`` builds an ``acm``; an ``aggregate``
        builds an ``acg`` (@3fp05p2f), which is the ilk the published `sedi-age` pins with a
        ``const`` and the ilk every aggregate-bearing ACDC in the corpus uses. ``rd`` survives
        that: ``acg`` is fixed-field with no optional fields at all, so ``rd`` is required rather
        than permitted, and the revocability @4trv8p9d chose ``acm`` to protect was never at risk.

        An ``aggregate`` is a sequence of claim blocks, each of which heti saidifies and nonces,
        behind an issuee block heti places at element 1 because ``SerderACDC.iseaid`` reads that
        position and no other (@4trv8p9d, @u75gb3uv). A caller block may not carry ``i``: the
        issuee comes from ``issuee=`` or the credential is an affidavit, and a block naming a
        party anywhere else produces a credential every keripy reader calls untargeted (tick
        ``4gnp``).

        ``edge`` is the credential's edge section as a mapping of named edge blocks — each
        naming its far node, that node's schema, and the operator, or an edge group with no far
        node of its own whose members are edge blocks or further groups (the fork reads an omitted
        operator as AND; Sam Smith's Core ``guardians`` group requires AND or OR, @4xtrpk5s) —
        and heti fills the structure
        around them: every ``d`` derived through the fork's own ``Compactor``, every ``u`` minted.
        It has to, because the fork's builders pass ``edge=`` through verbatim and a schema
        declaring the edge's ``d`` as a bare string accepts the empty one they leave. An edge
        arriving with its own ``d`` is refused rather than silently corrected. Both arms take
        edges, because both fork builders do. Note what an edge costs on the far side: heti's own
        verify path accepts only ``E1E`` and surfaces it **unwalked** (@7glgxqpp), so a credential
        chained with any other operator is one heti will mint and refuse to verify.

        ``rules`` is the credential's rules section in whichever of its two forms the caller
        holds, because the schema is what says which one it will accept and heti's job is to
        honor that (@6lqnrpkh). A **mapping** is the expanded section — its own ``d`` alongside
        the legal language — and travels expanded; a **str** is that section already compacted to
        its SAID, which is the only form `sedi-age`, `sedi-id`, `sedi-guardian`,
        `sedi-present-age-portrait`, `citation` and `org-vet` will validate. ``compact_rules=``
        reduces a mapping to its SAID, so a caller holding the document gets the compacted form
        without heti taking a SAID on trust; it defaults False because compaction discards the
        language a reader may need. A str is refused unless it is a digest, since nothing
        downstream checks it, and a mapping whose own ``d`` disagrees with what its text derives
        is refused rather than silently corrected. Either form rides the ACDC under the
        credential's own SAID discipline and is surfaced by every verdict as text, never
        interpreted anywhere (@89kk7cft, @3pszqp).

        Nonces are minted wherever the schema declares a slot for one — the top-level ``u``, and
        the ``u`` in the attribute block's expanded arm (@8znj834r). The schema is where the
        disclosure design already lives, so heti honors it rather than holding a privacy opinion
        of its own, and a schema declaring no ``u`` gets none. ``nonce=`` pins the top-level value
        the way ``create_registry(nonce=)`` does; ``nonce=False`` suppresses every slot. A value
        the caller put in ``attributes`` is never overwritten. What heti filled is named by
        :attr:`Issuance.nonced`, and what none of it buys is on tick ``6zxo``: issuance timing
        stays public and the issuer-holder pairing is inferable from the anchor sequence.

        Aggregate blocks are nonced UNCONDITIONALLY, whatever the schema declares, so
        ``nonce=False`` refuses rather than obeying. There the nonce is not a defence but the
        structure itself: a withheld block travels as its bare SAID, so an unnonced aggregate is a
        selective disclosure that discloses everything it withheld.
        """
        lockbox = self._lockbox
        lockbox._open_or_raise()
        self._demand_solely_mine(verb="propose_issuance")
        facet = OwnFacet(lockbox=lockbox, aid=self._aid)
        _demand_live(facet.key_state)
        facet._demand_approved()
        if (attributes is None) == (aggregate is None):
            raise TypeError(
                "a credential carries attributes or an aggregate, exactly one of them — `a` and "
                "`A` are an alternate pair, and the fork's own builder refuses both or neither."
            )
        if attributes is not None and not isinstance(attributes, Mapping):
            raise TypeError(f"attributes must be a mapping, not {type(attributes).__name__}")
        _demand_compact_flag(compact_rules)
        rule = _ruled(rules, compact_rules)
        if not (nonce is None or nonce is False or isinstance(nonce, str)):
            raise TypeError(
                "nonce names the top-level value as a str, or is False to mint none at all; "
                f"{nonce!r} is neither. There is no True — minting where the schema offers a "
                "slot is what heti does when you say nothing."
            )
        schemer = lockbox._schema(schema)
        # `rule` rather than `rules`: resolved once, before anything is built, so the resume path
        # below rebuilds from the value this call already validated instead of re-deriving it —
        # and a str reaches `_built` as a str, which is what keeps a compacted section from being
        # coerced into a mapping on the retry and silently building a different credential.
        built = dict(schema=schema, schemer=schemer, attributes=attributes, aggregate=aggregate,
                     issuee=issuee, edge=edge, rule=rule, nonce=nonce)
        acdc, nonced = self._built(**built)
        try:
            fitness.fit(schemer, acdc.raw)
        except Exception as failure:
            raise errors.SCHEMA_MISMATCH(said=schema, cause=str(failure)) from failure

        if await facet._settle_prior(timeout):
            lockbox._drain()
            found = _settled_act(lockbox, self._aid)
            # `td` is the pinned fork's label for the target ACDC SAID; the ACDC spec names the
            # field `ta` (spec/spec-body.md:1993 against the table at :1980). heti follows the
            # fork, because the fork is what verifies these bytes — the divergence is upstream's
            # and is held on tick `4aik` for Daniel to raise in his own words.
            if found is not None and found.ilk == Ilks.upd and found.sad["rd"] == self._regid \
                    and found.sad["ts"] == ISSUED:
                # A nonce is unguessable by design, which includes being unguessable by heti on
                # the retry that resumes its own act: the candidate above carries fresh values,
                # so its SAID cannot equal the one the settled upd already committed to, and a
                # genuine resume would be refused as somebody else's work. Rebuilt here with the
                # nonces the PRIOR act used, read off the copy the issuer kept before it
                # anchored, so the comparison below judges exactly what it always judged — a
                # request with different content still fails it and still refuses by name.
                kept = credentials.retained(lockbox=lockbox, aid=self._aid,
                                            role=credentials.ISSUED, said=found.sad["td"])
                if kept is not None:
                    acdc, nonced = self._built(**built, prior=credentials._read(kept).sad)
                if found.sad["td"] == acdc.said:
                    return self._retained(_pinned(acdc.raw), acdc.said, facet, nonced,
                                          update=found)
            raise errors.PRIOR_SETTLED(aid=self._aid)

        lockbox._drain()
        head = self._head()
        upd = messaging.update(regid=self._regid, prior=head.said, acdc=acdc.said,
                               state=ISSUED, sn=_following(head), stamp=nowIso8601())
        lockbox._ingest(upd)
        # Kept BEFORE the anchor, not after. The upd is ingested and commits to this SAID, so the
        # issuer has already named a credential it would otherwise be holding no bytes for — and
        # if the anchor falls short of toad, those bytes are the only record of the nonces this
        # credential was built with. `_retained` pins the row again with the settled chain once
        # the anchor lands, and the later evidence wins.
        credentials.keep(lockbox=lockbox, aid=self._aid, role=credentials.ISSUED,
                         acdc=_pinned(acdc.raw), tel=self.chain())
        await facet.anchor(seals=({"s": upd.sad["n"], "d": upd.said},), timeout=timeout)
        lockbox._drain()
        return self._retained(_pinned(acdc.raw), acdc.said, facet, nonced, update=upd)

    async def _issue_blinded(self, *, facet, salt, rip, schema, attributes, aggregate, issuee,
                             edge, rules, compact_rules, nonce, timeout) -> Issuance:
        """Issue the one credential this registry exists for, its state blinded (tick 7vhf).

        ``rip`` is this registry's inception, built but not yet ingested; ``salt`` is the
        registry's own. The credential is built and validated against its schema before anything
        is ingested or anchored, then the inception and the blinded update binding the credential
        to ``issued`` are ingested and anchored together in one interaction event, so the
        registry and its first state exist at the same key event or not at all.
        """
        from . import blinding, credentials

        lockbox = self._lockbox
        if (attributes is None) == (aggregate is None):
            raise TypeError(
                "a credential carries attributes or an aggregate, exactly one of them — `a` and "
                "`A` are an alternate pair, and the fork's own builder refuses both or neither."
            )
        if attributes is not None and not isinstance(attributes, Mapping):
            raise TypeError(f"attributes must be a mapping, not {type(attributes).__name__}")
        if issuee is not None:
            _demand_aid(issuee)
        _demand_compact_flag(compact_rules)
        rule = _ruled(rules, compact_rules)
        if not (nonce is None or nonce is False or isinstance(nonce, str)):
            raise TypeError(
                "nonce names the top-level value as a str, or is False to mint none at all; "
                f"{nonce!r} is neither."
            )
        schemer = lockbox._schema(schema)
        acdc, nonced = self._built(schema=schema, schemer=schemer, attributes=attributes,
                                   aggregate=aggregate, issuee=issuee, edge=edge, rule=rule,
                                   nonce=nonce)
        try:
            fitness.fit(schemer, acdc.raw)
        except Exception as failure:
            raise errors.SCHEMA_MISMATCH(said=schema, cause=str(failure)) from failure
        known = None if issuee is None else _known_keys(lockbox, issuee)
        if known is not None:
            # Sealed and discarded: an issuee the salt cannot be handed to is refused before
            # anything commits. The handoff itself is sealed at grant time, to the keys current
            # then (ipex.grant). An issuee this lockbox has not resolved is issued to as before
            # and checked when it is granted (Copilot on #38).
            blinding.sealed(keys=known, salt=salt)

        settled = await facet._settle_prior(timeout)
        if _reconcile(lockbox, self._aid) or settled:
            # A per-credential registry has no earlier act of this verb to resume: a retry would
            # incept a second registry for the same credential, so it is refused by name —
            # whether this call settled the earlier issue or another act already had. What it
            # issued is recorded first, so the caller can find it and grant it.
            raise errors.PRIOR_SETTLED(aid=self._aid)
        lockbox._drain()
        blinder = blinding.blind(salt=salt, sn=1, acdc=acdc.said, state=ISSUED)
        bup = messaging.blindate(regid=self._regid, prior=rip.said, blid=blinder.said, sn=1,
                                 stamp=nowIso8601())
        # The salt, the credential and both events are kept BEFORE the anchor: if it falls short
        # of toad they are the only record of what this registry committed to, and the update
        # cannot be rebuilt later because its stamp is part of what the anchor seals.
        blinding.keep(lockbox=lockbox, aid=self._aid, regid=self._regid, salt=salt)
        credentials.keep(lockbox=lockbox, aid=self._aid, role=credentials.ISSUED,
                         acdc=_pinned(acdc.raw), tel=_pinned(bytes(rip.raw) + bytes(bup.raw)),
                         blinders=[blinder])
        blinding.begin(lockbox=lockbox, aid=self._aid, said=acdc.said)
        lockbox._ingest(rip)
        await facet.anchor(seals=({"s": rip.sad["n"], "d": rip.said},
                                  {"s": bup.sad["n"], "d": bup.said}), timeout=timeout)
        _demand_sealed(lockbox, self._aid, rip.said, bup.said)
        lockbox._drain()
        # keripy accepts an update only on a registry it has already accepted, so the blinded
        # update is ingested once the shared anchor has settled the inception.
        lockbox._ingest(bup)
        lockbox._drain()
        credentials.keep(lockbox=lockbox, aid=self._aid, role=credentials.ISSUED,
                         acdc=_pinned(acdc.raw), tel=self.chain(), blinders=[blinder])
        blinding.finish(lockbox=lockbox, aid=self._aid)
        return Issuance(acdc=_pinned(acdc.raw), chain=self.chain(), kel=facet.kel(),
                        said=acdc.said, nonced=nonced, regid=self._regid,
                        blinder=blinder.qb64)

    def _built(self, *, schema, schemer, attributes, aggregate, issuee, rule, nonce, edge=None,
               prior=None):
        """The candidate ACDC and the nonce slots heti filled building it.

        ``prior`` is a previously issued credential's field map, supplied only on the resume path,
        and it contributes nothing but its nonces: every other field comes from this call's own
        arguments, so a retry asking for different content still builds a different credential.

        ``rule`` arrives resolved by :func:`_ruled` — a str, a mapping, or None — and is passed to
        ``acdcmap`` unchanged, so nothing here decides anything about the rules section.

        The aggregate arm builds through ``acdcagg`` and emits an ``acg`` (@3fp05p2f). ``rd`` is
        not lost by that — ``acg`` is fixed-field with no optional fields, so ``rd`` is required
        rather than merely permitted, and the registry binding @4trv8p9d thought it was
        protecting was never at risk.

        The edge section is resolved BEFORE either arm, so a ``nonce=False`` alongside an edge
        refuses on the edge's terms rather than being swallowed by the attribute path's early
        return.
        """
        edges, edged = _edged(edge, nonce, prior) if edge is not None else (None, ())
        if aggregate is not None:
            uuid, section, nonced = _aggregated(schemer, aggregate, issuee, nonce, prior)
            return messaging.acdcagg(israid=self._aid, regid=self._regid, schema=schema,
                                     uuid=uuid, aggregate=section, edge=edges,
                                     rule=rule), nonced + edged
        uuid, attrs, nonced = _minted(schemer, dict(attributes), nonce, prior, issuee)
        return messaging.acdcmap(israid=self._aid, regid=self._regid, schema=schema, uuid=uuid,
                                 attribute=attrs, iseaid=issuee, edge=edges,
                                 rule=rule), nonced + edged

    async def revoke(self, *, said: str, timeout: float | None = None) -> Revocation:
        """Revoke the credential this registry currently attests, by its SAID.

        The refusals are the point. A credential the chain does not commit to is refused —
        a chain-valid revocation of something never issued would attest a state nothing
        established — and one already revoked is refused so the chain gains nothing (Y8).
        """
        lockbox = self._lockbox
        lockbox._open_or_raise()
        self._demand_solely_mine(verb="propose_revocation")
        facet = OwnFacet(lockbox=lockbox, aid=self._aid)
        _demand_live(facet.key_state)
        facet._demand_approved()
        if not isinstance(said, str):
            raise TypeError(f"said must be a str, not {type(said).__name__}")

        if await facet._settle_prior(timeout):
            lockbox._drain()
            found = _settled_act(lockbox, self._aid)
            if found is not None and found.ilk == Ilks.upd and found.sad["rd"] == self._regid \
                    and found.sad["ts"] == REVOKED and found.sad["td"] == said:
                return self._grown(said, facet)
            raise errors.PRIOR_SETTLED(aid=self._aid)

        lockbox._drain()
        _demand_revocable(lockbox, self._regid, said)
        head = self._head()
        upd = messaging.update(regid=self._regid, prior=head.said, acdc=said,
                               state=REVOKED, sn=_following(head), stamp=nowIso8601())
        lockbox._ingest(upd)
        await facet.anchor(seals=({"s": upd.sad["n"], "d": upd.said},), timeout=timeout)
        lockbox._drain()
        return self._grown(said, facet)

    def _retained(self, acdc: bytes, said: str, facet,
                  nonced: tuple[str, ...] = (), *, update) -> Issuance:
        """The issuance, and the issuer's own copy of what it just committed to (@368skmjs).

        A TEL carries the SAID and not the attributes, so an issuer that kept nothing could
        not say what it issued, present it again, or answer a holder who lost it. What is kept
        is the two artifacts as they are handed over, and never a word about how they stand.
        """
        from . import credentials

        # A concurrent issue may have grown the registry while we waited for receipts. Return
        # the accepted prefix through this call's update, whose head still names this ACDC.
        reger = self._lockbox._reger
        events = []
        for on in range(Number(numh=update.sad["n"]).num + 1):
            accepted = reger.tels.get(keys=self._regid, on=on)
            if accepted is None:
                raise errors.UNANCHORED(said=said)
            events.append(reger.evts.get(keys=accepted.qb64))
        if events[-1].said != update.said:
            raise errors.UNANCHORED(said=said)
        issuance = Issuance(acdc=acdc, chain=_pinned(b"".join(event.raw for event in events)),
                            kel=facet.kel(),
                            said=said, nonced=nonced)
        credentials.keep(lockbox=self._lockbox, aid=self._aid, role=credentials.ISSUED,
                         acdc=issuance.acdc, tel=issuance.chain)
        return issuance

    def _grown(self, said: str, facet) -> Revocation:
        """The revocation, and the grown chain written over the one this facet was keeping.

        More evidence about a credential it already holds, rather than a judgment about it —
        so the chain it grew from is replaced. A credential this facet has forgotten stays
        forgotten: revoking is an act in a TEL, and nothing about it asks a lockbox to
        remember again.
        """
        from . import credentials

        revocation = Revocation(chain=self.chain(), kel=facet.kel())
        credentials.renew(lockbox=self._lockbox, aid=self._aid, role=credentials.ISSUED,
                          said=said, tel=revocation.chain)
        return revocation

    def propose_issuance(self, *, schema: str, attributes, issuee: str | None = None,
                         rules=None, compact_rules: bool = False,
                         stamp: str | None = None) -> bytes:
        """Propose issuing a credential from this **jointly controlled** registry.

        :meth:`issue`'s ceremony form, and the pair exist because the registry does not change
        when its issuer is a group — only the act does. The credential is built and validated
        here, exactly as :meth:`issue` builds and validates it, and then circulated for the other
        members' signatures instead of anchored outright.

        Synchronous, because proposing is building and signing: heti carries no transport, so
        conveying the bytes is the caller's (@8vhr5458).
        """
        from . import grouping

        return grouping.propose_issuance(registry=self, schema=schema, attributes=attributes,
                                         issuee=issuee, rules=rules,
                                         compact_rules=compact_rules, stamp=stamp)

    def propose_revocation(self, *, said: str, stamp: str | None = None) -> bytes:
        """Propose revoking a credential from this **jointly controlled** registry.

        :meth:`revoke`'s ceremony form, refusing exactly what :meth:`revoke` refuses — a
        credential the head does not commit to, and one already revoked — one artifact earlier,
        so a group never circulates a proposal its own members would have to reject.
        """
        from . import grouping

        return grouping.propose_revocation(registry=self, said=said, stamp=stamp)

    def _demand_solely_mine(self, *, verb: str) -> None:
        """Refuse a lone act on a jointly controlled registry, naming the verb that does apply.

        The mirror of ``grouping._group_or_raise``. A registry over a group AID answers every
        other question exactly as this one does — which is why it is the same type — but an act
        performed alone here would produce an interaction event one member's signature can never
        satisfy, so the caller would get a registry that looks issued and is not.
        """
        from . import errors as codes
        from .grouping import _is_group

        if _is_group(self._lockbox, self._aid):
            raise codes.JOINTLY_CONTROLLED(regid=self._regid, gid=self._aid, verb=verb)

    def _head(self) -> object:
        """The settled head event, which every mutation builds on and every refusal reads."""
        reger = self._lockbox._reger
        return reger.evts.get(keys=reger.heads.get(keys=self._regid).qb64)


def _minted(schemer, attributes: dict, nonce, prior=None,
            issuee: str | None = None) -> tuple[str | None, dict, tuple[str, ...]]:
    """Fill every nonce slot the named schema offers, and say which ones were filled (@8znj834r).

    Schema-directed rather than unconditional, because the schema is where a credential's
    disclosure design already lives and heti holds no policy seam. The rule is also what keeps
    this non-breaking: a schema declaring no ``u`` gets none, so issuance against every schema
    written before this node behaves exactly as it did. Minting blindly would have been an
    outage instead — a schema closing ``additionalProperties`` without declaring ``u`` refuses
    the credential at the validation two lines below its caller, before anything anchors.

    Nothing here overwrites a value the caller supplied. A holder-negotiated blinding is the
    caller's to choose, and heti reports having filled nothing rather than claiming the credit.

    The attribute block is found through :func:`schemas._block` rather than by a second walk of
    the same ``oneOf``: an ACDC offers its ``a`` section compacted to a SAID or expanded as an
    object, only the expanded arm declares fields, and a second walker would re-derive that and
    get it wrong differently (@29fgxphv's reasoning, in the other direction).
    """
    from . import schemas

    prior = prior if isinstance(prior, Mapping) else {}
    priors = prior.get("a") if isinstance(prior.get("a"), Mapping) else {}
    sed = schemer.sed
    filled = []
    uuid = None if nonce is False else nonce
    block = schemas._block(sed)
    inner = ({**schemas._inner(block), **schemas._fixed_inner(block)}
             if block is not None else {})

    saidive = block is not None and "d" in (block.get("properties") or {})

    if nonce is not False:
        if uuid is None and "u" in sed.get("properties", {}):
            uuid = prior.get("u") or Noncer().qb64
            filled.append("u")
        if block is not None and "u" in block.get("properties", {}) and "u" not in attributes:
            attributes["u"] = priors.get("u") or Noncer().qb64
            filled.append("a.u")
        # A nested block is nonced for the reason an aggregate block is, not for the reason the
        # section is: withheld, it travels as its bare SAID, so an unnonced one has its contents
        # recoverable by anyone who can guess them and the disclosure conceals nothing. Still
        # schema-directed rather than unconditional, because the outage @8znj834r measured cuts
        # the same way here — a sub-block closing `additionalProperties` without declaring `u`
        # would be refused at validation. Every real consumer (award, citation, sedi-id) declares
        # it, so the rule reaches all three without heti inventing a slot nobody asked for.
        # ~7qgk — what stays unguarded is a schema declaring a compactable sub-block with NO `u`.
        #
        # Gated on `saidive`, and that gate was missing (PR #11 review). A nested nonce protects a
        # block once WITHHELD, and a section that cannot compact can never withhold one — so on a
        # schema declaring no `a.d` the nonce bought nothing, broke the byte-for-byte promise the
        # guard below exists to keep, and left the sub-block carrying a nonce and no SAID, because
        # that guard returns before anything is derived.
        for name, arm in inner.items() if saidive else ():
            value = attributes.get(name)
            if isinstance(value, Mapping) and "u" in (arm.get("properties") or {}) \
                    and "u" not in value:
                before = priors.get(name)
                attributes[name] = {
                    "u": (before.get("u") if isinstance(before, Mapping) else None)
                         or Noncer().qb64,
                    **{label: held for label, held in value.items() if label != "u"},
                }
                filled.append(f"a.{name}.u")

    if not saidive:
        # Keep the schema-directed outer slot byte-identical for accepted inputs. keripy still
        # treats every nested `d` as a block SAID when computing the credential identity, even
        # without `a.d`; refusing a mismatched one here prevents issuing a credential the
        # verifier will later reject. A schema that closes `additionalProperties` without an
        # outer `d` still reaches validation without a new slot being invented.
        _checked_nested_attribute_saids(attributes)
        return uuid, attributes, tuple(filled)

    # The issuee goes in BEFORE the slot is derived, and the ordering is load-bearing. `acdcmap`
    # injects `attribute['i'] = iseaid` itself, but it does so AFTER this function has run — so a
    # `d` derived here would commit to a block without its `i` while the wire carried one with,
    # and every targeted credential would ship a block SAID that no verifier recomputes. Caught
    # 2026-09-15 by the whole-section conceal row, which is the only one that reads the section's
    # own `d` back. Appended rather than placed, because appending is what `acdcmap` does and the
    # value it writes afterwards then lands on the key already here, leaving the bytes identical.
    #
    # A caller who supplies `i` AND an `issuee=` that disagrees is refused rather than resolved
    # (PR #11 review): leaving theirs derived the slot over one issuee while `acdcmap` put the
    # other on the wire, which is the same defect from the other side. Refusing is the posture
    # `_aggregated` already takes for an aggregate block carrying its own `i`; agreeing values are
    # not a conflict, because naming the same party twice has said one thing twice.
    if issuee is not None:
        named = attributes.get("i")
        if named is not None and named != issuee:
            raise TypeError(
                f"the attribute block names {named!r} as its issuee and issuee= names "
                f"{issuee!r}. heti derives the block's SAID over what it is about to send, and "
                "`acdcmap` would overwrite `i` with issuee= afterwards — so one of these would "
                "ride a credential whose own `a.d` disagrees with it. Pass the issuee once."
            )
        attributes.setdefault("i", issuee)

    declared = attributes.get("d")
    if declared is not None and not isinstance(declared, str):
        raise TypeError(
            f"an attribute block's `d` is its SAID, so it is a str; this one is a "
            f"{type(declared).__name__} ({declared!r}). Leave it empty or drop it and heti fills "
            "the slot."
        )
    attributes = _saidified(attributes, inner)
    if declared and declared != attributes["d"]:
        raise errors.MISSAIDED_ATTRIBUTES(path="a", declared=declared,
                                          derived=attributes["d"])
    _checked_nested_attribute_saids(attributes)
    # NOT added to `filled`. That tuple becomes `Issuance.nonced`, whose whole subject is which
    # NONCE slots heti minted into — the slots whose absence a caller needs told about, because a
    # missing nonce is invisible on the wire and leaves the credential's `td` confirmable by
    # guesswork. A block SAID is neither secret nor invisible: it is sitting in `a.d` where anyone
    # can read it and recompute it. Reporting it here would widen a published field's meaning to
    # "things heti filled in", which is a different promise than the one its docstring makes.
    return uuid, attributes, tuple(filled)


def _checked_nested_attribute_saids(attributes: Mapping) -> None:
    """Refuse a nested ``d`` that the verifier would reject, before issuing any seal."""
    def check(value, path):
        if isinstance(value, Mapping):
            for name, child in value.items():
                check(child, f"{path}/{name}")
            if "d" in value:
                block = json.loads(json.dumps(value))
                block["d"] = ""
                derived = Compactor(mad=block, makify=True, kind=Kinds.json)
                derived.compact()
                if value["d"] != derived.said:
                    raise errors.MISSAIDED_ATTRIBUTES(path=path, declared=str(value["d"]),
                                                      derived=derived.said)
        elif isinstance(value, (list, tuple)):
            for index, child in enumerate(value):
                check(child, f"{path}/{index}")

    for name, value in attributes.items():
        check(value, f"a/{name}")


def _saidified(attributes: dict, inner: dict) -> dict:
    """The attribute block with every ``d`` slot derived, section and sub-blocks together.

    Through the fork's own ``Compactor`` followed by ``compact()``, reading the leaves back to
    reconstruct the expanded block — exactly what :func:`_edged` does for the edge section, so
    @4zqk7d's rule against a second implementation of event construction holds here too.

    The order is the spec's and not a preference: a sub-block's ``d`` is the SAID of that block
    alone, and the SECTION's ``d`` is derived over the COMPACT form, where every sub-block is its
    bare SAID. That is what lets a holder conceal one sub-block without changing the credential's
    identity. A flat ``Saider.saidify`` over the expanded block derives a different value and is
    therefore right only when there is nothing nested — measured 2026-09-15, and the reason this
    goes through the fork's algorithm rather than a walk written here.

    ``d`` goes first at every level, because field order is part of what a SAID commits to and
    ``d``-first is the shape the spec, keripy and `bakobo/schema`'s own documents all write.

    A sub-block arriving with its own ``d`` is held to it, exactly as the section is. Emptying it
    and re-deriving without looking was a real defect (PR #11 review): a stale or wrong sub-block
    SAID was replaced in silence, and the credential then asserted something other than what the
    caller believed they were claiming — while the section's own ``d``, the rules block and the
    edge section all fail closed on the same mistake. ``_edged`` refuses a supplied ``d`` outright
    instead; the attribute section validates rather than refuses, because a holder re-issuing from
    a block it already holds legitimately has one, and the section's own slot already works that
    way.
    """
    # The fork's Compactor treats EVERY nested mapping with d as a SAID leaf, regardless of its
    # schema. Such an ordinary application field would be omitted from the section's commitment.
    # Refuse it before invoking the wire algorithm; only declarations in inner grant leaf status.
    names = tuple(inner)
    pending = [(f"a/{name}", value) for name, value in attributes.items()
               if isinstance(value, Mapping)]
    while pending:
        path, value = pending.pop()
        if "d" in value and path[2:] not in inner:
            raise errors.UNDECLARED_ATTRIBUTE_SAID(path=path)
        pending.extend((f"{path}/{name}", child) for name, child in value.items()
                       if isinstance(child, Mapping))
    mad = {"d": "", **{name: value for name, value in attributes.items() if name != "d"}}
    claimed = {}
    for name in names:
        value = mad.get(name)
        if isinstance(value, Mapping):
            asserted = value.get("d")
            if asserted is not None and not isinstance(asserted, str):
                raise TypeError(
                    f"the block at a/{name} carries a `d` that is a {type(asserted).__name__} "
                    f"({asserted!r}). A block's `d` is its SAID, so it is a str — leave it empty "
                    "or drop it and heti fills the slot."
                )
            if asserted:
                claimed[name] = asserted
            mad[name] = {"d": "", **{label: held for label, held in value.items()
                                     if label != "d"}}
    compactor = Compactor(mad=json.loads(json.dumps(mad)), makify=True, kind=Kinds.json)
    compactor.compact()
    section = dict(compactor.mad)
    for name in names:
        leaf = compactor.leaves.get(f".{name}")
        if leaf is not None:
            section[name] = dict(leaf.mad)
            if name in claimed and claimed[name] != section[name]["d"]:
                raise errors.MISSAIDED_ATTRIBUTES(path=f"a/{name}", declared=claimed[name],
                                                  derived=section[name]["d"])
    return section


def _aggregated(schemer, blocks, issuee, nonce, prior=None) -> tuple[str | None, list, tuple[str, ...]]:
    """The aggregate element list an ``A`` section carries, saidified and nonced (@4trv8p9d).

    Element 0 is the AGID slot the fork fills; element 1 is the issuee block when there is an
    issuee, because ``SerderACDC.iseaid`` reads ``sad["A"][1]["i"]`` and nothing else — so an
    issuee anywhere else is an issuee no keripy reader finds (@u75gb3uv, tick ``4gnp``). The
    caller's claim blocks follow in the order given.

    Every block is nonced, and unlike the attribute section's schema-directed rule this one is
    unconditional: an undisclosed block is conveyed as its bare SAID, so a block without a nonce
    has its contents recoverable by anyone who can guess them, and a selective disclosure built
    from such blocks conceals nothing. ``nonce=False`` therefore refuses here rather than obeying.
    """
    if nonce is False:
        raise TypeError(
            "nonce=False cannot apply to an aggregate: a block travels as its bare SAID when it "
            "is withheld, so an unnonced aggregate discloses everything it withholds. Suppression "
            "is for the attribute section, where a nonce is a defence rather than the structure."
        )
    if isinstance(blocks, (str, bytes, Mapping)) or not isinstance(blocks, Sequence):
        raise TypeError(f"aggregate is a sequence of claim blocks, not {type(blocks).__name__}")
    blocks = list(blocks)
    if not blocks:
        raise TypeError("an aggregate with no claim blocks asserts nothing; pass at least one.")
    for block in blocks:
        if not isinstance(block, Mapping):
            raise TypeError(f"each aggregate block is a mapping, not {type(block).__name__}")
        if "i" in block:
            raise TypeError(
                "an aggregate block may not carry `i`: the issuee is named by issuee=, and heti "
                "places it at element 1 because that is the only element the fork reads it from. "
                "A party named anywhere else is in a credential every reader calls untargeted."
            )
    prior = prior if isinstance(prior, Mapping) else {}
    section = prior.get("A") if isinstance(prior.get("A"), list) else []

    def reused(index: int) -> str | None:
        """The nonce the prior act put at this element, when there was one."""
        element = section[index] if index < len(section) else None
        return element.get("u") if isinstance(element, Mapping) else None

    ael = [""]
    if issuee is not None:
        ael.append({"d": "", "u": reused(1) or Noncer().qb64, "i": issuee})
    ael.extend({"d": "", "u": block.get("u") or reused(len(ael) + offset) or Noncer().qb64,
                **{name: value for name, value in block.items() if name not in ("d", "u")}}
               for offset, block in enumerate(blocks))
    filled = ["A"]
    uuid = nonce
    # ~6qdt — schema-directed, as @8znj834r rules. On an `acg` the top-level `u` is a FIXED field
    # and rides out as the empty string when no slot was declared, so the credential carries a
    # key its schema may describe as always-present-and-private while it holds nothing. That is
    # presence-versus-contents once more (@4czy0v2y); `sedi-age` declares `u`, so it is not live.
    if uuid is None and "u" in schemer.sed.get("properties", {}):
        uuid = prior.get("u") or Noncer().qb64
        filled.insert(0, "u")
    return uuid, Aggor(ael=ael, makify=True, kind=Kinds.json).ael, tuple(filled)


def _edged(edges, nonce, prior=None) -> tuple[dict, tuple[str, ...]]:
    """The ``e`` section a credential carries, saidified and nonced (@3fp05p2f).

    The caller supplies each edge's CONTENTS — its far node, that node's schema, the operator —
    and heti supplies the structure, the same division ``_aggregated`` makes for aggregate claim
    blocks. It has to: ``acdcagg`` and ``acdcmap`` pass ``edge=`` through verbatim, and a schema
    declaring the edge's ``d`` as a bare string is satisfied by the empty one they leave behind,
    so a credential carrying an underived edge SAID would validate, anchor and convey. keripy's
    own worked example leaves it empty, so the upstream precedent is not followed here.

    Both SAIDs come from the fork's ``Compactor`` rather than from a walk written here — the
    nested-section sibling of the ``Aggor`` the aggregate path already uses, so @4zqk7d's rule
    against a second implementation of event construction holds. The order matters and is the
    spec's, not a preference: each edge's ``d`` is the SAID of that edge alone, and the section's
    ``d`` is derived over the COMPACT form, where every edge is its bare SAID. That is what lets
    a holder withhold one edge without changing the section's identity.

    Every block is nonced, unconditionally, for the reason aggregate blocks are: the section and
    each edge inside it both offer a ``oneOf`` admitting a bare SAID, so a withheld edge travels
    as its digest and an unnonced one has its far node and operator recoverable by anyone who can
    guess them. ``nonce=False`` therefore refuses here rather than obeying.
    """
    if nonce is False:
        raise TypeError(
            "nonce=False cannot apply to an edge section: an edge travels as its bare SAID when "
            "it is withheld, so an unnonced edge discloses everything it withholds. Suppression "
            "is for the attribute section, where a nonce is a defence rather than the structure."
        )
    if not isinstance(edges, Mapping):
        raise TypeError(f"edge is a mapping of named edge blocks, not {type(edges).__name__}")
    named = {name: block for name, block in edges.items() if name not in ("d", "u")}
    if not named:
        raise TypeError("an edge section with no edge blocks chains to nothing; pass at least one.")
    prior = prior if isinstance(prior, Mapping) else {}
    before = prior.get("e") if isinstance(prior.get("e"), Mapping) else {}

    def reused(name: str | None) -> str | None:
        """The nonce the prior act put on this block, when there was one."""
        block = before if name is None else before.get(name)
        return block.get("u") if isinstance(block, Mapping) else None

    if edges.get("d"):
        raise TypeError(
            "an edge section may not arrive with its own `d`: heti derives that slot from the "
            "section's contents, and a caller who filled it has mistaken which section they "
            "hold. Leave it empty or drop it."
        )
    # The section's nonce is a STRING, asserted rather than assumed. `named` excludes `u` from
    # the blocks checked below, so without this a caller could hand over an edge-shaped map here
    # and heti would mint it into a slot its own verifier skips and keripy's walker reads as an
    # edge — a delegative operator smuggled past both ends. Refused at ISSUE as well as at
    # verify, because heti must not emit an artifact it tells others to reject.
    supplied = edges.get("u")
    if supplied is not None and not isinstance(supplied, str):
        raise TypeError(
            "an edge section's `u` is its nonce, so it is a str; this one is a "
            f"{type(supplied).__name__}. A non-string there is read as an EDGE by keripy's own "
            "walker, so heti will not mint it. Leave it empty and heti fills the slot."
        )
    mad = {"d": "", "u": supplied or reused(None) or Noncer().qb64}
    for name, block in named.items():
        if not isinstance(block, Mapping):
            raise TypeError(f"each edge block is a mapping, not {type(block).__name__}")
        if block.get("d"):
            raise TypeError(
                f"the edge {name!r} may not arrive with its own `d`: heti derives that slot from "
                "the edge's contents. Leave it empty or drop it."
            )
        mad[name] = _edge_block(name, block, reused(name),
                                before.get(name) if isinstance(before.get(name), Mapping) else {})

    compactor = Compactor(mad=mad, makify=True, kind=Kinds.json)
    compactor.compact()
    # `compact()` leaves the section's own `d` derived over the compact form and every edge
    # reduced to its bare SAID; the leaves hold each edge expanded with that same SAID in place.
    # Reassembling from both is what produces the expanded section whose `d` a later compaction
    # will still agree with. An edge group (Sam Smith's Core guardians, @4xtrpk5s) is a leaf of
    # its own whose members are leaves below it, so the reassembly recurses.
    def expanded(path):
        block = dict(compactor.leaves[path].mad)
        for label, value in block.items():
            if isinstance(value, str) and f"{path}.{label}" in compactor.leaves and label != "d":
                block[label] = expanded(f"{path}.{label}")
        return block

    section = dict(compactor.mad)
    for name in named:
        section[name] = expanded(f".{name}")
    return section, ("e",)


def _edge_block(name, block, nonce, before) -> dict:
    """One edge, or an edge group whose member edges are nonced the same way (@4xtrpk5s).

    A group is a block with no far node of its own, ``n``, whose other members are mappings:
    each member is an edge block (or a group) in turn. Every block is nonced, for the reason
    every edge is: withheld, it travels as its bare SAID.
    """
    out = {"d": "", "u": block.get("u") or nonce or Noncer().qb64}
    for label, value in block.items():
        if label in ("d", "u"):
            continue
        # The fork's reserved group labels (edging.EdgeGroupLabels) are never members: an inline
        # schema pin in `s` stays exactly as the caller gave it (Codex on #30).
        if "n" not in block and label not in ("s", "o", "w") and isinstance(value, Mapping):
            if value.get("d"):
                raise TypeError(
                    f"the edge {name}.{label!r} may not arrive with its own `d`: heti derives "
                    "that slot from the edge's contents. Leave it empty or drop it."
                )
            prior = before.get(label) if isinstance(before.get(label), Mapping) else {}
            value = _edge_block(f"{name}.{label}", value, prior.get("u"), prior)
        out[label] = value
    return out


async def create(*, facet, alias, nonce, timeout) -> Registry:
    """The body of :meth:`OwnFacet.create_registry`, kept beside the type it returns."""
    lockbox = facet._lockbox
    lockbox._open_or_raise()
    if alias is not None and not isinstance(alias, str):
        raise TypeError(f"alias must be a str or None, not {type(alias).__name__}")
    if nonce is not None and not isinstance(nonce, str):
        raise TypeError(f"nonce must be a str or None, not {type(nonce).__name__}")
    state = facet.key_state
    _demand_live(state)
    facet._demand_approved()
    if "EO" in state.traits:
        # anchor() would refuse this too, but only after the rip had been ingested; checking
        # here keeps a refused registry from ever existing, even in escrow.
        raise errors.TRAIT_FORBIDS(aid=facet.aid, trait="EO")

    if await facet._settle_prior(timeout):
        lockbox._drain()
        found = _settled_act(lockbox, facet.aid)
        if found is not None and found.ilk == Ilks.rip and found.sad["i"] == facet.aid:
            return Registry(lockbox=lockbox, aid=facet.aid, regid=found.said)
        raise errors.PRIOR_SETTLED(aid=facet.aid)

    serder = messaging.regcept(israid=facet.aid, uuid=nonce or Salter().qb64,
                               stamp=nowIso8601())
    lockbox._ingest(serder)
    if alias is not None:
        lockbox._set_alias(serder.said, alias)
    await facet.anchor(seals=({"s": serder.sad["n"], "d": serder.said},), timeout=timeout)
    lockbox._drain()
    return Registry(lockbox=lockbox, aid=facet.aid, regid=serder.said)


def owned(*, lockbox, aid: str, member=None) -> tuple[Registry, ...]:
    """The body of :meth:`OwnFacet.registries`: this facet's registries, from the store.

    Read off the event store rather than the acceptance markers, so a registry whose anchor is
    still short of toad is listed — it exists, the way a minted facet short of its receipts
    exists, and the next mutator settles it (@0jqunqv7).
    """
    lockbox._open_or_raise()
    return tuple(
        Registry(lockbox=lockbox, aid=aid, regid=regid, member=member)
        for regid in lockbox._rips(aid=aid)
    )


async def blinded_act(*, facet, said: str, revoking: bool, timeout) -> Revocation:
    """Revoke or churn the registry of a credential ``facet`` issued (tick 7vhf).

    The registry is read off the issuer's own copy of the credential, its current state off the
    chain through the salt this lockbox holds, and the next blinded update is ingested, anchored,
    and settled, the shape every registry act already takes.
    """
    from . import blinding, credentials, verifying

    lockbox = facet._lockbox
    lockbox._open_or_raise()
    kept = credentials.retained(lockbox=lockbox, aid=facet.aid, role=credentials.ISSUED,
                                said=said)
    if kept is None:
        raise errors.NOT_ISSUED(regid="any registry of this facet's", said=said)
    regid = credentials._read(kept).sad.get("rd")
    if not regid:
        # A direct credential is sealed in the issuer's KEL and has no state to change.
        raise errors.NO_REGISTRY(said=said)
    registry = Registry(lockbox=lockbox, aid=facet.aid, regid=regid)
    _demand_live(facet.key_state)
    facet._demand_approved()
    if await facet._settle_prior(timeout):
        # What the settled act added is recorded before refusing, so the retained chain never
        # trails the registry (the hostile pass on #38). An interrupted issue is reconciled
        # first, since until its update is ingested this registry's chain is short of it and
        # renewing from it would overwrite the only copy (Copilot on #38).
        _reconcile(lockbox, facet.aid)
        lockbox._drain()
        credentials.renew(lockbox=lockbox, aid=facet.aid, role=credentials.ISSUED, said=said,
                          tel=registry.chain())
        raise errors.PRIOR_SETTLED(aid=facet.aid)
    # An issue left in flight and since settled is recorded before acting on any registry, so
    # this act builds on that registry's update rather than beside it.
    _reconcile(lockbox, facet.aid)
    lockbox._drain()
    salt = blinding.salt(lockbox=lockbox, aid=facet.aid, regid=regid)
    _, updates = verifying._chain(registry.chain())
    if revoking and blinding.standing(salt=salt, said=said, updates=updates) == REVOKED:
        raise errors.ALREADY_REVOKED(regid=regid, said=said)
    head = registry._head()
    sn = _following(head)
    blinder = (blinding.blind(salt=salt, sn=sn, acdc=said, state=REVOKED) if revoking
               else blinding.blind(salt=salt, sn=sn))
    bup = messaging.blindate(regid=regid, prior=head.said, blid=blinder.said, sn=sn,
                             stamp=nowIso8601())
    lockbox._ingest(bup)
    await facet.anchor(seals=({"s": bup.sad["n"], "d": bup.said},), timeout=timeout)
    _demand_sealed(lockbox, facet.aid, bup.said)
    lockbox._drain()
    chain = registry.chain()
    credentials.renew(lockbox=lockbox, aid=facet.aid, role=credentials.ISSUED, said=said,
                      tel=chain)
    return Revocation(chain=chain, kel=facet.kel())


def _demand_aid(aid) -> None:
    """Refuse an issuee that is not an AID, the calling programmer's mistake.

    ``Prefixer`` reads the length its code declares and ignores what follows, so the parse is
    compared back to the value, as ``lockbox._demand_own_key`` does (codex on #38).
    """
    if not isinstance(aid, str):
        raise TypeError(f"issuee is an AID, a str, not {type(aid).__name__}")
    try:
        parsed = coring.Prefixer(qb64=aid).qb64
    except Exception:
        parsed = None
    if parsed != aid:
        raise TypeError(f"issuee is an AID, and {aid!r} does not parse as one")


def _known_keys(lockbox, aid: str):
    """``aid``'s current keys if this lockbox holds its key state, else None."""
    kever = lockbox._hby.kevers.get(aid)
    return None if kever is None else tuple(verfer.qb64 for verfer in kever.verfers)


def _demand_sealed(lockbox, aid: str, *saids: str) -> None:
    """Refuse unless ``aid``'s latest event seals every one of ``saids``.

    ``anchor`` resumes rather than acts when it finds an earlier event of this facet's pending,
    and returns without writing these seals; a concurrent act on the same facet can leave one
    pending between this verb's own check and its anchor (Copilot on #38). The event this
    verb ingested then stays unaccepted, and the caller is told to retry.
    """
    seals = lockbox._hab(aid).kever.serder.sad.get("a") or []
    sealed = {seal.get("d") for seal in seals if isinstance(seal, Mapping)}
    if not set(saids) <= sealed:
        raise errors.PRIOR_SETTLED(aid=aid)


def _reconcile(lockbox, aid: str) -> bool:
    """Finish recording the issue ``aid`` left in flight, if its anchor has settled since.

    ``OwnFacet.issue`` keeps the credential and its unaccepted events, and marks the issue in
    flight, before anchoring; it ingests the update only once the anchor settles. An issue
    interrupted short of toad is settled later — by a retry, or by whatever act this facet makes
    next — and this ingests the kept update and records the settled chain, which is what lets
    the caller find the credential in ``credentials(role="issued")`` and grant it.

    The inception and the update are sealed by one anchor, so an accepted inception means the
    update's anchor exists too. Returns True when an in-flight issue was found settled.
    """
    from . import blinding, credentials, verifying

    said = blinding.in_flight(lockbox=lockbox, aid=aid)
    if said is None:
        return False
    lockbox._drain()
    kept = credentials.retained(lockbox=lockbox, aid=aid, role=credentials.ISSUED, said=said)
    tel = lockbox._kept.tels.get(keys=(aid, credentials.ISSUED, said))
    rip, updates = verifying._chain(tel)
    if credentials._read(kept).sad["rd"] != rip.said:
        raise errors.MALFORMED_REGISTRY(cause="the kept chain is not this credential's registry")
    if lockbox._reger.heads.get(keys=rip.said) is None:
        return False
    registry = Registry(lockbox=lockbox, aid=aid, regid=rip.said)
    # Only the issue's own update is kept, and nothing but this ingests it, so it is never
    # already accepted while the marker stands.
    for update in updates:
        lockbox._ingest(update)
    lockbox._drain()
    credentials.renew(lockbox=lockbox, aid=aid, role=credentials.ISSUED, said=said,
                      tel=registry.chain())
    blinding.finish(lockbox=lockbox, aid=aid)
    return True


def _settled_act(lockbox, aid: str):
    """The registry event whose couple the facet's just-settled latest act carries, if any.

    How a retry is recognised as a *resume*: the mutator that fell short left the anchoring
    interaction event as the facet's latest, so once that settles, the seal digests say which
    registry event the caller was in the middle of committing. Anything else pending — a
    rotation, an anchor of somebody else's digest — matches nothing here and the caller's new
    act is refused by name instead of stacked (@0jqunqv7).
    """
    serder = lockbox._hab(aid).kever.serder
    if serder.ked["t"] != "ixn":
        return None
    for seal in serder.ked.get("a") or ():
        if "d" in seal and (found := lockbox._reger.evts.get(keys=seal["d"])) is not None:
            return found
    return None


def committed_state(lockbox, regid: str, said: str) -> str | None:
    """The transaction state this registry's settled chain leaves one credential in.

    **Walked, not read off the head**, and the difference is not academic: one registry commits
    MANY credentials on ONE chain, so its head names only the most recent act. Asking the head
    whether a credential is issued answers about the wrong credential the moment a second one is
    issued — measured 2026-08-19, where a group that had issued two could propose granting,
    revoking, or (single-signature) revoke only the later of them. The last update naming the
    credential is its state, which is the latest-state rule the ACDC spec pins. ``None`` where the
    chain never mentions it at all.
    """
    reger = lockbox._reger
    state, on = None, 0
    while (accepted := reger.tels.get(keys=regid, on=on)) is not None:
        event = reger.evts.get(keys=accepted.qb64)
        if event.ilk == Ilks.upd and event.sad.get("td") == said:
            state = event.sad.get("ts")
        on += 1
    return state


def _demand_revocable(lockbox, regid: str, said: str) -> None:
    """A credential can be revoked only while this registry's chain leaves it issued.

    A chain-valid revocation of something never issued would attest a state nothing established,
    and revoking twice gains the chain nothing (Y8). Asked by the single-signature ``revoke`` and
    by the group ceremony from both of its ends, so the three cannot drift apart.
    """
    state = committed_state(lockbox, regid, said)
    if state == REVOKED:
        raise errors.ALREADY_REVOKED(regid=regid, said=said)
    if state != ISSUED:
        raise errors.NOT_ISSUED(regid=regid, said=said)


def _following(head) -> int:
    """The sequence number after the head's: n = prior + 1 exactly (@89kk7cft)."""
    return Number(numh=head.sad["n"]).num + 1


def _pinned(raw: bytes) -> bytes:
    """Genus-pin a serialization, as everything heti emits is pinned (@4ixjgb)."""
    return bytes(Counter.makeGVC(version=Version)) + raw
