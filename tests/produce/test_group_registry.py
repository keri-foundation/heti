"""The group ceremony over a TEL: registry inception, issuance and revocation (plan groups `V`,
`I`, `X`).

The third and fourth instantiation of one ceremony (`@7eqlgph8`, design §7.3), and the first two
that fold into a **TEL** rather than a KEL. Three facts measured against the pinned fork on
2026-08-18 shape every row below, and each of them contradicts something a reader would otherwise
assume.

**A v2 TEL event is never signed.** ``Rever``'s own docstring calls them "unsigned,
anchor-authenticated events" (`keri/acdc/regeventing.py:515`), and ``vetAnchor`` (`:139`) reads the
issuer's KEL for a seal. So no member ever signs a ``rip`` or an ``upd``. What the members sign is
the group's **anchoring interaction event**, and every artifact here carries that ``ixn`` as its
first nested substream with the TEL event behind it. That ordering is what lets folding, signing
and envelope-building stay exactly what they were for an inception and a rotation.

**The seal is the binding, so the seal is checked.** Because the ``ixn`` seals the TEL event's
digest, a joiner who returns a matching anchor over a different ``rip`` is impossible by
construction — which is what makes folding the anchor equivalent to folding the whole act. That
argument only holds if somebody checks that the anchor a proposal carries seals the TEL event the
same proposal carries, so `V6` supplies a mismatched pair and demands the refusal by name. It is
the highest-blast-radius row in this file: without it, members sign an anchor for something they
never saw.

**The nonce does not converge a registry identifier.** The ``rip`` SAID covers ``dt`` as well as
``u`` — ACDC `spec/spec-body.md:1985`, "the fields ... MUST appear in the following order,
`[v, t, d, u, i, n, dt]`. All are required." Two lockboxes handed the same nonce still derive
different registries (`V13`). vlei-qvi's paste-the-nonce ritual works because **v1** ``vcp``
(`keri/vdr/eventing.py:50`) takes a nonce and has no ``dt`` at all. Convergence here comes from the
proposal pinning the whole event, which is @0zv3wt9w's ruling for the KEL applied one artifact
along; the nonce buys unpredictability, and `V13` pins the distinction so nobody re-learns it.
"""

import dataclasses

import pytest
from keri.acdc import messaging
from keri.core import Counter, serdering
from keri.core.signing import Salter
from keri.help import nowIso8601
from keri.kering import Version

from heti.anchored import produce
from heti.anchored.produce import errors

from .test_grouping import ceremony, first, members, pool, second, third  # noqa: F401
from heti.anchored.produce.pending import MULTISIG_ANCHOR, MULTISIG_ROTATION
from .test_registries import ATTRS, SCHEMA_RAW
from .test_schema_formats import OFFSETLESS, _schema as _dated_schema
from .test_rules import RULES, RULES_SAID

A_DIGEST = "EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z"
"""A well-formed SAID that names nothing in any registry here."""

_GENUS = bytes(Counter.makeGVC(version=Version))
"""The genus pin every artifact heti emits opens with (@4ixjgb) — an empty chain is just this."""


def _bare(acdc: bytes) -> bytes:
    """An ACDC without its genus pin, for the parses that take a bare serialization."""
    return acdc[len(_GENUS):] if acdc.startswith(_GENUS) else acdc


@pytest.fixture
def stranger(tmp_path, passcode, recovery):
    """A keystore-free third party: it holds no group, no member and no contact.

    The headline rows verify through this lockbox precisely because it was never part of the
    ceremony — a credential a group issues has to stand up to somebody who gathers the group's
    KEL for itself and knows nothing else.
    """
    with produce.Lockbox.create(path=str(tmp_path / "stranger"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as opened:
        yield opened


def witness_oobi(pool, aid, witness):
    return f"{pool.relays[witness].url}oobi/{aid}/witness/{witness}"


async def grouped(pool, alpha, beta):
    """Two lockboxes holding one assembled 2-of-2 group, each from its own end.

    Assembled from both directions rather than shared, because every row below rests on the two
    parties agreeing without talking, and a group copied from one store to the other would test
    heti's imagination instead (`test_grouping.py`'s pattern, unchanged).
    """
    alice, bob, witnesses = await members(pool, alpha, beta)
    proposal, signature = await ceremony(alice, bob, witnesses)
    ga = await alice.assemble_group(proposal=proposal, signatures=[signature], alias="grp")
    gb = await bob.assemble_group(proposal=signature, signatures=[proposal], alias="grp")
    return ga, gb, witnesses


async def registry_of(ga, gb, **overrides):
    """One registry, incepted by the group through the full four-step ceremony.

    **Both members assemble**, which is not tidiness — it is what two parties in a ceremony
    actually do. A helper that assembled only on the proposing side would leave the joining
    lockbox's group key history a step behind, and every later act would then be refused there for
    following a prior it has not accepted yet. That is a real refusal doing its job, and letting a
    fixture provoke it would test the fixture.
    """
    proposal = ga.propose_registry(**overrides)
    signature = gb.join(proposal=proposal)
    registry = await ga.assemble(proposal=proposal, signatures=[signature], timeout=8.0)
    await gb.assemble(proposal=signature, signatures=[proposal], timeout=8.0)
    return registry


async def jointly(ga, gb, proposal):
    """One TEL act carried through the ceremony, assembled by both members."""
    signature = gb.join(proposal=proposal)
    result = await ga.assemble(proposal=proposal, signatures=[signature], timeout=8.0)
    await gb.assemble(proposal=signature, signatures=[proposal], timeout=8.0)
    return result


# --- V1 to V5: the ceremony, and that it is the same ceremony ---


async def test_two_lockboxes_derive_the_same_registry_identifier(first, second, pool):
    """V1. **[D]** The headline for this bundle, and the claim the whole tranche rests on.

    Two members, one proposal, no shared state — and the same registry identifier, because the
    ``rip`` is pinned by the artifact rather than reconstructed from a policy each side interprets.
    The identifier is compared between the two lockboxes rather than against a constant, since
    ``dt`` makes it unreproducible across runs by construction.
    """
    ga, gb, _ = await grouped(pool, first, second)

    proposal = ga.propose_registry()
    signature = gb.join(proposal=proposal)

    mine = ga.review(proposal=proposal)
    theirs = gb.review(proposal=signature)
    assert mine.regid == theirs.regid
    assert mine.gid == theirs.gid == ga.group.aid


async def test_the_proposal_pins_the_nonce_and_the_stamp(first, second, pool):
    """V2. **[D]** What the artifact pins, made visible — `F-JRZ5`'s finding as a behaviour.

    The review model reports both ``nonce`` and ``stamp``, and re-deriving the ``rip`` from exactly
    those two values reproduces the registry identifier. That is the whole convergence mechanism,
    asserted rather than described: a reader who doubts that ``dt`` is load-bearing can change the
    stamp below and watch the identifier move.
    """
    ga, gb, _ = await grouped(pool, first, second)

    proposal = ga.propose_registry()
    described = gb.review(proposal=proposal)

    rebuilt = messaging.regcept(israid=described.gid, uuid=described.nonce,
                                stamp=described.stamp)
    assert rebuilt.said == described.regid, "the nonce and the stamp are the whole pin"

    moved = messaging.regcept(israid=described.gid, uuid=described.nonce,
                              stamp=nowIso8601())
    assert moved.said != described.regid, "the stamp is part of the identifier, not decoration"


async def test_assembling_from_either_end_yields_the_same_registry(first, second, pool):
    """V3. Symmetry, one artifact along: there is no proposer role a registry ceremony confers.

    Each side assembles with the other's artifact as the proposal, which is exactly what
    `test_grouping.py` does for an inception — proposing is joining with a configuration rather
    than a proposal, so the two are one artifact type here too.
    """
    ga, gb, _ = await grouped(pool, first, second)

    proposal = ga.propose_registry()
    signature = gb.join(proposal=proposal)

    mine = await ga.assemble(proposal=proposal, signatures=[signature], timeout=8.0)
    theirs = await gb.assemble(proposal=signature, signatures=[proposal], timeout=8.0)

    assert mine.regid == theirs.regid
    assert [registry.regid for registry in ga.registries()] == [mine.regid]
    assert [registry.regid for registry in gb.registries()] == [theirs.regid]


async def test_a_registry_short_of_signatures_is_absent_rather_than_raised(
        first, second, pool):
    """V4. Collecting signatures is somebody else's act, so falling short is the normal outcome.

    The same reading of `@8vhr5458` that made minting a delegated facet return rather than raise:
    heti carries no transport, so a ceremony that has not gathered its signatures has not failed.
    What must not happen is a registry heti wrongly believes in, so the listing stays empty and
    the group's key history does not advance.
    """
    ga, _, _ = await grouped(pool, first, second)
    before = ga.group.key_state.sn

    proposal = ga.propose_registry()
    result = await ga.assemble(proposal=proposal, signatures=[], timeout=8.0)

    assert ga.group.key_state.sn == before, "the anchoring ixn is escrowed, not in the key history"
    assert result.chain() == _GENUS, "no TEL event is accepted while the anchor is unaccepted"

    # It IS listed, and that is deliberate rather than an oversight. Measured 2026-08-18:
    # `escrowMissingAnchor` pins the body into `.evts` and notes that "membership in .evts does
    # not indicate acceptance" (`regeventing.py:648-653`), and heti's own `_rips` reads `.evts` on
    # purpose — a registry short of its anchor exists the way a minted facet short of its receipts
    # exists (@0jqunqv7). Deriving is what ingests, because heti runs its own events through the
    # verifier it ships before it will endorse them (@7wd9j4m4), so the listing is the honest
    # report of what this lockbox has committed to producing.
    assert [registry.regid for registry in ga.registries()] == [result.regid]


async def test_assembling_the_same_registry_twice_incepts_one(first, second, pool):
    """V5. Re-runnable is what removes ``kli multisig continue``, and it must not double-incept.

    ``Rever.processRip`` treats a same-SAID rip as idempotent (`regeventing.py:562`), so a second
    assembly must reach that idempotence rather than a second registry — and the group's key
    history must not gain a second anchoring event either.
    """
    ga, gb, _ = await grouped(pool, first, second)

    proposal = ga.propose_registry()
    signature = gb.join(proposal=proposal)
    once = await ga.assemble(proposal=proposal, signatures=[signature], timeout=8.0)
    settled = ga.group.key_state.sn
    twice = await ga.assemble(proposal=proposal, signatures=[signature], timeout=8.0)

    assert once.regid == twice.regid
    assert len(ga.registries()) == 1
    assert ga.group.key_state.sn == settled, "resuming a settled ceremony writes no second anchor"
    # Tick 4wur: the accepted sn alone cannot see a junk anchor, because a second interaction
    # signed by one member of a two-of-two waits in escrow rather than landing.
    assert [row for row in first.pending() if row.aid == ga.group.aid] == [], \
        "resuming signed a second anchoring event over the same seal"


# --- V6: the refusal everything else rests on ---


async def test_an_anchor_sealing_a_digest_the_artifact_does_not_carry_is_refused(
        first, second, pool, raises_code):
    """V6. **[D]** The seal is the binding, so an artifact whose anchor seals something else is
    refused before this member signs it.

    Everything about this tranche's shape — folding the anchor, deriving from the artifact,
    trusting that a matching ``ixn`` implies a matching ``rip`` — rests on the anchoring event
    sealing the TEL event that travels beside it. A proposer chooses both, so nothing but this
    check stops a member endorsing an anchor for a digest it never reviewed.

    The mismatched pair is built by proposing two registries and splicing one proposal's anchor
    onto the other's TEL event, which is exactly the artifact a hostile proposer would send: every
    part is individually well-formed and correctly signed, and only the *relation* between them
    is wrong.
    """
    ga, gb, _ = await grouped(pool, first, second)

    honest = ga.propose_registry()
    other = gb.propose_registry()
    forged = _with_tel_event_of(first._hab(ga.group.aid).mhab, honest, other)

    with raises_code(errors.UNSEALED_PROPOSAL) as caught:
        gb.join(proposal=forged)

    described = gb.review(proposal=other)
    assert described.regid in caught.value.detail, "the refusal names what was carried"
    assert described.regid not in [registry.regid for registry in ga.registries()], (
        "nothing was ingested on the way to the refusal"
    )


def _substreams(proposal: bytes):
    """The parsed exchange message and its nested substreams, re-serializable."""
    from keri.core import Parser
    from keri.kering import Vrsn_2_0
    from keri.peer.exchanging import serializeParsedSubstream

    dom = Parser(version=Vrsn_2_0).parse(ims=bytearray(_bare(proposal)), framed=True,
                                         processive=False)[0]
    return dom, [serializeParsedSubstream(nest, gvrsn=Vrsn_2_0) for nest in dom.nests]


def _forged(hab, proposal: bytes, *, nests=None, payload=None) -> bytes:
    """A proposal re-emitted with different nests or a different payload, signed by ``hab``.

    **The forging lives here and never in ``grouping.py``.** A helper that assembles a
    deliberately inconsistent artifact is test apparatus, and shipping one beside the code that
    refuses it would put a working forger in the library — so this rebuilds the artifact from
    keripy's own primitives instead, exactly as a hostile proposer would have to.

    What comes out is *well-formed*: correctly framed, correctly signed, every part individually
    valid. Only the relation between the parts is wrong, which is the whole point — a stream that
    merely failed to parse would prove nothing about the checks these rows exist to demand.
    """
    from keri.acdc import ipexing
    from keri.core import exchange
    from keri.kering import Vrsn_2_0

    dom, carried = _substreams(proposal)
    exn = exchange(
        sender=dom.serder.sad["i"], route=dom.serder.sad["r"],
        attributes=dict(dom.serder.sad["a"]) if payload is None else payload,
        pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=hab.kever.serder.kind,
    )
    return _GENUS + bytes(ipexing._sign(hab=hab, serder=exn,
                                        nests=carried if nests is None else nests))


def _with_tel_event_of(hab, carrier: bytes, donor: bytes) -> bytes:
    """One proposal's anchoring event over another proposal's TEL event and payload.

    The anchor is kept from ``carrier``; the registry event **and the payload naming it** are taken
    from ``donor``. Taking the payload too is what makes this a test of the seal rather than of
    something else: leave the carrier's payload in place and the artifact also trips the
    payload-against-event check, so the row would pass while proving nothing about whether anyone
    ever looked at the seal. What comes out is internally consistent everywhere a reader would
    think to look, and wrong in exactly one place — the anchor commits to a digest the artifact
    does not contain.
    """
    _, carried = _substreams(carrier)
    donated_dom, donated = _substreams(donor)
    return _forged(hab, carrier, payload=dict(donated_dom.serder.sad["a"]),
                   nests=[carried[0], donated[1]])


# --- V7, V8: the nonce refusals ---


async def test_a_registry_reusing_the_nonce_and_stamp_is_refused(first, second, pool,
                                                                 raises_code):
    """V7. A colliding ``rip`` is fail-open in the store, so heti refuses it by name.

    ``Rever.processRip`` returns silently when the registry SAID is already accepted
    (`regeventing.py:562-563`) — correct as idempotence for a replayed event, and wrong as a
    response to a *second* registry that happens to derive the same identifier, because the caller
    would come away holding a handle to the first one believing it was new. heti refuses instead.
    """
    ga, gb, _ = await grouped(pool, first, second)

    existing = await registry_of(ga, gb)
    rip = first._reger.evts.get(keys=existing.regid)

    with raises_code(errors.REGISTRY_EXISTS) as caught:
        ga.propose_registry(nonce=rip.sad["u"], stamp=rip.sad["dt"])

    assert existing.regid in caught.value.detail, "the refusal names the registry it collided with"


async def test_originating_a_second_registry_with_another_nonce_is_refused(
        first, second, pool, raises_code):
    """V8. Two registry ceremonies at one anchor position are a fork, refused where it is safe to.

    The brief asked for this refusal against "a proposal whose nonce differs from the one this
    member holds", which reads as the *receiving* end. Measured 2026-08-18, refusing there is
    wrong: it leaves two members who each proposed independently — the ordinary way a collision
    arises — unable to join each other, and a two-of-two group deadlocked for good (`X12`).

    So the refusal lives where the remedy is local and nothing has been circulated: originating a
    second act at a slot this member has already signed. Unlike an inception, where divergence
    changes the identifier and announces itself, two registry proposals sit at one sequence number
    and nothing else in the ceremony would report them.
    """
    ga, gb, _ = await grouped(pool, first, second)

    mine = ga.propose_registry()
    described = ga.review(proposal=mine)

    # The same nonce and stamp re-derive the same registry, so that is a resume and not a
    # collision. A DIFFERENT nonce is a second registry at the same point in the key history.
    with raises_code(errors.DIVERGED_ACT) as caught:
        ga.propose_registry(nonce=Salter().qb64)

    assert described.said in caught.value.detail, (
        "the refusal names the act this member has already signed — the anchoring event's own "
        "SAID, because that is what the caller then acts on"
    )


# --- V9 to V12: the refusals a registry ceremony inherits, and the two it adds ---


async def test_a_member_absent_from_the_roster_cannot_join_a_registry_ceremony(
        first, second, third, pool, raises_code):
    """V9. An outsider has no index for a signature to occupy, whatever the event kind.

    Inherited from the inception ceremony unchanged, and asserted here rather than assumed,
    because the acting member for a TEL rite is resolved from the group's ``mhab`` and an
    outsider holds no group at all — a different path to the same refusal.
    """
    ga, _, _ = await grouped(pool, first, second)
    outsider = await third.mint(witnesses=(), toad=0)

    proposal = ga.propose_registry()

    with raises_code(errors.NOT_IN_ROSTER):
        outsider.join_group(proposal=proposal)


async def test_a_group_without_key_state_cannot_open_a_registry(first, second, pool,
                                                                raises_code):
    """V10. A registry is anchored in its issuer's KEL, so a group with no KEL has nowhere to put
    it.

    ``vetAnchor`` requires the issuer in ``db.kevers`` before it will look for a seal
    (`regeventing.py:175`), so this refusal has to come from heti at the top of the ceremony —
    reaching keripy would produce a retryable missing-anchor rather than the fact the caller needs,
    which is that the group is still collecting signatures.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal, _ = await ceremony(alice, bob, witnesses)
    pending = await alice.assemble_group(proposal=proposal, signatures=[], alias="grp")

    with raises_code(errors.PENDING_SIGNATURES):
        pending.propose_registry()


async def test_the_registry_verbs_name_the_verb_the_caller_wanted(first, second, pool,
                                                                  raises_code):
    """V11. **[D]** A refusal that names the right verb is a remedy; one that does not is a wall.

    `Registry` is one type for a group and a single signer alike, because it answers every
    existing question the same way — a registry is in the store or it is not, whoever controls the
    issuer. What differs is the *act*, so the two acts refuse for each other by name, the way
    ``CANNOT_EJECT`` sends a caller to propose a departure rather than telling them only that
    ejection failed.
    """
    ga, gb, _ = await grouped(pool, first, second)
    registry = await registry_of(ga, gb)
    schema = first.learn_schema(raw=SCHEMA_RAW)

    with raises_code(errors.JOINTLY_CONTROLLED) as caught:
        await registry.issue(schema=schema, attributes=ATTRS)
    assert "propose_issuance" in caught.value.detail

    with raises_code(errors.JOINTLY_CONTROLLED) as caught:
        await registry.revoke(said=A_DIGEST)
    assert "propose_revocation" in caught.value.detail

    solo = await first.mint(witnesses=(), toad=0)
    alone = await solo.create_registry()

    with raises_code(errors.SINGLY_CONTROLLED) as caught:
        alone.propose_issuance(schema=schema, attributes=ATTRS)
    assert "issue" in caught.value.detail

    with raises_code(errors.SINGLY_CONTROLLED) as caught:
        alone.propose_revocation(said=A_DIGEST)
    assert "revoke" in caught.value.detail


async def test_a_group_cannot_issue_directly_without_a_joint_anchor(first, second, pool,
                                                                     raises_code):
    """A direct issue through inherited OwnFacet would seal with one member only.

    Neither published door offers one any longer (the node beneath @6z382ntl): a membership
    contributes through the ceremony and the group's facet is a contact. The internal actor the
    ceremony code drives still inherits OwnFacet, so the refusal is asserted there too.
    """
    ga, _, _ = await grouped(pool, first, second)
    schema = first.learn_schema(raw=SCHEMA_RAW)
    before = first._hab(ga.group.aid).kever.sner.num
    assert not hasattr(ga, "issue_direct") and not hasattr(ga.group, "issue_direct")
    from heti.anchored.produce import facets, grouping
    actor = grouping._GroupActor(lockbox=first, aid=ga.group.aid, member=ga.member)
    with raises_code(facets.GROUP_DIRECT_ISSUANCE):
        await actor.issue_direct(schema=schema, attributes=ATTRS)
    assert first._hab(ga.group.aid).kever.sner.num == before


async def test_a_public_own_facet_alias_cannot_issue_directly_for_a_group(
        first, second, pool, raises_code, monkeypatch):
    """The lockbox/AID owns group authority, not the caller's choice of handle class."""
    ga, _, _ = await grouped(pool, first, second)
    schema = first.learn_schema(raw=SCHEMA_RAW)
    alias = produce.OwnFacet(lockbox=first, aid=ga.group.aid)
    before = first._hab(ga.group.aid).kever.sner.num

    async def forbidden(**kwargs):
        raise AssertionError("a one-member direct issue reached the anchoring verb")

    from heti.anchored.produce import facets, registries
    monkeypatch.setattr(registries, "issue_direct", forbidden)
    with raises_code(facets.GROUP_DIRECT_ISSUANCE):
        await alias.issue_direct(schema=schema, attributes=ATTRS)
    assert first._hab(ga.group.aid).kever.sner.num == before


async def test_a_public_own_facet_alias_cannot_sign_alone_for_a_group(
        first, second, pool, raises_code):
    """Both new signing verbs resolve the AID's actual joint control first."""
    ga, _, _ = await grouped(pool, first, second)
    alias = produce.OwnFacet(lockbox=first, aid=ga.group.aid)
    from heti.anchored.produce import facets
    with raises_code(facets.GROUP_SINGLE_SIGNATURE):
        alias.sign_request(method="GET", url="/group")
    with raises_code(facets.GROUP_SINGLE_SIGNATURE):
        alias.sign_response(status=200)
    with raises_code(facets.GROUP_SINGLE_SIGNATURE):
        alias.issue_signed(schema="unused", issuee="unused", attributes={}, nonce="unused")


async def test_a_public_own_facet_alias_for_a_solo_aid_can_issue_directly(
        first, monkeypatch):
    own = await first.mint(witnesses=(), toad=0)
    alias = produce.OwnFacet(lockbox=first, aid=own.aid)
    marker = object()

    async def accepted(**kwargs):
        return marker

    from heti.anchored.produce import registries
    monkeypatch.setattr(registries, "issue_direct", accepted)
    assert await alias.issue_direct(schema="schema", attributes={}) is marker

async def test_create_registry_takes_a_nonce_that_buys_unpredictability_not_agreement(
        first, second, passcode, tmp_path, recovery):
    """V12. **[D]** `F-JRZ5` as a behaviour: the nonce is honoured, and it does not converge.

    Written as two positive assertions rather than as a ``raises(TypeError)`` against a keyword
    that does not exist yet, which would pass for the wrong reason at the red run and go on
    passing after the parameter was added. The first assertion pins that the nonce reaches the
    ``rip``; the second pins the thing design §7.6 assumed and the spec forbids — that two parties
    passing one nonce still derive two registries, because ``dt`` is in the SAID.
    """
    solo = await first.mint(witnesses=(), toad=0)
    nonce = "0AAPr2aCsi0yftk1PKryqntM"

    registry = await solo.create_registry(nonce=nonce)
    rip = first._reger.evts.get(keys=registry.regid)
    assert rip.sad["u"] == nonce, "the nonce a caller chose is the one the rip carries"

    for wrong in (b"bytes", 7):
        with pytest.raises(TypeError):
            await solo.create_registry(nonce=wrong)

    with produce.Lockbox.create(path=str(tmp_path / "elsewhere"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as other:
        theirs = await (await other.mint(witnesses=(), toad=0)).create_registry(nonce=nonce)

    assert theirs.regid != registry.regid, (
        "the same nonce is not agreement: the rip SAID covers dt as well as u, so the ceremony "
        "is the only convergent path"
    )


# --- I1 to I5: group issuance ---


async def test_the_whole_group_credential_life_over_two_real_lockboxes(
        first, second, stranger, pool, raises_code):
    """I1. **[D]** The headline. Two real lockboxes, a real schema, and a stranger who was never
    part of any of it.

    The credential is issued by the group through the four-step ceremony, verified from bytes by a
    keystore-free third party that gathers the group's KEL for itself, then revoked by the same
    ceremony — and the same third party now refuses it. Nothing here reads produce-side
    bookkeeping: the verdict comes through ``verify_acdc``, which routes to the fork's own
    verifier, so a registry heti merely believes in cannot pass this row.
    """
    ga, gb, witnesses = await grouped(pool, first, second)
    schema = first.learn_schema(raw=SCHEMA_RAW)
    second.learn_schema(raw=SCHEMA_RAW)
    registry = await registry_of(ga, gb)

    issuance = await jointly(ga, gb, registry.propose_issuance(schema=schema, attributes=ATTRS))

    stranger.learn_schema(raw=SCHEMA_RAW)
    await stranger.add_other(oobi=witness_oobi(pool, ga.group.aid, witnesses[0]))

    verdict = await stranger.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60)
    assert dataclasses.is_dataclass(verdict) and verdict.__dataclass_params__.frozen
    assert verdict.state == "issued"
    assert verdict.registry == registry.regid
    assert verdict.binding == "mutual"

    said = serdering.SerderACDC(raw=_bare(issuance.acdc)).said
    revoked = await jointly(ga, gb, registry.propose_revocation(said=said))

    with raises_code(errors.ACDC_REVOKED):
        await stranger.verify_acdc(acdc=issuance.acdc, tel=revoked.chain, recency=60)


async def test_both_members_derive_the_same_credential(first, second, pool):
    """I2. The ACDC is a pure function of what the proposal pins, so the members converge on it.

    Measured 2026-08-18: ``acdcmap`` carries neither ``dt`` nor ``u`` for an unblinded issuance,
    so unlike the ``rip`` the credential needs no timestamp pinned — its SAID follows from issuer,
    registry, schema, attributes and issuee alone. The ``upd`` around it does carry ``dt``, which
    is why the proposal still pins a stamp.
    """
    ga, gb, _ = await grouped(pool, first, second)
    schema = first.learn_schema(raw=SCHEMA_RAW)
    second.learn_schema(raw=SCHEMA_RAW)
    registry = await registry_of(ga, gb)

    proposal = registry.propose_issuance(schema=schema, attributes=ATTRS)
    signature = gb.join(proposal=proposal)

    assert ga.review(proposal=proposal).said == gb.review(proposal=signature).said


async def test_the_group_path_opens_the_same_two_rules_doors(first, second, pool):
    """@6lqnrpkh's second half. ``grouping.propose_issuance`` carried the identical Mapping guard
    that ``Registry.issue`` did, so a group could not jointly issue what a single issuer now can.
    heti issuing `sedi-age` alone but not together is the adjudicated-requirement-never-implemented
    gap @9fnfvyhh names, arrived at by omission rather than by anybody deciding it.

    One proposal, through the door that derives rather than the one that is told, because a
    second ``propose_issuance`` from the same registry is refused as a diverged act — two events
    at one point in the group's key history, which `test_two_acts_of_different_kinds_at_one_slot`
    covers. Deriving is the stronger row of the two anyway: reaching ``RULES_SAID`` from the text
    proves the group path resolves through the same ``_ruled`` the solo path does, and the
    convergence of the two doors is pinned on the solo path where both can be built.
    """
    ga, gb, _ = await grouped(pool, first, second)
    schema = first.learn_schema(raw=SCHEMA_RAW)
    second.learn_schema(raw=SCHEMA_RAW)
    registry = await registry_of(ga, gb)

    proposal = registry.propose_issuance(schema=schema, attributes=ATTRS, rules=dict(RULES),
                                         compact_rules=True)
    issuance = await jointly(ga, gb, proposal)

    assert serdering.SerderACDC(raw=_bare(issuance.acdc)).sad["r"] == RULES_SAID


async def test_the_group_path_refuses_a_rules_said_that_is_not_a_digest(first, second, pool,
                                                                        raises_code):
    """The fail-closed half reaches the ceremony too, and one artifact earlier than it would on
    the solo path: a group never circulates a proposal its own members would have to reject."""
    ga, gb, _ = await grouped(pool, first, second)
    schema = first.learn_schema(raw=SCHEMA_RAW)
    registry = await registry_of(ga, gb)

    with raises_code(errors.MALFORMED_RULES):
        registry.propose_issuance(schema=schema, attributes=ATTRS, rules="not a said")
    with raises_code(errors.MISSAIDED_RULES):
        registry.propose_issuance(schema=schema, attributes=ATTRS,
                                  rules={**RULES, "d": A_DIGEST}, compact_rules=True)

    assert registry.chain().count(b'"upd"') == 0, "neither refusal ingested anything"


async def test_issuance_against_a_schema_this_member_does_not_know_is_refused(
        first, second, pool, raises_code):
    """I3. A member that cannot validate what it is being asked to endorse must not endorse it.

    The joining lockbox never learns the schema, so it cannot check that the credential fits the
    shape it claims — and an issuer's signature over a credential it could not validate is exactly
    what `@7wd9j4m4`'s "heti refuses to have issued what it cannot verify" forbids. Refused where
    it can still be acted on, and the remedy is local: learn the schema.
    """
    ga, gb, _ = await grouped(pool, first, second)
    schema = first.learn_schema(raw=SCHEMA_RAW)
    registry = await registry_of(ga, gb)

    proposal = registry.propose_issuance(schema=schema, attributes=ATTRS)

    with raises_code(errors.UNKNOWN_SCHEMA):
        gb.join(proposal=proposal)


async def test_a_credential_that_misfits_its_schema_is_refused_before_anything_anchors(
        first, second, pool, raises_code):
    """I4. The proposer validates its own credential, so a misfit never reaches the wire."""
    ga, gb, _ = await grouped(pool, first, second)
    schema = first.learn_schema(raw=SCHEMA_RAW)
    registry = await registry_of(ga, gb)

    with raises_code(errors.SCHEMA_MISMATCH):
        registry.propose_issuance(schema=schema, attributes={"name": 314})

    assert registry.chain().count(b'"upd"') == 0, "nothing was ingested on the way to the refusal"


async def test_a_group_cannot_propose_an_offsetless_credential(first, second, pool,
                                                                raises_code):
    ga, gb, _ = await grouped(pool, first, second)
    schema = first.learn_schema(raw=_dated_schema())
    registry = await registry_of(ga, gb)

    with raises_code(errors.SCHEMA_MISMATCH):
        registry.propose_issuance(schema=schema, attributes={"validFrom": OFFSETLESS})

    assert registry.chain().count(b'"upd"') == 0


async def test_an_issuance_naming_another_groups_registry_is_refused(
        first, second, pool, raises_code):
    """I5. A TEL event whose registry is not this group's would anchor somebody else's chain.

    The brief's fifth refusal, and it is a genuine confusion rather than a contrived one: a member
    in two groups holds two registries, and an artifact naming the wrong one is well-formed,
    correctly signed, and about a chain this group has no authority over.
    """
    ga, gb, _ = await grouped(pool, first, second)
    schema = first.learn_schema(raw=SCHEMA_RAW)
    second.learn_schema(raw=SCHEMA_RAW)
    mine = await registry_of(ga, gb)
    theirs = await registry_of(ga, gb)

    proposal = theirs.propose_issuance(schema=schema, attributes=ATTRS)
    dom, _ = _substreams(proposal)
    misaddressed = _forged(first._hab(ga.group.aid).mhab, proposal,
                           payload=dict(dom.serder.sad["a"], rd=mine.regid))

    with raises_code(errors.WRONG_REGISTRY):
        gb.join(proposal=misaddressed)


# --- I6 to I8: what a joint act leaves retained ---


async def test_a_jointly_issued_credential_is_retained_under_the_group(first, second, pool):
    """I6. **[D]** The group is who issued it, so the group is who keeps it (@8qjtuw68).

    Filed under the GROUP's identifier inside each member's own lockbox, because there is no
    group lockbox to file it in and a member's personal listing is what facet isolation exists to
    keep separate (@3v6pr7st). So both members end up holding their own copy under one shared
    identifier, and neither of them holds it as an issuance of their own.

    The retained bytes are checked by re-verifying rather than by looking at them, which is the
    only test that says the evidence is *good* evidence: a chain that did not attest the
    credential would satisfy every equality here and fail the recheck.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal, signature = await ceremony(alice, bob, witnesses)
    ga = await alice.assemble_group(proposal=proposal, signatures=[signature], alias="grp")
    gb = await bob.assemble_group(proposal=signature, signatures=[proposal], alias="grp")
    schema = first.learn_schema(raw=SCHEMA_RAW)
    second.learn_schema(raw=SCHEMA_RAW)
    registry = await registry_of(ga, gb)

    issuance = await jointly(ga, gb, registry.propose_issuance(schema=schema, attributes=ATTRS))

    said = serdering.SerderACDC(raw=_bare(issuance.acdc)).said
    for facet in (ga, gb):
        (kept,) = facet.credentials(role=produce.ISSUED)
        assert kept.said == said
        assert kept.issuer == ga.group.aid, "the group issued it, and the entry reads the bytes"
        assert kept.acdc == issuance.acdc
        assert kept.tel == issuance.chain, "the chain as it was handed over"
    assert alice.credentials() == () and bob.credentials() == (), (
        "a group's credential never lands in a member's own listing"
    )

    verdict = await ga.recheck(said=said, recency=60)
    assert verdict.state == "issued" and verdict.registry == registry.regid

    # Forgetting is local and needs no authority: one member's lockbox drops its copy, and the
    # other member's copy is untouched, since each keeps its own (@368skmjs).
    ga.forget(said=said)
    assert ga.credentials(role=produce.ISSUED) == ()
    assert [kept.said for kept in gb.credentials(role=produce.ISSUED)] == [said]


async def test_an_issuance_short_of_signatures_is_retained_nowhere(first, second, pool):
    """I7. Retention waits for the act to land, so no listing shows an uncommitted credential.

    ``assemble`` hands back through the same ``yielded`` hook on three paths and only one of them
    is an issuance — V4's shape, one artifact along. Keeping the credential on the others would
    be worse than premature: ``Registry.chain()`` returns settled events, so what was kept would
    be evidence that could not verify.
    """
    ga, gb, _ = await grouped(pool, first, second)
    schema = first.learn_schema(raw=SCHEMA_RAW)
    second.learn_schema(raw=SCHEMA_RAW)
    registry = await registry_of(ga, gb)

    await ga.assemble(
        proposal=registry.propose_issuance(schema=schema, attributes=ATTRS),
        signatures=[], timeout=8.0,
    )

    assert ga.credentials() == (), "nothing is kept for an act the group has not committed to"


async def test_a_joint_revocation_renews_the_groups_retained_chain(
        first, second, pool, raises_code):
    """I8. Revoking grows the chain the group keeps, for @7rq9hqn7's reason one artifact along.

    A joint revocation is more evidence about a credential the group already holds rather than a
    judgment about it, so the chain it grew from is replaced by the chain it grew into. Without
    that, the group's own recheck would go on telling it that its own credential still stands.
    """
    ga, gb, _ = await grouped(pool, first, second)
    schema = first.learn_schema(raw=SCHEMA_RAW)
    second.learn_schema(raw=SCHEMA_RAW)
    registry = await registry_of(ga, gb)
    issuance = await jointly(ga, gb, registry.propose_issuance(schema=schema, attributes=ATTRS))
    said = serdering.SerderACDC(raw=_bare(issuance.acdc)).said

    revocation = await jointly(ga, gb, registry.propose_revocation(said=said))

    for facet in (ga, gb):
        (kept,) = facet.credentials(role=produce.ISSUED)
        assert kept.tel == revocation.chain, "the chain it grew into, not the one it grew from"
    with raises_code(errors.ACDC_REVOKED):
        await ga.recheck(said=said, recency=60)


async def test_a_revocation_short_of_signatures_leaves_the_retained_chain_alone(
        first, second, pool):
    """I9. I7's guarantee for the other half: a revocation nobody finished revokes nothing here.

    The group's own recheck is the assertion that matters, because it is the one a person reaches
    through. A chain quietly grown by an act the group never committed to would have the issuer
    told its credential is revoked while the registry the world reads says otherwise.

    Renewal is deliberately *unguarded*, unlike retention on the issuance path, so this row is
    what says the unguarded form is safe: ``Registry.chain()`` returns settled events, so an
    unfinished revocation renews the retained chain with the chain already retained.
    """
    ga, gb, _ = await grouped(pool, first, second)
    schema = first.learn_schema(raw=SCHEMA_RAW)
    second.learn_schema(raw=SCHEMA_RAW)
    registry = await registry_of(ga, gb)
    issuance = await jointly(ga, gb, registry.propose_issuance(schema=schema, attributes=ATTRS))
    said = serdering.SerderACDC(raw=_bare(issuance.acdc)).said

    await ga.assemble(proposal=registry.propose_revocation(said=said),
                      signatures=[], timeout=8.0)

    (kept,) = ga.credentials(role=produce.ISSUED)
    assert kept.tel == issuance.chain, "the chain it was issued with, ungrown"
    assert (await ga.recheck(said=said, recency=60)).state == "issued"


# --- X1 to X3: group revocation ---


async def test_revoking_a_credential_this_group_never_issued_is_refused(
        first, second, pool, raises_code):
    """X1. A chain-valid revocation of something never issued would attest a state nothing
    established.

    The single-signature refusal, reached through the ceremony: the registry head does not commit
    to this SAID, so there is nothing to revoke and the chain must not grow.
    """
    ga, gb, _ = await grouped(pool, first, second)
    registry = await registry_of(ga, gb)

    with raises_code(errors.NOT_ISSUED):
        registry.propose_revocation(said=A_DIGEST)


async def test_revoking_a_credential_twice_is_refused(first, second, pool, raises_code):
    """X2. Revocation is terminal, so the chain gains nothing after it."""
    ga, gb, _ = await grouped(pool, first, second)
    schema = first.learn_schema(raw=SCHEMA_RAW)
    second.learn_schema(raw=SCHEMA_RAW)
    registry = await registry_of(ga, gb)

    issuance = await jointly(ga, gb, registry.propose_issuance(schema=schema, attributes=ATTRS))
    said = serdering.SerderACDC(raw=_bare(issuance.acdc)).said
    await jointly(ga, gb, registry.propose_revocation(said=said))

    with raises_code(errors.ALREADY_REVOKED):
        registry.propose_revocation(said=said)


async def test_the_group_can_revoke_the_older_of_two_credentials_in_one_registry(
        first, second, pool, raises_code):
    """X1 and X2 with two credentials on one chain, where the head names only the later one.

    Both rows above issue one credential per registry, which is how asking the head survived: the
    older of two was refused ``NOT_ISSUED`` although the chain issued it and never revoked it.
    """
    ga, gb, _ = await grouped(pool, first, second)
    schema = first.learn_schema(raw=SCHEMA_RAW)
    second.learn_schema(raw=SCHEMA_RAW)
    registry = await registry_of(ga, gb)
    older = await jointly(ga, gb, registry.propose_issuance(
        schema=schema, attributes={"name": "older"}))
    await jointly(ga, gb, registry.propose_issuance(schema=schema, attributes={"name": "newer"}))
    said = serdering.SerderACDC(raw=_bare(older.acdc)).said

    await jointly(ga, gb, registry.propose_revocation(said=said))

    with raises_code(errors.ACDC_REVOKED):
        await ga.recheck(said=said, recency=60)
    with raises_code(errors.ALREADY_REVOKED):
        registry.propose_revocation(said=said)


# --- what the bytes and the arguments must be ---


async def test_the_registry_verbs_refuse_what_is_not_bytes_and_what_does_not_parse(
        first, second, pool, raises_code):
    """X3. Fail closed on anything unreadable, and refuse a non-bytes proposal as a TypeError.

    ``RITES`` is a lookup rather than a test, so a route heti does not read has no entry and lands
    here beside every other unreadable proposal — which is what keeps the three TEL routes from
    needing a failing branch each.
    """
    ga, gb, _ = await grouped(pool, first, second)
    registry = await registry_of(ga, gb)

    with raises_code(errors.MALFORMED_PROPOSAL):
        gb.review(proposal=b"-_AAABAAnot a registry proposal at all")

    with pytest.raises(TypeError):
        registry.propose_issuance(schema=A_DIGEST, attributes="not a mapping")

    with pytest.raises(TypeError):
        registry.propose_revocation(said=object())


# --- the edges the four verbs still have to answer for ---


async def test_a_proposal_short_of_its_substreams_is_malformed(first, second, pool,
                                                               raises_code):
    """X4. A TEL route needs its registry events nested, and an artifact without them is unreadable.

    Fails closed *before* anything is described, because a read model built over absent substreams
    would have to invent the fields it could not find — and a screen would render the invention.
    """
    ga, gb, _ = await grouped(pool, first, second)
    proposal = ga.propose_registry()
    stripped = _forged(first._hab(ga.group.aid).mhab, proposal,
                       nests=[_substreams(proposal)[1][0]])

    with raises_code(errors.MALFORMED_PROPOSAL):
        gb.review(proposal=stripped)


async def test_a_proposal_overtaken_by_another_act_is_refused(first, second, pool,
                                                              raises_code):
    """X5. An anchor that no longer follows the group's latest event can never be accepted.

    The registry ceremony's version of `WRONG_PRIOR`: a proposal is built, something else settles
    under the same group, and the proposal is now addressed to a place in the key history that has
    been filled. Refused where it can still be acted on, rather than escrowed forever.
    """
    ga, gb, _ = await grouped(pool, first, second)
    schema = first.learn_schema(raw=SCHEMA_RAW)
    second.learn_schema(raw=SCHEMA_RAW)
    registry = await registry_of(ga, gb)

    stale = ga.propose_registry()
    # The overtaking act is proposed by the PEER, because this member is now gated on originating
    # a second act at an occupied slot. Joining one is not gated — that is how a member learns
    # what the group actually did — so the group settles and this member's own proposal is left
    # addressed to a place in the key history that has since been filled.
    theirs = gb.registries()[0].propose_issuance(schema=schema, attributes=ATTRS)
    await jointly(gb, ga, theirs)

    with raises_code(errors.WRONG_PRIOR):
        ga.join(proposal=stale)


async def test_issuing_from_a_registry_this_group_never_incepted_is_refused(
        first, second, pool, raises_code):
    """X6. A ``Registry`` handle is constructible for any identifier, so the verbs check.

    Nothing stops a caller building a handle over a registry that does not exist, or over another
    party's — the type is a handle, not a capability. Both proposing verbs therefore ask whether
    the group actually incepted it, and refuse by name instead of failing on an absent chain head.
    """
    from heti.anchored.produce.registries import Registry

    ga, gb, _ = await grouped(pool, first, second)
    schema = first.learn_schema(raw=SCHEMA_RAW)
    stranger_registry = Registry(lockbox=first, aid=ga.group.aid, regid=A_DIGEST,
                                 member=ga.member)

    with raises_code(errors.WRONG_REGISTRY):
        stranger_registry.propose_issuance(schema=schema, attributes=ATTRS)

    with raises_code(errors.WRONG_REGISTRY):
        stranger_registry.propose_revocation(said=A_DIGEST)


async def test_a_credential_the_joining_member_cannot_validate_is_refused(
        first, second, pool, raises_code):
    """X7. The joiner validates too, and does not take the proposer's word for the shape.

    The proposer already refuses a misfit before circulating one, so reaching this needs an
    artifact a *hostile* proposer would send — one whose credential does not fit the schema it
    names. Both members validating is the point: an issuer's signature is the group's, and every
    member is one of the issuers.
    """
    ga, gb, _ = await grouped(pool, first, second)
    schema = first.learn_schema(raw=SCHEMA_RAW)
    second.learn_schema(raw=SCHEMA_RAW)
    registry = await registry_of(ga, gb)

    honest = registry.propose_issuance(schema=schema, attributes=ATTRS)
    misfit = messaging.acdcmap(israid=ga.group.aid, regid=registry.regid, schema=schema,
                               attribute={"name": 314})
    dom, carried = _substreams(honest)
    swapped = _forged(first._hab(ga.group.aid).mhab, honest,
                      payload=dict(dom.serder.sad["a"], acdc=misfit.said),
                      nests=[carried[0], _nest_of(misfit), carried[2]])

    with raises_code(errors.SCHEMA_MISMATCH):
        gb.join(proposal=swapped)


def _nest_of(serder):
    """One unsigned body as a nested CESR substream, the way heti nests registry events."""
    from keri.acdc import ipexing

    return ipexing._normalizeNestedStream(bytes(serder.raw))


async def test_a_registry_ceremony_names_the_registry_rather_than_the_group(
        first, second, pool):
    """X8. An alias set through the ceremony names the **registry**, and leaves the group alone.

    Which identifier an alias names is a per-kind question, so it belongs to the rite rather than
    to ``assemble``. Applying a registry's alias to the group would quietly rename the group, and
    the return value would give the caller no way to notice.
    """
    ga, gb, _ = await grouped(pool, first, second)

    proposal = ga.propose_registry(alias="ledger")
    signature = gb.join(proposal=proposal)
    registry = await ga.assemble(proposal=proposal, signatures=[signature], timeout=8.0)
    # The joining member never ran `propose_registry`, so assembly is where IT gets to name the
    # registry — and each side names it privately, an alias being the owner's note to themselves.
    theirs = await gb.assemble(proposal=signature, signatures=[proposal], alias="theirs",
                               timeout=8.0)

    assert registry.alias == "ledger"
    assert theirs.alias == "theirs"
    assert registry.regid == theirs.regid, "one registry, two private names for it"
    assert ga.group.alias == "grp", "the group keeps the name it was assembled under"


async def test_assembling_the_same_issuance_twice_issues_one_credential(first, second, pool):
    """X10. Re-runnable, for an issuance as much as for an inception.

    An issuance differs from a registry inception in where it notices: a registry ceremony stands
    down at the convergence check, and an issuance reaches the anchor check and finds the act
    already in the key history. Both are the same fact — assembling again with whatever signatures
    are in hand IS resuming (`@7eqlgph8`) — and both must leave one credential behind.
    """
    ga, gb, _ = await grouped(pool, first, second)
    schema = first.learn_schema(raw=SCHEMA_RAW)
    second.learn_schema(raw=SCHEMA_RAW)
    registry = await registry_of(ga, gb)

    proposal = registry.propose_issuance(schema=schema, attributes=ATTRS)
    signature = gb.join(proposal=proposal)
    once = await ga.assemble(proposal=proposal, signatures=[signature], timeout=8.0)
    settled = ga.group.key_state.sn
    twice = await ga.assemble(proposal=proposal, signatures=[signature], timeout=8.0)

    credential = serdering.SerderACDC(raw=once.acdc[len(_GENUS):])
    assert isinstance(once.said, str) and once.said == credential.said
    assert twice.said == once.said
    assert once.acdc == twice.acdc
    assert once.chain == twice.chain, "the chain did not grow on the second assembly"
    assert ga.group.key_state.sn == settled, "resuming a settled act writes no second anchor"
    assert [row for row in first.pending() if row.aid == ga.group.aid] == [], \
        "resuming signed a second anchoring event over the same seal (tick 4wur)"


async def test_the_proposing_verbs_refuse_arguments_of_the_wrong_shape(first, second, pool):
    """X9. The calling programmer's mistakes, caught before anything is derived or written."""
    ga, gb, _ = await grouped(pool, first, second)
    schema = first.learn_schema(raw=SCHEMA_RAW)
    registry = await registry_of(ga, gb)

    for wrong in (b"bytes", 7):
        with pytest.raises(TypeError):
            ga.propose_registry(nonce=wrong)
        with pytest.raises(TypeError):
            ga.propose_registry(stamp=wrong)

    # A str is no longer the wrong shape (@6lqnrpkh) — it is the compacted rules section — so what
    # stays a TypeError here is a type that is neither door, and a compact_rules that is not a
    # bool. A str that is not a digest is refused too, but by name rather than as a programmer
    # error, and `test_the_group_path_refuses_a_rules_said_that_is_not_a_digest` is where that is.
    with pytest.raises(TypeError):
        registry.propose_issuance(schema=schema, attributes=ATTRS, rules=[("usage", "binding")])
    with pytest.raises(TypeError):
        registry.propose_issuance(schema=schema, attributes=ATTRS, rules=dict(RULES),
                                  compact_rules="yes")

    assert ga.registries() == (registry,) or [r.regid for r in ga.registries()] == [registry.regid]


async def test_two_acts_of_different_kinds_at_one_slot_are_refused(first, second, pool,
                                                                  raises_code):
    """X11. **[D]** The fork does not care what kind of act it is, so neither does the refusal.

    An earlier form of this check walked the group's *registries* and asked whether another
    registry inception was in flight. That left a route wide open: a registry proposal and an
    issuance proposal are different events, but they are built at the same point in the group's
    key history, so a member would sign both and the signatures would scatter across two events
    under one identifier with nothing to reconcile them. That is exactly the fault
    ``DIVERGED_ROTATION`` exists to prevent, reached through a door nobody was watching.

    Both orders are exercised, because a check that only fires one way round is half a check: the
    fork is symmetric, and whichever act was proposed first is the one the second collides with.
    """
    ga, gb, _ = await grouped(pool, first, second)
    schema = first.learn_schema(raw=SCHEMA_RAW)
    second.learn_schema(raw=SCHEMA_RAW)
    registry = await registry_of(ga, gb)

    # Registry inception first, issuance second.
    ga.propose_registry()
    with raises_code(errors.DIVERGED_ACT) as caught:
        registry.propose_issuance(schema=schema, attributes=ATTRS)
    assert caught.value.retryable is False, "nothing repairs a proposal already in circulation"

    # And the other way round, on the peer's lockbox, which is still clean: an issuance first,
    # then a registry inception. A check that only fires one way round is half a check.
    gb.registries()[0].propose_issuance(schema=schema, attributes=ATTRS)
    with raises_code(errors.DIVERGED_ACT):
        gb.propose_registry()


async def test_a_member_holding_its_own_proposal_can_still_join_the_peers(
        first, second, pool):
    """X12. **[D]** The refusal is on ORIGINATING an act, and joining one stays open — on purpose.

    Written as the positive case because the negative one was measured to be wrong. Gating the
    receiving end too meant a member holding its own proposal could not join a peer's act at the
    same slot, so two members who each proposed independently — the ordinary way a collision
    arises — could neither proceed nor retreat, and a two-of-two group was stuck permanently. That
    is a worse liveness failure than the scattering it was meant to prevent, and keripy already
    bounds the scattering: it accepts whichever event meets the threshold and escrows the other,
    rather than admitting both.

    So this row pins the escape route. A member with a stale proposal in hand can still join what
    the group is really doing, which is what lets the group move at all.
    """
    ga, gb, _ = await grouped(pool, first, second)
    schema = first.learn_schema(raw=SCHEMA_RAW)
    second.learn_schema(raw=SCHEMA_RAW)
    registry = await registry_of(ga, gb)

    ga.propose_registry()  # this member now holds an act of its own at the next slot
    theirs = gb.registries()[0].propose_issuance(schema=schema, attributes=ATTRS)

    issuance = await jointly(gb, ga, theirs)

    assert issuance.acdc, "the group moved, despite this member holding a proposal of its own"
    assert ga.group.key_state.sn == gb.group.key_state.sn, "and both members are at the same place"


async def test_the_queue_survives_a_group_tel_act_in_flight(pool, first, second):
    """`pending` must not crash while a group registry or issuance ceremony is half-done.

    Every group TEL act anchors with an INTERACTION event (`OwnFacet.anchor` calls
    `hab.interact`), so between proposing and full assembly there is a partially-signed `ixn`
    in the escrow. `_rotation` reads that escrow at `sn + 1` and took `kt` and `k` off whatever
    it found — fields only an ESTABLISHMENT event carries — so the queue raised `KeyError` at
    precisely the moment it exists for.

    It is worse than a wrong answer: `run_line` catches `BakoboError` and nothing else, so the
    exception escapes and takes a real REPL session down with it. A person half-way through the
    ceremony, typing the one command that tells them what is in flight, loses their session.

    Found 2026-08-18 by the demo, adding a `pending` screen to the multisig act.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal, signature = await ceremony(alice, bob, witnesses)
    ga = await alice.assemble_group(proposal=proposal, signatures=[signature], alias="grp")
    await bob.assemble_group(proposal=signature, signatures=[proposal], alias="grp")

    await ga.assemble(proposal=ga.propose_registry(), signatures=[], timeout=8.0)

    rows = first.pending()

    assert all(row.act != MULTISIG_ROTATION for row in rows), \
        "an interaction event is not a rotation, and reading `kt` off one raises"


async def test_a_group_tel_act_in_flight_gets_its_own_row(pool, first, second):
    """A registry, issuance or revocation the group has not finished signing is *in flight*,
    and the queue's whole job is to show what is.

    It is not a rotation and cannot borrow that row: an interaction event carries no key list
    and no threshold of its own, so how many signatures are needed and who still owes one come
    from the group's KEY STATE rather than from the event. That difference is why this is a
    fourth kind rather than a widened third — which `pending.py`'s own docstring anticipated.

    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal, signature = await ceremony(alice, bob, witnesses)
    ga = await alice.assemble_group(proposal=proposal, signatures=[signature], alias="grp")
    await bob.assemble_group(proposal=signature, signatures=[proposal], alias="grp")

    await ga.assemble(proposal=ga.propose_registry(), signatures=[], timeout=8.0)

    (row,) = [waiting for waiting in first.pending() if waiting.aid == ga.group.aid]
    assert row.act == MULTISIG_ANCHOR
    assert (row.held, row.needed) == (1, 2), "one member has signed, two are needed"
    assert row.missing == (bob.aid,), "and the queue names who still owes one"
    assert row.waiting_on_me is False, "deriving the act is what signed it (@7eqlgph8)"


async def test_a_jointly_issued_credential_gets_the_envelope_a_lone_issuer_fills(
        pool, first, second):
    """@9qlhzd30. This path called ``acdcmap`` directly and never went through ``_minted``, so a
    jointly issued credential received no nonces AT ALL — @8znj834r's schema-directed rule had
    never reached a group, and nothing said so. The block SAID would have arrived the same way.

    Both halves are asserted here because both were missing, and against the SAME schema a lone
    issuer is held to, so the row fails if the two paths drift apart again rather than only if
    this one regresses.
    """
    from .test_compaction import _derives, _raw

    ga, gb, _ = await grouped(pool, first, second)
    registry = await registry_of(ga, gb)
    schema = first.learn_schema(raw=_raw())
    second.learn_schema(raw=_raw())

    issuance = await jointly(ga, gb, registry.propose_issuance(
        schema=schema, attributes={"awardName": "Widget of the Year"}))

    block = serdering.SerderACDC(raw=_bare(issuance.acdc)).sad["a"]
    assert block["u"], "the nonce the schema offers a slot for"
    assert block["d"] and _derives(block), "and the block SAID, derived from its contents"
