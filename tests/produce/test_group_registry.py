"""The group ceremony over a TEL: joint issuance and joint revocation (plan group `B`).

A group issues as a lone issuer does (@8phxpyt7): each credential incepts a registry of its own,
and its state is committed only blinded. A joint issuance carries the credential, the registry's
``rip`` and the ``bup`` blinding its ``issued`` state, all anchored by one interaction event of
the group's, so the registry and its first state land at one key event or not at all. There is no
registry ceremony on its own any more, because no registry is chosen by a person (@52nmpc23).
Four facts shape every row below, and each of them contradicts something a reader would otherwise
assume.

**A TEL event is never signed.** keripy's registry events are unsigned and anchor-authenticated,
and its issuer engine finds an anchor by the ``{i, s, d}`` seal in the issuer's KEL (@7xcwp495).
So no member ever signs a ``rip`` or a ``bup``. What the members sign is the group's **anchoring
interaction event**, and every artifact here carries that ``ixn`` as its first nested substream
with the TEL events behind it. That ordering is what lets folding, signing and envelope-building
stay exactly what they were for an inception and a rotation.

**The seal is the binding, so the seal is checked.** Because the ``ixn`` seals each registry
event's digest, a joiner who returns a matching anchor over a different ``rip`` or ``bup`` is
impossible by construction, which is what makes folding the anchor equivalent to folding the
whole act. That argument only holds if somebody checks that the anchor a proposal carries seals
the events the same proposal carries, so `B6` supplies mismatched pairs and demands the refusal by
name. It is the highest-blast-radius row in this file: without it, members sign an anchor for
something they never saw.

**A blinded update names nothing, so the salt is how a member sees.** A public ``upd`` named its
credential in the clear; a ``bup`` carries only a blinded digest. The proposer mints the
registry's salt and the proposal carries it sealed to every member's current keys, and a joiner
signs only when its copy opens and the ``bup`` reproduces from it for this credential, this state
and this prior (`B7`, `B8`). Every member keeps the salt under the group's identifier, because any
member may later propose the revocation, and every blinder on the registry derives from that one
salt (`B3`).

**A verifier needs a disclosure.** Nobody outside the group can read a blinded state without one,
so the stranger in the headline is handed ``Issuance.blinder`` beside the bytes, and the issuance
chain alone is refused for want of it.
"""

import dataclasses

import pytest
from keri.acdc import messaging
from keri.core import Counter, serdering
from keri.core.signing import Salter
from keri.help import nowIso8601
from keri.kering import Ilks, Version

from heti.anchored import produce
from heti.anchored.produce import blinding, credentials, errors, grouping

from . import issuing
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


def _events(chain: bytes):
    """The TEL events in a genus-pinned chain, in order."""
    body = chain[chain.index(b"{"):]
    events = []
    while body:
        serder = serdering.SerderACDC(raw=body)
        events.append(serder)
        body = body[serder.size:]
    return events


@pytest.fixture
def stranger(tmp_path, passcode, recovery):
    """A keystore-free third party: it holds no group, no member and no contact.

    The headline rows verify through this lockbox precisely because it was never part of the
    ceremony — a credential a group issues has to stand up to somebody who gathers the group's
    KEL for itself and knows nothing else but the disclosure it was handed.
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


async def jointly(ga, gb, proposal):
    """One TEL act carried through the ceremony, assembled by both members.

    **Both members assemble**, which is not tidiness — it is what two parties in a ceremony
    actually do. A helper that assembled only on the proposing side would leave the joining
    lockbox's group key history a step behind, and every later act would then be refused there for
    following a prior it has not accepted yet. That is a real refusal doing its job, and letting a
    helper provoke it would test the helper.
    """
    signature = gb.join(proposal=proposal)
    result = await ga.assemble(proposal=proposal, signatures=[signature], timeout=8.0)
    await gb.assemble(proposal=signature, signatures=[proposal], timeout=8.0)
    return result


def _schema(*lockboxes) -> str:
    """The suite's schema, learned in every lockbox named: each member validates for itself."""
    return [lockbox.learn_schema(raw=SCHEMA_RAW) for lockbox in lockboxes][0]


async def issued_jointly(ga, gb, alpha, beta, **overrides):
    """One credential issued by the group, proposed by ``ga`` and assembled by both members."""
    settings = dict(schema=_schema(alpha, beta), attributes=ATTRS)
    settings.update(overrides)
    return await jointly(ga, gb, ga.propose_issuance(**settings))


def _disclosed(lockbox, gid: str, said: str):
    """What a member can disclose about the group's credential now, from the salt it keeps."""
    (kept,) = [entry for entry in credentials.kept(lockbox=lockbox, aid=gid, role="issued")
               if entry.said == said]
    return credentials.disclosures(lockbox=lockbox, aid=gid, acdc=kept.acdc, tel=kept.tel,
                                   kept=kept.blinders)


# --- B1 to B3: the headline, and what every member keeps ---


async def test_the_whole_group_credential_life_over_two_real_lockboxes(
        first, second, stranger, pool, raises_code):
    """B1. **[D]** The headline. Two real lockboxes, a real schema, and a stranger who was never
    part of any of it.

    The credential is issued by the group through the four-step ceremony and verified from bytes
    by a keystore-free third party that gathers the group's KEL for itself and is handed the
    disclosure. Then it is revoked by the OTHER member — the one who did not propose the
    issuance, which is the whole reason the salt is every member's — and the same third party is
    told it is revoked. Nothing here reads produce-side bookkeeping: the verdict comes through
    ``verify_acdc``, so a registry heti merely believes in cannot pass this row.
    """
    ga, gb, witnesses = await grouped(pool, first, second)

    issuance = await issued_jointly(ga, gb, first, second)

    assert [event.ilk for event in _events(issuance.chain)] == [Ilks.rip, Ilks.bup], \
        "a registry of its own, its issued state blinded, and never an upd"
    stranger.learn_schema(raw=SCHEMA_RAW)
    await stranger.add_other(oobi=witness_oobi(pool, ga.group.aid, witnesses[0]))

    with raises_code(errors.MISSING_BLINDER):
        await stranger.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60)
    verdict = await stranger.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60,
                                         blinders=issuance.blinder)
    assert dataclasses.is_dataclass(verdict) and verdict.__dataclass_params__.frozen
    assert verdict.state == "issued"
    assert verdict.registry == issuance.regid
    assert verdict.binding == "mutual"

    revoked = await jointly(gb, ga, gb.propose_revocation(said=issuance.said))

    assert [event.ilk for event in _events(revoked.chain)] == [Ilks.rip, Ilks.bup, Ilks.bup]
    with raises_code(errors.ACDC_REVOKED):
        await stranger.verify_acdc(acdc=issuance.acdc, tel=revoked.chain, recency=60,
                                   blinders=_disclosed(first, ga.group.aid, issuance.said))


async def test_both_members_derive_the_same_credential_and_registry(first, second, pool):
    """B2. Both members read the same credential and the same registry off one proposal.

    The proposer mints everything random — the nonces, the registry's ``u``, the salt — and the
    joiner adopts what the artifact carries rather than rebuilding it, so nothing random is ever
    derived twice by two members. The joiner's copy names the same anchor, credential and
    registry as the proposer's, which is the convergence the ceremony rests on.
    """
    ga, gb, _ = await grouped(pool, first, second)

    proposal = ga.propose_issuance(schema=_schema(first, second), attributes=ATTRS)
    signature = gb.join(proposal=proposal)

    mine, theirs = ga.review(proposal=proposal), gb.review(proposal=signature)
    assert mine.said == theirs.said, "one anchoring event"
    assert mine.said_acdc == theirs.said_acdc and mine.regid == theirs.regid == mine.rip
    assert mine.gid == theirs.gid == ga.group.aid
    assert mine.events[0].sad["rd"] == mine.regid, "the credential names its own registry"


async def test_every_member_keeps_the_salt_under_the_group_beside_the_retained_credential(
        first, second, pool):
    """B3. **[D]** The salt is every member's, filed under the group rather than the member.

    The proposal carries the salt sealed once per member key, and never in the clear. Each member
    that joined keeps it under the group's identifier, encrypted, and the credential the group
    retains carries the disclosure for its issued state — which reproduces from the salt each
    member holds, so either of them can disclose it and either can build the next update.
    """
    ga, gb, _ = await grouped(pool, first, second)
    proposal = ga.propose_issuance(schema=_schema(first, second), attributes=ATTRS)
    described = gb.review(proposal=proposal)

    issuance = await jointly(ga, gb, proposal)

    assert len(described.salts) == 2, "one sealed copy per member key"
    gid = ga.group.aid
    salts = {blinding.held(lockbox=box, aid=gid, regid=issuance.regid) for box in (first, second)}
    assert len(salts) == 1 and None not in salts, "both members hold the one salt"
    (salt,) = salts
    assert salt.encode() not in proposal, "the salt never travels in the clear"
    assert blinding.held(lockbox=first, aid=ga.member.aid, regid=issuance.regid) is None, \
        "kept under the group, never under the member"
    assert blinding.blind(salt=salt, sn=1, acdc=issuance.said, state="issued").qb64 \
        == issuance.blinder
    for box in (first, second):
        (kept,) = credentials.kept(lockbox=box, aid=gid, role="issued")
        assert [one.qb64 for one in blinding.parsed(kept.blinders)] == [issuance.blinder]
    assert [registry.regid for registry in ga.registries()] == [issuance.regid]
    assert [registry.regid for registry in gb.registries()] == [issuance.regid]


# --- B4 to B6: the shape of the act, and the refusal everything else rests on ---


async def test_a_group_without_key_state_cannot_issue(first, second, pool, raises_code):
    """B4. A registry is anchored in its issuer's KEL, so a group with no KEL has nowhere to put
    it.

    keripy needs the issuer in ``db.kevers`` before it will look for a seal, so this refusal has
    to come from heti at the top of the ceremony — reaching keripy would produce a retryable
    missing-anchor rather than the fact the caller needs, which is that the group is still
    collecting signatures.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal, _ = await ceremony(alice, bob, witnesses)
    pending = await alice.assemble_group(proposal=proposal, signatures=[], alias="grp")

    with raises_code(errors.PENDING_SIGNATURES):
        pending.propose_issuance(schema=_schema(first), attributes=ATTRS)


async def test_a_member_absent_from_the_roster_cannot_join_an_issuance(
        first, second, third, pool, raises_code):
    """B5. An outsider has no index for a signature to occupy, whatever the event kind.

    Inherited from the inception ceremony unchanged, and asserted here rather than assumed,
    because the acting member for a TEL rite is resolved from the group's ``mhab`` and an
    outsider holds no group at all — a different path to the same refusal.
    """
    ga, _, _ = await grouped(pool, first, second)
    outsider = await third.mint(witnesses=(), toad=0)

    proposal = ga.propose_issuance(schema=_schema(first), attributes=ATTRS)

    with raises_code(errors.NOT_IN_ROSTER):
        outsider.join_group(proposal=proposal)


async def test_an_anchor_sealing_a_digest_the_artifact_does_not_carry_is_refused(
        first, second, pool, raises_code):
    """B6. **[D]** The seal is the binding, so an artifact whose anchor seals something else is
    refused before this member signs it — for each of the two registry events it carries.

    Everything about this tranche's shape — folding the anchor, adopting the artifact's events,
    trusting that a matching ``ixn`` implies a matching ``rip`` and ``bup`` — rests on the
    anchoring event sealing the events that travel beside it. A proposer chooses both, so nothing
    but this check stops a member endorsing an anchor for a digest it never reviewed.

    Each forgery keeps the honest anchor and swaps one event, with the payload naming the swapped
    one and every other event rebuilt to agree with it, which is exactly the artifact a hostile
    proposer would send: every part individually well-formed and correctly signed, so the row
    proves the seal was looked at rather than tripping some other consistency check first.
    """
    ga, gb, _ = await grouped(pool, first, second)
    second.learn_schema(raw=SCHEMA_RAW)
    proposal = ga.propose_issuance(schema=_schema(first), attributes=ATTRS)
    gid, (acdc, rip, bup) = ga.group.aid, _parts(proposal)

    other_rip = messaging.regcept(israid=gid, uuid=Salter().qb64, stamp=nowIso8601())
    other_acdc = _credential(gid, other_rip.said, acdc.sad["s"])
    unsealed_rip = _swapped(first, ga, proposal, acdc=other_acdc, rip=other_rip,
                            bup=_bup(other_rip.said, other_rip.said))
    with raises_code(errors.UNSEALED_PROPOSAL) as caught:
        gb.join(proposal=unsealed_rip)
    assert other_rip.said in caught.value.detail, "the refusal names what was carried"

    other_bup = _bup(rip.said, rip.said)
    with raises_code(errors.UNSEALED_PROPOSAL) as caught:
        gb.join(proposal=_swapped(first, ga, proposal, bup=other_bup))
    assert other_bup.said in caught.value.detail

    assert gb.registries() == (), "nothing was ingested on the way to either refusal"


# --- the forging apparatus, which lives here and never in grouping.py ---


def _substreams(proposal: bytes):
    """The parsed exchange message and its nested substreams, re-serializable."""
    from keri.core import Parser
    from keri.kering import Vrsn_2_0
    from keri.peer.exchanging import serializeParsedSubstream

    dom = Parser(version=Vrsn_2_0).parse(ims=bytearray(_bare(proposal)), framed=True,
                                         processive=False)[0]
    return dom, [serializeParsedSubstream(nest, gvrsn=Vrsn_2_0) for nest in dom.nests]


def _parts(proposal: bytes):
    """The events an issuance or revocation proposal carries behind its anchor, as serders."""
    dom, _ = _substreams(proposal)
    return [nest.serder for nest in dom.nests[1:]]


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


def _nest_of(serder):
    """One unsigned body as a nested CESR substream, the way heti nests registry events."""
    from keri.acdc import ipexing

    return ipexing._normalizeNestedStream(bytes(serder.raw))


def _swapped(box, membership, proposal: bytes, *, acdc=None, rip=None, bup=None, **payload):
    """An issuance proposal with some of its events swapped, under the HONEST anchor.

    The payload is rewritten to name whatever now rides, so the artifact agrees with itself
    everywhere except where a row means it not to; ``payload`` overrides a field outright.
    """
    dom, carried = _substreams(proposal)
    old = _parts(proposal)
    events = [acdc or old[0], rip or old[1], bup or old[2]]
    fields = dict(dom.serder.sad["a"], rd=events[1].said, acdc=events[0].said,
                  rip=events[1].said, bup=events[2].said)
    fields.update(payload)
    return _forged(box._hab(membership.group.aid).mhab, proposal, payload=fields,
                   nests=[carried[0]] + [_nest_of(event) for event in events])


def _credential(issuer: str, regid: str, schema: str, **attributes):
    """A credential on ``regid``, for an artifact that needs one heti's proposer would not build."""
    return messaging.acdcmap(israid=issuer, regid=regid, schema=schema,
                             attribute=dict(ATTRS, **attributes))


def _bup(regid: str, prior: str, *, sn: int = 1, salt: str | None = None, acdc: str = "",
         state: str = ""):
    """A blinded update, from ``salt`` when the row means it to reproduce and a fresh one when
    it means it not to."""
    blid = blinding.blind(salt=salt or blinding.mint(), sn=sn, acdc=acdc, state=state).said
    return messaging.blindate(regid=regid, prior=prior, blid=blid, sn=sn, stamp=nowIso8601())


def _hostile(box, membership, route: str, payload: dict, carried, anchored) -> bytes:
    """A TEL proposal whose anchor really does seal ``anchored`` — signed by this member.

    For the refusals that sit behind the seal check, where a swapped event under the honest
    anchor would be refused as unsealed first. Built the way a proposer heti does not control
    would build it: an interaction event over the events' seals, signed by this member's share of
    the group, and keripy's own exchange around it. The events are deliberately NOT ingested —
    a hostile proposer has no reason to — and the anchor waits in this lockbox's escrow.
    """
    gid = membership.group.aid
    hab = box._hab(gid)
    kever = box._hby.kevers[gid]
    sn = kever.sner.num + 1
    with box._locks.environment:
        hab.interact(data=[issuing.tel_seal(event) for event in anchored],
                     version=kever.serder.pvrsn, kind=kever.serder.kind, framed=True)
    draft = grouping._Draft(hab=hab, route=route, payload=dict(payload), sn=sn,
                            events=tuple(carried))
    return grouping._artifact(grouping.RITES[route], draft, roster=(), rotators=(), sn=sn)


# --- B7 to B15: what a joiner checks before signing an issuance ---


async def test_a_joiner_refuses_an_issuance_whose_salt_it_cannot_open(first, second, pool,
                                                                       raises_code):
    """B7. A member that cannot open the salt cannot tell what the ``bup`` commits to, so it
    signs nothing (@8phxpyt7).

    The forgery strips the sealed copies and leaves everything else honest: the anchor still
    seals the events, the credential still fits its schema, and the update still reproduces from
    the salt the proposer kept. Only the joiner's sight is missing, and that alone refuses.
    """
    ga, gb, _ = await grouped(pool, first, second)
    second.learn_schema(raw=SCHEMA_RAW)
    proposal = ga.propose_issuance(schema=_schema(first), attributes=ATTRS)

    with raises_code(errors.UNOPENED_SALT) as caught:
        gb.join(proposal=_swapped(first, ga, proposal, salts=[]))

    assert gb.member.aid in caught.value.detail, "the refusal names whose keys it tried"
    assert gb.join(proposal=proposal), "the honest proposal opens and is signed"


async def test_a_joiner_refuses_an_issuance_whose_bup_the_salt_does_not_reproduce(
        first, second, pool, raises_code):
    """B8. **[D]** The check that restores what a public ``upd`` gave a joiner for free.

    A ``bup`` names no credential in the clear, so a member could otherwise be asked to anchor
    an update committing to a credential it never saw. Here the joiner's sealed copy opens — to
    a salt the update was never derived from — and the refusal says the update does not commit
    to what the proposal says it does.
    """
    ga, gb, _ = await grouped(pool, first, second)
    second.learn_schema(raw=SCHEMA_RAW)
    proposal = ga.propose_issuance(schema=_schema(first), attributes=ATTRS)
    keys = [verfer.qb64 for verfer in second._hby.kevers[gb.member.aid].verfers]

    misleading = _swapped(first, ga, proposal,
                          salts=list(blinding.sealed(keys=keys, salt=blinding.mint())))

    with raises_code(errors.MISBLINDED_PROPOSAL) as caught:
        gb.join(proposal=misleading)
    assert gb.review(proposal=proposal).said_acdc in caught.value.detail


async def test_an_issuance_naming_another_issuer_is_refused(first, second, pool, raises_code):
    """B9. A credential or a registry inception that names another issuer would have the group
    endorse somebody else's act.

    Both events carry an issuer of their own, and the proposer chooses both, so each is checked
    against the group. The registry forgery rebuilds the credential and the update on the foreign
    registry, so they agree with it and the issuer is the one thing wrong.
    """
    ga, gb, _ = await grouped(pool, first, second)
    second.learn_schema(raw=SCHEMA_RAW)
    proposal = ga.propose_issuance(schema=_schema(first), attributes=ATTRS)
    gid, (acdc, rip, _) = ga.group.aid, _parts(proposal)
    member = ga.member.aid

    with raises_code(errors.WRONG_GROUP) as caught:
        gb.join(proposal=_swapped(first, ga, proposal,
                                  acdc=_credential(member, rip.said, acdc.sad["s"])))
    assert member in caught.value.detail

    foreign = messaging.regcept(israid=member, uuid=Salter().qb64, stamp=nowIso8601())
    with raises_code(errors.WRONG_GROUP):
        gb.join(proposal=_swapped(first, ga, proposal, rip=foreign,
                                  acdc=_credential(gid, foreign.said, acdc.sad["s"]),
                                  bup=_bup(foreign.said, foreign.said)))


async def test_an_issuance_naming_another_registry_is_refused(first, second, pool, raises_code):
    """B10. The credential, the update and the payload each name a registry, and all three have
    to name the one the proposal incepts.

    A credential whose ``rd`` is another registry would be issued into a chain this ceremony is
    not building; a ``bup`` on another registry would update somebody else's chain; and a payload
    naming another registry is the confusion a member in two groups can genuinely meet — every
    one of them well-formed and correctly signed.
    """
    ga, gb, _ = await grouped(pool, first, second)
    second.learn_schema(raw=SCHEMA_RAW)
    proposal = ga.propose_issuance(schema=_schema(first), attributes=ATTRS)
    gid, (acdc, rip, _) = ga.group.aid, _parts(proposal)

    for forged in (
        _swapped(first, ga, proposal, acdc=_credential(gid, A_DIGEST, acdc.sad["s"])),
        _swapped(first, ga, proposal, bup=_bup(A_DIGEST, rip.said)),
        _swapped(first, ga, proposal, rd=A_DIGEST),
    ):
        with raises_code(errors.WRONG_REGISTRY):
            gb.join(proposal=forged)


async def test_malformed_sealed_salts_are_refused_before_anything_reads_them(
        first, second, pool, raises_code):
    """B11. ``salts`` is hostile input, so its shape and its size are bounded where it is read.

    Not a list, a list of something other than ciphers, and more copies than any group has keys
    — the last because every copy costs a decryption attempt per key of the member reading it,
    and nothing hostile gets to choose how many (``grouping.SALTS_LIMIT``).
    """
    ga, gb, _ = await grouped(pool, first, second)
    proposal = ga.propose_issuance(schema=_schema(first), attributes=ATTRS)
    (sealed,) = gb.review(proposal=proposal).salts[:1]

    for salts in ("not a list", [7], [sealed] * (grouping.SALTS_LIMIT + 1)):
        with raises_code(errors.MALFORMED_PROPOSAL):
            gb.review(proposal=_swapped(first, ga, proposal, salts=salts))


async def test_an_issuance_for_a_registry_already_accepted_is_refused(first, second, pool,
                                                                       raises_code):
    """B12. A second act wearing an accepted registry's name is refused by name.

    keripy would allow it silently — a ``rip`` already accepted is idempotent to the engine,
    which is right for a replayed event and wrong for a second issuance, because the caller comes
    away holding the first registry believing it is new. The forgery anchors the landed ``rip``
    again beside a fresh update at the group's next slot, so it is anchorable and sealed and
    refused for the collision alone.
    """
    ga, gb, _ = await grouped(pool, first, second)
    issuance = await issued_jointly(ga, gb, first, second)
    acdc = serdering.SerderACDC(raw=_bare(issuance.acdc))
    rip = _events(issuance.chain)[0]
    fresh = _bup(rip.said, rip.said)
    payload = {"gid": ga.group.aid, "rd": rip.said, "acdc": acdc.said, "rip": rip.said,
               "bup": fresh.said, "salts": []}

    replayed = _hostile(first, ga, grouping.ISSUANCE, payload, [acdc, rip, fresh], [rip, fresh])

    with raises_code(errors.REGISTRY_EXISTS) as caught:
        gb.join(proposal=replayed)
    assert rip.said in caught.value.detail, "the refusal names the registry it collided with"


async def test_issuance_against_a_schema_this_member_does_not_know_is_refused(
        first, second, pool, raises_code):
    """B13. A member that cannot validate what it is being asked to endorse must not endorse it.

    The joining lockbox never learns the schema, so it cannot check that the credential fits the
    shape it claims — and an issuer's signature over a credential it could not validate is exactly
    what `@7wd9j4m4`'s "heti refuses to have issued what it cannot verify" forbids. Refused where
    it can still be acted on, and the remedy is local: learn the schema.
    """
    ga, gb, _ = await grouped(pool, first, second)

    proposal = ga.propose_issuance(schema=_schema(first), attributes=ATTRS)

    with raises_code(errors.UNKNOWN_SCHEMA):
        gb.join(proposal=proposal)


async def test_a_credential_the_joining_member_cannot_validate_is_refused(
        first, second, pool, raises_code):
    """B14. The joiner validates too, and does not take the proposer's word for the shape.

    The proposer already refuses a misfit before circulating one, so reaching this needs an
    artifact a *hostile* proposer would send — one whose credential does not fit the schema it
    names. The credential is carried and not sealed, so swapping it leaves the anchor honest; the
    schema check comes before the salt check, so this refuses for the misfit itself. Both members
    validating is the point: an issuer's signature is the group's, and every member is one of
    the issuers.
    """
    ga, gb, _ = await grouped(pool, first, second)
    schema = _schema(first, second)
    proposal = ga.propose_issuance(schema=schema, attributes=ATTRS)
    rip = _parts(proposal)[1]
    misfit = messaging.acdcmap(israid=ga.group.aid, regid=rip.said, schema=schema,
                               attribute={"name": 314})

    with raises_code(errors.SCHEMA_MISMATCH):
        gb.join(proposal=_swapped(first, ga, proposal, acdc=misfit))


async def test_a_proposal_short_of_its_substreams_is_malformed(first, second, pool,
                                                               raises_code):
    """B15. A TEL route needs its registry events nested, and an artifact without them is
    unreadable — for an issuance and for a revocation alike.

    Fails closed *before* anything is described, because a read model built over absent substreams
    would have to invent the fields it could not find — and a screen would render the invention.
    """
    ga, gb, _ = await grouped(pool, first, second)
    issuance = await issued_jointly(ga, gb, first, second)
    revocation = ga.propose_revocation(said=issuance.said)
    # The peer proposes the issuance, since this member now holds an act at the next slot.
    fresh = gb.propose_issuance(schema=_schema(first, second), attributes={"name": "Grue"})

    for proposal, hab, kept in ((revocation, first._hab(ga.group.aid).mhab, 1),
                                (fresh, second._hab(gb.group.aid).mhab, 3)):
        stripped = _forged(hab, proposal, nests=_substreams(proposal)[1][:kept])
        with raises_code(errors.MALFORMED_PROPOSAL):
            ga.review(proposal=stripped)


# --- B16 to B21: what the proposing verbs refuse ---


async def test_a_credential_that_misfits_its_schema_is_refused_before_anything_anchors(
        first, second, pool, raises_code):
    """B16. The proposer validates its own credential, so a misfit never reaches the wire."""
    ga, _, _ = await grouped(pool, first, second)

    with raises_code(errors.SCHEMA_MISMATCH):
        ga.propose_issuance(schema=_schema(first), attributes={"name": 314})

    assert ga.registries() == (), "nothing was ingested on the way to the refusal"


async def test_a_group_cannot_propose_an_offsetless_credential(first, second, pool,
                                                                raises_code):
    ga, _, _ = await grouped(pool, first, second)
    schema = first.learn_schema(raw=_dated_schema())

    with raises_code(errors.SCHEMA_MISMATCH):
        ga.propose_issuance(schema=schema, attributes={"validFrom": OFFSETLESS})

    assert ga.registries() == ()


async def test_the_group_path_opens_the_same_two_rules_doors(first, second, pool):
    """@6lqnrpkh's second half. ``grouping.propose_issuance`` carried the identical Mapping guard
    the lone issuer's path did, so a group could not jointly issue what a single issuer now can.
    heti issuing `sedi-age` alone but not together is the adjudicated-requirement-never-implemented
    gap @9fnfvyhh names, arrived at by omission rather than by anybody deciding it.

    One proposal, through the door that derives rather than the one that is told, because a
    second ``propose_issuance`` from the same member is refused as a diverged act (`B19`).
    Deriving is the stronger row of the two anyway: reaching ``RULES_SAID`` from the text proves
    the group path resolves through the same ``_ruled`` the solo path does, and the convergence of
    the two doors is pinned on the solo path where both can be built.
    """
    ga, gb, _ = await grouped(pool, first, second)

    issuance = await issued_jointly(ga, gb, first, second, rules=dict(RULES), compact_rules=True)

    assert serdering.SerderACDC(raw=_bare(issuance.acdc)).sad["r"] == RULES_SAID


async def test_the_group_path_refuses_a_rules_said_that_is_not_a_digest(first, second, pool,
                                                                        raises_code):
    """The fail-closed half reaches the ceremony too, and one artifact earlier than it would on
    the solo path: a group never circulates a proposal its own members would have to reject."""
    ga, _, _ = await grouped(pool, first, second)
    schema = _schema(first)

    with raises_code(errors.MALFORMED_RULES):
        ga.propose_issuance(schema=schema, attributes=ATTRS, rules="not a said")
    with raises_code(errors.MISSAIDED_RULES):
        ga.propose_issuance(schema=schema, attributes=ATTRS,
                            rules={**RULES, "d": A_DIGEST}, compact_rules=True)

    assert ga.registries() == (), "neither refusal ingested anything"


async def test_the_proposing_verbs_refuse_arguments_of_the_wrong_shape(first, second, pool,
                                                                       raises_code):
    """B17. The calling programmer's mistakes, caught before anything is derived or written —
    and, for revocation, the credential has to be one the group retains as issued."""
    ga, _, _ = await grouped(pool, first, second)
    schema = _schema(first)

    with pytest.raises(TypeError):
        ga.propose_issuance(schema=schema, attributes="not a mapping")
    for wrong in (b"bytes", 7):
        with pytest.raises(TypeError):
            ga.propose_issuance(schema=schema, attributes=ATTRS, stamp=wrong)
        with pytest.raises(TypeError):
            ga.propose_revocation(said=A_DIGEST, stamp=wrong)
    with pytest.raises(TypeError):
        ga.propose_revocation(said=object())
    # A str is no longer the wrong shape for rules (@6lqnrpkh) — it is the compacted rules
    # section — so what stays a TypeError here is a type that is neither door, and a
    # compact_rules that is not a bool.
    with pytest.raises(TypeError):
        ga.propose_issuance(schema=schema, attributes=ATTRS, rules=[("usage", "binding")])
    with pytest.raises(TypeError):
        ga.propose_issuance(schema=schema, attributes=ATTRS, rules=dict(RULES),
                            compact_rules="yes")

    with raises_code(errors.NOT_RETAINED):
        ga.propose_revocation(said=A_DIGEST)
    assert ga.registries() == ()


async def test_a_group_whose_member_keys_outnumber_the_bound_cannot_propose(
        first, second, pool, raises_code, monkeypatch):
    """B18. The proposer holds itself to the bound its joiners enforce.

    A proposal carries one sealed copy of the salt per member key, and joiners refuse more than
    ``SALTS_LIMIT``, so a group that large could only ever circulate proposals nobody would sign.
    Reaching the real bound takes sixty-five single-key members (heti refuses a multi-key member
    at inception), so the bound is lowered below this two-member group instead; the comparison is
    the same one.
    """
    ga, _, _ = await grouped(pool, first, second)
    schema = _schema(first)
    monkeypatch.setattr(grouping, "SALTS_LIMIT", 1)

    with raises_code(errors.MALFORMED_PROPOSAL) as caught:
        ga.propose_issuance(schema=schema, attributes=ATTRS)

    assert "2 member keys" in caught.value.detail
    assert ga.registries() == (), "refused before anything was ingested or anchored"


async def test_two_acts_at_one_slot_are_refused_whatever_their_kinds(first, second, pool,
                                                                     raises_code):
    """B19. **[D]** The fork does not care what kind of act it is, so neither does the refusal.

    Two proposals are built at the same point in the group's key history, so a member would sign
    both and the signatures would scatter across two events under one identifier with nothing to
    reconcile them — the fault ``DIVERGED_ROTATION`` exists to prevent, reached through a door
    nobody was watching. Two issuances collide (each mints its own registry, so they are always
    different events), and an issuance and a revocation collide in both orders, because a check
    that only fires one way round is half a check.
    """
    ga, gb, _ = await grouped(pool, first, second)
    issuance = await issued_jointly(ga, gb, first, second)
    schema = _schema(first, second)

    mine = ga.propose_issuance(schema=schema, attributes={"name": "Grue"})
    with raises_code(errors.DIVERGED_ACT) as caught:
        ga.propose_issuance(schema=schema, attributes={"name": "Grue"})
    assert ga.review(proposal=mine).said in caught.value.detail, (
        "the refusal names the act this member has already signed — the anchoring event's own "
        "SAID, because that is what the caller then acts on"
    )
    assert caught.value.retryable is False, "nothing repairs a proposal already in circulation"
    with raises_code(errors.DIVERGED_ACT):
        ga.propose_revocation(said=issuance.said)

    # And the other way round, on the peer's lockbox, which is still clean.
    gb.propose_revocation(said=issuance.said)
    with raises_code(errors.DIVERGED_ACT):
        gb.propose_issuance(schema=schema, attributes={"name": "Grue"})


async def test_a_member_holding_its_own_proposal_can_still_join_the_peers(
        first, second, pool):
    """B20. **[D]** The refusal is on ORIGINATING an act, and joining one stays open — on purpose.

    Written as the positive case because the negative one was measured to be wrong. Gating the
    receiving end too meant a member holding its own proposal could not join a peer's act at the
    same slot, so two members who each proposed independently — the ordinary way a collision
    arises — could neither proceed nor retreat, and a two-of-two group was stuck permanently. That
    is a worse liveness failure than the scattering it was meant to prevent, and keripy already
    bounds the scattering: it accepts whichever event meets the threshold and escrows the other,
    rather than admitting both.
    """
    ga, gb, _ = await grouped(pool, first, second)
    schema = _schema(first, second)

    ga.propose_issuance(schema=schema, attributes=ATTRS)  # this member's own act at the next slot
    theirs = gb.propose_issuance(schema=schema, attributes={"name": "Grue"})

    issuance = await jointly(gb, ga, theirs)

    assert issuance.acdc, "the group moved, despite this member holding a proposal of its own"
    assert ga.group.key_state.sn == gb.group.key_state.sn, "and both members are at the same place"


async def test_a_proposal_overtaken_by_another_act_is_refused(first, second, pool,
                                                              raises_code):
    """B21. An anchor that no longer follows the group's latest event can never be accepted.

    A proposal is built, something else settles under the same group, and the proposal is now
    addressed to a place in the key history that has been filled. The overtaking act is proposed
    by the PEER, because this member is gated on originating a second act at an occupied slot.
    Refused where it can still be acted on, rather than escrowed forever.
    """
    ga, gb, _ = await grouped(pool, first, second)
    schema = _schema(first, second)

    stale = ga.propose_issuance(schema=schema, attributes=ATTRS)
    await jointly(gb, ga, gb.propose_issuance(schema=schema, attributes={"name": "Grue"}))

    with raises_code(errors.WRONG_PRIOR):
        ga.join(proposal=stale)


# --- B22 to B27: what a joint act leaves retained, and resuming it ---


async def test_a_jointly_issued_credential_is_retained_under_the_group(first, second, pool):
    """B22. **[D]** The group is who issued it, so the group is who keeps it (@8qjtuw68).

    Filed under the GROUP's identifier inside each member's own lockbox, because there is no
    group lockbox to file it in and a member's personal listing is what facet isolation exists to
    keep separate (@3v6pr7st). So both members end up holding their own copy under one shared
    identifier, and neither of them holds it as an issuance of their own.

    The retained bytes are checked by re-verifying rather than by looking at them, which is the
    only test that says the evidence is *good* evidence: a chain that did not attest the
    credential would satisfy every equality here and fail the recheck.
    """
    ga, gb, _ = await grouped(pool, first, second)

    issuance = await issued_jointly(ga, gb, first, second)

    for facet in (ga, gb):
        (kept,) = facet.credentials(role=produce.ISSUED)
        assert kept.said == issuance.said
        assert kept.issuer == ga.group.aid, "the group issued it, and the entry reads the bytes"
        assert kept.acdc == issuance.acdc
        assert kept.tel == issuance.chain, "the chain as it was handed over"
    assert ga.member.credentials() == () and gb.member.credentials() == (), (
        "a group's credential never lands in a member's own listing"
    )

    verdict = await ga.recheck(said=issuance.said, recency=60)
    assert verdict.state == "issued" and verdict.registry == issuance.regid

    # Forgetting is local and needs no authority: one member's lockbox drops its copy, and the
    # other member's copy is untouched, since each keeps its own (@368skmjs).
    ga.forget(said=issuance.said)
    assert ga.credentials(role=produce.ISSUED) == ()
    assert [kept.said for kept in gb.credentials(role=produce.ISSUED)] == [issuance.said]


async def test_an_issuance_short_of_signatures_is_retained_nowhere(first, second, pool):
    """B23. Retention waits for the act to land, so no listing shows an uncommitted credential.

    ``assemble`` hands back through the same ``yielded`` hook on paths that are not an act at all.
    Keeping the credential on those would be worse than premature: ``Registry.chain()`` returns
    settled events, so what was kept would be evidence that could not verify. The registry IS
    listed, deliberately — deriving is what ingests, because heti runs its own events through the
    verifier it ships before it will endorse them (@7wd9j4m4), and a registry short of its anchor
    exists the way a minted facet short of its receipts exists (@0jqunqv7).
    """
    ga, _, _ = await grouped(pool, first, second)
    before = ga.group.key_state.sn

    issuance = await ga.assemble(
        proposal=ga.propose_issuance(schema=_schema(first, second), attributes=ATTRS),
        signatures=[], timeout=8.0,
    )

    assert ga.group.key_state.sn == before, "the anchoring ixn is escrowed, not in the key history"
    assert issuance.chain == _GENUS, "no TEL event is accepted while the anchor is unaccepted"
    assert ga.credentials() == (), "nothing is kept for an act the group has not committed to"
    assert [registry.regid for registry in ga.registries()] == [issuance.regid]


async def test_a_joint_revocation_renews_the_groups_retained_chain(
        first, second, pool, raises_code):
    """B24. Revoking grows the chain the group keeps, for @7rq9hqn7's reason one artifact along.

    A joint revocation is more evidence about a credential the group already holds rather than a
    judgment about it, so the chain it grew from is replaced by the chain it grew into. Without
    that, the group's own recheck would go on telling it that its own credential still stands.
    """
    ga, gb, _ = await grouped(pool, first, second)
    issuance = await issued_jointly(ga, gb, first, second)

    revocation = await jointly(ga, gb, ga.propose_revocation(said=issuance.said))

    for facet in (ga, gb):
        (kept,) = facet.credentials(role=produce.ISSUED)
        assert kept.tel == revocation.chain, "the chain it grew into, not the one it grew from"
    with raises_code(errors.ACDC_REVOKED):
        await ga.recheck(said=issuance.said, recency=60)


async def test_a_revocation_short_of_signatures_leaves_the_retained_chain_alone(
        first, second, pool):
    """B25. B23's guarantee for the other half: a revocation nobody finished revokes nothing here.

    The group's own recheck is the assertion that matters, because it is the one a person reaches
    through. Renewal is deliberately *unguarded*, unlike retention on the issuance path, so this
    row is what says the unguarded form is safe: ``Registry.chain()`` returns settled events, so
    an unfinished revocation renews the retained chain with the chain already retained.
    """
    ga, gb, _ = await grouped(pool, first, second)
    issuance = await issued_jointly(ga, gb, first, second)

    await ga.assemble(proposal=ga.propose_revocation(said=issuance.said),
                      signatures=[], timeout=8.0)

    (kept,) = ga.credentials(role=produce.ISSUED)
    assert kept.tel == issuance.chain, "the chain it was issued with, ungrown"
    assert (await ga.recheck(said=issuance.said, recency=60)).state == "issued"


async def test_assembling_the_same_issuance_twice_issues_one_credential(first, second, pool):
    """B26. Re-runnable, for an issuance as much as for an inception.

    Assembling again with whatever signatures are in hand IS resuming (`@7eqlgph8`), so a second
    assembly of a landed issuance finds the act already in the key history: the refusals that
    would stop a fresh act stand down, the member reads the salt it already keeps rather than
    opening the sealed copies again, and one credential is left behind.
    """
    ga, gb, _ = await grouped(pool, first, second)
    proposal = ga.propose_issuance(schema=_schema(first, second), attributes=ATTRS)
    signature = gb.join(proposal=proposal)

    once = await ga.assemble(proposal=proposal, signatures=[signature], timeout=8.0)
    settled = ga.group.key_state.sn
    twice = await ga.assemble(proposal=proposal, signatures=[signature], timeout=8.0)

    credential = serdering.SerderACDC(raw=_bare(once.acdc))
    assert isinstance(once.said, str) and once.said == credential.said
    assert (twice.said, twice.acdc, twice.blinder) == (once.said, once.acdc, once.blinder)
    assert once.chain == twice.chain, "the chain did not grow on the second assembly"
    assert ga.group.key_state.sn == settled, "resuming a settled act writes no second anchor"
    assert [row for row in first.pending() if row.aid == ga.group.aid] == [], \
        "resuming signed a second anchoring event over the same seal (tick 4wur)"
    assert len(ga.credentials(role=produce.ISSUED)) == 1


async def test_assembling_the_same_revocation_twice_revokes_once(first, second, pool):
    """B27. Resuming a landed revocation: the chain says revoked already, so there is nothing
    left to refuse, and nothing is written a second time."""
    ga, gb, _ = await grouped(pool, first, second)
    issuance = await issued_jointly(ga, gb, first, second)
    proposal = gb.propose_revocation(said=issuance.said)
    signature = ga.join(proposal=proposal)

    once = await gb.assemble(proposal=proposal, signatures=[signature], timeout=8.0)
    settled = gb.group.key_state.sn
    twice = await gb.assemble(proposal=proposal, signatures=[signature], timeout=8.0)

    assert once.chain == twice.chain and len(_events(once.chain)) == 3
    assert gb.group.key_state.sn == settled, "resuming a settled act writes no second anchor"
    assert [row for row in second.pending() if row.aid == gb.group.aid] == []


async def test_resuming_a_revocation_that_names_another_credential_is_refused(
        first, second, pool, raises_code):
    """B27's edge (codex on #56). Resuming stands the fresh-act refusals down, but not the check
    of which credential the landed update revokes: the payload names it and the blinded update
    does not, so a replay of a settled revocation naming a sibling credential would report the
    sibling revoked and renew its retained chain with this one's."""
    ga, gb, _ = await grouped(pool, first, second)
    issuance = await issued_jointly(ga, gb, first, second)
    sibling = await issued_jointly(ga, gb, first, second)
    proposal = gb.propose_revocation(said=issuance.said)
    signature = ga.join(proposal=proposal)
    await gb.assemble(proposal=proposal, signatures=[signature], timeout=8.0)
    dom, carried = _substreams(proposal)
    replay = _forged(second._hab(gb.group.aid).mhab, proposal,
                     payload=dict(dom.serder.sad["a"], acdc=sibling.said), nests=carried)

    with raises_code(errors.MISBLINDED_PROPOSAL):
        await gb.assemble(proposal=replay, signatures=[signature], timeout=8.0)
    kept = {row.said: row.tel for row in gb.credentials(role=produce.ISSUED)}
    assert kept[sibling.said] == sibling.chain, "the sibling's retained chain is untouched"
    assert (await gb.recheck(said=sibling.said, recency=60)).state == "issued"


async def test_resuming_a_revocation_whose_update_follows_no_event_of_this_registry_is_refused(
        first, second, pool, raises_code, monkeypatch):
    """B27's other edge (codex on #56). On resume the blinded update is checked against its own
    prior, so that prior has to be an accepted event of this registry: one from a sibling's
    chain, or one this lockbox never saw, refuses by name rather than vouching for the update or
    crashing. Honest members never anchor such an update, so the landed state is stood in for
    and the guard is asked directly."""
    ga, gb, _ = await grouped(pool, first, second)
    issuance = await issued_jointly(ga, gb, first, second)
    sibling = await issued_jointly(ga, gb, first, second)
    described = gb.review(proposal=gb.propose_revocation(said=issuance.said))
    salt = blinding.salt(lockbox=second, aid=gb.group.aid, regid=described.regid)
    sibling_head = _events(sibling.chain)[-1]
    monkeypatch.setattr(grouping, "_resuming", lambda lockbox, described: True)
    monkeypatch.setattr(grouping, "_demand_sealed", lambda described, carried: None)

    for prior, sn in ((sibling_head.said, 2), (A_DIGEST, 2)):
        bup = _bup(described.regid, prior, sn=sn, salt=salt, acdc=issuance.said,
                   state="revoked")
        forged = dataclasses.replace(described, events=[bup], bup=bup.said)
        with raises_code(errors.MISBLINDED_PROPOSAL):
            grouping._demand_revocation(gb.member, forged, None)


# --- B28 to B31: revocation, from both ends ---


async def test_revoking_a_credential_twice_is_refused(first, second, pool, raises_code):
    """B28. Revocation is terminal, so the chain gains nothing after it — refused at the
    proposing end from either member."""
    ga, gb, _ = await grouped(pool, first, second)
    issuance = await issued_jointly(ga, gb, first, second)
    await jointly(gb, ga, gb.propose_revocation(said=issuance.said))

    for membership in (ga, gb):
        with raises_code(errors.ALREADY_REVOKED):
            membership.propose_revocation(said=issuance.said)


async def test_a_revocation_reads_its_registry_off_the_groups_retained_copy(
        first, second, pool, raises_code):
    """B29. A revocation names a credential, and the registry comes from what the group keeps.

    So the retained copy is the authority, and each way it can fail to lead to a registry this
    group can revoke on is refused by name: a credential with no registry at all (a direct one,
    sealed in the issuer's KEL, has no state to change), a credential naming a registry the group
    never incepted, and a registry whose salt this member no longer holds. A group never issues
    either of the first two, so they are kept here directly, which is what a lockbox carried
    across a bug or a hand edit would hold.
    """
    ga, gb, _ = await grouped(pool, first, second)
    gid, schema = ga.group.aid, _schema(first, second)
    direct = messaging.acdcmap(israid=gid, schema=schema, attribute=ATTRS)
    foreign = _credential(gid, A_DIGEST, schema, name="Grue")
    for acdc in (direct, foreign):
        credentials.keep(lockbox=first, aid=gid, role="issued", acdc=_GENUS + acdc.raw, tel=None)

    with raises_code(errors.NO_REGISTRY):
        ga.propose_revocation(said=direct.said)
    with raises_code(errors.WRONG_REGISTRY):
        ga.propose_revocation(said=foreign.said)

    issuance = await issued_jointly(ga, gb, first, second)
    blinding.store(reger=first._reger).salts.rem(keys=(gid, issuance.regid))
    with raises_code(errors.NO_REGISTRY_SALT):
        ga.propose_revocation(said=issuance.said)


async def test_a_joiner_refuses_a_revocation_whose_bup_does_not_revoke(
        first, second, pool, raises_code):
    """B30. **[D]** The revocation's update is checked against the revoked state, as the
    issuance's is against issued.

    A revocation proposal carries no salt, since every member holds it, and the update names
    nothing in the clear. The forgery here is anchored for real — the anchor seals exactly the
    update that rides — and blinds ``issued`` again at the next sequence number: an act that
    would commit the group to something other than what the proposal says it is.
    """
    ga, gb, _ = await grouped(pool, first, second)
    issuance = await issued_jointly(ga, gb, first, second)
    gid, rip, head = ga.group.aid, *_events(issuance.chain)
    salt = blinding.held(lockbox=first, aid=gid, regid=issuance.regid)
    reissued = _bup(rip.said, head.said, sn=2, salt=salt, acdc=issuance.said, state="issued")
    payload = {"gid": gid, "rd": rip.said, "acdc": issuance.said, "bup": reissued.said}

    forged = _hostile(first, ga, grouping.REVOCATION, payload, [reissued], [reissued])

    with raises_code(errors.MISBLINDED_PROPOSAL) as caught:
        gb.join(proposal=forged)
    assert "revoked" in caught.value.detail


async def test_a_joiner_without_the_registrys_salt_cannot_check_a_revocation(
        first, second, pool, raises_code):
    """B31. A member that cannot derive the revoked state's blinder cannot see what it signs.

    Every member that joined the issuance keeps the salt, so a joiner without it is one whose
    lockbox lost it — and the refusal is by name rather than a crash on an absent salt, because
    the remedy (recover the lockbox, or let a member who holds it carry the act) is the caller's.
    """
    ga, gb, _ = await grouped(pool, first, second)
    issuance = await issued_jointly(ga, gb, first, second)
    blinding.store(reger=second._reger).salts.rem(keys=(gb.group.aid, issuance.regid))

    with raises_code(errors.NO_REGISTRY_SALT):
        gb.join(proposal=ga.propose_revocation(said=issuance.said))


# --- what the bytes must be, and the direct path a group may not take ---


async def test_the_registry_verbs_refuse_what_is_not_bytes_and_what_does_not_parse(
        first, second, pool, raises_code):
    """B32. Fail closed on anything unreadable, and refuse a non-bytes proposal as a TypeError.

    ``RITES`` is a lookup rather than a test, so a route heti does not read has no entry and lands
    here beside every other unreadable proposal — which is what keeps the TEL routes from needing
    a failing branch each.
    """
    ga, gb, _ = await grouped(pool, first, second)

    with raises_code(errors.MALFORMED_PROPOSAL):
        gb.review(proposal=b"-_AAABAAnot a registry proposal at all")
    with pytest.raises(TypeError):
        gb.review(proposal="not bytes")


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
    from heti.anchored.produce import facets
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
    with raises_code(facets.GROUP_SINGLE_SIGNATURE):
        alias.exchange(route="/overture/receipt", recipient=ga.group.aid, attributes={})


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


# --- the queue, while a group TEL act is in flight ---


async def test_the_queue_survives_a_group_tel_act_in_flight(pool, first, second):
    """`pending` must not crash while a group issuance or revocation ceremony is half-done.

    Every group TEL act anchors with an INTERACTION event, so between proposing and full assembly
    there is a partially-signed `ixn` in the escrow. `_rotation` reads that escrow at `sn + 1` and
    took `kt` and `k` off whatever it found — fields only an ESTABLISHMENT event carries — so the
    queue raised `KeyError` at precisely the moment it exists for.

    It is worse than a wrong answer: `run_line` catches `BakoboError` and nothing else, so the
    exception escapes and takes a real REPL session down with it. A person half-way through the
    ceremony, typing the one command that tells them what is in flight, loses their session.

    Found 2026-08-18 by the demo, adding a `pending` screen to the multisig act.
    """
    ga, _, _ = await grouped(pool, first, second)

    await ga.assemble(proposal=ga.propose_issuance(schema=_schema(first), attributes=ATTRS),
                      signatures=[], timeout=8.0)

    rows = first.pending()

    assert all(row.act != MULTISIG_ROTATION for row in rows), \
        "an interaction event is not a rotation, and reading `kt` off one raises"


async def test_a_group_tel_act_in_flight_gets_its_own_row(pool, first, second):
    """An issuance or revocation the group has not finished signing is *in flight*, and the
    queue's whole job is to show what is.

    It is not a rotation and cannot borrow that row: an interaction event carries no key list
    and no threshold of its own, so how many signatures are needed and who still owes one come
    from the group's KEY STATE rather than from the event. That difference is why this is a
    fourth kind rather than a widened third — which `pending.py`'s own docstring anticipated.
    """
    ga, gb, _ = await grouped(pool, first, second)

    await ga.assemble(proposal=ga.propose_issuance(schema=_schema(first), attributes=ATTRS),
                      signatures=[], timeout=8.0)

    (row,) = [waiting for waiting in first.pending() if waiting.aid == ga.group.aid]
    assert row.act == MULTISIG_ANCHOR
    assert (row.held, row.needed) == (1, 2), "one member has signed, two are needed"
    assert row.missing == (gb.member.aid,), "and the queue names who still owes one"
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
    schema = first.learn_schema(raw=_raw())
    second.learn_schema(raw=_raw())

    issuance = await jointly(ga, gb, ga.propose_issuance(
        schema=schema, attributes={"awardName": "Widget of the Year"}))

    block = serdering.SerderACDC(raw=_bare(issuance.acdc)).sad["a"]
    assert block["u"], "the nonce the schema offers a slot for"
    assert block["d"] and _derives(block), "and the block SAID, derived from its contents"


async def test_a_group_refuses_to_propose_under_a_draft_07_schema(first, second, pool,
                                                                  raises_code):
    """@5ygc8ygm at the group door: the proposer refuses before circulating anything."""
    from .test_schema_dialect import DRAFT_07, _schemer

    ga, _, _ = await grouped(pool, first, second)
    raw = _schemer(**{"$schema": DRAFT_07}).raw
    schema = [lockbox.learn_schema(raw=raw) for lockbox in (first, second)][0]

    with raises_code(errors.SCHEMA_DIALECT):
        ga.propose_issuance(schema=schema, attributes=ATTRS)
