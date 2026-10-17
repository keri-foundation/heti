"""The group ceremony over an IPEX grant: handing a jointly issued credential to an outsider.

The fifth instantiation of one ceremony (`@7hdrt8ng`, tick `2qbd`), and the first whose output is
an artifact for somebody **outside** the group. Three facts shape every row here, and each was
measured against the pinned fork on 2026-08-19 rather than assumed.

**A grant has no key history to land in.** Every other rite commits an event — an inception, a
rotation, or an anchoring interaction event that seals a TEL act — and the store is what says
whether it landed. A grant is an ``exn`` that exists only in flight between two parties, so the
only thing that can bind it to the group is a signature carried on the message. That is the whole
reason this ceremony collects **attachments** rather than committing anything, and it is
emphatically **not** how a group issues an ACDC: on that path nobody signs the credential or the
registry events at all — keripy's registry events are unsigned and anchor-authenticated — and the
authority comes from the anchor landing in the group's key history.

**The body is adopted verbatim, because it cannot be re-derived.** ``exchange`` stamps a ``dt``, so
two members independently building a grant over one credential produce different bytes. The
symmetry @7eqlgph8 gets from a group identifier being a pure function of its configuration is
therefore unavailable here, and the proposer's exn is what every joiner signs. What makes that safe
is that the bytes a member signs are the bytes ``review`` showed them — there is nothing between the
consent and the commitment for a seal to have to bridge.

**Whether it is finished is asked of the consume half.** ``resolve.satisfied_by`` against the
group's current key state is what the recipient will run, and it is what this ceremony runs, so
heti never calls a signature set complete except by the test a stranger applies. `J2` is the row
that gives that teeth: one member's signature alone cannot be receipted, so ``admit`` holds it and
completes the ceremony when the co-signer's copy arrives (@029hw48g).

**The grant carries what the recipient needs to read the state.** A group's credential sits in a
registry of its own whose state is blinded (@8phxpyt7), and every member keeps the registry's salt
under the group. So the grant a member proposes carries ``a.blinders``, derived from that salt,
and — because the group issued the credential and the recipient is its issuee — ``a.sealed``, the
salt sealed to the recipient's current keys (@0ky6uwqz). Sealing to those keys means the proposer
has to have gathered the recipient's KEL before proposing, which is the one introduction these
rows make that the public registry model never needed (`J1`).
"""

import asyncio

import pytest
from keri.acdc import ipexing
from keri.core import Counter, Parser, serdering
from keri.kering import Version, Vrsn_2_0

from heti.anchored import produce
from heti.anchored.produce import errors

from .test_grouping import ceremony, first, members, pool, second, third  # noqa: F401
from heti.anchored.produce import blinding

from .test_group_registry import A_DIGEST, grouped, jointly, witness_oobi
from .test_registries import SCHEMA_RAW

_GENUS = bytes(Counter.makeGVC(version=Version))


def _bare(pinned: bytes) -> bytes:
    return pinned[len(_GENUS):] if pinned.startswith(_GENUS) else pinned


def _parsed(artifact: bytes):
    """One grant artifact, parsed the way a recipient parses it."""
    return Parser(version=Vrsn_2_0).parse(
        ims=bytearray(_bare(artifact)), framed=True, processive=False,
    )[0]


def _sigers(artifact: bytes, gid: str):
    """Every indexed signature the artifact carries for the group, in the order it carries them."""
    dom = _parsed(artifact)
    return [siger for prefixer, _, _, sigers in dom.tsgs
            if prefixer.qb64 == gid for siger in sigers]


def _nested(acdc: bytes) -> bytes:
    """One artifact in the form a grant nests it in.

    The substreams travel base64-encoded, so the credential's own bytes never appear verbatim in
    the artifact — a forgery has to be built against the encoded form or it silently changes
    nothing, which is what the `swap happened` assertion in `J7` is there to catch.
    """
    return ipexing._normalizeNestedStream(_bare(acdc))


def _acting(box, group) -> str:
    """The member this lockbox signs as, which is who its endorsement is indexed against."""
    return box._hab(group.group.aid).mhab.pre


def _members(box, group) -> tuple[str, ...]:
    """The group's roster, in the order signature indices are counted against."""
    return tuple(box._hby.habs[group.group.aid].smids)


def _said(issuance) -> str:
    """The credential's own SAID, read off the issued bytes."""
    return serdering.SerderACDC(raw=_bare(issuance.acdc)).said


@pytest.fixture
async def outsider(tmp_path, passcode, pool, recovery):
    """Somebody who was never in the ceremony, with a facet of their own to admit as.

    Not a member and not a contact of either member at the start — the whole point of the tranche
    is that a credential a group issued can reach somebody who gathers the group's key history for
    themselves and knows nothing else about it.
    """
    with produce.Lockbox.create(path=str(tmp_path / "outsider"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as opened:
        witnesses = tuple([await opened.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
        yield opened, await opened.mint(witnesses=witnesses, toad=2, alias="carol")


async def _conveyable(ga, gb, first, second, issuee, *, name="Zork"):
    """One credential issued jointly to ``issuee``, in a registry of its own.

    ``issuee`` is a facet or an AID. A facet in another lockbox is introduced to the proposer's
    first, because a grant to a credential's issuee seals the registry's salt to the issuee's
    current keys (@0ky6uwqz), and the proposer can only read those off a KEL it holds.

    ``name`` varies so two credentials issued in one row differ in content as well as in
    registry, and stays four letters so they are the same size (`J7`).
    """
    schema = first.learn_schema(raw=SCHEMA_RAW)
    second.learn_schema(raw=SCHEMA_RAW)
    aid = issuee if isinstance(issuee, str) else issuee.aid
    if not isinstance(issuee, str) and aid not in first._hby.kevers:
        await first.add_other(oobi=issuee.oobis[0])
    return await jointly(ga, gb, ga.propose_issuance(
        schema=schema, attributes={"name": name}, issuee=aid,
    ))


async def _reachable(box, pool, gid, witnesses):
    """What an outsider needs before it can judge anything the group signed: the group's KEL."""
    box.learn_schema(raw=SCHEMA_RAW)
    await box.add_other(oobi=witness_oobi(pool, gid, witnesses[0]))


# --- J1 to J2: the headline, and the row that says the ceremony is necessary ---


async def test_an_outsider_admits_a_credential_the_group_granted(first, second, pool, outsider):
    """J1. **[D]** The claim the whole tranche exists to make, end to end.

    Two people hold one identifier; it issues a credential jointly; it grants that credential to
    somebody who was never part of any of it; and that person takes it up and it verifies. Read
    through ``admit`` rather than ``verify_acdc``, because admit is the only path that can make a
    presenter claim at all — and the presenter here is the **group**, proven against its current
    key state, which is exactly what one member's signature could never establish.
    """
    box, carol = outsider
    ga, gb, witnesses = await grouped(pool, first, second)
    issuance = await _conveyable(ga, gb, first, second, carol)
    await _reachable(box, pool, ga.group.aid, witnesses)

    proposal = ga.propose_grant(recipient=carol.aid, said=_said(issuance))
    signature = gb.join(proposal=proposal)
    conveyed = await ga.assemble(proposal=proposal, signatures=[signature], timeout=8.0)

    assert conveyed.complete, "two of two signed it, so it is a grant somebody can act on"
    salt = blinding.held(lockbox=first, aid=ga.group.aid, regid=issuance.regid)
    carried = _parsed(conveyed.grant).serder.sad["a"]
    assert carried["blinders"] == [issuance.blinder] == [
        blinding.blind(salt=salt, sn=1, acdc=_said(issuance), state="issued").qb64], \
        "the disclosure, derived from the salt the group holds"
    assert carried["sealed"], "and the salt itself, sealed to its issuee's keys"
    result = await carol.admit(grant=conveyed.grant, recency=60)

    assert result.presenter == ga.group.aid, "the GROUP conveyed it, not either member"
    assert result.verdict.said == _said(issuance)
    assert result.verdict.state == "issued", "read with no blinders= argument at all"
    (kept,) = carol.credentials(role=produce.HELD)
    assert kept.said == _said(issuance), "carol is its issuee, so she keeps it"
    assert blinding.held(lockbox=box, aid=carol.aid, regid=issuance.regid) == salt, \
        "and she opened the salt, so the registry's later state is hers to read"


async def test_a_grant_one_member_signed_alone_is_held_and_completed_by_the_next(
        first, second, pool, outsider):
    """J2. **[D]** The row that makes J1 mean something (@029hw48g, was: refused outright).

    A group's grant signed by one member satisfies no verifier, so it cannot be receipted — but
    it is not a fault either, and refusing it made the normal path an exception path. A group
    signing on separate devices produces exactly this artifact, and the recipient's job is to
    wait. So it is **held**: escrowed against the sender's current key state, and completed when
    the co-signer's copy of the same message arrives. Nothing is receipted and nothing is kept
    until the threshold is met, which is what makes holding safe rather than credulous.
    """
    box, carol = outsider
    ga, gb, witnesses = await grouped(pool, first, second)
    issuance = await _conveyable(ga, gb, first, second, carol)
    await _reachable(box, pool, ga.group.aid, witnesses)

    alone = ga.propose_grant(recipient=carol.aid, said=_said(issuance))
    assert len(_sigers(alone, ga.group.aid)) == 1, (
        "one member's endorsement, and the group takes two")

    held = await carol.admit(grant=alone, recency=60)

    assert isinstance(held, produce.HeldGrant)
    assert held.said == _parsed(alone).serder.said
    assert held.signed == (ga.group.aid,), "whose endorsement is on it so far"
    assert carol.credentials() == (), "nothing is kept until the threshold is met"

    seconded = gb.join(proposal=alone)
    result = await carol.admit(grant=seconded, recency=60)

    assert isinstance(result, produce.AdmitResult)
    assert result.presenter == ga.group.aid, "the group conveyed it, and now it can be proven"
    assert result.verdict.said == _said(issuance)
    (kept,) = carol.credentials(role=produce.HELD)
    assert kept.said == _said(issuance)


# --- J3 to J5: what the ceremony does to the bytes ---


async def test_every_member_signs_the_identical_message(first, second, pool, outsider):
    """J3. The body is adopted verbatim, so the two artifacts differ only in their attachment.

    ``exchange`` stamps a ``dt``, so a joiner that re-derived the grant would produce a different
    message and sign something the proposer never wrote. Adopting is what makes the signatures
    accumulate on ONE message (@7hdrt8ng), and this is the row that says they do.
    """
    box, carol = outsider
    ga, gb, _ = await grouped(pool, first, second)
    issuance = await _conveyable(ga, gb, first, second, carol)
    del box

    proposal = ga.propose_grant(recipient=carol.aid, said=_said(issuance))
    signature = gb.join(proposal=proposal)

    assert bytes(_parsed(proposal).serder.raw) == bytes(_parsed(signature).serder.raw)
    assert [siger.index for siger in _sigers(proposal, ga.group.aid)] != \
           [siger.index for siger in _sigers(signature, ga.group.aid)], "at different indices"


async def test_assembling_merges_the_attachments_and_keeps_what_the_grant_carries(
        first, second, pool, outsider):
    """J4. The merge is keripy's own ``messagize``, so what comes out is what a recipient reads.

    Concatenating two members' attachments does not parse — measured 2026-08-19 — so the merge
    rebuilds one signature group carrying both. What must survive it is everything else the grant
    carries: the credential and the registry chain ride as nested substreams, and a merge that
    dropped them would produce a grant that parses and conveys nothing.
    """
    box, carol = outsider
    ga, gb, _ = await grouped(pool, first, second)
    issuance = await _conveyable(ga, gb, first, second, carol)
    del box

    proposal = ga.propose_grant(recipient=carol.aid, said=_said(issuance))
    signature = gb.join(proposal=proposal)
    conveyed = await ga.assemble(proposal=proposal, signatures=[signature], timeout=8.0)

    assert sorted(siger.index for siger in _sigers(conveyed.grant, ga.group.aid)) == [0, 1]
    assert set(conveyed.signed) == set(_members(first, ga)), "and which members signed it"
    assert bytes(_parsed(conveyed.grant).serder.raw) == bytes(_parsed(proposal).serder.raw)
    assert len(_parsed(conveyed.grant).nests) == len(_parsed(proposal).nests) > 1


async def test_a_grant_short_of_signatures_is_incomplete_rather_than_refused(
        first, second, pool, outsider):
    """J5. Collecting signatures is somebody else's act, so falling short is not a failure.

    `B23`'s reading of @8vhr5458, one artifact along. What must not happen is heti handing back
    something that looks sendable: the bytes come back so the ceremony can be resumed with them,
    and ``complete`` says plainly that no recipient would accept them yet.
    """
    box, carol = outsider
    ga, gb, _ = await grouped(pool, first, second)
    issuance = await _conveyable(ga, gb, first, second, carol)
    del box, gb

    proposal = ga.propose_grant(recipient=carol.aid, said=_said(issuance))
    conveyed = await ga.assemble(proposal=proposal, signatures=[], timeout=8.0)

    assert not conveyed.complete
    assert len(_sigers(conveyed.grant, ga.group.aid)) == 1
    assert conveyed.signed == (_acting(first, ga),), "the one endorsement in hand"


# --- J6 to J9: the refusals, and resuming ---


async def test_an_outsider_cannot_join_a_grant_ceremony(first, second, third, pool, outsider,
                                                        raises_code):
    """J6. `B5`'s refusal, for a fifth kind of act: no roster place means no index to sign at."""
    box, carol = outsider
    ga, gb, witnesses = await grouped(pool, first, second)
    issuance = await _conveyable(ga, gb, first, second, carol)
    for aid in pool.aids:
        await third.learn_witness(oobi=pool.oobi(aid))
    stranger = await third.mint(witnesses=witnesses, toad=2, alias="mallory")
    del box, gb

    proposal = ga.propose_grant(recipient=carol.aid, said=_said(issuance))

    with raises_code(errors.NOT_IN_ROSTER):
        stranger.join_group(proposal=proposal)


async def test_a_member_refuses_a_grant_carrying_a_credential_it_does_not_name(
        first, second, pool, outsider, raises_code):
    """J7. **[D]** The highest-blast-radius row here: a member must not sign what it cannot see.

    A grant carries the credential and its chain as nested substreams, and the proposer chooses
    both halves — so an artifact whose ``a`` section names one credential while the substream
    behind it is another is well-formed, correctly signed, and about something the member was
    never shown. That is `B6`'s fault reached by a different door, and there is no seal here to
    close it, so the joiner runs the recipient's own structural check BEFORE signing rather than
    leaving the recipient to discover it afterwards.

    Both credentials are the same size by construction, so the swap leaves every CESR count in the
    stream valid: what is being refused is a disagreement heti has to notice, not a parse failure
    it would have caught anyway.
    """
    box, carol = outsider
    ga, gb, _ = await grouped(pool, first, second)
    issuance = await _conveyable(ga, gb, first, second, carol)
    other = await _conveyable(ga, gb, first, second, carol, name="Grue")
    del box

    proposal = ga.propose_grant(recipient=carol.aid, said=_said(issuance))
    swapped = proposal.replace(_nested(issuance.acdc), _nested(other.acdc))

    assert swapped != proposal, "the swap happened"
    assert len(swapped) == len(proposal), "and left every count in the stream valid"
    with raises_code(errors.MALFORMED_GRANT):
        gb.join(proposal=swapped)


async def test_a_grant_for_a_credential_the_group_does_not_hold_is_refused(
        first, second, pool, outsider, raises_code):
    """J8. The bytes have to come from somewhere, and for a group that is what it retains.

    A grant conveys the credential and its chain, so proposing one is impossible without them —
    which is why `24mh` had to land before this could be built at all. The refusal is about this
    lockbox's own memory rather than about the registry, and says so.
    """
    ga, gb, _ = await grouped(pool, first, second)
    await _conveyable(ga, gb, first, second, ga.group.aid)
    del gb

    with raises_code(errors.NOT_RETAINED):
        ga.propose_grant(recipient=ga.group.aid, said=A_DIGEST)


async def test_a_member_will_not_finish_granting_what_the_group_has_since_revoked(
        first, second, pool, outsider, raises_code):
    """J8b. **[D]** The artifact was honest when it was proposed and is not any more.

    The case a head-of-chain check exists for, and the one that says the check is asked at the
    JOINING end too rather than only at the proposing one: a grant circulating while the group
    revokes the credential underneath it would otherwise collect its second endorsement and go
    out attesting a state the registry contradicts.
    """
    box, carol = outsider
    ga, gb, _ = await grouped(pool, first, second)
    issuance = await _conveyable(ga, gb, first, second, carol)
    del box

    proposal = ga.propose_grant(recipient=carol.aid, said=_said(issuance))
    await jointly(ga, gb, ga.propose_revocation(said=_said(issuance)))

    with raises_code(errors.NOT_ISSUED):
        gb.join(proposal=proposal)


async def test_assembling_the_same_grant_twice_conveys_one(first, second, pool, outsider):
    """J9. Re-runnable, for a grant as much as for an inception: assembling again IS resuming.

    Byte-identical rather than merely equivalent, because the artifact is what a person sends and
    two runs producing different bytes would leave them unable to tell whether anything changed.
    """
    box, carol = outsider
    ga, gb, _ = await grouped(pool, first, second)
    issuance = await _conveyable(ga, gb, first, second, carol)
    del box

    proposal = ga.propose_grant(recipient=carol.aid, said=_said(issuance))
    signature = gb.join(proposal=proposal)
    once = await ga.assemble(proposal=proposal, signatures=[signature], timeout=8.0)
    twice = await ga.assemble(proposal=proposal, signatures=[signature], timeout=8.0)

    assert once.grant == twice.grant


# --- J10 to J11: the library seam, and the calling programmer's mistakes ---


async def test_the_seam_relocates_what_it_can_and_refuses_what_it_cannot(first, second, pool,
                                                                         raises_code):
    """J10. **[D]** One refusal, and the row that says why it is only one.

    ``grant`` on a group produced an artifact carrying one member's endorsement where the
    identifier's threshold takes more — bytes typed as a grant that no recipient could accept
    (tick `2qbd`) — so it is RELOCATED to the ceremony that now performs it.

    The instinct was to refuse ``sign`` beside it on the same reasoning, and the suite refuted
    that: `G17` has both members sign one payload with their own group facets and a keystore-free
    consumer accept the pair against the group's declared threshold, and the departure rows rest
    on the same capability. Signing as a group WORKS. What `2qbd` actually names is narrower — a
    single call returns a partial signature whose type does not say so — and that is a decision
    about a published return type rather than a capability to withhold.
    """
    ga, gb, _ = await grouped(pool, first, second)

    # Neither published door offers a lone grant any longer (the node beneath @6z382ntl): a
    # membership proposes one and the group's facet is a contact. The internal actor the ceremony
    # code drives still inherits OwnFacet, so the relocation is asserted there.
    assert not hasattr(ga, "grant") and not hasattr(ga.group, "grant")
    from heti.anchored.produce import grouping
    actor = grouping._GroupActor(lockbox=first, aid=ga.group.aid, member=ga.member)
    with raises_code(errors.MUST_BE_PROPOSED):
        actor.grant(recipient=ga.group.aid, acdc=b"", tel=b"")

    # And `sign` is deliberately NOT refused beside it. A refusal was written for both and `G17`
    # refuted it: two members signing one payload produce a pair a keystore-free consumer accepts
    # against the group's declared threshold. Asserted here, next to the refusal it is not, so
    # the asymmetry cannot later read as an oversight somebody should tidy up.
    assert ga.sign(data=b"payload") != gb.sign(data=b"payload")


async def test_a_signature_file_from_another_group_is_refused(first, second, pool, outsider,
                                                              raises_code):
    """J12. `_fold`'s refusal, for a ceremony that folds nothing.

    Merging is the grant's answer to folding, and it inherits the one check folding makes: a copy
    about another identifier is not a copy of this act. The mistake is a person's rather than an
    attacker's — two ceremonies in flight, two files on disk, and the wrong one handed over — but
    merging it would put a stranger's endorsement onto this message under this group's name.
    """
    box, carol = outsider
    ga, gb, witnesses = await grouped(pool, first, second)
    issuance = await _conveyable(ga, gb, first, second, carol)
    del box, gb

    proposal = ga.propose_grant(recipient=carol.aid, said=_said(issuance))
    # A different configuration of the same two people is a different identifier, so this is a
    # well-formed artifact of somebody else's ceremony rather than a mangled one of this.
    elsewhere = first.facet(aid=_acting(first, ga)).propose_group(
        members=list(_members(first, ga)), isith="1", witnesses=witnesses, toad=2,
    )

    with raises_code(errors.WRONG_GROUP):
        await ga.assemble(proposal=proposal, signatures=[elsewhere], timeout=8.0)


async def test_the_grant_verbs_refuse_arguments_of_the_wrong_shape(first, second, pool):
    """J11. The calling programmer's mistakes, caught before anything is built or signed."""
    ga, _, _ = await grouped(pool, first, second)

    with pytest.raises(TypeError):
        ga.propose_grant(recipient=b"not a str", said=A_DIGEST)
    with pytest.raises(TypeError):
        ga.propose_grant(recipient="EA", said=object())
    with pytest.raises(TypeError):
        ga.propose_grant(recipient="EA", said=A_DIGEST, message=7)


async def test_a_grant_older_than_the_window_is_not_held(first, second, pool, outsider,
                                                         raises_code):
    """J2b. Holding is bounded, and reaching the bound is a refusal rather than a silent drop.

    A grant short of its threshold is kept only for a window, because keeping one indefinitely is
    how a replay gets a second chance (@029hw48g). The window is the caller's: passed here on the
    call that first needs it, and small enough that the bound is reachable in a test rather than
    in two hours.
    """
    box, carol = outsider
    ga, gb, witnesses = await grouped(pool, first, second)
    issuance = await _conveyable(ga, gb, first, second, carol)
    await _reachable(box, pool, ga.group.aid, witnesses)
    del gb

    alone = ga.propose_grant(recipient=carol.aid, said=_said(issuance))
    await asyncio.sleep(3.0)

    with raises_code(errors.GRANT_TOO_OLD):
        await carol.admit(grant=alone, recency=60, retention=0.1)


async def test_each_held_grant_keeps_the_window_it_was_taken_in_under(first, second, pool,
                                                                     outsider, raises_code):
    """J2c. ``retention`` is per call, and what it sets is that grant's own window (@029hw48g).

    A cache entry stores the window it was created under, so reconfiguring never shortens or
    lengthens something already in flight — which is what stops a widened window handing a
    replay a second chance. The visible consequence is the one asserted here: two grants held by
    one lockbox under different windows lapse independently, and the short one lapsing says
    nothing about the long one.
    """
    box, carol = outsider
    ga, gb, witnesses = await grouped(pool, first, second)
    issuance = await _conveyable(ga, gb, first, second, carol)
    await _reachable(box, pool, ga.group.aid, witnesses)
    del gb

    patient = ga.propose_grant(recipient=carol.aid, said=_said(issuance))
    # ~6yra: hasty's 0.1s window must outlast patient's admit below, which is timing under load.
    hasty = ga.propose_grant(recipient=carol.aid, said=_said(issuance), message="in a hurry")

    assert isinstance(await carol.admit(grant=patient, recency=60), produce.HeldGrant)
    assert isinstance(await carol.admit(grant=hasty, recency=60, retention=0.1),
                      produce.HeldGrant)

    await asyncio.sleep(3.0)

    with raises_code(errors.GRANT_TOO_OLD):
        await carol.admit(grant=hasty, recency=60, retention=0.1)
    assert isinstance(await carol.admit(grant=patient, recency=60), produce.HeldGrant), \
        "the other grant was taken in under the lockbox's own window and is still waiting"


async def test_a_caller_drives_pruning_on_whatever_schedule_it_owns(first, second, pool, outsider):
    """J2d. The verb that exists so heti never starts a loop (@029hw48g, @8vhr5458).

    ``Kramer`` ships a pruner as an hio ``Doer`` on a one-second period and heti will not run one,
    so releasing what has lapsed is a call an application makes. Pruning late is safe in the
    direction that matters — an unpruned entry refuses more rather than less — so the schedule
    genuinely is the caller's and heti holds no opinion about it.
    """
    box, carol = outsider
    ga, gb, witnesses = await grouped(pool, first, second)
    issuance = await _conveyable(ga, gb, first, second, carol)
    await _reachable(box, pool, ga.group.aid, witnesses)
    del gb

    alone = ga.propose_grant(recipient=carol.aid, said=_said(issuance))
    held = await carol.admit(grant=alone, recency=60, retention=0.1)
    key = (ga.group.aid, held.said)
    assert box._hby.db.kramPMKS.get(key), "one endorsement is on file"

    await asyncio.sleep(3.0)
    box.prune()

    assert not box._hby.db.kramPMKS.get(key), "the window lapsed, so nothing is kept"
