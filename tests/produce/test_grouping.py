"""Group inception, run by two and three real parties (plan group `G`).

`@7eqlgph8`, `@8se38kck` and `@0zv3wt9w` made behaviour. A group identifier is the SAID of its
inception event and that event is a pure function of the configuration, so **every member holding
the same configuration derives the same identifier** and only the signatures differ. There is no
cryptographic lead, so there is no lead-and-join asymmetry here: the same four verbs run on every
member, and the tests prove that by running the ceremony from both ends.

Two lockboxes, both real, against real keripy witnesses — the pattern `test_delegating.py`
established, for the same reason. A test that fakes a counterparty tests heti's imagination, and
the claim under test is precisely that two independent parties agree without talking.

**A proposed group has an identifier and no key state.** Straight after the local derivation
`hab.kever` is ``None`` and `hab.iserder` raises, because the singly-signed inception is in escrow
rather than in the KEL. That is a first-class state rather than an error, and several rows below
exist only to pin it.
"""

import pytest

from heti.anchored import produce
from heti.anchored.produce import errors

from .witnesses import Pool, settle


@pytest.fixture
async def pool():
    running = await Pool(count=2).start()
    try:
        yield running
    finally:
        await running.stop()


@pytest.fixture
def first(home, passcode, recovery):
    """One party's lockbox."""
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
def second(tmp_path, passcode, recovery):
    """A second party — not a mock of one."""
    with produce.Lockbox.create(path=str(tmp_path / "second"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
def third(tmp_path, passcode, recovery):
    """A third party, for the rows about somebody outside the roster."""
    with produce.Lockbox.create(path=str(tmp_path / "third"), passcode=passcode,
                               timeout=8.0, recovery=recovery) as opened:
        yield opened


async def known(party, pool):
    return tuple([await party.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])


async def members(pool, *parties):
    """Mint one facet per lockbox, and introduce them the way a ceremony actually needs.

    Members learn each other through witness-hosted OOBIs, which is why this needs a real pool: the
    group's keys are read out of each member's latest establishment event, so a roster naming an
    AID whose key state the proposer has never seen cannot be derived from at all.

    The first party resolves everyone, because it is the one that proposes. The second resolves the
    first, because it joins. **A third party deliberately resolves nobody** — an outsider who has
    not been introduced is what an outsider is, and it is what lets `review` say "I cannot tell
    whether that member has moved" about key state it does not hold, rather than guessing.
    """
    witnesses = await known(parties[0], pool)
    for party in parties[1:]:
        await known(party, pool)
    names = ("alice", "bob", "carol")
    facets = [await party.mint(witnesses=witnesses, toad=2, alias=name)
              for party, name in zip(parties, names)]
    for facet, name in zip(facets[1:], names[1:]):
        await parties[0].add_other(oobi=facet.oobis[0], alias=name)
    await parties[1].add_other(oobi=facets[0].oobis[0], alias=names[0])
    return (*facets, witnesses)


async def ceremony(alice, bob, witnesses, **overrides):
    """Propose, review, join — every artifact the ceremony produces, in order."""
    settings = dict(members=[alice.aid, bob.aid], isith="2", witnesses=witnesses, toad=2)
    settings.update(overrides)
    proposal = alice.propose_group(**settings)
    signature = bob.join_group(proposal=proposal)
    return proposal, signature


# --- G1 to G3: the symmetry, which is the whole reason this bundle exists ---

async def test_two_lockboxes_derive_the_same_group_identifier(first, second, pool):
    """G1. **[D]** The headline. Two parties, no shared state, one roster and one policy — and the
    same identifier, because it is the SAID of an event both of them compute (`@7eqlgph8`).

    They are given the roster in *opposite* orders on purpose. heti sorts lexicographically on the
    way out, so the identifier is a pure function of the member SET plus the policy rather than of
    who proposed first (`@0zv3wt9w`), and that is what makes two independent proposals converge
    instead of forking.
    """
    alice, bob, witnesses = await members(pool, first, second)

    mine = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                               witnesses=witnesses, toad=2)
    theirs = bob.propose_group(members=[bob.aid, alice.aid], isith="2",
                               witnesses=witnesses, toad=2)

    described = alice.review_group(proposal=mine)
    assert described.gid == bob.review_group(proposal=theirs).gid
    assert [member.aid for member in described.members] == sorted([alice.aid, bob.aid])


async def test_the_same_members_in_another_order_are_another_identifier(first, second, pool):
    """G2. **[D]** Order is part of the pin, not a presentation detail (`@8se38kck`).

    keripy builds the group's keys by iterating the roster, so the same members in a different
    order commit a different key list and derive a different identifier. This reaches past heti to
    keripy to prove it, because heti's own sorting is what makes the fork unreachable — a test that
    only used heti could not show what the sorting is protecting against.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                   witnesses=witnesses, toad=2)
    canonical = alice.review_group(proposal=proposal).gid

    reversed_roster = list(reversed(sorted([alice.aid, bob.aid])))
    forked = first._hby.makeGroupHab(
        group="reversed", mhab=first._hby.habs[alice.aid],
        smids=reversed_roster, rmids=reversed_roster, isith="2", nsith="2",
        wits=list(witnesses), toad=2,
    )

    assert forked.pre != canonical


async def test_weights_are_reordered_with_the_members_they_bind_to(first, second, pool):
    """G3. **[D]** A weighted threshold binds by index, so members and weights sort as PAIRS.

    `["1/3","2/3"]` against `[B,A]` means something different once the roster is sorted, and equal
    weights hide it while unequal weights would silently reassign voting power (`@0zv3wt9w`). Both
    parties here describe the same assignment — the lexicographically first member gets `1/3` — and
    say it in opposite member orders. They must converge.
    """
    alice, bob, witnesses = await members(pool, first, second)
    order = sorted([alice.aid, bob.aid])

    forward = alice.propose_group(members=[order[0], order[1]], isith=["1/3", "2/3"],
                                  witnesses=witnesses, toad=2)
    backward = bob.propose_group(members=[order[1], order[0]], isith=["2/3", "1/3"],
                                 witnesses=witnesses, toad=2)

    described = alice.review_group(proposal=forward)
    assert described.gid == bob.review_group(proposal=backward).gid
    assert described.threshold == ("1/3", "2/3")
    assert [member.aid for member in described.members] == order


# --- G4 to G7: review, which is a read and describes rather than decides ---

async def test_review_describes_what_joining_would_commit_this_member_to(first, second, pool):
    """G4. **[D]** vlei-qvi's participant-and-configuration table, returned as data rather than
    printed — so a screen renders it and a test asserts on it."""
    alice, bob, witnesses = await members(pool, first, second)
    proposal, _ = await ceremony(alice, bob, witnesses)

    described = bob.review_group(proposal=proposal)

    assert described.proposer == alice.aid
    assert described.is_mine is True
    assert described.threshold == "2"
    assert described.next_threshold == "2"
    assert described.witnesses == witnesses
    assert described.witness_threshold == 2
    assert described.delegator is None
    assert {member.aid for member in described.members} == {alice.aid, bob.aid}
    mine = [member for member in described.members if member.is_me]
    assert [member.aid for member in mine] == [bob.aid]
    theirs = [member for member in described.members if not member.is_me][0]
    assert theirs.alias == "alice", "a contact's local nickname, where one is known"
    assert all(member.moved is False for member in described.members)


async def test_review_of_a_proposal_this_facet_is_not_in_describes_it_anyway(first, second,
                                                                             third, pool):
    """G5. Review is a read, so it reports the fact rather than refusing on it.

    A refusal here would give a screen nothing to render, and there is nothing to protect: review
    derives no identifier and writes nothing. Joining is where it matters, and joining refuses.
    """
    alice, bob, carol, witnesses = await members(pool, first, second, third)
    proposal, _ = await ceremony(alice, bob, witnesses)

    described = carol.review_group(proposal=proposal)

    assert described.is_mine is False
    assert all(member.is_me is False for member in described.members)
    assert described.gid == bob.review_group(proposal=proposal).gid
    assert all(member.moved is None for member in described.members), (
        "carol holds no key history for either member, so she cannot say whether they have moved"
    )


async def test_review_writes_nothing(first, second, pool):
    """G6. **[D]** Parsing untrusted bytes must not be able to create a facet.

    The proposal arrives from outside, and the whole point of separating review from join is that
    a member can look at one before committing anything at all.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                   witnesses=witnesses, toad=2)
    before = {facet.aid for facet in second.facets()}

    described = bob.review_group(proposal=proposal)
    bob.review_group(proposal=proposal)

    assert described.gid not in before
    assert {facet.aid for facet in second.facets()} == before


async def test_a_received_roster_is_honoured_rather_than_re_sorted(first, second, pool):
    """G7. **[D]** Canonical outbound, faithful inbound (`@0zv3wt9w`).

    A group incepted through `kli` carries whatever order its proposer chose. Re-sorting one on
    receipt would derive a different identifier than the group being joined — the exact silent fork
    `@8se38kck` exists to close — so this builds an unsorted proposal the way another
    implementation would and checks that heti joins *that* group.
    """
    from keri.app.grouping import multisigInceptExn
    from keri.core import Counter
    from keri.kering import Version

    alice, bob, witnesses = await members(pool, first, second)
    unsorted_roster = list(reversed(sorted([alice.aid, bob.aid])))
    theirs = first._hby.makeGroupHab(
        group="unsorted", mhab=first._hby.habs[alice.aid],
        smids=unsorted_roster, rmids=unsorted_roster, isith="2", nsith="2",
        wits=list(witnesses), toad=2,
    )
    icp = bytes(theirs.msgOwnInception(allowPartiallySigned=True, framed=True))
    exn, attachments = multisigInceptExn(theirs.mhab, smids=unsorted_roster,
                                         rmids=unsorted_roster, icp=icp)
    proposal = bytes(Counter.makeGVC(version=Version)) + bytes(exn.raw) + bytes(attachments)

    described = bob.review_group(proposal=proposal)
    signature = bob.join_group(proposal=proposal)

    assert [member.aid for member in described.members] == unsorted_roster
    assert described.gid == theirs.pre
    assert bob.review_group(proposal=signature).gid == theirs.pre


# --- G8 to G10: join, which signs and pins ---

async def test_the_join_artifact_is_the_same_shape_as_a_proposal(first, second, pool):
    """G8. **[D]** Raw CESR both ways, byte-identical to what a courier would put on a mailbox.

    It is keripy's own `/multisig/icp` exchange message — exactly what `kli multisig join` emits —
    so a heti member and a `kli` member can sit in one group in either direction. Propose and join
    producing ONE artifact type is `@7eqlgph8`'s symmetry made literal: proposing is joining with a
    configuration instead of a proposal.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal, signature = await ceremony(alice, bob, witnesses)

    assert isinstance(proposal, bytes) and isinstance(signature, bytes)
    assert proposal.startswith(b"-_A") and signature.startswith(b"-_A"), "genus-pinned (@4ixjgb)"
    described = alice.review_group(proposal=signature)
    assert described.gid == alice.review_group(proposal=proposal).gid
    assert described.proposer == bob.aid, "the endorsement names whoever signed this copy"
    assert proposal != signature, "same event, different signature"


async def test_joining_a_group_this_facet_is_not_in_is_refused(first, second, third, pool):
    """G9. **[D]** A member absent from the roster contributed no key, so there is no index for its
    signature and nothing it could be joining."""
    alice, bob, carol, witnesses = await members(pool, first, second, third)
    proposal, _ = await ceremony(alice, bob, witnesses)

    with pytest.raises(errors.BakoboError) as raised:
        carol.join_group(proposal=proposal)

    assert raised.value.code == errors.NOT_IN_ROSTER.code


async def test_joining_after_your_own_key_state_moved_is_refused(first, second, pool):
    """G10. **[D]** `@8se38kck`'s whole point, and the reason a configuration pins key state.

    A member who rotated since the proposal makes everybody else derive a DIFFERENT identifier, and
    the only symptom would be a signature that verifies against an event nobody can name. keripy
    goes on serving the stale escrowed event quite happily, so this refusal is heti's.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal, _ = await ceremony(alice, bob, witnesses)
    await bob.rotate()

    with pytest.raises(errors.BakoboError) as raised:
        bob.join_group(proposal=proposal)

    assert raised.value.code == errors.MEMBER_MOVED.code
    assert bob.aid in raised.value.detail


# --- G11 to G17: assemble, and what the group then is ---

async def test_the_ceremony_completes_and_the_group_is_witnessed(first, second, pool):
    """G11. **[D]** The whole ceremony: propose, join, assemble — and a real identifier at the end.

    Assembling is where the singly-signed inception in escrow becomes an accepted event: the other
    member's signature lands on the same event, the threshold is met, and only then does the group
    have key state at all.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal, signature = await ceremony(alice, bob, witnesses)

    group = await alice.assemble_group(proposal=proposal, signatures=[signature], alias="ours")

    assert isinstance(group, produce.Membership)
    assert isinstance(group.group, produce.GroupFacet)
    assert group.group.complete is True
    assert group.group.alias == "ours"
    assert group.group.members == tuple(sorted([alice.aid, bob.aid]))
    assert group.group.key_state.sn == 0
    assert group.group.key_state.threshold == "2"
    assert len(group.group.key_state.keys) == 2
    assert group.group.key_state.witnesses == witnesses


async def test_either_member_can_assemble_and_neither_is_the_lead(first, second, pool):
    """G12. **[D]** The asymmetry `kli` exposes is an artifact of one member running a blocking
    script first, and nothing verifies the role (`@7eqlgph8`).

    So the mirror image of G11 must hold with no change of verb: the party who *received* the
    proposal assembles it, folding the proposer's own copy in as the signature it is.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal, signature = await ceremony(alice, bob, witnesses)

    theirs = await bob.assemble_group(proposal=proposal, signatures=[proposal])
    mine = await alice.assemble_group(proposal=proposal, signatures=[signature])

    assert theirs.group.aid == mine.group.aid
    assert theirs.group.complete is True
    assert theirs.group.key_state.keys == mine.group.key_state.keys
    assert theirs.group.key_state.said == mine.group.key_state.said


async def test_assembling_again_is_how_resuming_works(first, second, pool):
    """G13. **[D]** Idempotent and re-runnable, which is what removes `kli multisig continue`.

    Resuming is not a distinct verb: it is assembling again with whatever signatures are now in
    hand (`@7eqlgph8`). Folding a signature already on file must therefore be harmless.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal, signature = await ceremony(alice, bob, witnesses)

    once = await alice.assemble_group(proposal=proposal, signatures=[signature])
    again = await alice.assemble_group(proposal=proposal, signatures=[signature, signature])

    assert again.group.aid == once.group.aid
    assert again.group.complete is True
    assert again.group.key_state.said == once.group.key_state.said
    assert again.group.key_state.sn == 0, "assembling again must not write a second event"


async def test_assembling_short_of_the_threshold_returns_rather_than_raising(first, second, pool):
    """G14. **[D]** Collecting signatures is somebody else's act, so its absence is not a failure.

    `@8vhr5458` drew the line: heti raises for what it drives to completion ITSELF — witnessing —
    and returns for what it cannot finish alone. Raising here would make the normal path of a
    multi-step ceremony an exception path, exactly as it would have for `mint(delegator=)`. The
    facet reports `complete=False`, and the follow-up call completes it.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal, signature = await ceremony(alice, bob, witnesses)

    waiting = await alice.assemble_group(proposal=proposal, signatures=[])

    assert isinstance(waiting, produce.Membership)
    assert isinstance(waiting.group, produce.GroupFacet)
    assert waiting.group.complete is False
    assert waiting.group.members == tuple(sorted([alice.aid, bob.aid]))

    finished = await alice.assemble_group(proposal=proposal, signatures=[signature])
    assert finished.group.aid == waiting.group.aid
    assert finished.group.complete is True


async def test_a_signature_for_another_group_is_refused(first, second, pool):
    """G15. **[D]** Folding a signature from a different ceremony would put a member's endorsement
    of one configuration onto another one.

    The two groups here share a roster and differ only in their witness threshold, which is enough:
    the identifier is the SAID of the whole event, so any part of the configuration changing makes
    it a different group.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal, _ = await ceremony(alice, bob, witnesses)
    other, elsewhere = await ceremony(alice, bob, witnesses, toad=1)

    with pytest.raises(errors.BakoboError) as raised:
        await alice.assemble_group(proposal=proposal, signatures=[elsewhere])

    assert raised.value.code == errors.WRONG_GROUP.code


async def test_bytes_that_are_not_a_proposal_are_refused(first, second, pool):
    """G16. Fail closed on anything unrecognised, before anything is derived or written."""
    alice, bob, witnesses = await members(pool, first, second)
    proposal, _ = await ceremony(alice, bob, witnesses)

    with pytest.raises(errors.BakoboError) as raised:
        bob.review_group(proposal=b"-_AAABAAnot a multisig proposal at all")
    assert raised.value.code == errors.MALFORMED_PROPOSAL.code

    with pytest.raises(errors.BakoboError) as raised:
        await alice.assemble_group(proposal=proposal, signatures=[b"-_AAABAAnonsense"])
    assert raised.value.code == errors.MALFORMED_PROPOSAL.code

    with pytest.raises(TypeError):
        bob.review_group(proposal="not bytes")

    with pytest.raises(TypeError):
        # A bare string is a sequence of characters, so it would otherwise be read as a roster of
        # one-character AIDs. Caught before anything is derived, and never crossing a wire.
        alice.propose_group(members=alice.aid, isith="2", witnesses=witnesses, toad=2)


async def test_the_group_is_a_real_identifier_to_a_third_party(first, second, pool):
    """G17. **[D]** The row that proves the group exists for somebody who trusts none of this.

    A group heti believes in privately is worth nothing. So both members sign one payload with
    their own group facets, a keystore-free consumer gathers the group's key history from the
    witnesses themselves, and the pair of signatures satisfies the threshold the group declared.
    One signature alone must NOT — a 2-of-2 that verifies on one signature is not a 2-of-2.
    """
    from heti.anchored.consume import WitnessWatcher, gather, verify

    alice, bob, witnesses = await members(pool, first, second)
    proposal, signature = await ceremony(alice, bob, witnesses)
    mine = await alice.assemble_group(proposal=proposal, signatures=[signature])
    theirs = await bob.assemble_group(proposal=proposal, signatures=[proposal])
    await settle()

    signatures = [mine.sign(data=b"payload"), theirs.sign(data=b"payload")]
    watchers = [WitnessWatcher(aid=aid, url=pool.relays[aid].url) for aid in pool.aids]
    evidence = await gather(aid=mine.group.aid, watchers=watchers)

    verdict = verify(aid=mine.group.aid, data=b"payload", signature=signatures, evidence=evidence)
    assert verdict.key_state.aid == mine.group.aid
    assert verdict.key_state.threshold == "2"

    with pytest.raises(errors.BakoboError):
        verify(aid=mine.group.aid, data=b"payload", signature=signatures[:1], evidence=evidence)


# --- G18 to G22: what a group facet is, before and after it has key state ---

async def test_a_proposed_group_is_a_contact_with_no_key_state(first, second, pool):
    """G18. **[D]** A group is a contact, never one of my own identifiers (`@6z382ntl`, refining
    `@7eqlgph8`): what is mine is the member identifier, which lists the group among its
    memberships — and, before assembly, the group has **no key state at all**.

    `hab.kever` is `None` and `hab.iserder` raises `ConfigurationError`, because the singly-signed
    inception is in escrow rather than in the KEL. "Exists" and "has key state" are different
    questions, and this is the first place in heti they came apart.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                   witnesses=witnesses, toad=2)
    gid = alice.review_group(proposal=proposal).gid

    group = first.facet(aid=gid)

    assert isinstance(group, produce.GroupFacet)
    assert isinstance(group, produce.OtherFacet), "listed among contacts"
    assert not isinstance(group, produce.OwnFacet), "never among my own identifiers"
    assert group.aid == gid
    assert group.complete is False
    assert group.members == tuple(sorted([alice.aid, bob.aid]))
    assert gid in {facet.aid for facet in first.facets()}
    assert [(held.member.aid, held.group.aid) for held in alice.memberships()] == [(alice.aid, gid)]
    assert isinstance(first.facet(aid=alice.aid), produce.OwnFacet)
    assert not isinstance(first.facet(aid=alice.aid), produce.GroupFacet)


async def test_a_proposed_group_refuses_by_name_rather_than_crashing(first, second, pool):
    """G19. **[D]** Anything genuinely needing key state refuses instead of raising `KeyError`.

    keripy holds nothing in `kevers` for a group whose threshold is unmet, so every property that
    reads through to it would be an `AttributeError` or a `KeyError` — a crash where a coded
    refusal belongs. Retryable, because the remedy is somebody else's act: collect the signature.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                   witnesses=witnesses, toad=2)
    group = first.facet(aid=alice.review_group(proposal=proposal).gid)
    (membership,) = alice.memberships()

    for reach in (lambda: group.key_state, lambda: group.approved,
                  lambda: membership.sign(data=b"anything")):
        with pytest.raises(errors.BakoboError) as raised:
            reach()
        assert raised.value.code == errors.PENDING_SIGNATURES.code

    assert group.alias is None, "an alias is local and needs no key state"
    assert group.events() == (), "a store with no accepted event lists nothing"


async def test_an_assembled_group_answers_like_any_other_facet_of_mine(first, second, pool):
    """G20. Once it has key state the group answers like any other facet with a roster: it is
    renamed, listed, replayed and reached at an OOBI exactly as a single-signature one is."""
    alice, bob, witnesses = await members(pool, first, second)
    proposal, signature = await ceremony(alice, bob, witnesses)
    group = await alice.assemble_group(proposal=proposal, signatures=[signature])

    group.group.rename(alias="the partnership")

    assert first.facet(alias="the partnership").aid == group.group.aid
    assert group.group.approved is True, "a root group has nothing above it to wait for"
    assert [(event.sn, event.ilk, event.keys) for event in group.group.events()] == [(0, "icp", 2)]
    assert group.group.kel().startswith(b"-_A")
    assert group.group.oobis, "reachable at every witness its own key state designates"


async def test_the_pending_queue_answers_while_a_group_is_still_proposed(first, second, pool):
    """G21. **[D]** A regression, and the first place "exists" and "has key state" came apart.

    `pending()` walks this party's own habs and asks each one whether its delegator has sealed it,
    which reads through to `kevers`. A proposed group is in `habs` and not in `kevers`, so the
    queue raised `KeyError` and took down a published verb that has nothing to do with groups.

    Answering is still what this row is for. **What it answers with changed when tick `3wdu`
    landed**: a proposed multisig is now a row of its own rather than a gap, so this asserts the
    contents rather than merely surviving the call — the original form passed vacuously over an
    empty queue, which is no assertion at all.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                   witnesses=witnesses, toad=2)
    gid = alice.review_group(proposal=proposal).gid

    waiting = first.pending()

    assert [row.aid for row in waiting] == [gid]
    assert [row.act for row in waiting] == ["multisig-inception"]
    assert waiting[0].missing == (bob.aid,), "the member still owed, named rather than counted"


async def test_a_delegated_group_assembles_and_still_owes_its_delegator(first, second, pool):
    """G22. **[D]** A delegated group establishment event has two gates, not one (`@8vhr5458`).

    keripy accepts a group's own `dip` locally without approval — the same short-circuit that makes
    a single-signature delegated facet look ready before it is — so the group has key state and
    `approved` is the question that matters. The delegator's half is the existing ceremony and is
    not re-tested here.
    """
    alice, bob, witnesses = await members(pool, first, second)
    boss = await first.mint(witnesses=witnesses, toad=2, alias="boss")
    proposal, signature = await ceremony(alice, bob, witnesses, delegator=boss.aid)

    described = bob.review_group(proposal=proposal)
    group = await alice.assemble_group(proposal=proposal, signatures=[signature])

    assert described.delegator == boss.aid
    assert group.group.complete is True
    assert group.group.key_state.delegator == boss.aid
    assert group.group.approved is False, "a dip is sealed by its delegator or it is nothing"


# --- G23 to G28: the refusals that guard the configuration ---

async def test_a_nested_threshold_is_refused_by_name(first, second, third, pool):
    """G23. **[D]** Thresholds are m-of-n and flat weights, never nested clauses (`@8se38kck`).

    keripy's `Tholder` accepts nested lists — measured, it derives an identifier for
    `[["1/2","1/2"],["1"]]` over three members and serializes `kt` as that nested list — so this
    refusal is heti's own and needs its own positive test. Flat weights stay, because vlei-qvi's
    own QVI group config writes a two-of-two as `["1/2","1/2"]` and refusing that would forfeit the
    motivating use case.
    """
    alice, bob, carol, witnesses = await members(pool, first, second, third)

    with pytest.raises(errors.BakoboError) as raised:
        alice.propose_group(members=[alice.aid, bob.aid, carol.aid],
                            isith=[["1/2", "1/2"], ["1"]], witnesses=witnesses, toad=2)
    assert raised.value.code == errors.NESTED_THRESHOLD.code

    with pytest.raises(errors.BakoboError) as raised:
        alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                            nsith=[["1/2", "1/2"]], witnesses=witnesses, toad=2)
    assert raised.value.code == errors.NESTED_THRESHOLD.code


async def test_a_member_with_more_than_one_signing_key_is_refused(first, second, pool):
    """G24. **[D]** No group inside a group: a member contributes exactly one key, by convention
    the zeroth, and an identifier with two of them has no single key to contribute.

    The member here is a real assembled 2-of-2 group, which is the only way to hold two current
    signing keys — so this is the nested-multisig case rather than a contrived one.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal, signature = await ceremony(alice, bob, witnesses)
    group = await alice.assemble_group(proposal=proposal, signatures=[signature])

    with pytest.raises(errors.BakoboError) as raised:
        alice.propose_group(members=[alice.aid, group.group.aid], isith="2",
                            witnesses=witnesses, toad=2)

    assert raised.value.code == errors.MULTI_KEY_MEMBER.code
    assert group.group.aid in raised.value.detail


async def test_a_member_whose_key_history_is_unknown_is_refused(first, second, pool):
    """G25. **[D]** The group's keys are read out of each member's latest establishment event, so a
    member heti has never resolved contributes nothing and there is no event to derive."""
    alice, bob, witnesses = await members(pool, first, second)
    stranger = "E" + "A" * 43

    with pytest.raises(errors.BakoboError) as raised:
        alice.propose_group(members=[alice.aid, stranger], isith="2",
                            witnesses=witnesses, toad=2)

    assert raised.value.code == errors.MISSING_KEL.code
    assert stranger in raised.value.detail


async def test_a_duplicate_member_is_refused(first, second, pool):
    """G26. **[D]** Counted twice, one member meets a threshold one key-holder cannot meet alone.

    keripy does not refuse this — measured, it derives an identifier for a roster naming the same
    AID twice — so the refusal is heti's, and the reasoning is `DUPLICATE_WITNESS`'s one artifact
    along.
    """
    alice, bob, witnesses = await members(pool, first, second)

    with pytest.raises(errors.BakoboError) as raised:
        alice.propose_group(members=[alice.aid, bob.aid, bob.aid], isith="2",
                            witnesses=witnesses, toad=2)

    assert raised.value.code == errors.DUPLICATE_MEMBER.code
    assert bob.aid in raised.value.detail


async def test_a_threshold_the_roster_cannot_meet_is_refused(first, second, pool):
    """G27. **[D]** A group that can never sign is a permanent liveness failure written into an
    event that cannot be rotated out of, because nothing could ever satisfy the rotation either."""
    alice, bob, witnesses = await members(pool, first, second)

    with pytest.raises(errors.BakoboError) as raised:
        alice.propose_group(members=[alice.aid, bob.aid], isith="3",
                            witnesses=witnesses, toad=2)
    assert raised.value.code == errors.BAD_SITH.code

    with pytest.raises(errors.BakoboError) as raised:
        alice.propose_group(members=[alice.aid, bob.aid], isith=["1/2", "1/2", "1/2"],
                            witnesses=witnesses, toad=2)
    assert raised.value.code == errors.BAD_SITH.code


async def test_a_witness_with_no_known_address_is_refused(first, second, pool):
    """G29. **[D]** An AID is not an address, and the witness set goes into the inception event
    permanently — so a set naming somewhere heti cannot reach is a defect the caller can fix in one
    line now and never afterwards without a rotation (`@6rhk39t8`).

    The same check `mint` makes, for the same reason, and it has to be made here too because a
    group's witnesses are designated by the configuration rather than inherited from any member.
    """
    alice, bob, witnesses = await members(pool, first, second)
    unreachable = "B" + "A" * 43

    with pytest.raises(errors.BakoboError) as raised:
        alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                            witnesses=[*witnesses, unreachable], toad=2)

    assert raised.value.code == errors.NO_ENDPOINT.code
    assert unreachable in raised.value.detail


async def test_proposing_a_group_you_left_yourself_out_of_is_refused(first, second, third, pool):
    """G28. **[D]** `members` is every member INCLUDING this facet, because explicit beats implicit
    and it matches what the artifact carries.

    Silently adding the proposer would make the roster — and so the identifier — depend on which
    member typed the command, which is the fork the sorting exists to close.
    """
    alice, bob, carol, witnesses = await members(pool, first, second, third)

    with pytest.raises(errors.BakoboError) as raised:
        alice.propose_group(members=[bob.aid, carol.aid], isith="2",
                            witnesses=witnesses, toad=2)

    assert raised.value.code == errors.NOT_IN_ROSTER.code


# =====================================================================================
# Group ROTATION (plan group `R`) — the SAME ceremony over a different event.
#
# `@7eqlgph8` says propose/review/join/assemble is one ceremony instantiated per event kind, not
# four ceremonies. So every row below runs the SAME three downstream verbs the `G` rows above run,
# on `/multisig/rot` artifacts instead of `/multisig/icp` ones, and the only new verb is
# `propose_rotation` — because the configuration is the one thing that genuinely differs.
#
# **A group cannot rotate until its members have rotated their own AIDs.** Measured against the
# pinned fork 2026-08-17: `extractMerfersMigers` (habbing.py:694) reads each member's CURRENT
# signing key, while the group's prior next digests are digests of each member's NEXT key — so the
# group's new key list only satisfies the prior next commitment for members that have themselves
# rotated. That is why `rekey` below exists and why it runs before nearly every row here.
# =====================================================================================


async def assembled(alice, bob, witnesses, **overrides):
    """A real group with key state on both sides, since a rotation needs one to rotate."""
    proposal, signature = await ceremony(alice, bob, witnesses, **overrides)
    mine = await alice.assemble_group(proposal=proposal, signatures=[signature])
    theirs = await bob.assemble_group(proposal=proposal, signatures=[proposal])
    return mine, theirs


async def rekey(*parties):
    """Rotate every member's own facet, then let every party see that it happened.

    **The precondition for any group rotation at all**, and nothing in the API signature says so.
    A group's new keys are its members' current keys, and its prior next commitment is over its
    members' *next* keys, so until a member rotates its own AID it contributes a key the group
    never committed to. Two turns of the same fact.

    Re-introducing is half the work: another party's rotation is invisible until somebody looks
    (`OtherFacet.refresh`), and a party that has not looked derives the group's new keys from key
    state it knows to be stale.

    ``parties`` is ``(lockbox, facet)`` pairs — the lockbox that does the looking and the member
    facet it holds the keys for.
    """
    for _, facet in parties:
        await facet.rotate()
    await settle()
    for lockbox, mine in parties:
        for _, other in parties:
            if other.aid != mine.aid:
                await lockbox.facet(aid=other.aid).refresh()


# --- R1 to R5: the symmetry, over a rotation instead of an inception ---

async def test_two_lockboxes_derive_the_same_rotation_and_it_still_verifies(first, second, third,
                                                                            pool):
    """R1. **[D]** The headline, and the rotation analogue of G1 and G17 in one row.

    Two real parties rotate their shared identifier — a member ADDED and the next threshold
    changed — and both derive the *same* rotation event independently, because a rotation is as
    much a pure function of its configuration as an inception is (`@7eqlgph8`). Then the rotated
    group still verifies to a keystore-free third party, which is what proves the rotation is real
    rather than locally believed: a group heti believes in privately is worth nothing.
    """
    from heti.anchored.consume import WitnessWatcher, gather, verify

    alice, bob, carol, witnesses = await members(pool, first, second, third)
    await second.add_other(oobi=carol.oobis[0], alias="carol")
    mine, theirs = await assembled(alice, bob, witnesses)
    await rekey((first, alice), (second, bob))

    wider = sorted([alice.aid, bob.aid, carol.aid])
    proposal = mine.propose_rotation(members=wider, isith="2", nsith="3")
    signature = theirs.join(proposal=proposal)

    assert mine.review(proposal=proposal).sn == 1
    rotated = await mine.assemble(proposal=proposal, signatures=[signature])
    yours = await theirs.assemble(proposal=proposal, signatures=[proposal])
    await settle()

    assert rotated.group.key_state.said == yours.group.key_state.said, "no lead, so no divergence"
    assert rotated.group.key_state.sn == 1
    assert len(rotated.group.key_state.keys) == 3, "carol was added"
    assert rotated.group.key_state.threshold == "2"
    assert rotated.group.members == tuple(wider)

    signatures = [rotated.sign(data=b"payload"), yours.sign(data=b"payload")]
    watchers = [WitnessWatcher(aid=aid, url=pool.relays[aid].url) for aid in pool.aids]
    evidence = await gather(aid=rotated.group.aid, watchers=watchers)

    verdict = verify(aid=rotated.group.aid, data=b"payload", signature=signatures,
                     evidence=evidence)
    assert verdict.key_state.sn == 1, "a keystore-free party sees the rotation, not the inception"
    assert len(verdict.key_state.keys) == 3

    with pytest.raises(errors.BakoboError):
        verify(aid=rotated.group.aid, data=b"payload", signature=signatures[:1], evidence=evidence)


async def test_either_member_can_assemble_a_rotation_and_neither_is_the_lead(first, second, pool):
    """R2. **[D]** G12's claim, one event kind along: the party who *received* the proposal
    assembles it, folding the proposer's own copy in as the signature it is."""
    alice, bob, witnesses = await members(pool, first, second)
    mine, theirs = await assembled(alice, bob, witnesses)
    await rekey((first, alice), (second, bob))

    proposal = mine.propose_rotation(nsith="1")
    signature = theirs.join(proposal=proposal)

    yours = await theirs.assemble(proposal=proposal, signatures=[proposal])
    ours = await mine.assemble(proposal=proposal, signatures=[signature])

    assert yours.group.key_state.said == ours.group.key_state.said
    assert yours.group.key_state.sn == 1


async def test_two_members_proposing_the_same_rotation_converge(first, second, pool):
    """R3. **[D]** Canonical outbound (`@0zv3wt9w`), for a rotation too.

    Sorting is what makes the *event* a pure function of the member set plus the policy rather
    than of who proposed first. It matters more here than at inception, not less: an inception
    that diverges derives a different identifier and says so loudly, while a rotation that diverges
    keeps the identifier and merely scatters the signatures across two events nobody named.
    """
    alice, bob, witnesses = await members(pool, first, second)
    mine, theirs = await assembled(alice, bob, witnesses)
    await rekey((first, alice), (second, bob))
    order = sorted([alice.aid, bob.aid])

    forward = mine.propose_rotation(members=[order[0], order[1]], isith=["1/3", "2/3"])
    backward = theirs.propose_rotation(members=[order[1], order[0]], isith=["2/3", "1/3"])

    described = mine.review(proposal=forward)
    assert described.threshold == ("1/3", "2/3")
    assert [member.aid for member in described.members] == order
    assert described.prior == theirs.review(
        proposal=backward).prior


async def test_a_received_rotation_roster_is_honoured_rather_than_re_sorted(first, second, pool):
    """R4. **[D]** Faithful inbound (`@0zv3wt9w`), for a rotation too.

    A group rotated through `kli` carries whatever order its proposer chose, and re-sorting one on
    receipt would derive a different event than the group is actually rotating to — the same silent
    fork `@8se38kck` exists to close, except that here the identifier does not change and so cannot
    reveal it. So this builds an unsorted rotation the way another implementation would, and checks
    that heti joins *that* one.
    """
    from keri.app.grouping import multisigRotateExn
    from keri.core import Counter, eventing, serdering
    from keri.kering import Kinds, Version

    alice, bob, witnesses = await members(pool, first, second)
    mine, theirs = await assembled(alice, bob, witnesses)
    await rekey((first, alice), (second, bob))

    unsorted_roster = list(reversed(sorted([alice.aid, bob.aid])))
    hab = second._hby.habs[theirs.group.aid]
    kever = second._hby.kevers[theirs.group.aid]
    merfers, migers = second._hby.extractMerfersMigers(unsorted_roster, unsorted_roster)
    built = eventing.rotate(
        pre=theirs.group.aid, keys=[verfer.qb64 for verfer in merfers], dig=kever.serder.said,
        sn=kever.sner.num + 1, isith="2", nsith="2",
        ndigs=[diger.qb64 for diger in migers], toad=kever.toader.num, wits=kever.wits,
        cuts=[], adds=[], data=None, kind=Kinds.json, version=Version)
    hab.rotate(serder=built, smids=unsorted_roster, rmids=unsorted_roster, framed=True)
    rot = bytes(hab.msgOwnEvent(sn=built.sn, allowPartiallySigned=True, framed=True))
    exn, attachments = multisigRotateExn(hab, smids=unsorted_roster, rmids=unsorted_roster,
                                         rot=rot)
    proposal = bytes(Counter.makeGVC(version=Version)) + bytes(exn.raw) + bytes(attachments)

    described = mine.review(proposal=proposal)
    signature = mine.join(proposal=proposal)

    assert [member.aid for member in described.members] == unsorted_roster
    assert described.said == serdering.SerderKERI(raw=rot).said, "the event they built, not mine"
    assert mine.review(proposal=signature).said == described.said


async def test_the_rotation_artifact_is_keripys_own_message(first, second, pool):
    """R5. **[D]** keripy's own `/multisig/rot` exchange message, endorsed by the MEMBER.

    `multisigRotateExn` (`app/grouping.py:407`) sends as `ghab.mhab.pre` — measured — which is the
    evidence that even a rotation artifact is a member's act. Propose and join are one artifact
    type here exactly as they are for an inception, which is `@7eqlgph8`'s symmetry made literal.
    """
    from keri.core import Counter, parsing
    from keri.kering import Version

    alice, bob, witnesses = await members(pool, first, second)
    mine, theirs = await assembled(alice, bob, witnesses)
    await rekey((first, alice), (second, bob))

    proposal = mine.propose_rotation()
    signature = theirs.join(proposal=proposal)

    assert isinstance(proposal, bytes) and isinstance(signature, bytes)
    assert proposal.startswith(b"-_A") and signature.startswith(b"-_A"), "genus-pinned (@4ixjgb)"
    genus = len(bytes(Counter.makeGVC(version=Version)))
    envelope = parsing.Parser(version=Version).parse(
        ims=bytearray(proposal[genus:]), framed=True, processive=False)[0]
    assert envelope.serder.ked["r"] == "/multisig/rot"
    assert envelope.serder.ked["i"] == alice.aid, "endorsed by the member, not by the group"
    assert sorted(envelope.serder.ked["a"]) == ["gid", "rmids", "rot", "smids"]
    assert proposal != signature, "same event, different signature"


# --- R6 to R8: review, which reads and describes rather than decides ---

async def test_review_describes_a_rotation_without_writing_anything(first, second, third, pool):
    """R6, R7, R8. **[D]** vlei-qvi's table again, for the artifact that changes who can act.

    A rotation event carries no `b` field at all — it carries `br` and `ba`, the witness DELTA —
    so a `witnesses` tuple here would be either the delta dressed up as a set or a projection only
    a party holding the group's prior state could compute. Neither is honest, so the description
    carries the delta and a screen asks the facet for the resulting set.

    Review still writes nothing (R7) and still describes a rotation the reviewer is no part of
    (R8), because review derives nothing and decides nothing (`@9m5urzxh`).
    """
    alice, bob, carol, witnesses = await members(pool, first, second, third)
    mine, theirs = await assembled(alice, bob, witnesses)
    await rekey((first, alice), (second, bob))
    before = {facet.aid for facet in third.facets()}

    proposal = mine.propose_rotation(isith="2", nsith="1")
    described = theirs.review(proposal=proposal)

    assert described.gid == mine.group.aid
    assert described.sn == 1
    assert described.prior == mine.group.key_state.said
    assert described.proposer == alice.aid
    assert described.is_mine is True
    assert described.threshold == "2"
    assert described.next_threshold == "1"
    assert described.witness_cuts == ()
    assert described.witness_adds == ()
    assert described.witness_threshold == 2
    assert {member.aid for member in described.members} == {alice.aid, bob.aid}
    assert all(member.moved is False for member in described.members)
    assert not hasattr(described, "witnesses"), (
        "a rotation carries a witness delta, and a resulting set here would be a fact only some "
        "readers could compute"
    )

    outsider = carol.review_group(proposal=proposal)
    assert outsider.is_mine is False
    assert all(member.is_me is False for member in outsider.members)
    assert all(member.moved is None for member in outsider.members)
    assert {facet.aid for facet in third.facets()} == before, "review writes nothing"


# --- R9 to R13: assemble, and what the group then is ---

async def test_assembling_a_rotation_again_is_how_resuming_works(first, second, pool):
    """R9. **[D]** Idempotent and re-runnable, which is what removes `kli multisig continue`.

    Resuming is not a distinct verb for a rotation either: it is assembling again with whatever
    signatures are now in hand (`@7eqlgph8`). Measured 2026-08-17 that keripy tolerates deriving
    the same rotation twice, but the guarantee under test is heti's — the key history must not
    grow a second event.
    """
    alice, bob, witnesses = await members(pool, first, second)
    mine, theirs = await assembled(alice, bob, witnesses)
    await rekey((first, alice), (second, bob))

    proposal = mine.propose_rotation()
    signature = theirs.join(proposal=proposal)

    once = await mine.assemble(proposal=proposal, signatures=[signature])
    again = await mine.assemble(proposal=proposal, signatures=[signature, signature])

    assert again.group.key_state.said == once.group.key_state.said
    assert again.group.key_state.sn == 1, "assembling again must not write a second event"
    assert theirs.join(proposal=proposal), "joining an accepted rotation is a resume too"


async def test_a_rotation_short_of_the_threshold_leaves_the_roster_it_has_not_adopted(
        first, second, third, pool):
    """R10. **[D]** Two claims, and the second is a bug this row exists to hold shut.

    Short of the signing threshold `assemble` returns rather than raising, because collecting
    signatures is somebody else's act (`@8vhr5458`).

    And **the roster must still be the one in force**. Measured 2026-08-17: `GroupHab.rotate`
    (habbing.py:3851) writes the new `smids` onto the hab and pins the `HabitatRecord` *before* the
    event is accepted, so `members` would otherwise report a roster this identifier has not
    adopted while `key_state` still reports the old keys — a property lying about the identifier's
    own state.
    """
    alice, bob, carol, witnesses = await members(pool, first, second, third)
    await second.add_other(oobi=carol.oobis[0], alias="carol")
    mine, theirs = await assembled(alice, bob, witnesses)
    await rekey((first, alice), (second, bob))
    was = mine.group.members

    wider = sorted([alice.aid, bob.aid, carol.aid])
    proposal = mine.propose_rotation(members=wider, isith="3", nsith="3")
    waiting = await mine.assemble(proposal=proposal, signatures=[])

    assert isinstance(waiting, produce.Membership)
    assert isinstance(waiting.group, produce.GroupFacet)
    assert waiting.group.key_state.sn == 0, "the rotation has not been accepted"
    assert waiting.group.members == was, "the roster in force, never the one being proposed"

    signature = theirs.join(proposal=proposal)
    finished = await mine.assemble(proposal=proposal, signatures=[signature])
    assert finished.group.key_state.sn == 0, "a 3-of-3 is still short with two signatures"
    assert finished.group.members == was


async def test_a_member_is_removed_and_the_threshold_lowered(first, second, pool):
    """R11, R17. **[D]** Removal is what makes a rotation an authority change rather than a
    key refresh, and it is the artifact `@7eqlgph8`'s symmetry is most exposed to.

    **This row is EJECTION**: the departing member does not participate. In one rotation that is
    possible only when the members who remain satisfy the prior next threshold by themselves, which
    is why this group incepts at `nsith="1"` — one survivor's exposure is enough. It is not a
    permanent property of the group: a group whose next threshold requires everyone can still shed
    somebody in ONE rotation by DEPARTURE, where the leaver signs its own way out and its exposure
    counts (bundle `D` below), or in two rotations by ejection, a unanimous one that lowers the next
    threshold followed by the removal against the now-lower prior next.

    A member absent from the new **current** key list contributes no exposure whatever it signs,
    because the spec requires the exposure to come from that list: "any Rotation event's current
    public key list MUST include both a satisfiable subset of the prior-next key list concerning
    the prior next threshold and a satisfiable set of public keys concerning its current threshold"
    (`kswg-keri-specification` spec/spec-body.md:1487). That is what bounds ejection, and it is
    also the seam a cooperative *departure* uses — a leaver kept in the current list at weight zero
    exposes its commitment while holding no authority — which heti cannot express yet.

    And the ejected member must refuse to join by name (R17). keripy raises a bare `ValueError`
    from `GroupHab.sign` (habbing.py:3912) — measured — so the named refusal is heti's.
    """
    alice, bob, witnesses = await members(pool, first, second)
    mine, theirs = await assembled(alice, bob, witnesses, nsith="1")
    await rekey((first, alice), (second, bob))

    proposal = mine.propose_rotation(members=[alice.aid], isith="1", nsith="1")

    with pytest.raises(errors.BakoboError) as raised:
        theirs.join(proposal=proposal)
    assert raised.value.code == errors.NOT_IN_ROSTER.code
    assert bob.aid in raised.value.detail

    rotated = await mine.assemble(proposal=proposal, signatures=[])

    assert rotated.group.key_state.sn == 1, "one member, one signature, one-of-one"
    assert rotated.group.key_state.threshold == "1"
    assert len(rotated.group.key_state.keys) == 1
    assert rotated.group.members == (alice.aid,)


async def test_a_witness_is_added_and_the_threshold_raised(first, second, pool):
    """R12. **[D]** Witness churn is a delta on a rotation, and heti judges it with the same
    module a single-signature rotation uses.

    Mint and rotate already share `designation` rather than each carrying a copy, and a witness
    arriving at a group by rotation is no more trustworthy than one arriving at a facet that way.
    """
    alice, bob, witnesses = await members(pool, first, second)
    mine, theirs = await assembled(alice, bob, witnesses[:1], toad=1)
    await rekey((first, alice), (second, bob))

    proposal = mine.propose_rotation(adds=[witnesses[1]], toad=2)
    described = theirs.review(proposal=proposal)
    signature = theirs.join(proposal=proposal)
    rotated = await mine.assemble(proposal=proposal, signatures=[signature])

    assert described.witness_adds == (witnesses[1],)
    assert described.witness_cuts == ()
    assert described.witness_threshold == 2
    assert rotated.group.key_state.witnesses == witnesses
    assert rotated.group.key_state.witness_threshold == 2


async def test_the_pending_queue_sees_a_rotation_in_flight(first, second, pool):
    """R13. **The gap this row was written to pin is closed, and the colour changed.**

    `_inception` keys on a hab being absent from `kevers`, which is what a *proposed* group looks
    like. A rotating group is present in `kevers` with its unsigned rotation in escrow, so it is a
    different shape and none of the older rows saw it: `approved` is true and the latest ACCEPTED
    event has its receipts, so neither fired.

    "We have to be able to see a pending multisig" covers a rotation by any reading a person would
    give it, so `pending.py` now reads `db.pses` at one past the accepted sequence number — the
    same place `getEscrowedEvent` looks. This row asserted the absence until it was built; it
    asserts the presence now, which is what pinning a gap as a test is for.
    """
    alice, bob, witnesses = await members(pool, first, second)
    mine, _ = await assembled(alice, bob, witnesses)
    await rekey((first, alice), (second, bob))

    mine.propose_rotation()

    waiting = [row for row in first.pending() if row.aid == mine.group.aid]

    assert [row.act for row in waiting] == ["multisig-rotation"]
    assert waiting[0].sn == 1, "the rotation in flight, not the inception already accepted"
    assert waiting[0].held == 1 and waiting[0].needed == 2
    assert waiting[0].missing == (bob.aid,), "the member still owed, named rather than counted"


# --- R14 to R25: the refusals that guard a rotation ---

async def test_rotating_a_group_that_cannot_act_yet_is_refused(first, second, pool):
    """R14. **[D]** Two ways a group is not ready, each refused by name rather than crashing.

    A group whose members' signatures have not met its threshold has an identifier and *no key
    state*, so there is nothing to rotate from — and a delegated one that has key state still owes
    its delegator's seal, and a rotation built on an unapproved establishment event compounds a
    claim no validator would accept (`@8vhr5458`).
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                   witnesses=witnesses, toad=2)
    gid = alice.review_group(proposal=proposal).gid
    (proposed,) = [held for held in alice.memberships() if held.group.aid == gid]

    with pytest.raises(errors.BakoboError) as raised:
        proposed.propose_rotation()
    assert raised.value.code == errors.PENDING_SIGNATURES.code

    boss = await first.mint(witnesses=witnesses, toad=2, alias="boss")
    delegated, signature = await ceremony(alice, bob, witnesses, delegator=boss.aid)
    group = await alice.assemble_group(proposal=delegated, signatures=[signature])

    with pytest.raises(errors.BakoboError) as raised:
        group.propose_rotation()
    assert raised.value.code == errors.PENDING_APPROVAL.code


async def test_rotating_before_the_members_have_rotated_is_refused(first, second, pool):
    """R15. **[D]** The safety-critical row, and the one place keripy fails OPEN.

    A group's new keys are its members' CURRENT keys and its prior next commitment is over its
    members' NEXT keys, so a group cannot rotate until enough of its members have rotated their
    own AIDs to satisfy that commitment. `BaseHab.rotate` checks this (habbing.py:1349) — but
    measured 2026-08-17, `GroupHab.rotate(serder=…)`, which is the path a symmetric ceremony must
    use, **skips the check entirely**: the unsatisfiable rotation raises nothing at all and
    escrows forever, with no symptom a person could report.

    So the refusal is heti's, it is retryable, and it names WHICH members are lagging — "somebody
    has not rotated" is unactionable in a group of five.
    """
    alice, bob, witnesses = await members(pool, first, second)
    mine, theirs = await assembled(alice, bob, witnesses)

    with pytest.raises(errors.BakoboError) as raised:
        mine.propose_rotation()

    assert raised.value.code == errors.MEMBERS_NOT_ROTATED.code
    assert raised.value.retryable, "the remedy is each member's own act, not a different request"
    # Named, not merely counted — but ONE name, because the registry caps an argument at 80
    # characters and two AIDs do not fit. An AID truncated mid-string is worse than a count.
    assert sorted([alice.aid, bob.aid])[0] in raised.value.detail
    assert "2" in raised.value.detail, "and how many are lagging altogether"
    assert mine.group.key_state.sn == 0, "nothing was written on the way to the refusal"

    await rekey((first, alice), (second, bob))
    assert mine.propose_rotation(), "and the retry is clean once the members have moved"


async def test_joining_a_rotation_after_your_own_key_state_moved_is_refused(first, second, pool):
    """R16. **[D]** `@8se38kck`'s pin, applied to the NEW configuration a rotation commits.

    A rotation's members are *expected* to have moved — that is the precondition. What is refused
    is moving again after the configuration was made: the proposal pins each member's key as the
    event committed it, and a member who rotated once more makes everybody else derive a different
    event under the same identifier, which is the silent fork with no identifier to reveal it.
    """
    alice, bob, witnesses = await members(pool, first, second)
    mine, theirs = await assembled(alice, bob, witnesses)
    await rekey((first, alice), (second, bob))

    proposal = mine.propose_rotation()
    await rekey((first, alice), (second, bob))

    with pytest.raises(errors.BakoboError) as raised:
        theirs.join(proposal=proposal)

    assert raised.value.code == errors.MEMBER_MOVED.code
    assert bob.aid in raised.value.detail


async def test_the_configuration_refusals_guard_a_rotation_too(first, second, third, pool):
    """R18, R19, R20, R21. **[D]** Everything `@8se38kck` pins about a configuration pins the
    *new* configuration a rotation commits, which is a negative requirement needing positive tests.

    A rotation changes the roster, so every refusal that guards an inception's roster has to guard
    this one — and none of them is inherited for free, because the code path is a different one.
    """
    alice, bob, carol, witnesses = await members(pool, first, second, third)
    mine, theirs = await assembled(alice, bob, witnesses)
    await rekey((first, alice), (second, bob))

    with pytest.raises(errors.BakoboError) as raised:
        mine.propose_rotation(members=[alice.aid, bob.aid, bob.aid])
    assert raised.value.code == errors.DUPLICATE_MEMBER.code

    with pytest.raises(errors.BakoboError) as raised:
        mine.propose_rotation(isith=[["1/2", "1/2"]])
    assert raised.value.code == errors.NESTED_THRESHOLD.code

    with pytest.raises(errors.BakoboError) as raised:
        mine.propose_rotation(nsith=[["1/2", "1/2"]])
    assert raised.value.code == errors.NESTED_THRESHOLD.code

    with pytest.raises(errors.BakoboError) as raised:
        mine.propose_rotation(isith="3")
    assert raised.value.code == errors.BAD_SITH.code

    stranger = "E" + "A" * 43
    with pytest.raises(errors.BakoboError) as raised:
        mine.propose_rotation(members=[alice.aid, bob.aid, stranger])
    assert raised.value.code == errors.MISSING_KEL.code

    with pytest.raises(errors.BakoboError) as raised:
        mine.propose_rotation(members=[alice.aid, bob.aid, mine.group.aid])
    assert raised.value.code == errors.MULTI_KEY_MEMBER.code


async def test_the_witness_refusals_guard_a_rotation_too(first, second, pool):
    """R25. **[D]** The designation module judges a group's churn exactly as it judges a facet's.

    The witness set goes into an event permanently, so a set naming somewhere heti cannot reach is
    a defect fixable in one line now and never afterwards without another rotation (`@6rhk39t8`).
    """
    alice, bob, witnesses = await members(pool, first, second)
    mine, theirs = await assembled(alice, bob, witnesses)
    await rekey((first, alice), (second, bob))
    unreachable = "B" + "A" * 43

    with pytest.raises(errors.BakoboError) as raised:
        mine.propose_rotation(cuts=[witnesses[0]], adds=[witnesses[0]])
    assert raised.value.code == errors.WITNESS_CUT_AND_ADDED.code

    with pytest.raises(errors.BakoboError) as raised:
        mine.propose_rotation(adds=[unreachable], toad=3)
    assert raised.value.code == errors.NO_ENDPOINT.code

    with pytest.raises(errors.BakoboError) as raised:
        mine.propose_rotation(cuts=[witnesses[0]])
    assert raised.value.code == errors.BAD_TOAD.code


async def test_a_rotation_built_on_a_different_prior_event_is_refused(first, second, pool):
    """R23. **[D]** A rotation names the event it follows, and a proposal that names another one
    is a proposal for a group history this one did not have.

    Joining it would put this member's signature on an event that can never be accepted, and
    letting it through is how a stale artifact in circulation quietly costs a ceremony.
    """
    alice, bob, witnesses = await members(pool, first, second)
    mine, theirs = await assembled(alice, bob, witnesses)
    await rekey((first, alice), (second, bob))

    stale = mine.propose_rotation(nsith="1")
    other = mine.propose_rotation(nsith="2")
    signature = theirs.join(proposal=other)
    await mine.assemble(proposal=other, signatures=[signature])
    await theirs.assemble(proposal=other, signatures=[other])

    with pytest.raises(errors.BakoboError) as raised:
        theirs.join(proposal=stale)

    assert raised.value.code == errors.WRONG_PRIOR.code


async def test_a_rotation_that_derives_differently_is_refused(first, second, pool):
    """R24. **[D]** The convergence check, which an inception gets for free and a rotation does not.

    A divergent *inception* derives a different identifier, so it announces itself. A divergent
    *rotation* keeps the identifier and only scatters the signatures across two events under one
    AID, which nothing else in the ceremony would report. So heti derives its own event from the
    configuration and refuses when it does not match the one it was handed.

    The artifact here is well-formed, correctly SAID'd, properly signed, and passes every
    per-member check — its `n` list is simply in the wrong order, which silently reassigns which
    member owns which next-key commitment at the *next* rotation.
    """
    from keri.app.grouping import multisigRotateExn
    from keri.core import Counter, eventing
    from keri.kering import Kinds, Version

    alice, bob, witnesses = await members(pool, first, second)
    mine, theirs = await assembled(alice, bob, witnesses)
    await rekey((first, alice), (second, bob))

    roster = sorted([alice.aid, bob.aid])
    hab = second._hby.habs[theirs.group.aid]
    kever = second._hby.kevers[theirs.group.aid]
    merfers, migers = second._hby.extractMerfersMigers(roster, roster)
    tampered = eventing.rotate(
        pre=theirs.group.aid, keys=[verfer.qb64 for verfer in merfers], dig=kever.serder.said,
        sn=kever.sner.num + 1, isith="2", nsith="2",
        ndigs=[diger.qb64 for diger in reversed(migers)], toad=kever.toader.num,
        wits=kever.wits, cuts=[], adds=[], data=None, kind=Kinds.json, version=Version)
    hab.rotate(serder=tampered, smids=roster, rmids=roster, framed=True)
    rot = bytes(hab.msgOwnEvent(sn=tampered.sn, allowPartiallySigned=True, framed=True))
    exn, attachments = multisigRotateExn(hab, smids=roster, rmids=roster, rot=rot)
    proposal = bytes(Counter.makeGVC(version=Version)) + bytes(exn.raw) + bytes(attachments)

    with pytest.raises(errors.BakoboError) as raised:
        mine.join(proposal=proposal)

    assert raised.value.code == errors.DIVERGED_ROTATION.code


async def test_bytes_that_are_not_a_rotation_of_this_group_are_refused(first, second, third, pool):
    """R22, R26. Fail closed, before anything is derived or written.

    A rotation of a group this lockbox does not hold is not this party's to join — and a signature
    from a different ceremony would put a member's endorsement of one configuration onto another.
    """
    alice, bob, carol, witnesses = await members(pool, first, second, third)
    mine, theirs = await assembled(alice, bob, witnesses)
    await rekey((first, alice), (second, bob))
    proposal = mine.propose_rotation()

    with pytest.raises(errors.BakoboError) as raised:
        carol.join_group(proposal=proposal)
    assert raised.value.code == errors.NO_SUCH_FACET.code

    with pytest.raises(errors.BakoboError) as raised:
        mine.review(proposal=b"-_AAABAAnot a multisig rotation at all")
    assert raised.value.code == errors.MALFORMED_PROPOSAL.code

    incepted, _ = await ceremony(alice, bob, witnesses, toad=1)
    with pytest.raises(errors.BakoboError) as raised:
        await mine.assemble(proposal=proposal, signatures=[incepted])
    assert raised.value.code == errors.WRONG_GROUP.code


# =====================================================================================
# DEPARTURE (plan group `D`) — a member signs its own way out.
#
# `R` builds EJECTION: a member is removed by being left out, which works only when those
# remaining alone satisfy the prior next threshold. DEPARTURE is the cooperative case and is not
# bounded that way, because the leaver's own exposure counts toward the rotation-out.
#
# The mechanism is the spec's partial-rotation pattern, and the true analogue is **Reserve rotation
# event (5)** (`kswg-keri-specification` spec/spec-body.md:1542), NOT Custodial rotation: there the
# weight-0 party is the owner, who holds the new next keys and retains everything. In event (5) the
# weight-0 keys are "pulled out of reserve and exposed", hold no signing authority, and are absent
# from the new next list — exposed once, spent, and gone. That is a leaver.
#
# The rule is at :1479 — a rotation's current key list MUST include a satisfiable subset of the
# prior-next key list concerning the prior-next threshold, and a satisfiable set concerning its
# current threshold — and the sentence this whole bundle turns on is at :1493: "Actual satisfaction
# means that the set of attached SIGNATURES MUST satisfy both prior-next and current thresholds as
# applied to their respective key lists."
# =====================================================================================


async def introduced(pool, first, second, third):
    """Three parties who all know each other, which a three-member group needs.

    `members` introduces only what a TWO-member ceremony needs — the proposer resolves everyone and
    the joiner resolves the proposer — and deliberately leaves the third party knowing nobody, so
    the `G` rows can show an outsider honestly answering "I cannot tell". A three-member group
    needs the full mesh, because every member derives the group's keys from every other member's
    latest establishment event.
    """
    alice, bob, carol, witnesses = await members(pool, first, second, third)
    await second.add_other(oobi=carol.oobis[0], alias="carol")
    await third.add_other(oobi=alice.oobis[0], alias="alice")
    await third.add_other(oobi=bob.oobis[0], alias="bob")
    return alice, bob, carol, witnesses


async def assembled_trio(alice, bob, carol, witnesses, **overrides):
    """A real three-member group with key state in all three lockboxes."""
    settings = dict(members=[alice.aid, bob.aid, carol.aid], isith="3", nsith="3",
                    witnesses=witnesses, toad=2)
    settings.update(overrides)
    proposal = alice.propose_group(**settings)
    theirs = bob.join_group(proposal=proposal)
    hers = carol.join_group(proposal=proposal)
    return (
        await alice.assemble_group(proposal=proposal, signatures=[theirs, hers]),
        await bob.assemble_group(proposal=proposal, signatures=[proposal, hers]),
        await carol.assemble_group(proposal=proposal, signatures=[proposal, theirs]),
    )


# --- D1 to D3: departure, ejection, and the pair that makes the difference legible ---

async def test_a_member_departs_by_signing_its_own_way_out(first, second, third, pool):
    """D1. **[D]** The headline. A 3-of-3 group sheds a member in ONE rotation.

    Ejection cannot do this at all: the survivors alone can never satisfy a prior next threshold of
    three. Departure can, because the leaver exposes its own prior-next commitment — its key enters
    the new current list at weight 0, satisfying the rotation-*out* while carrying no signing
    authority, and it is absent from the new next list, so it holds no rotation authority onward.
    Exposed once, spent, and gone (spec-body.md:1542).

    And the group that continues is real rather than locally believed: a keystore-free third party
    gathers its key history from the witnesses and the survivors' signatures satisfy the threshold
    the group now declares.
    """
    from heti.anchored.consume import WitnessWatcher, gather, verify

    alice, bob, carol, witnesses = await introduced(pool, first, second, third)
    ours, theirs, hers = await assembled_trio(alice, bob, carol, witnesses)
    await rekey((first, alice), (second, bob), (third, carol))
    roster = tuple(sorted([alice.aid, bob.aid, carol.aid]))

    proposal = ours.propose_rotation(members=[alice.aid, bob.aid], isith=["1/2", "1/2"],
                                     departing=[carol.aid], nsith="2")
    described = theirs.review(proposal=proposal)
    signatures = [theirs.join(proposal=proposal), hers.join(proposal=proposal)]
    rotated = await ours.assemble(proposal=proposal, signatures=signatures)
    # Both survivors assemble, because a member signs from the key state ITS OWN store holds: a
    # party that joined but never folded the ceremony is still at the previous event and would
    # sign under keys the group has rotated away from.
    yours = await theirs.assemble(proposal=proposal, signatures=[proposal, signatures[1]])
    await settle()

    assert described.departing == (carol.aid,)
    assert described.threshold[roster.index(carol.aid)] == "0", "no signing authority"
    assert rotated.group.key_state.sn == 1
    assert rotated.group.members == roster, "the leaver's key is exposed one last time"
    assert rotated.group.rotators == tuple(sorted([alice.aid, bob.aid])), "and holds nothing onward"
    assert len(rotated.group.key_state.keys) == 3
    assert len(rotated.group.key_state.next_keys) == 2, "the leaver commits no next key"

    watchers = [WitnessWatcher(aid=aid, url=pool.relays[aid].url) for aid in pool.aids]
    evidence = await gather(aid=rotated.group.aid, watchers=watchers)
    survivors = [rotated.sign(data=b"payload"), yours.sign(data=b"payload")]

    verdict = verify(aid=rotated.group.aid, data=b"payload", signature=survivors, evidence=evidence)
    assert verdict.key_state.sn == 1
    with pytest.raises(errors.BakoboError):
        verify(aid=rotated.group.aid, data=b"payload",
               signature=[hers.sign(data=b"payload")], evidence=evidence)


async def test_ejecting_a_member_the_threshold_cannot_spare_is_refused_by_name(first, second,
                                                                               third, pool):
    """D2. **[D]** The refusal that sends somebody to the remedy that exists.

    Leaving a member out of a 3-of-3 group's new roster leaves its prior-next commitment unexposed,
    so the rotation can never satisfy the prior next threshold. The old code called that
    `MEMBERS_NOT_ROTATED` and told the caller to go and rotate — but nobody has failed to rotate,
    so they would do it and it still would not work. The cause is that the threshold cannot spare
    the member being ejected, and the remedy is to propose a DEPARTURE instead.
    """
    alice, bob, carol, witnesses = await introduced(pool, first, second, third)
    ours, _, _ = await assembled_trio(alice, bob, carol, witnesses)
    await rekey((first, alice), (second, bob), (third, carol))

    with pytest.raises(errors.BakoboError) as raised:
        ours.propose_rotation(members=[alice.aid, bob.aid], isith="2")

    assert raised.value.code == errors.CANNOT_EJECT.code
    assert carol.aid in raised.value.detail, "who the threshold cannot spare"
    assert ours.group.key_state.sn == 0, "nothing was written on the way to the refusal"


async def test_a_departure_shape_the_leaver_never_signed_is_an_ejection_and_says_so(first, second,
                                                                                    third, pool):
    """D3. **[D]** The uncomfortable one, and the reason `consented` exists (tick `7qgq`).

    A departure is built entirely from PUBLIC material — every member's current key is readable
    from its KEL — so a proposer can construct a perfectly well-formed departure naming somebody as
    leaving without their knowledge. Where the survivors alone satisfy the prior next threshold,
    they can assemble it too, and the accepted event is byte-identical to a consented departure.

    heti cannot prevent that and does not pretend to. What it must not do is call it a departure:
    the description reports who is POSITIONED to leave and which of them have signed THIS COPY, so
    a caller cannot assemble this and remain under the impression they performed a departure.
    """
    alice, bob, carol, witnesses = await introduced(pool, first, second, third)
    ours, theirs, _ = await assembled_trio(alice, bob, carol, witnesses, isith="2", nsith="1")
    await rekey((first, alice), (second, bob), (third, carol))

    proposal = ours.propose_rotation(members=[alice.aid, bob.aid], isith=["1/2", "1/2"],
                                     departing=[carol.aid], nsith="2")
    described = theirs.review(proposal=proposal)
    signature = theirs.join(proposal=proposal)
    rotated = await ours.assemble(proposal=proposal, signatures=[signature])

    assert described.departing == (carol.aid,)
    assert described.consented == (), "nobody has signed their own way out here"
    assert rotated.group.key_state.sn == 1, (
        "and it lands anyway, because the survivors can cover it")
    assert rotated.group.rotators == tuple(sorted([alice.aid, bob.aid]))


# --- D4 to D6: what a reviewer is told, and what the leaver keeps ---

async def test_review_distinguishes_a_departure_from_an_ejection(first, second, third, pool):
    """D4. **[D]** Two different facts with different consequences, so a reviewer sees both.

    An ejection removes somebody; a departure is somebody leaving. The description names who is
    positioned to leave — an entry in the signing roster at weight 0 and absent from the rotation
    roster — and reports an ordinary rotation as having nobody leaving at all.
    """
    alice, bob, carol, witnesses = await introduced(pool, first, second, third)
    ours, theirs, _ = await assembled_trio(alice, bob, carol, witnesses, isith="2", nsith="1")
    await rekey((first, alice), (second, bob), (third, carol))

    ejection = ours.propose_rotation(members=[alice.aid, bob.aid], isith="2")
    described = theirs.review(proposal=ejection)

    assert described.departing == (), "an ejection has nobody leaving; it has somebody removed"
    assert described.consented == ()
    assert described.rotators == tuple(sorted([alice.aid, bob.aid]))
    assert [member.aid for member in described.members] == sorted([alice.aid, bob.aid])


async def test_consent_is_a_fact_about_the_copy_in_hand(first, second, third, pool):
    """D5. **[D]** `consented` is not a property of the departure. It is a property of these bytes.

    A leaver who has signed may simply not have reached you yet, so an empty `consented` never
    means refusal — it means this copy does not carry the signature. Folding the leaver's own copy
    is what makes it appear, which is exactly what a member circulating artifacts experiences.
    """
    alice, bob, carol, witnesses = await introduced(pool, first, second, third)
    ours, theirs, hers = await assembled_trio(alice, bob, carol, witnesses)
    await rekey((first, alice), (second, bob), (third, carol))

    proposal = ours.propose_rotation(members=[alice.aid, bob.aid], isith=["1/2", "1/2"],
                                     departing=[carol.aid], nsith="2")
    assert ours.review(proposal=proposal).consented == (), "the proposer's copy alone"

    leaving = hers.join(proposal=proposal)

    assert ours.review(proposal=leaving).consented == (carol.aid,)
    assert ours.review(proposal=proposal).consented == (), (
        "the copy in hand, not the world — the proposer's own copy has not changed"
    )


async def test_the_departed_member_can_still_sign_and_it_satisfies_nothing(first, second, third,
                                                                           pool):
    """D6. **[D]** Weight 0 means no authority, not a key that has gone away.

    Measured 2026-08-17: the departed member's group facet goes on producing signatures perfectly
    happily. They satisfy nothing, because its weight in the current threshold is zero — which is
    the trap a reader who equates "has a key" with "can act" will fall into.
    """
    from heti.anchored.consume import WitnessWatcher, gather, verify

    alice, bob, carol, witnesses = await introduced(pool, first, second, third)
    ours, theirs, hers = await assembled_trio(alice, bob, carol, witnesses)
    await rekey((first, alice), (second, bob), (third, carol))

    proposal = ours.propose_rotation(members=[alice.aid, bob.aid], isith=["1/2", "1/2"],
                                     departing=[carol.aid], nsith="2")
    signatures = [theirs.join(proposal=proposal), hers.join(proposal=proposal)]
    rotated = await ours.assemble(proposal=proposal, signatures=signatures)
    # The leaver assembles too, so that its own store carries the rotation it consented to. That
    # matters for what this row claims: signing from a store still at the PREVIOUS event would
    # fail to verify because the keys had moved, which is a different fact and would let this row
    # pass without ever exercising weight 0.
    await hers.assemble(proposal=proposal, signatures=[proposal, signatures[0]])
    await settle()

    departed = third.facet(aid=hers.group.aid)
    assert departed.key_state.sn == 1, "the leaver holds the rotation it signed"
    # The published door now refuses a member whose spans have closed (the node beneath
    # @6z382ntl), so the leaver's membership is history and contributes nothing by name.
    assert hers.current is False
    with pytest.raises(errors.BakoboError) as raised:
        hers.sign(data=b"payload")
    assert raised.value.code == errors.NOT_A_CURRENT_MEMBER.code
    # The key itself has not gone away: signed with it directly, below the published door, it
    # still produces a signature, and that signature satisfies nothing at weight 0.
    from heti.anchored.produce import grouping

    leftover = grouping._GroupActor(lockbox=third, aid=hers.group.aid,
                                    member=hers.member).sign(data=b"payload")
    assert leftover, "the key is still there and still signs"

    watchers = [WitnessWatcher(aid=aid, url=pool.relays[aid].url) for aid in pool.aids]
    evidence = await gather(aid=rotated.group.aid, watchers=watchers)
    with pytest.raises(errors.BakoboError):
        verify(aid=rotated.group.aid, data=b"payload", signature=[leftover], evidence=evidence)


# --- D7, D8: the ceremony is still symmetric ---

async def test_either_survivor_can_assemble_a_departure(first, second, third, pool):
    """D7. **[D]** No lead here either: the party who received the proposal assembles it."""
    alice, bob, carol, witnesses = await introduced(pool, first, second, third)
    ours, theirs, hers = await assembled_trio(alice, bob, carol, witnesses)
    await rekey((first, alice), (second, bob), (third, carol))

    proposal = ours.propose_rotation(members=[alice.aid, bob.aid], isith=["1/2", "1/2"],
                                     departing=[carol.aid], nsith="2")
    leaving = hers.join(proposal=proposal)

    yours = await theirs.assemble(proposal=proposal, signatures=[proposal, leaving])
    assert yours.group.key_state.sn == 1
    assert yours.group.rotators == tuple(sorted([alice.aid, bob.aid]))


async def test_two_survivors_derive_the_same_departure(first, second, third, pool):
    """D8. **[D]** A departure is as much a pure function of its configuration as any rotation.

    The weights are spliced at the leaver's SORTED position, so two survivors naming the roster in
    opposite orders still derive one event — which is what stops a departure forking a group that
    is already short a member.
    """
    alice, bob, carol, witnesses = await introduced(pool, first, second, third)
    ours, theirs, _ = await assembled_trio(alice, bob, carol, witnesses)
    await rekey((first, alice), (second, bob), (third, carol))
    order = sorted([alice.aid, bob.aid])

    forward = ours.propose_rotation(members=[order[0], order[1]], isith=["1/3", "2/3"],
                                    departing=[carol.aid], nsith="2")
    backward = theirs.propose_rotation(members=[order[1], order[0]], isith=["2/3", "1/3"],
                                       departing=[carol.aid], nsith="2")

    assert ours.review(proposal=forward).said == ours.review(proposal=backward).said


# --- D9 to D13: the refusals that guard a departure ---

async def test_naming_a_leaver_who_is_not_a_member_is_refused(first, second, third, pool):
    """D9. **[D]** A departure is a member leaving. Somebody who was never here cannot leave."""
    alice, bob, carol, witnesses = await introduced(pool, first, second, third)
    ours, _, _ = await assembled_trio(alice, bob, carol, witnesses)
    await rekey((first, alice), (second, bob), (third, carol))
    stranger = "E" + "A" * 43

    with pytest.raises(errors.BakoboError) as raised:
        ours.propose_rotation(members=[alice.aid, bob.aid], isith=["1/2", "1/2"],
                              departing=[stranger], nsith="2")

    assert raised.value.code == errors.NOT_A_MEMBER.code
    assert stranger in raised.value.detail


async def test_a_departure_that_removes_everyone_is_refused(first, second, third, pool):
    """D10. **[D]** An empty next key list is ABANDONMENT, which is a one-way door with no undo.

    "When the Next, `n` field value in a Rotation is an empty list, then the associated AID MUST be
    deemed abandoned." Reaching that by naming everybody as departing would be a caller abandoning
    a shared identifier while believing they had reorganised it, so it is refused by name — the
    same reasoning that made `abandon` its own verb rather than an argument to `rotate`.
    """
    alice, bob, carol, witnesses = await introduced(pool, first, second, third)
    ours, _, _ = await assembled_trio(alice, bob, carol, witnesses)
    await rekey((first, alice), (second, bob), (third, carol))

    with pytest.raises(errors.BakoboError) as raised:
        ours.propose_rotation(members=[], isith=[],
                              departing=[alice.aid, bob.aid, carol.aid], nsith="1")

    assert raised.value.code == errors.NOBODY_REMAINS.code


async def test_a_leaver_who_is_also_staying_is_refused(first, second, third, pool):
    """D11, D12. **[D]** The two halves of one contradiction, from either side.

    Naming somebody as departing while also naming them among the members the rotation sets asks
    for a roster where one AID both keeps and loses rotation authority. And a weight list that
    counts the leavers is the same contradiction wearing arithmetic: `members` is the survivors, so
    a weight per leaver is a weight for somebody heti is about to write a zero for. That second one
    lands on the existing `BAD_SITH`, whose whole subject is a weight list that does not match the
    roster it binds to.
    """
    alice, bob, carol, witnesses = await introduced(pool, first, second, third)
    ours, _, _ = await assembled_trio(alice, bob, carol, witnesses)
    await rekey((first, alice), (second, bob), (third, carol))

    with pytest.raises(errors.BakoboError) as raised:
        ours.propose_rotation(members=[alice.aid, bob.aid, carol.aid],
                              isith=["1/2", "1/2", "1/2"], departing=[carol.aid], nsith="2")
    assert raised.value.code == errors.CONTRADICTORY_DEPARTURE.code
    assert carol.aid in raised.value.detail

    with pytest.raises(errors.BakoboError) as raised:
        ours.propose_rotation(members=[alice.aid, bob.aid], isith=["1/2", "1/2", "0"],
                              departing=[carol.aid], nsith="2")
    assert raised.value.code == errors.BAD_SITH.code


async def test_a_departure_needs_a_weighted_threshold(first, second, third, pool):
    """D13. **[D]** Weight 0 is the mechanism, and `Tholder` cannot write it as m-of-n.

    "Two of these three, and that one counts for nothing" has no unweighted form, so a departure
    forces the weighted one. heti will not convert a scalar on the caller's behalf, because the
    weights it would have to invent are a security decision and heti has no posture of its own
    (`@0wrjurj0`) — the same reason `mint` refuses to compute a witness threshold for you.
    """
    alice, bob, carol, witnesses = await introduced(pool, first, second, third)
    ours, _, _ = await assembled_trio(alice, bob, carol, witnesses)
    await rekey((first, alice), (second, bob), (third, carol))

    # Matched on the message on purpose: an unmatched `raises(TypeError)` would be satisfied by
    # the signature error of a `departing=` argument that does not exist yet, and a row that
    # passes before the feature is built is no row at all.
    with pytest.raises(TypeError, match="weight"):
        ours.propose_rotation(members=[alice.aid, bob.aid], isith="2",
                              departing=[carol.aid], nsith="2")


# --- tick 6vtg: two members of one group in one lockbox ---


async def test_two_members_in_one_lockbox_each_sign_with_their_own_key(first):
    """Tick 6vtg. keripy keys a group hab by its prefix, so one lockbox holds one group hab per
    group, carrying ONE member hab. A second local member's join used to sign through that cached
    member hab, re-emitting the first member's endorsement, so a two-of-two never met its
    threshold and nothing said why. Holding two identifiers of one group in one wallet is
    ordinary (facets accrete at password-manager scale), so each must sign as itself."""
    alice = await first.mint(witnesses=(), toad=0, alias="alice")
    bob = await first.mint(witnesses=(), toad=0, alias="bob")
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2", witnesses=(),
                                   toad=0)
    signature = bob.join_group(proposal=proposal)
    group = await alice.assemble_group(proposal=proposal, signatures=[signature], alias="pair")
    assert group.group.complete, "the second local member's signature never counted"


async def test_a_second_local_member_short_of_the_tally_waits_like_any_other(first):
    """The inception step tolerates a short tally, as keripy's own does: of three local members
    at three-of-three, the second to sign leaves the group waiting, and the third completes it."""
    alice, bob, carol = [await first.mint(witnesses=(), toad=0, alias=name)
                         for name in ("alice", "bob", "carol")]
    proposal = alice.propose_group(members=[alice.aid, bob.aid, carol.aid], isith="3",
                                   witnesses=(), toad=0)
    second = bob.join_group(proposal=proposal)
    group = await alice.assemble_group(proposal=proposal, signatures=[second])
    assert not group.group.complete
    third = carol.join_group(proposal=proposal)
    group = await alice.assemble_group(proposal=proposal, signatures=[second, third])
    assert group.group.complete


async def test_two_local_members_rotate_their_group_each_signing_as_itself(first):
    """The rotation half of tick 6vtg. A rotation is signed through `GroupHab.sign`, which walks
    the cached member hab's KEL for its index, so the second local member's join used to sign at
    the FIRST member's index; acting as itself, it signs at its own."""
    alice = await first.mint(witnesses=(), toad=0, alias="alice")
    bob = await first.mint(witnesses=(), toad=0, alias="bob")
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2", witnesses=(),
                                   toad=0)
    group = await alice.assemble_group(proposal=proposal,
                                       signatures=[bob.join_group(proposal=proposal)])
    await alice.rotate()
    await bob.rotate()

    rotation = group.propose_rotation(nsith="2")
    signature = bob.join_group(proposal=rotation)
    rotated = await alice.assemble_group(proposal=rotation, signatures=[signature])
    assert rotated.group.key_state.sn == 1, "the rotation never met its two-of-two"


# --- tick 6hpq: a threshold's datatype carries its meaning (@5r0q6m9l) ---


def test_an_int_threshold_is_a_count_and_a_str_is_the_wire_form():
    """An int used to be stringified and then read as hex, so isith=10 meant sixteen."""
    from heti.anchored.produce import grouping

    roster = [f"E{index:02d}" for index in range(12)]
    _, signing, rotating = grouping._canonical(roster, 10, None)
    assert (signing, rotating) == ("a", "a"), "ten, hex-encoded for the wire"
    _, signing, rotating = grouping._canonical(roster, "10", 12)
    assert (signing, rotating) == ("10", "c"), "a str is kt as written; an int still a count"


@pytest.mark.parametrize("wrong", [True, False])
def test_a_bool_is_not_a_threshold(wrong):
    from heti.anchored.produce import grouping

    with pytest.raises(TypeError, match="count"):
        grouping._canonical(["EA", "EB"], wrong, None)


async def test_an_int_threshold_derives_the_group_its_count_describes(first):
    alice = await first.mint(witnesses=(), toad=0, alias="alice")
    bob = await first.mint(witnesses=(), toad=0, alias="bob")
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith=2, witnesses=(), toad=0)
    group = await alice.assemble_group(proposal=proposal,
                                       signatures=[bob.join_group(proposal=proposal)])
    assert group.group.complete
    assert group.group.key_state.threshold == "2"


async def test_the_second_local_member_can_assemble_as_itself(first):
    """Either member may assemble (G12), including the one the cached group hab does not carry."""
    alice = await first.mint(witnesses=(), toad=0, alias="alice")
    bob = await first.mint(witnesses=(), toad=0, alias="bob")
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2", witnesses=(),
                                   toad=0)
    signature = bob.join_group(proposal=proposal)
    group = await bob.assemble_group(proposal=proposal, signatures=[proposal, signature])
    assert group.group.complete


async def test_another_thread_never_sees_the_member_one_verb_acts_as(first, monkeypatch):
    """Copilot on #26: the group hab is shared by every thread and task in the process, so the
    member one verb acts as must be visible to that verb alone. Checked from inside the
    assembly's own await, where the acting member is in force for this task and must not be
    for a thread that reads the same hab at the same moment."""
    import threading

    alice = await first.mint(witnesses=(), toad=0, alias="alice")
    bob = await first.mint(witnesses=(), toad=0, alias="bob")
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2", witnesses=(),
                                   toad=0)
    signature = bob.join_group(proposal=proposal)
    gid = produce.grouping.review(facet=alice, proposal=proposal).gid
    seen = {}

    async def witnessed(self, timeout):
        hab = first._hby.habs[gid]
        seen["this task"] = hab.mhab.pre
        reader = threading.Thread(target=lambda: seen.__setitem__("a thread", hab.mhab.pre))
        reader.start()
        reader.join()

    monkeypatch.setattr(produce.grouping._GroupActor, "_demand_witnessed", witnessed)
    await bob.assemble_group(proposal=proposal, signatures=[proposal, signature])
    assert seen == {"this task": bob.aid, "a thread": alice.aid}
    assert first._hby.habs[gid].mhab.pre == alice.aid, "and nothing was left behind"


async def test_a_sibling_task_never_sees_the_member_one_verb_acts_as(first, monkeypatch):
    """The asyncio half of the same guarantee: a task started before the verb, reading the hab
    while the verb is suspended at its await, sees the hab's own member."""
    import asyncio

    alice = await first.mint(witnesses=(), toad=0, alias="alice")
    bob = await first.mint(witnesses=(), toad=0, alias="bob")
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2", witnesses=(),
                                   toad=0)
    signature = bob.join_group(proposal=proposal)
    gid = produce.grouping.review(facet=alice, proposal=proposal).gid
    suspended, read = asyncio.Event(), asyncio.Event()
    seen = {}

    async def sibling():
        await suspended.wait()
        seen["sibling"] = first._hby.habs[gid].mhab.pre
        read.set()

    async def witnessed(self, timeout):
        suspended.set()
        await read.wait()

    monkeypatch.setattr(produce.grouping._GroupActor, "_demand_witnessed", witnessed)
    task = asyncio.create_task(sibling())
    await bob.assemble_group(proposal=proposal, signatures=[proposal, signature])
    await task
    assert seen == {"sibling": alice.aid}


async def test_an_overridable_group_hab_still_takes_a_new_member(first):
    """keripy writes ``mhab`` when it reloads a group hab (habbing.py: habs[hid].mhab = ...), so
    the property keeps a setter, and a write lands on the hab's own member."""
    alice = await first.mint(witnesses=(), toad=0, alias="alice")
    bob = await first.mint(witnesses=(), toad=0, alias="bob")
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2", witnesses=(),
                                   toad=0)
    bob.join_group(proposal=proposal)  # the second member's join makes the hab overridable
    hab = first._hby.habs[produce.grouping.review(facet=alice, proposal=proposal).gid]
    hab.mhab = first._hby.habs[bob.aid]
    assert hab.mhab.pre == bob.aid
