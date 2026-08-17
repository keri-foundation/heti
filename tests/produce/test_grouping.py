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
def first(home, passcode):
    """One party's lockbox."""
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0) as opened:
        yield opened


@pytest.fixture
def second(tmp_path, passcode):
    """A second party — not a mock of one."""
    with produce.Lockbox.create(path=str(tmp_path / "second"), passcode=passcode,
                                timeout=8.0) as opened:
        yield opened


@pytest.fixture
def third(tmp_path, passcode):
    """A third party, for the rows about somebody outside the roster."""
    with produce.Lockbox.create(path=str(tmp_path / "third"), passcode=passcode,
                               timeout=8.0) as opened:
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

    assert isinstance(group, produce.GroupFacet)
    assert group.complete is True
    assert group.alias == "ours"
    assert group.members == tuple(sorted([alice.aid, bob.aid]))
    assert group.key_state.sn == 0
    assert group.key_state.threshold == "2"
    assert len(group.key_state.keys) == 2
    assert group.key_state.witnesses == witnesses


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

    assert theirs.aid == mine.aid
    assert theirs.complete is True
    assert theirs.key_state.keys == mine.key_state.keys
    assert theirs.key_state.said == mine.key_state.said


async def test_assembling_again_is_how_resuming_works(first, second, pool):
    """G13. **[D]** Idempotent and re-runnable, which is what removes `kli multisig continue`.

    Resuming is not a distinct verb: it is assembling again with whatever signatures are now in
    hand (`@7eqlgph8`). Folding a signature already on file must therefore be harmless.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal, signature = await ceremony(alice, bob, witnesses)

    once = await alice.assemble_group(proposal=proposal, signatures=[signature])
    again = await alice.assemble_group(proposal=proposal, signatures=[signature, signature])

    assert again.aid == once.aid
    assert again.complete is True
    assert again.key_state.said == once.key_state.said
    assert again.key_state.sn == 0, "assembling again must not write a second event"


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

    assert isinstance(waiting, produce.GroupFacet)
    assert waiting.complete is False
    assert waiting.members == tuple(sorted([alice.aid, bob.aid]))

    finished = await alice.assemble_group(proposal=proposal, signatures=[signature])
    assert finished.aid == waiting.aid
    assert finished.complete is True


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
    evidence = await gather(aid=mine.aid, watchers=watchers)

    verdict = verify(aid=mine.aid, data=b"payload", signature=signatures, evidence=evidence)
    assert verdict.key_state.aid == mine.aid
    assert verdict.key_state.threshold == "2"

    with pytest.raises(errors.BakoboError):
        verify(aid=mine.aid, data=b"payload", signature=signatures[:1], evidence=evidence)


# --- G18 to G22: what a group facet is, before and after it has key state ---

async def test_a_proposed_group_is_one_of_my_identifiers_with_no_key_state(first, second, pool):
    """G18. **[D]** A shared identifier of mine, listed among my own and marked jointly controlled
    (`@7eqlgph8`) — and, before assembly, with **no key state at all**.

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
    assert group.aid == gid
    assert group.complete is False
    assert group.members == tuple(sorted([alice.aid, bob.aid]))
    assert gid in {facet.aid for facet in first.facets()}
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

    for reach in (lambda: group.key_state, lambda: group.approved,
                  lambda: group.sign(data=b"anything")):
        with pytest.raises(errors.BakoboError) as raised:
            reach()
        assert raised.value.code == errors.PENDING_SIGNATURES.code

    assert group.alias is None, "an alias is local and needs no key state"
    assert group.events() == (), "a store with no accepted event lists nothing"


async def test_an_assembled_group_answers_like_any_other_facet_of_mine(first, second, pool):
    """G20. Once it has key state it is an ordinary own facet with a roster: it is renamed, listed,
    replayed and reached at an OOBI exactly as a single-signature one is."""
    alice, bob, witnesses = await members(pool, first, second)
    proposal, signature = await ceremony(alice, bob, witnesses)
    group = await alice.assemble_group(proposal=proposal, signatures=[signature])

    group.rename(alias="the partnership")

    assert first.facet(alias="the partnership").aid == group.aid
    assert group.approved is True, "a root group has nothing above it to wait for"
    assert [(event.sn, event.ilk, event.keys) for event in group.events()] == [(0, "icp", 2)]
    assert group.kel().startswith(b"-_A")
    assert group.oobis, "reachable at every witness its own key state designates"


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
    assert group.complete is True
    assert group.key_state.delegator == boss.aid
    assert group.approved is False, "a dip is sealed by its delegator or it is nothing"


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
        alice.propose_group(members=[alice.aid, group.aid], isith="2",
                            witnesses=witnesses, toad=2)

    assert raised.value.code == errors.MULTI_KEY_MEMBER.code
    assert group.aid in raised.value.detail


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
