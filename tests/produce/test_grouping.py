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
    signature = theirs.join_group(proposal=proposal)

    assert first.facet(aid=mine.aid).review_group(proposal=proposal).sn == 1
    rotated = await mine.assemble_group(proposal=proposal, signatures=[signature])
    yours = await theirs.assemble_group(proposal=proposal, signatures=[proposal])
    await settle()

    assert rotated.key_state.said == yours.key_state.said, "no lead, so no divergence"
    assert rotated.key_state.sn == 1
    assert len(rotated.key_state.keys) == 3, "carol was added"
    assert rotated.key_state.threshold == "2"
    assert rotated.members == tuple(wider)

    signatures = [rotated.sign(data=b"payload"), yours.sign(data=b"payload")]
    watchers = [WitnessWatcher(aid=aid, url=pool.relays[aid].url) for aid in pool.aids]
    evidence = await gather(aid=rotated.aid, watchers=watchers)

    verdict = verify(aid=rotated.aid, data=b"payload", signature=signatures, evidence=evidence)
    assert verdict.key_state.sn == 1, "a keystore-free party sees the rotation, not the inception"
    assert len(verdict.key_state.keys) == 3

    with pytest.raises(errors.BakoboError):
        verify(aid=rotated.aid, data=b"payload", signature=signatures[:1], evidence=evidence)


async def test_either_member_can_assemble_a_rotation_and_neither_is_the_lead(first, second, pool):
    """R2. **[D]** G12's claim, one event kind along: the party who *received* the proposal
    assembles it, folding the proposer's own copy in as the signature it is."""
    alice, bob, witnesses = await members(pool, first, second)
    mine, theirs = await assembled(alice, bob, witnesses)
    await rekey((first, alice), (second, bob))

    proposal = mine.propose_rotation(nsith="1")
    signature = theirs.join_group(proposal=proposal)

    yours = await theirs.assemble_group(proposal=proposal, signatures=[proposal])
    ours = await mine.assemble_group(proposal=proposal, signatures=[signature])

    assert yours.key_state.said == ours.key_state.said
    assert yours.key_state.sn == 1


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

    described = first.facet(aid=mine.aid).review_group(proposal=forward)
    assert described.threshold == ("1/3", "2/3")
    assert [member.aid for member in described.members] == order
    assert described.prior == second.facet(aid=theirs.aid).review_group(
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
    hab = second._hby.habs[theirs.aid]
    kever = second._hby.kevers[theirs.aid]
    merfers, migers = second._hby.extractMerfersMigers(unsorted_roster, unsorted_roster)
    built = eventing.rotate(
        pre=theirs.aid, keys=[verfer.qb64 for verfer in merfers], dig=kever.serder.said,
        sn=kever.sner.num + 1, isith="2", nsith="2",
        ndigs=[diger.qb64 for diger in migers], toad=kever.toader.num, wits=kever.wits,
        cuts=[], adds=[], data=None, kind=Kinds.json, version=Version)
    hab.rotate(serder=built, smids=unsorted_roster, rmids=unsorted_roster, framed=True)
    rot = bytes(hab.msgOwnEvent(sn=built.sn, allowPartiallySigned=True, framed=True))
    exn, attachments = multisigRotateExn(hab, smids=unsorted_roster, rmids=unsorted_roster,
                                         rot=rot)
    proposal = bytes(Counter.makeGVC(version=Version)) + bytes(exn.raw) + bytes(attachments)

    described = first.facet(aid=mine.aid).review_group(proposal=proposal)
    signature = mine.join_group(proposal=proposal)

    assert [member.aid for member in described.members] == unsorted_roster
    assert described.said == serdering.SerderKERI(raw=rot).said, "the event they built, not mine"
    assert first.facet(aid=mine.aid).review_group(proposal=signature).said == described.said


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
    signature = theirs.join_group(proposal=proposal)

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
    described = second.facet(aid=theirs.aid).review_group(proposal=proposal)

    assert described.gid == mine.aid
    assert described.sn == 1
    assert described.prior == mine.key_state.said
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
    signature = theirs.join_group(proposal=proposal)

    once = await mine.assemble_group(proposal=proposal, signatures=[signature])
    again = await mine.assemble_group(proposal=proposal, signatures=[signature, signature])

    assert again.key_state.said == once.key_state.said
    assert again.key_state.sn == 1, "assembling again must not write a second event"
    assert theirs.join_group(proposal=proposal), "joining an accepted rotation is a resume too"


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
    was = mine.members

    wider = sorted([alice.aid, bob.aid, carol.aid])
    proposal = mine.propose_rotation(members=wider, isith="3", nsith="3")
    waiting = await mine.assemble_group(proposal=proposal, signatures=[])

    assert isinstance(waiting, produce.GroupFacet)
    assert waiting.key_state.sn == 0, "the rotation has not been accepted"
    assert waiting.members == was, "the roster in force, never the one being proposed"

    signature = theirs.join_group(proposal=proposal)
    finished = await mine.assemble_group(proposal=proposal, signatures=[signature])
    assert finished.key_state.sn == 0, "a 3-of-3 is still short with two signatures"
    assert finished.members == was


async def test_a_member_is_removed_and_the_threshold_lowered(first, second, pool):
    """R11, R17. **[D]** Removal is what makes a rotation an authority change rather than a
    key refresh, and it is the artifact `@7eqlgph8`'s symmetry is most exposed to.

    **This row is EJECTION**: the departing member does not participate. In one rotation that is
    possible only when the members who remain satisfy the prior next threshold by themselves, which
    is why this group incepts at `nsith="1"` — one survivor's exposure is enough. It is not a
    permanent property of the group: a group whose next threshold requires everyone can still eject
    somebody in two rotations, a unanimous one that lowers the next threshold followed by the
    removal against the now-lower prior next.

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
        theirs.join_group(proposal=proposal)
    assert raised.value.code == errors.NOT_IN_ROSTER.code
    assert bob.aid in raised.value.detail

    rotated = await mine.assemble_group(proposal=proposal, signatures=[])

    assert rotated.key_state.sn == 1, "one member, one signature, one-of-one"
    assert rotated.key_state.threshold == "1"
    assert len(rotated.key_state.keys) == 1
    assert rotated.members == (alice.aid,)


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
    described = second.facet(aid=theirs.aid).review_group(proposal=proposal)
    signature = theirs.join_group(proposal=proposal)
    rotated = await mine.assemble_group(proposal=proposal, signatures=[signature])

    assert described.witness_adds == (witnesses[1],)
    assert described.witness_cuts == ()
    assert described.witness_threshold == 2
    assert rotated.key_state.witnesses == witnesses
    assert rotated.key_state.witness_threshold == 2


async def test_the_pending_queue_does_not_yet_see_a_rotation_in_flight(first, second, pool):
    """R13. A **documented gap**, pinned as a test so that closing it changes a colour.

    `pending()` branches on a hab being absent from `kevers`, which is what a proposed group looks
    like. A *rotating* group is present in `kevers` with an unsigned rotation in escrow, so it is a
    different shape and today's rows do not see it: `approved` is true and the latest ACCEPTED
    event has its receipts, so neither row fires.

    "We have to be able to see a pending multisig" covers this by any reading a person would give
    it, so this row is expected to be inverted by the tranche that teaches `pending.py` the shape.
    Until then it says exactly what is true, which is better than prose saying it somewhere else.
    """
    alice, bob, witnesses = await members(pool, first, second)
    mine, _ = await assembled(alice, bob, witnesses)
    await rekey((first, alice), (second, bob))

    mine.propose_rotation()

    assert first.pending() == (), "not yet a shape the queue knows"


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
    proposed = first.facet(aid=alice.review_group(proposal=proposal).gid)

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
    assert mine.key_state.sn == 0, "nothing was written on the way to the refusal"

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
        theirs.join_group(proposal=proposal)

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
        mine.propose_rotation(members=[alice.aid, bob.aid, mine.aid])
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
    signature = theirs.join_group(proposal=other)
    await mine.assemble_group(proposal=other, signatures=[signature])
    await theirs.assemble_group(proposal=other, signatures=[other])

    with pytest.raises(errors.BakoboError) as raised:
        theirs.join_group(proposal=stale)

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
    hab = second._hby.habs[theirs.aid]
    kever = second._hby.kevers[theirs.aid]
    merfers, migers = second._hby.extractMerfersMigers(roster, roster)
    tampered = eventing.rotate(
        pre=theirs.aid, keys=[verfer.qb64 for verfer in merfers], dig=kever.serder.said,
        sn=kever.sner.num + 1, isith="2", nsith="2",
        ndigs=[diger.qb64 for diger in reversed(migers)], toad=kever.toader.num,
        wits=kever.wits, cuts=[], adds=[], data=None, kind=Kinds.json, version=Version)
    hab.rotate(serder=tampered, smids=roster, rmids=roster, framed=True)
    rot = bytes(hab.msgOwnEvent(sn=tampered.sn, allowPartiallySigned=True, framed=True))
    exn, attachments = multisigRotateExn(hab, smids=roster, rmids=roster, rot=rot)
    proposal = bytes(Counter.makeGVC(version=Version)) + bytes(exn.raw) + bytes(attachments)

    with pytest.raises(errors.BakoboError) as raised:
        mine.join_group(proposal=proposal)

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
        mine.review_group(proposal=b"-_AAABAAnot a multisig rotation at all")
    assert raised.value.code == errors.MALFORMED_PROPOSAL.code

    incepted, _ = await ceremony(alice, bob, witnesses, toad=1)
    with pytest.raises(errors.BakoboError) as raised:
        await mine.assemble_group(proposal=proposal, signatures=[incepted])
    assert raised.value.code == errors.WRONG_GROUP.code
