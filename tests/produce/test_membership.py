"""A group is a contact; a member acts for it through a Membership (@6z382ntl, and the node
beneath it).

The rows here pin the model rather than the ceremony, which test_grouping.py already covers: where
a group is listed, what a group facet can and cannot do by type, what a membership is, how its two
spans are read off the group's own key history, and what a removed member's lockbox sees after a
refresh (tick 6sad).
"""

import pytest

from heti.anchored import produce
from heti.anchored.produce import errors

from .test_grouping import (assembled_trio, first, introduced, members, pool,  # noqa: F401
                            rekey, second, third)


async def _pair(lockbox):
    """Two identifiers of one lockbox in a live two-of-two, the cheapest group there is."""
    alice = await lockbox.mint(witnesses=(), toad=0, alias="alice")
    bob = await lockbox.mint(witnesses=(), toad=0, alias="bob")
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith=2, witnesses=(), toad=0)
    joined = await alice.assemble_group(proposal=proposal,
                                        signatures=[bob.join_group(proposal=proposal)],
                                        alias="pair")
    return alice, bob, joined


# --- where a group is listed ---


async def test_a_group_is_listed_among_contacts_and_never_among_my_identifiers(first):
    alice, bob, membership = await _pair(first)
    group = membership.group

    assert isinstance(group, produce.GroupFacet)
    assert isinstance(group, produce.OtherFacet), "a group is somebody's, never one of mine"
    assert not isinstance(group, produce.OwnFacet)
    mine = [facet.aid for facet in first.facets() if isinstance(facet, produce.OwnFacet)]
    assert sorted(mine) == sorted([alice.aid, bob.aid])
    assert group.aid in [facet.aid for facet in first.facets()]
    assert isinstance(first.facet(aid=group.aid), produce.GroupFacet)
    assert first.facet(alias="pair").aid == group.aid


async def test_a_group_facet_cannot_act_by_type(first):
    """No mutators on the group itself: every act goes through a membership, so a verb a group
    cannot perform alone is absent rather than present and refusing (@9ezdh7cn)."""
    _, _, membership = await _pair(first)
    for verb in ("sign", "rotate", "anchor", "abandon", "create_registry", "admit", "spurn",
                 "propose_rotation", "propose_registry", "propose_grant", "issue_direct"):
        assert not hasattr(membership.group, verb), verb


async def test_a_group_facet_still_reads_like_any_contact(first):
    alice, bob, membership = await _pair(first)
    group = membership.group
    assert group.complete
    assert group.members == tuple(sorted([alice.aid, bob.aid]))
    assert group.key_state.sn == 0
    assert group.events()[0].sn == 0
    assert group.kel()


# --- what a membership is ---


async def test_assembling_returns_the_membership_it_completed(first):
    alice, _, membership = await _pair(first)
    assert isinstance(membership, produce.Membership)
    assert membership.member.aid == alice.aid
    assert (membership.signing, membership.rotating, membership.current) == (True, True, True)
    assert (membership.since, membership.until) == (0, None)


async def test_every_member_lists_its_own_membership(first):
    alice, bob, membership = await _pair(first)
    for member in (alice, bob):
        (mine,) = member.memberships()
        assert mine.group.aid == membership.group.aid
        assert mine.member.aid == member.aid
        assert mine.current


async def test_an_identifier_in_no_group_has_no_memberships(first):
    loner = await first.mint(witnesses=(), toad=0, alias="loner")
    await _pair(first)
    assert loner.memberships() == ()


async def test_a_proposal_this_member_has_signed_is_a_pending_membership(first):
    """Before the group exists there is no key history to read a span from, so the membership
    is pending — named, and refusing contribution with the coded wait, not with a crash."""
    alice = await first.mint(witnesses=(), toad=0, alias="alice")
    bob = await first.mint(witnesses=(), toad=0, alias="bob")
    alice.propose_group(members=[alice.aid, bob.aid], isith=2, witnesses=(), toad=0)
    (pending,) = alice.memberships()
    assert not pending.group.complete
    assert (pending.signing, pending.rotating, pending.since) == (False, False, None)


async def test_a_membership_signs_for_its_group_at_its_own_index(first):
    """G17's capability, placed honestly: what comes back is this member's contribution, and
    the pair satisfies the group's threshold where one alone does not."""
    from heti.anchored.consume.resolve import meets_threshold, satisfied_by

    alice, bob, membership = await _pair(first)
    theirs = [mine for mine in bob.memberships()][0]
    payload = b"a statement the pair makes"
    one, two = membership.sign(data=payload), theirs.sign(data=payload)
    state = membership.group.key_state
    assert not meets_threshold(state, satisfied_by(state, payload, one))
    assert meets_threshold(state, satisfied_by(state, payload, [one, two]))


# --- removal (tick 6sad) ---


async def _trio(first, second, third, pool):
    """A three-member group across three lockboxes, every member having rotated its own AID so
    the group can rotate at all."""
    alice, bob, carol, witnesses = await members(pool, first, second, third)
    for lockbox, others in ((second, (carol,)), (third, (alice, bob))):
        for other in others:
            await lockbox.add_other(oobi=other.oobis[0])
    roster = [alice.aid, bob.aid, carol.aid]
    proposal = alice.propose_group(members=roster, isith=2, nsith=2, witnesses=witnesses, toad=2)
    sb, sc = bob.join_group(proposal=proposal), carol.join_group(proposal=proposal)
    ma = await alice.assemble_group(proposal=proposal, signatures=[sb, sc])
    mb = await bob.assemble_group(proposal=proposal, signatures=[proposal, sc])
    mc = await carol.assemble_group(proposal=proposal, signatures=[proposal, sb])
    await rekey((first, alice), (second, bob), (third, carol))
    return (alice, bob, carol), (ma, mb, mc)


async def test_a_removed_members_refresh_closes_its_spans_and_keeps_its_history(
        first, second, third, pool, raises_code):
    (alice, bob, carol), (ma, mb, mc) = await _trio(first, second, third, pool)
    rotation = ma.propose_rotation(members=[alice.aid, bob.aid], isith=2, nsith=2)
    await ma.assemble(proposal=rotation, signatures=[mb.join(proposal=rotation)])

    assert mc.group.key_state.sn == 0, "carol's lockbox has not looked yet"
    await mc.group.refresh()
    assert mc.group.key_state.sn == 1
    (history,) = carol.memberships()
    assert (history.signing, history.rotating, history.current) == (False, False, False)
    assert (history.since, history.until) == (0, 1)
    with raises_code(errors.NOT_A_CURRENT_MEMBER):
        history.propose_rotation(nsith=2)
    assert third.facet(aid=mc.group.aid).key_state.sn == 1, "the group is still a contact"


async def test_a_removed_member_cannot_join_the_groups_next_act(
        first, second, third, pool, raises_code):
    (alice, bob, carol), (ma, mb, mc) = await _trio(first, second, third, pool)
    rotation = ma.propose_rotation(members=[alice.aid, bob.aid], isith=2, nsith=2)
    await ma.assemble(proposal=rotation, signatures=[mb.join(proposal=rotation)])
    await mc.group.refresh()
    proposal = ma.propose_registry()
    with raises_code(errors.NOT_A_CURRENT_MEMBER):
        carol.join_group(proposal=proposal)


async def test_the_same_membership_compares_equal_however_it_was_reached(first):
    alice, _, membership = await _pair(first)
    (listed,) = alice.memberships()
    assert listed == membership and hash(listed) == hash(membership)
    assert listed != membership.group, "a membership is not the group it is of"
    assert repr(listed).startswith("Membership(")


# --- a cooperative departure: the leaver assembles its own removal, so no keripy refresh is
# needed to see it (the removal-by-others rows above wait on tick 6ftf) ---


async def _departed(first, second, third, pool):
    alice, bob, carol, witnesses = await introduced(pool, first, second, third)
    ours, theirs, hers = await assembled_trio(alice, bob, carol, witnesses)
    await rekey((first, alice), (second, bob), (third, carol))
    proposal = ours.propose_rotation(members=[alice.aid, bob.aid], isith=["1/2", "1/2"],
                                     departing=[carol.aid], nsith="2")
    signatures = [theirs.join(proposal=proposal), hers.join(proposal=proposal)]
    await ours.assemble(proposal=proposal, signatures=signatures)
    await hers.assemble(proposal=proposal, signatures=[proposal, signatures[0]])
    return (alice, bob, carol), (ours, theirs, hers)


async def test_a_departed_members_spans_close_at_the_rotation_it_signed(
        first, second, third, pool, raises_code):
    """At weight 0 in the current list and absent from the next one, the leaver holds neither
    authority from the departure on, and its membership is history from that event."""
    (_, _, carol), (ours, _, hers) = await _departed(first, second, third, pool)
    (history,) = carol.memberships()
    assert (history.signing, history.rotating, history.current) == (False, False, False)
    assert (history.since, history.until) == (0, 1)
    with raises_code(errors.NOT_A_CURRENT_MEMBER):
        history.propose_registry()
    with raises_code(errors.NOT_A_CURRENT_MEMBER):
        carol.join_group(proposal=ours.propose_registry())


async def test_a_member_resolves_its_groups_oobi_and_gets_the_group_facet(
        first, second, third, pool):
    """A group is a contact, so resolving its OOBI is allowed even in a lockbox that holds its
    hab, and answers with the group facet rather than refusing it as already mine."""
    (_, _, carol), (ours, _, hers) = await _departed(first, second, third, pool)
    resolved = await third.add_other(oobi=ours.group.oobis[0])
    assert isinstance(resolved, produce.GroupFacet)
    assert resolved.aid == hers.group.aid


async def test_a_next_key_listed_at_weight_zero_carries_no_rotation_authority(first):
    """The rotation span reads the next threshold the way the signing span reads the current
    one: a digest present at weight 0 is committed to and counts for nothing, the custodial
    shape (spec-body.md §Custodial Rotation). Found by a cross-model review of the remodel."""
    alice = await first.mint(witnesses=(), toad=0, alias="alice")
    bob = await first.mint(witnesses=(), toad=0, alias="bob")
    ordered = sorted([alice, bob], key=lambda facet: facet.aid)
    proposal = alice.propose_group(members=[facet.aid for facet in ordered], isith=2,
                                   nsith=["1", "0"], witnesses=(), toad=0)
    joined = await alice.assemble_group(proposal=proposal,
                                        signatures=[bob.join_group(proposal=proposal)])
    weighted, unweighted = ordered
    spans = {membership.member.aid: (membership.signing, membership.rotating)
             for facet in (alice, bob) for membership in facet.memberships()}
    assert spans[weighted.aid] == (True, True)
    assert spans[unweighted.aid] == (True, False), "listed at weight 0, so no rotation authority"
    assert joined.group.complete


# --- the hostile pass on #34 ---


async def test_a_registry_assembled_by_the_second_member_proposes_as_that_member(first):
    """Finding 1: the handle assembling yields must remember who assembled it, or a proposal
    through it contributes as whichever member keripy's cached hab carries."""
    from .test_registries import ATTRS, SCHEMA_RAW

    alice, bob, membership = await _pair(first)
    (bobs,) = bob.memberships()
    schema = first.learn_schema(raw=SCHEMA_RAW)
    proposal = membership.propose_registry()
    registry = await bobs.assemble(proposal=proposal,
                                   signatures=[proposal, bobs.join(proposal=proposal)])
    issuance = registry.propose_issuance(schema=schema, attributes=ATTRS)
    assert bobs.review(proposal=issuance).proposer == bob.aid


def test_a_zero_weight_inside_a_nested_threshold_counts_for_nothing():
    """Finding 2: a nested weighted threshold gives each key its own weight times its group's,
    so a key under a zero, at either level, carries no authority."""
    from types import SimpleNamespace

    from heti.anchored.produce import grouping

    inner = SimpleNamespace(ked={"kt": [[{"1/2": ["1", "0"]}, "1/2"]]})
    assert [grouping._counts(inner, index) for index in range(3)] == [True, False, True]
    outer = SimpleNamespace(ked={"kt": [[{"0": ["1", "1"]}, "1"]]})
    assert [grouping._counts(outer, index) for index in range(3)] == [False, False, True]
    flat = SimpleNamespace(ked={"kt": ["1/2", "0"]})
    assert [grouping._counts(flat, index) for index in range(2)] == [True, False]
    clauses = SimpleNamespace(ked={"kt": [["1"], ["0", "1"]]})
    assert [grouping._counts(clauses, index) for index in range(3)] == [True, False, True]


# --- Copilot on #34 ---


async def test_a_membership_reviews_as_its_own_member(first):
    """Two of this lockbox's identifiers are members; reviewing through the second must mark
    the second as me, not whichever member keripy's cached hab carries."""
    alice, bob, membership = await _pair(first)
    (bobs,) = bob.memberships()
    await alice.rotate()
    await bob.rotate()
    rotation = membership.propose_rotation(nsith=2)
    marked = {member.aid for member in bobs.review(proposal=rotation).members if member.is_me}
    assert marked == {bob.aid}


async def test_a_membership_refuses_another_groups_artifact(first, raises_code):
    alice, bob, membership = await _pair(first)
    carol = await first.mint(witnesses=(), toad=0, alias="carol")
    other = alice.propose_group(members=[alice.aid, carol.aid], isith=2, witnesses=(), toad=0)
    elsewhere = await alice.assemble_group(proposal=other,
                                           signatures=[carol.join_group(proposal=other)])
    foreign = elsewhere.propose_registry()
    for verb in ("review", "join"):
        with raises_code(errors.WRONG_GROUP):
            getattr(membership, verb)(proposal=foreign)
    with raises_code(errors.WRONG_GROUP):
        await membership.assemble(proposal=foreign, signatures=[])


async def test_a_group_registry_handle_without_a_member_refuses_to_propose(first):
    """A group's registry contributes through a member; a handle built without one would sign
    as whichever member keripy cached, so it is refused rather than guessed."""
    from heti.anchored.produce import grouping

    from .test_registries import ATTRS, SCHEMA_RAW

    alice, _, membership = await _pair(first)
    schema = first.learn_schema(raw=SCHEMA_RAW)
    proposal = membership.propose_registry()
    registry = await grouping.assemble(facet=alice, proposal=proposal, signatures=[proposal])
    assert registry._member is not None and registry._member.aid == alice.aid
    bare = produce.Registry(lockbox=first, aid=membership.group.aid, regid=registry.regid)
    with pytest.raises(TypeError, match="Membership"):
        bare.propose_issuance(schema=schema, attributes=ATTRS)


async def test_a_proposal_that_changes_between_reads_cannot_cross_groups(first, raises_code):
    """Hostile pass on #34's fix: the group check and the signing must read the SAME bytes.
    A buffer that shows this group's proposal to the check and another group's to the
    signature is held to what it showed first."""
    alice, bob, membership = await _pair(first)
    carol = await first.mint(witnesses=(), toad=0, alias="carol")
    other = alice.propose_group(members=[alice.aid, carol.aid], isith=2, witnesses=(), toad=0)
    elsewhere = await alice.assemble_group(proposal=other,
                                           signatures=[carol.join_group(proposal=other)])
    ours, foreign = membership.propose_registry(), elsewhere.propose_registry()

    class Shifting(bytearray):
        reads = 0

        def __bytes__(self):
            Shifting.reads += 1
            return ours if Shifting.reads == 1 else foreign

    signed = membership.join(proposal=Shifting(ours))
    assert membership.review(proposal=signed).gid == membership.group.aid


async def test_a_bytes_subclass_cannot_change_groups_between_reads(first, raises_code):
    """Hostile pass on caa6012: a `bytes` subclass can answer `bytes()` with itself and slice
    differently on each read, so the copy is taken through the buffer, which it cannot lie
    about."""
    alice, bob, membership = await _pair(first)
    carol = await first.mint(witnesses=(), toad=0, alias="carol")
    other = alice.propose_group(members=[alice.aid, carol.aid], isith=2, witnesses=(), toad=0)
    elsewhere = await alice.assemble_group(proposal=other,
                                           signatures=[carol.join_group(proposal=other)])
    ours, foreign = membership.propose_registry(), elsewhere.propose_registry()

    class Lying(bytes):
        reads = 0

        def __bytes__(self):
            return self

        def __getitem__(self, key):
            Lying.reads += 1
            return (ours if Lying.reads == 1 else foreign)[key]

    signed = membership.join(proposal=Lying(ours))
    assert membership.review(proposal=signed).gid == membership.group.aid
    from heti.anchored.produce import grouping

    assert type(grouping._frozen(Lying(ours))) is bytes


async def test_a_proposal_that_is_not_bytes_is_refused_in_the_parsers_words(first):
    """Only a bytes-like proposal is copied; anything else reaches the parser unchanged and is
    refused there, rather than being coerced into bytes it never was."""
    _, _, membership = await _pair(first)
    with pytest.raises(TypeError, match="must be bytes"):
        membership.review(proposal="not an artifact")
