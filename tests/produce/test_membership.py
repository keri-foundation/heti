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

from .test_grouping import first, members, pool, rekey, second, third  # noqa: F401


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
