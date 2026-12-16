"""The delegation ceremony, run by two real parties (plan group `K`).

`@8vhr5458` and `@9uedl5cg` made behaviour. A delegation is a pair of events in two KELs and
neither party can finish it alone — which is the security property, not an inconvenience — so the
tests run **two lockboxes**, both real, against real keripy witnesses. Nothing here fakes a
counterparty, because a test that fakes one tests heti's imagination.

The ceremony in full: the delegatee mints against a named delegator and gets an unapproved facet;
it emits a request; the delegator verifies and seals it, emitting an approval; the delegatee
accepts that and drives its own witnessing. Four verbs, two artifacts, and every one of them
ordinary KEL bytes.
"""

import pytest

from heti.anchored import produce
from heti.anchored.produce import errors

from .witnesses import DROP, Pool, settle


@pytest.fixture
async def pool():
    running = await Pool(count=2).start()
    try:
        yield running
    finally:
        await running.stop()


@pytest.fixture
def boss(home, passcode, recovery):
    """The delegator's lockbox."""
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
def staff(tmp_path, passcode, recovery):
    """The delegatee's lockbox — a second party, not a mock of one."""
    with produce.Lockbox.create(path=str(tmp_path / "staff"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as opened:
        yield opened


async def known(party, pool):
    return tuple([await party.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])


async def delegation(boss, staff, pool, *, do_not_delegate=False):
    """A delegator facet and an unapproved delegatee facet, ready for the ceremony."""
    top = await boss.mint(witnesses=await known(boss, pool), toad=2, alias="boss",
                          do_not_delegate=do_not_delegate)
    sub = await staff.mint(witnesses=await known(staff, pool), toad=2, alias="staff",
                           delegator=top.aid)
    return top, sub


async def complete(top, sub):
    """Drive the whole ceremony: request, approve, accept."""
    approval = await top.approve(request=sub.approval_request())
    return await sub.accept(approval=approval)


# --- K1 to K4: minting a delegatee ---

async def test_a_delegated_facet_exists_but_is_not_approved(boss, staff, pool):
    """K1. The landmine, made visible. keripy accepts a delegatee's own `dip` locally, so the facet
    really does have a key state — which is exactly why `approved` has to be asked."""
    top, sub = await delegation(boss, staff, pool)

    assert sub.key_state.delegator == top.aid
    assert sub.key_state.sn == 0
    assert sub.approved is False


async def test_minting_a_delegatee_returns_rather_than_raising(boss, staff, pool):
    """K2. **[D]** Approval is not heti's to finish, so its absence is not a failure (`@8vhr5458`).

    Raising here would make the normal path of a two-step ceremony an exception path.
    """
    top = await boss.mint(witnesses=await known(boss, pool), toad=2, alias="boss")
    sub = await staff.mint(witnesses=await known(staff, pool), toad=2, alias="staff",
                           delegator=top.aid)

    assert isinstance(sub, produce.OwnFacet)


async def test_an_unapproved_facet_refuses_everything_a_verifier_would_reject(boss, staff, pool):
    """K3. **[D]** A signature under an unapproved delegated AID verifies for nobody.

    No validator will establish that AID's key state at all (spec `:1779`), so every one of these
    would hand the caller output the ecosystem must reject. Fail closed.
    """
    top, sub = await delegation(boss, staff, pool)

    with pytest.raises(errors.BakoboError) as raised:
        sub.sign(data=b"anything")
    assert raised.value.code == errors.PENDING_APPROVAL.code

    for verb, kwargs in (("rotate", {}), ("abandon", {}), ("anchor", {"seals": [{"d": "E" + "A" * 43}]})):
        with pytest.raises(errors.BakoboError) as raised:
            await getattr(sub, verb)(**kwargs)
        assert raised.value.code == errors.PENDING_APPROVAL.code, verb


async def test_a_root_facet_is_approved_without_anyone_saying_so(boss, pool):
    """K4. Nothing above it, so nothing to wait for — one shape, not two (`@8vhr5458`)."""
    top = await boss.mint(witnesses=await known(boss, pool), toad=2, alias="boss")

    assert top.approved is True


# --- K5 to K8: the ceremony ---

async def test_the_ceremony_completes_and_the_delegatee_becomes_usable(boss, staff, pool):
    """K5. **[D]** The whole point: request, approve, accept, and then it signs."""
    top, sub = await delegation(boss, staff, pool)

    state = await complete(top, sub)

    assert sub.approved is True
    assert state.delegator == top.aid
    assert sub.sign(data=b"now this means something")


async def test_the_approved_delegatee_verifies_through_the_consume_half(boss, staff, pool):
    """K6. **[D]** The row that proves the two halves meet over a delegation chain.

    S2 did this for a root identifier. This is the same claim for a delegated one, and it is the
    wire proof `docs/history/delegation-tdd.md` owed from T3: a delegated AID standing up in front of real
    witnesses, gathered over the OOBI route and verified by the keystore-free consume half.
    """
    from heti.anchored.consume import WitnessWatcher, gather, resolve_key_state, verify

    top, sub = await delegation(boss, staff, pool)
    await complete(top, sub)
    await settle()

    signature = sub.sign(data=b"payload")
    watchers = [WitnessWatcher(aid=aid, url=pool.relays[aid].url) for aid in pool.aids]
    evidence = await gather(aid=sub.aid, watchers=watchers)

    verdict = verify(aid=sub.aid, data=b"payload", signature=signature, evidence=evidence)

    assert verdict.key_state.aid == sub.aid
    assert [state.aid for state in verdict.delegation] == [top.aid]
    assert resolve_key_state(aid=sub.aid, evidence=evidence).key_state.delegator == top.aid


async def test_a_delegated_rotation_needs_approving_all_over_again(boss, staff, pool):
    """K7. **[D]** Every delegated establishment event is sealed, not just the first (`:1615`)."""
    top, sub = await delegation(boss, staff, pool)
    await complete(top, sub)

    state = await sub.rotate()

    assert state.sn == 1
    assert sub.approved is False, "a drt is an establishment event and needs its own seal"

    await complete(top, sub)
    assert sub.approved is True
    assert sub.key_state.sn == 1


async def test_an_approval_is_carried_rather_than_fetched(boss, staff, pool):
    """K8. Both artifacts are ordinary KEL bytes, so a caller can move them however it likes."""
    top, sub = await delegation(boss, staff, pool)

    request = sub.approval_request()
    approval = await top.approve(request=request)

    assert isinstance(request, bytes) and isinstance(approval, bytes)
    assert request.startswith(b"-_A") and approval.startswith(b"-_A"), "genus-pinned (@4ixjgb)"
    assert sub.aid.encode() in request
    assert top.aid.encode() in approval


# --- K9 to K13: what a delegator checks before it seals ---

async def test_a_delegator_refuses_a_request_that_names_somebody_else(boss, staff, pool):
    """K9. **[D]** Sealing another delegator's request would put a claim heti cannot stand behind
    into this facet's own KEL, permanently."""
    top, sub = await delegation(boss, staff, pool)
    other = await boss.mint(witnesses=await known(boss, pool), toad=2, alias="other")

    with pytest.raises(errors.BakoboError) as raised:
        await other.approve(request=sub.approval_request())

    assert raised.value.code == errors.WRONG_DELEGATOR.code


async def test_a_delegator_refuses_a_request_that_is_not_an_event(boss, staff, pool):
    """K10. Bytes that are not a delegated establishment event at all."""
    top, _ = await delegation(boss, staff, pool)

    with pytest.raises(errors.BakoboError) as raised:
        await top.approve(request=b"-_AAABAAnot a KERI event at all")

    assert raised.value.code == errors.MALFORMED_REQUEST.code


async def test_a_delegator_refuses_a_request_short_of_the_delegatees_own_toad(boss, staff, pool):
    """K11. **[D]** The spec's MUST: verify the delegatee's witness signatures before accepting
    (`:1777`). A delegator that seals an unwitnessed event lends its KEL to a claim the delegatee's
    own witnesses have not stood behind."""
    top = await boss.mint(witnesses=await known(boss, pool), toad=2, alias="boss")
    designated = await known(staff, pool)
    pool.set(pool.aids[1], DROP)
    sub = await staff.mint(witnesses=designated, toad=2, alias="staff", delegator=top.aid)

    with pytest.raises(errors.BakoboError) as raised:
        await top.approve(request=sub.approval_request())

    assert raised.value.code == errors.PENDING_WITNESS.code


async def test_a_delegator_refuses_a_rotation_that_swaps_its_witness_pool_wholesale(boss, staff,
                                                                                    pool):
    """K12. **[D]** The spec's SHOULD NOT, and the attack it names (`:1777`).

    An attacker holding the delegatee's pre-rotated keys issues a rotation swapping in witnesses it
    controls, escaping the local-only protection a witness pool provides. heti cannot tell that from
    a lawful migration and will not ask a caller to (`@3pszqp`), so it refuses and names the remedy.
    """
    top, sub = await delegation(boss, staff, pool)
    await complete(top, sub)
    await sub.rotate(cuts=list(sub.key_state.witnesses), adds=[], toad=0)

    with pytest.raises(errors.BakoboError) as raised:
        await top.approve(request=sub.approval_request())

    assert raised.value.code == errors.UNSAFE_WITNESS_CHANGE.code


async def test_a_delegator_that_forbids_delegation_says_so_in_its_inception(boss, staff, pool):
    """K13. **[D]** `DND` is inception-only, so it is stated at mint or never (spec `:381`)."""
    top, sub = await delegation(boss, staff, pool, do_not_delegate=True)

    assert "DND" in top.key_state.traits
    assert sub.key_state.delegator == top.aid, "the delegatee still built its own dip"


# --- K14 to K18: the refusals that guard each verb's contract ---

async def test_a_facet_with_no_delegator_has_nothing_to_request_or_accept(boss, pool):
    """K14. A delegation is committed at inception, so it cannot be acquired later.

    Both verbs refuse the same way, because the same fact makes both meaningless.
    """
    top = await boss.mint(witnesses=await known(boss, pool), toad=2, alias="boss")

    with pytest.raises(errors.BakoboError) as raised:
        top.approval_request()
    assert raised.value.code == errors.NOT_DELEGATED.code

    with pytest.raises(errors.BakoboError) as raised:
        await top.accept(approval=b"-_AAABAA")
    assert raised.value.code == errors.NOT_DELEGATED.code


async def test_an_approval_that_does_not_carry_the_delegators_kel_is_refused(boss, staff, pool):
    """K15. The seal is *found* rather than trusted, so an approval with no key history in it
    establishes nothing to find it in."""
    top, sub = await delegation(boss, staff, pool)

    with pytest.raises(errors.BakoboError) as raised:
        await sub.accept(approval=b"-_AAABAA")

    assert raised.value.code == errors.MISSING_KEL.code
    assert top.aid in raised.value.detail


async def test_an_approval_without_a_seal_for_this_event_is_still_pending(boss, staff, pool):
    """K16. **[D]** A delegator's key history that does not seal *this* event approves nothing.

    The delegator here is real and its KEL is real; what it has not done is anchor the seal. Taking
    it up anyway would be heti asserting an approval nobody made.
    """
    top, sub = await delegation(boss, staff, pool)

    with pytest.raises(errors.BakoboError) as raised:
        await sub.accept(approval=top.kel())

    assert raised.value.code == errors.PENDING_APPROVAL.code
    assert sub.approved is False


async def test_a_request_that_is_not_bytes_is_the_calling_programmers_mistake(boss, staff, pool):
    """K17. Caught before anything is read, and never crossing a wire, so it raises `TypeError`."""
    top, _ = await delegation(boss, staff, pool)

    with pytest.raises(TypeError):
        await top.approve(request="not bytes")


async def test_an_interaction_event_does_not_undo_a_delegators_approval(boss, staff, pool):
    """K19. **[D]** A delegator seals establishment events, and an `ixn` is not one (`:1615`).

    Anchoring changes no keys, so nothing about it needs anybody's approval — and after it the
    facet is exactly as approved as it was before. Asking whether the *latest* event carries a
    seal answers a question no delegation ever poses, and answers it wrong: `approved` would go
    false for good, and `_demand_approved` would then refuse signing, rotating, anchoring,
    abandoning and issuing on a facet whose delegator has done everything asked of it. Fail
    closed is a refusal that protects somebody; this would be a refusal that protects nobody.
    """
    top, sub = await delegation(boss, staff, pool)
    await complete(top, sub)

    await sub.anchor(seals=[{"d": "E" + "A" * 43}])

    assert sub.key_state.sn == 1, "the interaction event is in the key history"
    assert sub.approved is True, "the seal is on the last establishment event, not on the ixn"
    assert sub.sign(data=b"still usable"), "an approved facet stays usable after it anchors"


async def test_a_key_history_with_nothing_awaiting_approval_is_refused(boss, staff, pool):
    """K18. A well-formed KEL that asks nothing of a delegator.

    A history with no delegated event in it and one whose signatures did not verify land here
    together, deliberately: both are "there is nothing here to decide about", and keripy drops what
    it cannot verify rather than saying why — so reporting the second as a signature verdict would
    be a guess.
    """
    top, _ = await delegation(boss, staff, pool)

    with pytest.raises(errors.BakoboError) as raised:
        await top.approve(request=top.kel())

    assert raised.value.code == errors.MALFORMED_REQUEST.code


async def test_an_approval_from_a_delegator_that_forbids_delegation_is_refused(boss, staff, pool):
    """K13b. A delegatee owns its own dip, so keripy skips the DND drop a validator MUST make
    (@9uedl5cg); a seal from such a delegator, written by any means, must not make it approved."""
    top, sub = await delegation(boss, staff, pool, do_not_delegate=True)
    event = sub.events()[-1]
    await top.anchor(seals=[dict(i=sub.aid, s=format(event.sn, "x"), d=event.said)])

    with pytest.raises(errors.BakoboError) as raised:
        await sub.accept(approval=top.kel())

    assert raised.value.code == errors.DELEGATION_FORBIDDEN.code
    assert sub.approved is False


async def test_a_delegator_that_is_not_an_identifier_is_refused_at_mint(staff):
    """K13c. Checked before anything is made, so nothing is half-built (@02wuqkny)."""
    for wrong in ("wrong", 7, "E" + "A" * 43 + "trailing"):
        with pytest.raises((TypeError, ValueError), match="delegator"):
            await staff.mint(witnesses=(), toad=0, delegator=wrong)


async def test_an_approval_recorded_before_the_dnd_rule_stops_counting(boss, staff, pool):
    """K13d. An approval a lockbox already holds under a DND delegator is not honoured either."""
    from keri.core import coring

    top, sub = await delegation(boss, staff, pool, do_not_delegate=True)
    event = sub.events()[-1]
    await top.anchor(seals=[dict(i=sub.aid, s=format(event.sn, "x"), d=event.said)])
    # What an accept made before the DND rule existed would have left on record.
    from heti.anchored.produce.lockbox import _absorb_replies
    _absorb_replies(staff._hby.db, top.kel())
    sealing = top.events()[-1]
    staff._hby.db.aess.pin(keys=(sub.aid.encode(), event.said.encode()),
                           val=(coring.Number(num=sealing.sn, code=coring.NumDex.Huge),
                                coring.Diger(qb64=sealing.said)))

    assert sub.approved is False
    with pytest.raises(errors.BakoboError) as raised:
        sub.sign(data=b"x")
    assert raised.value.code == errors.PENDING_APPROVAL.code


async def test_a_non_transferable_delegator_is_refused_at_mint(staff):
    """K13e. A non-transferable identifier has no key history to seal anything into."""
    from keri.core import Signer

    witness = Signer(transferable=False).verfer.qb64
    with pytest.raises(ValueError, match="delegator"):
        await staff.mint(witnesses=(), toad=0, delegator=witness)


async def test_a_seal_whose_delegator_cannot_be_read_does_not_count(boss, staff, pool):
    """K13f. Fail closed: with the delegator's key state gone, the DND test cannot run, so the
    seal on record approves nothing (@02wuqkny)."""
    top, sub = await delegation(boss, staff, pool)
    await complete(top, sub)
    assert sub.approved is True

    staff._hby.db.states.rem(keys=top.aid)
    dict.pop(staff._hby.kevers, top.aid, None)

    assert sub.approved is False
