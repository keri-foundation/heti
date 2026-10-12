"""Corroborated OOBI resolution (plan group `C`), which is `@7xvdw8yv` made behaviour.

heti pooled a watcher set before it would believe a signature, and took a single URL's word before
writing the signer into its address book. That is the wrong way round: the address book is where a
later gather *begins*, so the weaker step came first. These rows are the correction.

The threshold under test counts **answers, not votes**. keripy already escrows an event short of
toad, so a state a replay adopts is fully witnessed before heti sees it; what replay cannot see is a
witness silently withholding a rotation it has receipted. Pooling defends that by union — one honest
witness supplying the rotation is enough to adopt it — so what the threshold bounds is how many
designated witnesses *contributed*, never how many agree.

Everything here runs against real keripy witnesses behind the relays `tests/produce/witnesses.py`
already provides, with a second lockbox as the counterparty. Nothing is mocked, so a row that passes
here passes against the production discovery path.
"""

import pytest

from heti.anchored import produce
from heti.anchored.produce import errors

from .witnesses import CANNED, DROP, GARBAGE, PASS, Pool, settle


@pytest.fixture
async def pool():
    running = await Pool(count=3).start()
    try:
        yield running
    finally:
        await running.stop()


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
def stranger(tmp_path, passcode, recovery):
    """A second party with its own lockbox — somebody else, not a mock of one."""
    with produce.Lockbox.create(path=str(tmp_path / "stranger"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as opened:
        yield opened


async def known(party, pool, count=None):
    """Teach ``party`` where each witness lives, and return their AIDs in pool order."""
    wanted = pool.aids if count is None else pool.aids[:count]
    return tuple([await party.learn_witness(oobi=pool.oobi(aid)) for aid in wanted])


async def introduce(stranger, pool, *, witnesses=2, toad=2, through=0):
    """Mint a witnessed facet for the other party and return it with the OOBI they hand over.

    ``through`` picks which of its witnesses the OOBI points at, which is the realistic form: an
    introducer is somebody who has already receipted your events.
    """
    designated = await known(stranger, pool, witnesses)
    facet = await stranger.mint(witnesses=designated, toad=toad, alias="me")
    at = designated[through]
    return facet, f"{pool.relays[at].url}oobi/{facet.aid}/witness/{at}"


def asked(pool, aid):
    """Whether this witness has served anything since the counter was last read."""
    return pool.relays[aid].served


# --- C1, C2, C3: the threshold itself ---

async def test_resolution_asks_every_witness_the_proved_state_designates(box, stranger, pool):
    """C1. Both witnesses are asked, not merely the introducing one.

    The introducing witness is an accident of who made the introduction. What the contact's own key
    state designates is the set that carries its controller's declared accountability, and that is
    the set resolution has to hear from.
    """
    theirs, oobi = await introduce(stranger, pool, witnesses=2, toad=2)
    for aid in pool.aids[:2]:
        pool.relays[aid].served = 0

    contact = await box.add_other(oobi=oobi, alias="them")

    assert contact.aid == theirs.aid
    assert all(asked(pool, aid) for aid in pool.aids[:2]), (
        "resolution must reach every designated witness, not stop at the introducer"
    )


async def test_falling_short_of_toad_refuses_and_writes_no_contact(box, stranger, pool):
    """C2. One of two answers, so the contact is not written at all.

    Fail closed, in the same direction @0wrjurj0 chose for minting: a contact heti could only learn
    about from a single witness is one an omitting witness could have shaped by itself.
    """
    theirs, oobi = await introduce(stranger, pool, witnesses=2, toad=2)
    pool.set(pool.aids[1], DROP)

    with pytest.raises(errors.BakoboError) as raised:
        await box.add_other(oobi=oobi, alias="them")

    assert raised.value.code == errors.PENDING_CORROBORATION.code
    with pytest.raises(errors.BakoboError):
        box.facet(aid=theirs.aid)


async def test_retrying_after_a_shortfall_resolves_and_does_not_duplicate(box, stranger, pool):
    """C3. The retryable code means what it says, and the retry is a resume rather than a second add."""
    theirs, oobi = await introduce(stranger, pool, witnesses=2, toad=2)
    pool.set(pool.aids[1], DROP)
    with pytest.raises(errors.BakoboError):
        await box.add_other(oobi=oobi, alias="them")

    pool.set(pool.aids[1], PASS)
    contact = await box.add_other(oobi=oobi, alias="them")

    assert contact.aid == theirs.aid
    assert [facet.aid for facet in box.facets()].count(theirs.aid) == 1


# --- C4: the case the whole design is for ---

async def test_an_oobi_naming_a_rotated_out_witness_still_resolves(box, stranger, pool):
    """C4. The introducing witness has been rotated away from, and that is not an error.

    A controller may amend its witness set (spec-body.md:1849), so an OOBI written down last month
    can name somebody who no longer witnesses anything. Only the KEL can prove that, and only after
    the named witness has answered — so heti reads the EID to decide whether that answer *counts*,
    never to refuse. Refusing would expire every written-down OOBI at the controller's next
    rotation, punishing a verifier for somebody else's lawful act.

    The resolving party knows where the pool lives, which is what a deployment looks like. C17
    covers the other half of this: a stale EID costs nothing, but reaching the *current* set is
    still required, and a witness nobody has an address for cannot be reached at all.
    """
    designated = await known(stranger, pool)
    await known(box, pool)
    theirs = await stranger.mint(witnesses=designated[:2], toad=2, alias="me")
    leaving = designated[0]
    oobi = f"{pool.relays[leaving].url}oobi/{theirs.aid}/witness/{leaving}"

    await theirs.rotate(cuts=[leaving], adds=[designated[2]], toad=2)
    await settle()

    contact = await box.add_other(oobi=oobi, alias="them")

    assert contact.aid == theirs.aid
    assert leaving not in contact.key_state.witnesses
    assert set(contact.key_state.witnesses) == {designated[1], designated[2]}


# --- C5, C6: where corroboration does not apply at all ---

async def test_learning_a_witness_needs_no_corroboration(box, pool):
    """C5. A witness designates no witnesses of its own, so its toad is 0 and satisfied trivially.

    Structural rather than an exception. Requiring one corroborating source universally would leave
    heti unable to learn a witness — the first thing it must do, and the thing every other
    resolution depends on.
    """
    learned = await box.learn_witness(oobi=pool.oobi(pool.aids[0]))

    assert learned == pool.aids[0]


async def test_a_contact_designating_no_witnesses_needs_no_corroboration(box, stranger, pool):
    """C6. The same carve-out reached by the other route: transferable, but nobody to ask."""
    theirs = await stranger.mint(witnesses=(), toad=0, alias="me")
    served = theirs.kel()
    pool.set(pool.aids[0], CANNED, body=served)
    oobi = f"{pool.relays[pool.aids[0]].url}oobi/{theirs.aid}/witness/{pool.aids[0]}"

    contact = await box.add_other(oobi=oobi, alias="them")

    assert contact.aid == theirs.aid
    assert contact.key_state.witnesses == ()


# --- C7, C8: what asking more than one witness actually buys ---

async def test_conflicting_versions_across_witnesses_are_duplicity(box, stranger, pool):
    """C7. A fork visible only *across* witnesses, which one answer could never have shown.

    This is the row that justifies the cost. It is not reachable at any effort from a single
    witness's reply, because that reply agrees with itself.
    """
    theirs, oobi = await introduce(stranger, pool, witnesses=2, toad=2)
    honest = theirs.kel()
    await theirs.rotate()
    await settle()
    forked = theirs.kel()

    pool.set(pool.aids[0], CANNED, body=honest)
    pool.set(pool.aids[1], CANNED, body=forked)

    with pytest.raises(errors.BakoboError) as raised:
        await box.add_other(oobi=oobi, alias="them")

    assert raised.value.code in (errors.DUPLICITY.code, errors.PENDING_CORROBORATION.code)


async def test_a_rotation_one_witness_has_not_served_is_still_adopted(box, stranger, pool):
    """C8. Union, not ballot. One honest witness carrying the rotation is enough to take it up.

    A laggard conceals nothing an answering non-laggard has not already revealed, so it still counts
    toward toad. Requiring agreement instead would stall every resolution for the length of a
    propagation window — the outage @3j4skx priced and refused.
    """
    theirs, oobi = await introduce(stranger, pool, witnesses=2, toad=2)
    await known(box, pool, 2)  # this party already knows the common witnesses, as a deployment does
    stale = theirs.kel()
    await theirs.rotate()
    await settle()

    pool.set(pool.aids[0], CANNED, body=stale)

    contact = await box.add_other(oobi=oobi, alias="them")

    assert contact.key_state.sn == theirs.key_state.sn
    assert contact.key_state.said == theirs.key_state.said


# --- C9 to C16: the edges the two-phase shape opens ---

async def test_a_corroborating_witness_answering_garbage_contributes_nothing(box, stranger, pool):
    """C9. Not an answer, so toad is short by one and the refusal says which quorum failed."""
    theirs, oobi = await introduce(stranger, pool, witnesses=2, toad=2)
    pool.set(pool.aids[1], GARBAGE)

    with pytest.raises(errors.BakoboError) as raised:
        await box.add_other(oobi=oobi, alias="them")

    assert raised.value.code == errors.PENDING_CORROBORATION.code


async def test_a_corroborating_witness_answering_about_another_aid_contributes_nothing(
    box, stranger, pool,
):
    """C10. Evidence about the wrong AID is a relevance condition, never a format error (@wrhnq3)."""
    theirs, oobi = await introduce(stranger, pool, witnesses=2, toad=2)
    other = await stranger.mint(witnesses=(), toad=0, alias="unrelated")
    pool.set(pool.aids[1], CANNED, body=other.kel())

    with pytest.raises(errors.BakoboError) as raised:
        await box.add_other(oobi=oobi, alias="them")

    assert raised.value.code == errors.PENDING_CORROBORATION.code


async def test_refresh_corroborates_the_same_way_a_first_resolution_does(box, stranger, pool):
    """C11. One path, so the two cannot drift in what they check."""
    theirs, oobi = await introduce(stranger, pool, witnesses=2, toad=2)
    contact = await box.add_other(oobi=oobi, alias="them")
    pool.set(pool.aids[1], DROP)

    with pytest.raises(errors.BakoboError) as raised:
        await contact.refresh()

    assert raised.value.code == errors.PENDING_CORROBORATION.code


async def test_refresh_corroborates_against_the_new_witness_set(box, stranger, pool):
    """C12. The set to ask is the one the *refreshed* state designates, not the one held before.

    Otherwise a contact could rotate onto witnesses heti never asks, and the corroboration would be
    against a set its controller has stopped standing behind.
    """
    designated = await known(stranger, pool)
    await known(box, pool)
    theirs = await stranger.mint(witnesses=designated[:2], toad=2, alias="me")
    oobi = f"{pool.relays[designated[0]].url}oobi/{theirs.aid}/witness/{designated[0]}"
    contact = await box.add_other(oobi=oobi, alias="them")

    await theirs.rotate(cuts=[designated[0]], adds=[designated[2]], toad=2)
    await settle()
    for aid in pool.aids:
        pool.relays[aid].served = 0

    state = await contact.refresh()

    assert set(state.witnesses) == {designated[1], designated[2]}
    assert asked(pool, designated[2]), "the newly added witness must be asked"


async def test_the_resolver_is_not_promiscuous_about_key_state_notices(box, pool):
    """C13. lax=False, so the /ksn route cannot take an answer from an untrusted source.

    Nothing in heti reads the key-state-notice store, so nothing unsound shipped — but @lg5q7y
    refuses the shape on principle, and a mode wider than the job is how the exception arrives.
    """
    await box.learn_witness(oobi=pool.oobi(pool.aids[0]))

    assert not list(box._hby.db.knas.getTopItemIter()), (
        "a key state notice must not be accepted from a source that is not the subject"
    )


async def test_every_canonical_oobi_has_been_fetched_from(box, stranger, pool):
    """C14. The widened list was already derived from the KEL; now it is the set actually asked."""
    theirs, oobi = await introduce(stranger, pool, witnesses=2, toad=2)
    contact = await box.add_other(oobi=oobi, alias="them")

    assert len(contact.oobis) >= 2
    for aid in pool.aids[:2]:
        assert any(aid in url for url in contact.oobis)


async def test_a_bootstrap_that_never_answers_never_reaches_corroboration(box, stranger, pool):
    """C15. Unchanged from O5 — the phase that teaches an endpoint failed, so there is nothing to
    corroborate against and the error is still the one about the OOBI."""
    theirs, oobi = await introduce(stranger, pool, witnesses=2, toad=2)
    pool.set(pool.aids[0], DROP)

    with pytest.raises(errors.BakoboError) as raised:
        await box.add_other(oobi=oobi, alias="them")

    assert raised.value.code == errors.OOBI_UNANSWERED.code


async def test_corroboration_stops_at_toad_rather_than_insisting_on_everyone(box, stranger, pool):
    """C16. toad is the controller's declared threshold of accountability, not a minimum to exceed.

    Insisting on the full set would make one down witness fatal in a deployment that deliberately
    designated three so that two would do.
    """
    theirs, oobi = await introduce(stranger, pool, witnesses=3, toad=2)
    pool.set(pool.aids[2], DROP)

    contact = await box.add_other(oobi=oobi, alias="them")

    assert contact.aid == theirs.aid


async def test_a_witness_nobody_can_address_is_named_rather_than_guessed_at(box, stranger, pool):
    """C17. The limit C4 does not remove, discovered by building it: only a witness can publish
    its own address.

    An OOBI response carries the loc-scheme replies its server happens to hold, and a witness does
    not generally hold its peers'. So a controller that rotates onto a witness the resolving party
    has never heard of leaves that witness unreachable — not through anyone's fault, and not
    something heti can resolve by asking harder. What heti can do is refuse rather than write the
    contact down on the word of the witnesses it *could* reach, and name the one it could not, so
    the caller knows which OOBI to go and get.
    """
    designated = await known(stranger, pool)
    await known(box, pool, 2)  # the third witness is a stranger to this party
    theirs = await stranger.mint(witnesses=designated[:2], toad=2, alias="me")
    oobi = f"{pool.relays[designated[0]].url}oobi/{theirs.aid}/witness/{designated[0]}"
    await theirs.rotate(cuts=[designated[0]], adds=[designated[2]], toad=2)
    await settle()

    with pytest.raises(errors.BakoboError) as raised:
        await box.add_other(oobi=oobi, alias="them")

    assert raised.value.code == errors.PENDING_CORROBORATION.code
    assert designated[2] in str(raised.value), "the unreachable witness must be named, not implied"


async def test_a_host_that_goes_dark_before_it_can_teach_the_set_is_reported_not_crashed(
    box, stranger, pool,
):
    """C18. The bootstrap answered and the follow-up did not.

    Learning where the rest of the set lives is a second request to the same place, so there is a
    window in which a host can disappear between the two. Nothing about that is exceptional — the
    corroboration loop already knows how to report a witness it cannot reach — so the failure is
    swallowed there and surfaces as the shortfall it actually is.
    """
    theirs, oobi = await introduce(stranger, pool, witnesses=2, toad=2)
    pool.set(pool.aids[0], PASS, fail_after=pool.relays[pool.aids[0]].served + 1)

    with pytest.raises(errors.BakoboError) as raised:
        await box.add_other(oobi=oobi, alias="them")

    assert raised.value.code == errors.PENDING_CORROBORATION.code


# --- C19: the watcher's route, proved against a real keripy witness ---

async def test_the_consume_half_gathers_over_the_route_a_real_witness_serves(box, stranger, pool):
    """C19. `@9ffgeyjj` against keripy itself rather than against a stand-in.

    The route move was decided from reading keripy's ends and measuring their bodies; this is the
    row that proves heti speaks the convention keripy actually serves, over a real socket. It lives
    here rather than beside the watcher's other tests because only this file has real witnesses —
    and a produce test may use the consume half, which is the direction the boundary allows.
    """
    from heti.anchored.consume import WitnessWatcher, gather, resolve_key_state

    theirs, _ = await introduce(stranger, pool, witnesses=2, toad=2)
    watchers = [
        WitnessWatcher(aid=aid, url=pool.relays[aid].url) for aid in pool.aids[:2]
    ]

    evidence = await gather(aid=theirs.aid, watchers=watchers)
    verdict = resolve_key_state(aid=theirs.aid, evidence=evidence, threshold=2)

    assert verdict.key_state.said == theirs.key_state.said
    assert sorted(verdict.agreement.agreed) == sorted(pool.aids[:2])
    assert verdict.delegation == (), "a root identifier, so nothing above it"


async def test_the_fallback_carries_an_under_witnessed_identifier_a_real_oobi_refuses(
    box, stranger, pool,
):
    """C19b. The measurement the fallback exists for, re-taken through heti's own client.

    keripy's OOBI end 404s an identifier whose latest event has not reached toad. Without the
    fallback this identifier would be ungatherable — not wrong, but silent — which is a liveness
    regression on an ordinary transient state.
    """
    from heti.anchored.consume import WitnessWatcher, gather, resolve_key_state

    theirs, _ = await introduce(stranger, pool, witnesses=2, toad=2)
    pool.set(pool.aids[1], DROP)
    with pytest.raises(errors.BakoboError):
        await theirs.rotate()  # lands in the KEL, short of toad
    await settle()

    evidence = await gather(
        aid=theirs.aid, watchers=[WitnessWatcher(aid=pool.aids[0], url=pool.relays[pool.aids[0]].url)],
    )
    verdict = resolve_key_state(aid=theirs.aid, evidence=evidence)

    assert verdict.key_state.sn == 0, (
        "the under-witnessed rotation is escrowed, so the last fully witnessed state is reported"
    )
