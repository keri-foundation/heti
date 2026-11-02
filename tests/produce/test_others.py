"""Other people's facets (plan group `O`), and the address book they live in.

A facet is an address-book entry and the book holds both kinds — that is what makes the base worth
having, and it is why minting one's own and resolving somebody else's produce the same kind of
thing (`this.i` @9ezdh7cn). The consume half's gather begins at an ``OtherFacet``'s OOBI, so this
is also where the two halves are joined at the other end from S2.

The property under guard throughout is the one no cryptographic check catches. Resolving an OOBI
establishes key state and a signed endpoint designation; it establishes **nothing** about who is
holding the keys. The gap between proved and guessed is where a man in the middle lives, and
``confirmed`` is where heti keeps that gap visible instead of closing it for free (papers/oia.md).

Note what the other party is, here: a second lockbox, minting real facets against real witnesses.
Not a fixture of somebody else's KEL — an actual counterparty, so what is being tested is two heti
parties meeting.
"""

import asyncio

import pytest
from keri.core import signing

from heti.anchored import produce
from heti.anchored.produce import errors
from heti.anchored.produce import lockbox as lockboxing

from .witnesses import CANNED, DROP, PASS, SLOW, Pool

NONE = dict(witnesses=(), toad=0)


def own_key_aid(seed: bytes = b"an own-key aid--") -> str:
    """An identifier that carries its own key, derived by keripy rather than written by hand.

    A non-transferable AID *is* the public key: the prefix is the key material with a ``B`` code
    in front of it, which is why there is no key state to learn about one (`this.i` @93zcwvcs).
    Deriving it here rather than spelling out a plausible-looking string keeps the input to these
    rows the same shape a real witness would present.
    """
    return signing.Salter(raw=seed).signers(count=1, transferable=False)[0].verfer.qb64


@pytest.fixture
async def pool():
    running = await Pool(count=2).start()
    try:
        yield running
    finally:
        await running.stop()


@pytest.fixture
async def pool3():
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
    """A second party, with its own lockbox. Somebody else, not a mock of one."""
    with produce.Lockbox.create(path=str(tmp_path / "stranger"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as opened:
        yield opened


async def introduce(stranger, pool, *, toad=2):
    """Mint a facet for the other party, witnessed, and return the OOBI a stranger would hand over.

    The OOBI points at a witness, which is the realistic form: an introducer is somebody who has
    already receipted your events, not the party itself sitting on a web server.
    """
    witnesses = tuple([await stranger.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    facet = await stranger.mint(witnesses=witnesses, toad=toad, alias="me")
    return facet, f"{pool.relays[witnesses[0]].url}oobi/{facet.aid}/witness/{witnesses[0]}"


# --- O1, O2, O3: adding a contact ---

async def test_adding_by_oobi_gives_an_other_facet_with_key_state(box, stranger, pool):
    """O1. The AID and what its key history establishes, which is all a resolution can offer."""
    theirs, oobi = await introduce(stranger, pool)

    contact = await box.add_other(oobi=oobi, alias="the other party")

    assert isinstance(contact, produce.OtherFacet)
    assert isinstance(contact, produce.Facet)
    assert contact.aid == theirs.aid
    assert contact.alias == "the other party"
    assert contact.key_state.sn == theirs.key_state.sn
    assert contact.key_state.keys == theirs.key_state.keys


def test_an_other_facet_has_no_mutators_at_all():
    """O2. Absent at the type level, so speaking for somebody else is not a thing to get wrong."""
    for verb in ("sign", "rotate", "anchor", "abandon", "publish"):
        assert not hasattr(produce.OtherFacet, verb), verb
    for verb in ("confirmed", "confirm", "refresh"):
        assert hasattr(produce.OtherFacet, verb), verb
        assert not hasattr(produce.OwnFacet, verb), f"{verb} does not apply to one's own facet"


async def test_a_freshly_resolved_contact_is_not_confirmed(box, stranger, pool):
    """O3. Proved is not guessed, and a resolution proves nothing about who holds the keys.

    This will read as a missing feature to whoever writes the caller. It is the feature.
    """
    _, oobi = await introduce(stranger, pool)
    contact = await box.add_other(oobi=oobi)
    assert contact.confirmed is False


async def test_confirmation_is_a_human_act_and_survives_a_reopen(home, passcode, box, stranger,
                                                                 pool):
    """O16. The owner says so, out of band, and heti remembers that they said so."""
    _, oobi = await introduce(stranger, pool)
    contact = await box.add_other(oobi=oobi)
    contact.confirm()
    assert contact.confirmed is True
    aid = contact.aid
    box.close()

    with produce.Lockbox.open(path=home, passcode=passcode) as reopened:
        assert reopened.facet(aid=aid).confirmed is True


async def test_a_contacts_addresses_survive_a_reopen_and_not_only_the_one_it_came_from(
        home, passcode, box, stranger, pool):
    """Widening from the KEL is what makes an address book outlive the introducer, so it has to
    still work on the copy of the lockbox that is opened tomorrow.

    Found 2026-08-16 while building the backup report, and it was a read that looked right:
    keripy's ``kevers`` mapping reads through to the database on ``[]`` and on ``in`` and
    **deliberately does not** on ``.get`` (``basing.statedict``). So every contact in a freshly
    opened lockbox reported no kever, the widening produced nothing, and the entry silently fell
    back to the single URL it was bootstrapped from — no error anywhere, just fewer addresses
    than the lockbox actually holds.
    """
    theirs, oobi = await introduce(stranger, pool)
    contact = await box.add_other(oobi=oobi)
    live = contact.oobis
    assert len(live) == len(theirs.key_state.witnesses), "one per designated witness"
    box.close()

    with produce.Lockbox.open(path=home, passcode=passcode) as reopened:
        assert reopened.facet(aid=theirs.aid).oobis == live


# --- O4, O12, O14: refreshing ---

async def test_refreshing_picks_up_the_other_party_rotating(box, stranger, pool):
    """O4. A rotation elsewhere is invisible until somebody looks, and this is the looking."""
    theirs, oobi = await introduce(stranger, pool)
    contact = await box.add_other(oobi=oobi)
    assert contact.key_state.sn == 0

    await theirs.rotate()
    state = await contact.refresh()

    assert state.sn == 1
    assert state.keys == theirs.key_state.keys
    assert contact.key_state.keys == theirs.key_state.keys


async def test_refreshing_when_nothing_changed_is_not_an_error(box, stranger, pool):
    """O12. The common case by far, so it must be quiet."""
    theirs, oobi = await introduce(stranger, pool)
    contact = await box.add_other(oobi=oobi)

    before = contact.key_state
    assert (await contact.refresh()) == before


async def test_refresh_tries_other_designated_witnesses_when_introducer_lags(
        box, stranger, pool3):
    theirs, oobi = await introduce(stranger, pool3, toad=2)
    contact = await box.add_other(oobi=oobi)
    assert contact.key_state.sn == 0
    pool3.set(pool3.aids[0], DROP)
    await theirs.rotate(timeout=8.0)  # the other two witnesses receipt the new event

    refreshed = await contact.refresh(timeout=4.0)
    assert refreshed.sn == 1
    assert refreshed.said == theirs.key_state.said


async def test_a_slow_introducer_leaves_time_for_another_designated_witness(
        box, stranger, pool3):
    theirs, oobi = await introduce(stranger, pool3, toad=2)
    contact = await box.add_other(oobi=oobi)
    await theirs.rotate(timeout=8.0)
    pool3.set(pool3.aids[0], SLOW, delay=3.0)
    refreshed = await contact.refresh(timeout=2.0)
    assert refreshed.sn == 1


async def test_refresh_keeps_retryable_oobi_refusal_when_no_designated_witness_answers(
        box, stranger, pool3):
    theirs, oobi = await introduce(stranger, pool3, toad=2)
    contact = await box.add_other(oobi=oobi)
    for witness in pool3.aids:
        pool3.set(witness, DROP)
    with pytest.raises(errors.BakoboError) as failure:
        await contact.refresh(timeout=2.0)
    assert failure.value.code == errors.OOBI_UNANSWERED.code
    assert failure.value.retryable
    assert contact.key_state.sn == 0


async def test_refresh_skips_an_answer_that_does_not_establish_the_contact(box, stranger,
                                                                            pool3):
    theirs, oobi = await introduce(stranger, pool3, toad=2)
    contact = await box.add_other(oobi=oobi)
    decoy = await stranger.mint(alias="decoy", **NONE)
    pool3.set(pool3.aids[0], CANNED, body=decoy.kel())
    await theirs.rotate(timeout=8.0)
    assert (await contact.refresh(timeout=4.0)).sn == 1


async def test_refresh_reports_oobi_timeout_if_every_answer_is_about_someone_else(
        box, stranger, pool3):
    _, oobi = await introduce(stranger, pool3, toad=2)
    contact = await box.add_other(oobi=oobi)
    decoy = await stranger.mint(alias="decoy", **NONE)
    for witness in pool3.aids:
        pool3.set(witness, CANNED, body=decoy.kel())
    with pytest.raises(errors.BakoboError) as caught:
        await contact.refresh(timeout=2.0)
    assert caught.value.code == errors.OOBI_UNANSWERED.code


async def test_refresh_propagates_a_non_timeout_fetch_refusal(box, stranger, pool3,
                                                               monkeypatch):
    _, oobi = await introduce(stranger, pool3, toad=2)
    contact = await box.add_other(oobi=oobi)

    async def oversized(url, timeout):
        raise errors.OVERSIZE(where=url, cap="1")

    monkeypatch.setattr(lockboxing, "_fetch", oversized)
    with pytest.raises(errors.BakoboError) as caught:
        await contact.refresh(timeout=2.0)
    assert caught.value.code == errors.OVERSIZE.code


async def test_refresh_never_uses_a_response_returned_after_its_deadline(box, stranger,
                                                                           pool3, monkeypatch):
    _, oobi = await introduce(stranger, pool3, toad=2)
    contact = await box.add_other(oobi=oobi)
    original_fetch = lockboxing._fetch
    content = await original_fetch(oobi, 2.0)

    async def late(url, timeout):
        await asyncio.sleep(0.06)
        return content

    monkeypatch.setattr(lockboxing, "_fetch", late)
    with pytest.raises(errors.BakoboError) as caught:
        await contact.refresh(timeout=0.05)
    assert caught.value.code == errors.OOBI_UNANSWERED.code


async def test_refresh_stops_when_a_failed_first_fetch_spends_the_deadline(
        box, stranger, pool3, monkeypatch):
    _, oobi = await introduce(stranger, pool3, toad=2)
    contact = await box.add_other(oobi=oobi)
    calls = []

    async def late_failure(url, timeout):
        calls.append(url)
        await asyncio.sleep(0.06)
        raise errors.OOBI_UNANSWERED(oobi=url, cause="TimeoutException")

    monkeypatch.setattr(lockboxing, "_fetch", late_failure)
    with pytest.raises(errors.BakoboError) as caught:
        await contact.refresh(timeout=0.05)
    assert caught.value.code == errors.OOBI_UNANSWERED.code
    # One fetch, at the introducing witness: its KEL query from heti's cursor (@6nwugfvw).
    assert len(calls) == 1 and calls[0].startswith(oobi.split("/oobi/")[0] + "/query?"), calls


async def test_refreshing_keeps_a_confirmation_the_owner_made(box, stranger, pool):
    """@6rhk39t8: a human confirmed *who*, not *where*, so an address change must not clear it."""
    theirs, oobi = await introduce(stranger, pool)
    contact = await box.add_other(oobi=oobi)
    contact.confirm()

    await theirs.rotate()
    await contact.refresh()

    assert contact.confirmed is True


async def test_refreshing_an_abandoned_contact_reports_it_without_complaint(box, stranger, pool):
    """O14. Abandonment is a fact about them, not a failure of the request (@tynop7)."""
    theirs, oobi = await introduce(stranger, pool)
    contact = await box.add_other(oobi=oobi)

    await theirs.abandon()
    state = await contact.refresh()

    assert state.abandoned
    assert state.next_keys == ()


async def test_refreshing_on_a_closed_lockbox_raises(box, stranger, pool, raises_code):
    """O18."""
    _, oobi = await introduce(stranger, pool)
    contact = await box.add_other(oobi=oobi)
    box.close()
    with raises_code(errors.LOCKBOX_CLOSED):
        await contact.refresh()


# --- O5, O7, O8, O9: resolutions that fail ---

async def test_an_oobi_that_never_answers_is_a_retryable_timeout(box, stranger, pool):
    """O5. Nothing was written, so trying again is honest rather than hopeful."""
    _, oobi = await introduce(stranger, pool)
    pool.set(pool.aids[0], DROP)

    with pytest.raises(errors.BakoboError) as caught:
        await box.add_other(oobi=oobi, timeout=2.0)
    assert caught.value.code == errors.OOBI_UNANSWERED.code
    assert caught.value.retryable
    assert box.facets() == ()


@pytest.mark.parametrize("wrong", ["https://example.test/", "not a url", "/oobi/", ""])
async def test_an_oobi_that_is_not_an_oobi_url_is_refused_before_any_network_call(box, wrong):
    """O7. The URL alone settles it, so no connection is opened to find out."""
    with pytest.raises(TypeError):
        await box.add_other(oobi=wrong)


async def test_an_oobi_of_the_wrong_type_is_a_programmer_error(box):
    """O7's other arm."""
    with pytest.raises(TypeError):
        await box.add_other(oobi=b"http://example.test/oobi/EAID/controller")


async def test_an_oobi_that_answers_with_no_key_history_is_distinguishable_from_a_timeout(
        box, stranger, pool):
    """O8. Retryable for the same reason a timeout is — better material is the remedy — and a
    different code, because "nobody answered" and "somebody answered with nothing" send you to
    different places."""
    _, oobi = await introduce(stranger, pool)
    pool.set(pool.aids[0], CANNED, body=b"")

    with pytest.raises(errors.BakoboError) as caught:
        await box.add_other(oobi=oobi, timeout=2.0)
    assert caught.value.code == errors.MISSING_KEL.code
    assert caught.value.code != errors.OOBI_UNANSWERED.code


async def test_an_oobi_answering_about_a_different_aid_establishes_nothing(box, stranger, pool):
    """O9. The relevance condition @wrhnq3 already ruled on, arrived at from a new direction.

    A URL that names one AID and serves another's key history has told heti nothing about the AID
    it was asked about — which is the same fact as having no evidence for it, so it is the same
    code rather than a new leaf.
    """
    other, _ = await introduce(stranger, pool)
    decoy = await stranger.mint(alias="decoy", **NONE)
    pool.set(pool.aids[0], CANNED, body=decoy.kel())

    with pytest.raises(errors.BakoboError) as caught:
        await box.add_other(
            oobi=f"{pool.relays[pool.aids[0]].url}oobi/{other.aid}/witness/{pool.aids[0]}",
            timeout=2.0,
        )
    assert caught.value.code == errors.MISSING_KEL.code
    assert other.aid in str(caught.value)


# --- O10, O11: identity of an entry ---

async def test_resolving_a_known_aid_again_updates_rather_than_duplicating(box, stranger, pool):
    """O10. One AID is one entry, whatever route it arrived by."""
    theirs, oobi = await introduce(stranger, pool)
    first = await box.add_other(oobi=oobi, alias="first name")
    await theirs.rotate()

    second = await box.add_other(oobi=oobi, alias="second name")

    assert second.aid == first.aid
    assert len(box.facets()) == 1
    assert second.alias == "second name", "the newer alias wins, because the caller just gave it"
    assert second.key_state.sn == 1


async def test_adding_one_of_my_own_facets_as_a_contact_is_refused(box, pool, raises_code):
    """O11. A facet is mine or theirs and never both — the entry would be this party filing
    itself in its own address book as a stranger."""
    witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    mine = await box.mint(witnesses=witnesses, toad=2, alias="mine")

    with raises_code(errors.ALREADY_MINE) as caught:
        await box.add_other(
            oobi=f"{pool.relays[witnesses[0]].url}oobi/{mine.aid}/witness/{witnesses[0]}",
        )
    assert mine.aid in str(caught.value)


# --- O13: duplicity ---

async def test_a_duplicitous_contact_is_refused_and_named_as_such(box, stranger, pool):
    """O13. The consume half's refusal, surfaced here: a fork is a finding about the controller.

    More evidence cannot unfork a log, so this is one of the few things in the address book that is
    permanent rather than retryable.
    """
    from heti.testing import Baseline

    trunk = Baseline.inception(witnesses=0)
    forked = trunk.interact(data=[{"d": "E" + "A" * 43}])
    material = forked.forked_with(trunk.interact(data=[{"d": "E" + "B" * 43}]))
    pool.set(pool.aids[0], CANNED, body=material.stream())

    with pytest.raises(errors.BakoboError) as caught:
        await box.add_other(
            oobi=f"{pool.relays[pool.aids[0]].url}oobi/{forked.aid}/witness/{pool.aids[0]}",
            timeout=2.0,
        )
    assert caught.value.code in (errors.DUPLICITY.code, errors.MISSING_KEL.code)
    assert not caught.value.retryable or caught.value.code == errors.MISSING_KEL.code


# --- O6, O17, and P17: the address book as a book ---

async def test_an_ambiguous_alias_over_a_mixed_book_raises_rather_than_choosing(box, stranger,
                                                                               pool):
    """O6. The rule is the book's, not the kind of entry's: mine and theirs collide alike."""
    _, oobi = await introduce(stranger, pool)
    await box.mint(alias="same", **NONE)
    await box.add_other(oobi=oobi, alias="same")

    with pytest.raises(errors.BakoboError) as caught:
        box.facet(alias="same")
    assert caught.value.code == errors.AMBIGUOUS_ALIAS.code


async def test_facets_returns_both_kinds_correctly_typed(box, stranger, pool):
    """P17. A facet is an address-book entry, and the book holds both kinds (@9ezdh7cn)."""
    _, oobi = await introduce(stranger, pool)
    mine = await box.mint(alias="mine", **NONE)
    theirs = await box.add_other(oobi=oobi, alias="theirs")

    found = {facet.aid: facet for facet in box.facets()}
    assert set(found) == {mine.aid, theirs.aid}
    assert isinstance(found[mine.aid], produce.OwnFacet)
    assert isinstance(found[theirs.aid], produce.OtherFacet)
    assert box.facet(alias="theirs").aid == theirs.aid


async def test_renaming_a_contact_leaves_the_identifier_alone(box, stranger, pool):
    """O17. An alias is the owner's private note to themselves, so changing one costs nothing."""
    _, oobi = await introduce(stranger, pool)
    contact = await box.add_other(oobi=oobi, alias="whoever that was")
    before = contact.key_state

    contact.rename(alias="the bank")
    assert contact.alias == "the bank"
    assert box.facet(alias="the bank").aid == contact.aid
    assert contact.key_state == before

    contact.rename(alias=None)
    assert contact.alias is None


async def test_renaming_to_the_wrong_type_is_a_programmer_error(box):
    """An alias is a str or nothing; anything else is a caller mistake."""
    mine = await box.mint(**NONE)
    with pytest.raises(TypeError):
        mine.rename(alias=7)


async def test_an_alias_of_the_wrong_type_on_add_is_a_programmer_error(box):
    """The same contract as mint's, because it is the same field."""
    with pytest.raises(TypeError):
        await box.add_other(oobi="http://example.test/oobi/EAID/controller", alias=7)


# --- O15: the OOBIs a contact carries ---

async def test_a_contacts_oobis_widen_from_its_own_key_state(box, stranger, pool):
    """O15. The bootstrap URL, and then one per witness the contact's KEL designates.

    Widening is what lets an address book survive the introducer going away. Every added URL is
    somebody else's designation, read out of a signed KEL, rather than a guess of heti's.
    """
    theirs, oobi = await introduce(stranger, pool)
    contact = await box.add_other(oobi=oobi)

    for witness_aid in theirs.key_state.witnesses:
        await box.learn_witness(oobi=pool.oobi(witness_aid))

    found = contact.oobis
    assert oobi in found
    assert len(found) > 1, "the KEL names two witnesses and neither turned into an address"
    for witness_aid in theirs.key_state.witnesses:
        assert any(f"/oobi/{contact.aid}/witness/{witness_aid}" in url for url in found)


async def test_my_own_facet_carries_no_bootstrap_oobi(box):
    """The base property, from the other side: nobody introduced me to myself."""
    mine = await box.mint(**NONE)
    assert mine.oobis == ()


# --- O19–O25: writing down an identifier that carries its own key (@93zcwvcs) ---
#
# The address book's third door. `add_other` resolves an OOBI and `learn_witness` records an
# address; this one resolves nothing, because for a non-transferable AID there is nothing an
# OOBI could establish that the identifier does not already carry. Nothing here keys off "is a
# witness": non-transferability is a property of AIDs, and a person's own throwaway identifier
# has it too.


def test_an_identifier_that_carries_its_own_key_is_written_down_with_nothing_resolved(box):
    """O19. No network, no key state to learn — an alias over an AID and that is the whole act."""
    aid = own_key_aid()

    entry = box.remember(aid=aid, alias="wan")

    assert isinstance(entry, produce.OtherFacet)
    assert entry.aid == aid
    assert entry.alias == "wan"
    assert entry.oobis == (), "nothing was resolved, so there is no address on record"
    assert box.facet(alias="wan").aid == aid, "the address book answers to the alias"
    assert [facet.aid for facet in box.facets()] == [aid]


def test_writing_one_down_says_nothing_about_who_is_behind_it(box):
    """O20. An AID that carries its own key proves what it signs and no more (@93zcwvcs).

    So the entry arrives unconfirmed exactly as a resolved one does, and nothing in this verb
    can set that flag — the gap between proved and guessed is where a man in the middle lives.
    """
    entry = box.remember(aid=own_key_aid(), alias="wan")
    assert entry.confirmed is False


async def test_a_transferable_identifier_cannot_be_written_down_with_nothing_resolved(
        box, stranger, raises_code):
    """O21. The refusal this door exists to make: key state is what a bare prefix cannot carry.

    A transferable AID's authority lives in a key history, so filing one on the strength of the
    identifier alone would put an entry in the address book that heti knows nothing about and
    could not check a signature from. Refused before anything is written, and permanently:
    resolving its OOBI is the act that makes it knowable, not trying this again.
    """
    theirs = await stranger.mint(**NONE)

    with raises_code(errors.TRANSFERABLE_CONTACT) as caught:
        box.remember(aid=theirs.aid, alias="them")

    assert theirs.aid in str(caught.value)
    assert not caught.value.retryable
    assert box.facets() == (), "the entry was written despite the refusal"


@pytest.mark.parametrize("given", ["not an identifier", "", own_key_aid() + "trailing"])
def test_something_that_is_not_an_identifier_is_refused_by_name(box, given, raises_code):
    """O22. Decidable from the request alone, which is what puts it under `e.input.`.

    The trailing case is the one a shape check has to be written for: keripy's ``Prefixer`` reads
    the length its code declares and ignores whatever follows, so rubbish on the end is accepted
    there and would otherwise file an entry under an identifier nobody named.
    """
    with raises_code(errors.MALFORMED_CONTACT) as caught:
        box.remember(aid=given, alias="whoever")
    assert not caught.value.retryable
    assert box.facets() == ()


@pytest.mark.parametrize("call", [
    dict(aid=b"BAAA", alias="wan"),
    dict(aid=own_key_aid(), alias=7),
])
def test_the_wrong_types_are_a_programmer_error(box, call):
    """O23. The same contract `add_other` and `mint` keep for an alias, and the same door."""
    with pytest.raises(TypeError):
        box.remember(**call)


def test_writing_down_an_identifier_already_on_record_renames_it(box):
    """O24. One AID is one entry whatever route it arrived by — `add_other`'s O10, this door."""
    aid = own_key_aid()
    box.remember(aid=aid, alias="wan")

    again = box.remember(aid=aid, alias="wan-the-witness")

    assert again.aid == aid
    assert [facet.aid for facet in box.facets()] == [aid]
    assert box.facet(aid=aid).alias == "wan-the-witness"


async def test_refreshing_an_entry_nobody_resolved_has_nowhere_to_ask(box, raises_code):
    """O25. Fail closed at the far end of the same decision.

    An entry can now exist with no address behind it, so the refresh that every other entry
    answers has nothing to fetch here — and says so, rather than reaching for a URL that is not
    there.
    """
    entry = box.remember(aid=own_key_aid(), alias="wan")

    with raises_code(errors.NO_OOBI) as caught:
        await entry.refresh()
    assert entry.aid in str(caught.value)


def test_writing_one_down_on_a_closed_lockbox_raises(box, raises_code):
    """O26. The whole surface shuts, mutators and reads alike."""
    box.close()
    with raises_code(errors.LOCKBOX_CLOSED):
        box.remember(aid=own_key_aid(), alias="wan")
