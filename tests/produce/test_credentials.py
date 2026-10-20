"""Credential retention (plan group `R`, tick `442f`, `this.i` @368skmjs).

The governing node makes four rulings and every row below is one of them. What is kept is
**evidence** — the ACDC bytes and the TEL chain that came with them — and never a verdict, so
listing shows what is held and asking whether it is still good re-verifies. Bytes are kept for
what was **issued** too, because a TEL never carries the attributes — and now that its state is
blinded, not even the credential's SAID. Retention is **facet-affine**, so a facet lists its own
and can never be asked for another's. And forgetting is **local**: deleting a retained
credential is this lockbox ceasing to remember, never an act in a TEL that the world can see.

One lockbox holds every facet here, the way ``test_ipex.py`` arranges it: witnessless mint and
no network at all, and the isolation rows are the sharper for it — the facets share a store and
still never see each other's credentials.
"""

import dataclasses

import pytest
from keri.acdc import messaging
from keri.core import serdering

from heti.anchored import produce
from heti.anchored.produce import credentials, errors

from .test_registries import ATTRS, GENUS, SCHEMA_RAW, _acdc_raw, _events

NONE = dict(witnesses=(), toad=0)

A_DIGEST = "EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z"
"""A well-formed SAID no lockbox here retains anything under."""


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
async def issuer(box):
    return await box.mint(**NONE)


@pytest.fixture
async def holder(box):
    return await box.mint(**NONE)


@pytest.fixture
async def verifier(box):
    return await box.mint(**NONE)


@pytest.fixture
def schema(box):
    return box.learn_schema(raw=SCHEMA_RAW)


@pytest.fixture
async def issuance(issuer, holder, schema):
    """One credential, targeted at the holder — where every row starts."""
    return await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)


def _said(issuance) -> str:
    return serdering.SerderACDC(raw=_acdc_raw(issuance)).said


async def _admitted(issuer, holder, issuance):
    """The holder takes the credential up through the shipped ceremony, and nothing else."""
    return await holder.admit(grant=issuer.grant(issuance=issuance, recipient=holder.aid),
                              recency=60)


# --- R1: issuing keeps the bytes, because the TEL carries none of the credential ---


async def test_r1_issuing_retains_the_credential_bytes_and_its_chain(issuer, holder, issuance,
                                                                     schema):
    """R1. An issuer that kept nothing could not say what it issued (@368skmjs). What it keeps
    is the two artifacts it emitted, byte for byte, under the role that says it issued them."""
    kept = issuer.credentials()

    assert len(kept) == 1
    entry = kept[0]
    assert dataclasses.is_dataclass(entry) and entry.__dataclass_params__.frozen
    assert entry.role == credentials.ISSUED
    assert entry.said == _said(issuance)
    assert entry.schema == schema
    assert entry.issuer == issuer.aid
    assert entry.issuee == holder.aid
    assert entry.issued_at is None, (
        "heti stamps the registry event and not the attribute block, so this credential states "
        "no issuance time — and an entry that read one off a clock would be inventing it"
    )
    assert entry.attributes == (("name", "Zork"),)
    assert entry.acdc == issuance.acdc, "the retained bytes are the conveyed bytes"
    assert entry.tel == issuance.chain
    assert entry.tel.startswith(GENUS)


async def test_r1_an_issuance_datetime_the_credential_states_is_reported_as_one(
        issuer, schema):
    """The attribute block's envelope — its SAID, its nonce, the issuee, the datetime — is
    reported as fields of the entry or not at all, and never mixed in among what the credential
    is about. A ``dt`` the issuer stated is the one it stated, verbatim."""
    stamped = "2026-08-16T00:00:00.000000+00:00"

    await issuer.issue(schema=schema, attributes={"name": "Zork", "dt": stamped})

    entry = issuer.credentials()[0]
    assert entry.issued_at == stamped
    assert entry.attributes == (("name", "Zork"),), "the envelope is not an attribute"


async def test_r1_an_untargeted_issuance_is_retained_with_no_issuee(issuer, schema):
    """The same row for an affidavit: it binds to nobody, and the entry says so rather than
    inventing an issuee (@8wgrc4ld)."""
    await issuer.issue(schema=schema, attributes=ATTRS)

    entry = issuer.credentials()[0]
    assert entry.issuee is None
    assert entry.role == credentials.ISSUED


async def test_an_aggregate_credentials_issuee_is_reported(box, issuer, holder):
    """The produce-side half of @u75gb3uv's finding, which the verify side fixed and this side
    did not. ``_entry`` read ``sad["a"]`` alone, so EVERY aggregate credential — the ``acm`` ones
    heti issued before @3fp05p2f as much as the ``acg`` ones it issues now — reported no issuee
    at all, and the terminal said it was issued to nobody. An aggregate has no ``a`` section by
    construction, ``a`` and ``A`` being an alternate pair, so the question "what does the
    attribute block say" was never the right one to ask of one."""
    from keri.core import scheming

    schema = box.learn_schema(raw=scheming.Schemer(sed={
        "$id": "", "title": "An aggregate to retain", "type": "object",
        "properties": {"A": {"type": "array"}}, "required": ["A"],
    }).raw)

    await issuer.issue(schema=schema, aggregate=({"ageOver18": True},), issuee=holder.aid)

    entry = issuer.credentials()[0]
    assert entry.issuee == holder.aid
    assert entry.issued_at is None, "an aggregate states no attribute-block datetime"
    assert entry.attributes == (), "and no attribute fields, because it has no attribute section"


async def test_a_withheld_issuee_block_is_reported_as_no_issuee(box, issuer, holder):
    """Fail closed, and the reason the fix routes through the fork's ``iseaid`` rather than a
    hand-read of ``A[1]``. A disclosure that withheld element 1 carries a bare SAID there, and
    ``iseaid`` returns ``None`` for it exactly as it does for a credential that never had an
    issuee — tick ``4gnp``. An entry that dug the issuee out of some other element would be
    claiming a targeting the fork's own reader cannot see."""
    from heti.anchored.produce import disclose
    from keri.core import scheming

    schema = box.learn_schema(raw=scheming.Schemer(sed={
        "$id": "", "title": "An aggregate to retain", "type": "object",
        "properties": {"A": {"type": "array"}}, "required": ["A"],
    }).raw)
    issuance = await issuer.issue(schema=schema, aggregate=({"ageOver18": True},),
                                  issuee=holder.aid)

    reduced = bytearray(disclose(acdc=issuance.acdc, reveal=()))
    sad = serdering.SerderACDC(raw=bytes(reduced)[len(GENUS):]).sad
    stripped = dict(sad, A=[sad["A"][0], sad["A"][1]["d"], *sad["A"][2:]])
    credentials.keep(lockbox=box, aid=issuer.aid, role=credentials.HELD,
                     acdc=GENUS + messaging.acdcagg(
                         israid=issuer.aid, regid=issuance.regid, schema=schema,
                         uuid=stripped["u"], aggregate=stripped["A"]).raw, tel=GENUS)

    held = [row for row in issuer.credentials() if row.role == credentials.HELD]
    assert held[0].issuee is None


# --- R2: admitting keeps what was conveyed, and only where a facet is the issuee ---


async def test_r2_the_issuee_retains_what_it_admitted(issuer, holder, issuance):
    """R2. Admitting is where a party takes something up, so it is where retention happens."""
    received = await _admitted(issuer, holder, issuance)

    kept = holder.credentials()
    assert len(kept) == 1
    entry = kept[0]
    assert entry.role == credentials.HELD
    assert entry.said == _said(issuance)
    assert entry.acdc == received.acdc == issuance.acdc
    assert entry.tel == received.tel == issuance.chain
    assert entry.issuer == issuer.aid and entry.issuee == holder.aid


async def test_r2_a_facet_that_was_merely_presented_a_credential_retains_nothing(
        issuer, holder, verifier, issuance):
    """R2's other half, and a deferral rather than an oversight: credentials merely PRESENTED
    to me are held back (@368skmjs, deferred by Daniel 2026-08-16), because a verifier's log of
    presentations received is a correlation store aimed at other people."""
    received = await _admitted(issuer, holder, issuance)
    represented = holder.grant(acdc=received.acdc, tel=received.tel, recipient=verifier.aid)

    presented = await verifier.admit(grant=represented, recency=60)

    assert presented.verdict.state == "issued", "the verifier verified it, and kept nothing"
    assert verifier.credentials() == ()
    assert len(holder.credentials()) == 1, "the holder's own copy is untouched"


async def test_r2_admitting_an_untargeted_credential_retains_nothing(issuer, verifier, schema):
    """An affidavit has no issuee, so nobody holds it as one — the same rule, read the other
    way round: retention is for what a facet holds or issued, and this is neither."""
    issuance = await issuer.issue(schema=schema, attributes=ATTRS)
    wire = issuer.grant(issuance=issuance, recipient=verifier.aid)

    result = await verifier.admit(grant=wire, recency=60)

    assert result.presenter is None
    assert verifier.credentials() == ()


async def test_r2_a_refused_grant_retains_nothing(issuer, holder, issuance, raises_code):
    """heti does not receipt what it refused, and it does not remember it either."""
    revocation = await issuer.revoke(said=_said(issuance))
    wire = issuer.grant(acdc=issuance.acdc, tel=revocation.chain, recipient=holder.aid)

    with raises_code(errors.ACDC_REVOKED):
        await holder.admit(grant=wire, recency=60)

    assert holder.credentials() == ()


# --- R3: what is kept is evidence, and there is nowhere for a verdict to hide ---


def test_r3_an_entry_carries_evidence_and_has_no_field_a_verdict_could_sit_in():
    """R3, structurally. A stored verdict would be stale truth rendered with the confidence of
    fresh (@368skmjs), so the shape is what forbids it: every field is either the evidence
    itself or something read out of the evidence at the moment it was asked for."""
    named = {field.name for field in dataclasses.fields(produce.CredentialEntry)}

    assert named == {"said", "schema", "issuer", "issuee", "issued_at", "role",
                     "attributes", "acdc", "tel", "blinders"}


async def test_r3_a_revoked_credential_is_still_listed_and_refuses_when_asked_about(
        issuer, issuance, raises_code):
    """R3's behavioral half: listing shows what is HELD, which revocation does not change.
    Whether it is still good is a different question, and asking it re-verifies."""
    await issuer.revoke(said=_said(issuance))

    assert [entry.said for entry in issuer.credentials()] == [_said(issuance)]

    with raises_code(errors.ACDC_REVOKED):
        await issuer.recheck(said=_said(issuance), recency=60)


# --- R4: the enumeration is facet-affine, filtered by role, and stably ordered ---


async def test_r4_a_facet_lists_its_own_credentials_and_can_never_be_asked_for_anothers(
        box, issuer, holder, issuance, schema):
    """R4. One store, three facets, and no way to ask one for another's — an enumeration that
    crossed facets would be exactly the correlation handle isolation exists to deny (@3v6pr7st)."""
    stranger = await box.mint(**NONE)
    await _admitted(issuer, holder, issuance)

    assert {entry.role for entry in issuer.credentials()} == {credentials.ISSUED}
    assert {entry.role for entry in holder.credentials()} == {credentials.HELD}
    assert stranger.credentials() == ()
    assert not hasattr(produce.Lockbox, "credentials"), "no lockbox-wide listing exists at all"
    for klass in (produce.Facet, produce.OtherFacet):
        assert not hasattr(klass, "credentials")


async def test_r4_the_role_filter_asks_one_of_the_two_questions(issuer, holder, issuance,
                                                                schema):
    """The role distinguishes what a facet holds from what it issued, and one facet may do
    both — so the filter is a narrowing of the same listing rather than two listings."""
    await _admitted(issuer, holder, issuance)
    to_itself = await issuer.issue(schema=schema, attributes=ATTRS, issuee=issuer.aid)

    assert len(issuer.credentials()) == 2
    assert {entry.said for entry in issuer.credentials(role=credentials.ISSUED)} == {
        _said(issuance), _said(to_itself)}
    assert issuer.credentials(role=credentials.HELD) == ()
    assert [entry.said for entry in holder.credentials(role=credentials.HELD)] == [
        _said(issuance)]


async def test_r4_the_listing_is_ordered_the_same_way_twice(issuer, schema):
    """Two machines holding the same credentials list them in the same order, so a screen and
    a script can be compared. The SAID is the only name a credential has, so it is the order."""
    for attributes in ({"name": "Ana"}, {"name": "Bo"}, {"name": "Cy"}):
        await issuer.issue(schema=schema, attributes=attributes)

    listed = [(entry.role, entry.said) for entry in issuer.credentials()]
    assert listed == sorted(listed)
    assert [entry.said for entry in issuer.credentials()] == \
        [entry.said for entry in issuer.credentials()]


async def test_r4_a_role_nobody_defines_is_the_calling_programmers_mistake(issuer):
    with pytest.raises(TypeError):
        issuer.credentials(role="spurned")
    with pytest.raises(TypeError):
        issuer.credentials(role=42)


# --- R5: forgetting is local, and is not revocation ---


async def test_r5_forgetting_removes_the_local_copy_and_revokes_nothing(box, issuer, holder,
                                                                        issuance):
    """R5. Deleting an issuance record does not revoke it: the registry goes on attesting the
    credential, and anybody can still verify it from the bytes they hold (@368skmjs)."""
    await _admitted(issuer, holder, issuance)

    issuer.forget(said=_said(issuance))

    assert issuer.credentials() == ()
    (registry,) = issuer.registries()
    assert len(_events(registry.chain())) == 2, "the chain is untouched: rip, issue"
    verdict = await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60,
                                    blinders=issuance.blinder)
    assert verdict.state == "issued", "the world's view of it did not move"
    assert len(holder.credentials()) == 1, "and forgetting is one facet's own act"


async def test_r5_forgetting_says_in_the_api_that_it_is_not_revoking():
    """The two acts must never be confusable at the surface, so the verb is named for what it
    does and its own words say what it does not do."""
    doc = produce.OwnFacet.forget.__doc__
    assert "revok" in doc.lower() and "local" in doc.lower()
    assert not hasattr(produce.OwnFacet, "delete")


async def test_r5_forgetting_something_this_facet_never_kept_is_refused(issuer, holder,
                                                                        issuance, raises_code):
    """Including a credential another facet in this same lockbox holds: a refusal here is the
    honest answer, because the question was asked of a facet that retains nothing like it."""
    await _admitted(issuer, holder, issuance)

    with raises_code(errors.NOT_RETAINED):
        holder.forget(said=A_DIGEST)

    issuer.forget(said=_said(issuance))
    with raises_code(errors.NOT_RETAINED):
        issuer.forget(said=_said(issuance))
    assert len(holder.credentials()) == 1


# --- R6: asking whether it is still good re-verifies, through the same judge ---


async def test_r6_recheck_reverifies_the_retained_evidence_through_verify_acdc(box, issuer,
                                                                               issuance):
    """R6. The judging is ``verify_acdc``'s and nothing here re-derives it — the retained bytes
    plus a fresh gather go in, and the verdict that comes back is the ordinary one. The one thing
    recheck adds is the disclosure a blinded chain needs, which the issuer derives afresh from
    the salt it holds rather than remembering a verdict."""
    asked = {}
    original = box.verify_acdc

    async def spy(**kwargs):
        asked.update(kwargs)
        return await original(**kwargs)

    box.verify_acdc = spy
    verdict = await issuer.recheck(said=_said(issuance), recency=60)

    assert isinstance(verdict, produce.AcdcVerdict)
    assert verdict.state == "issued" and verdict.said == _said(issuance)
    assert asked["acdc"] == issuance.acdc and asked["tel"] == issuance.chain
    assert asked["blinders"] == issuance.blinder.encode()
    assert asked["recency"] == 60


async def test_r6_a_holders_recheck_of_a_chain_nobody_grew_is_never_issued(
        issuer, holder, issuance, raises_code):
    """The doctrine, stated as a test rather than left to prose: a revocation nobody conveys
    cannot be READ by the holder, whose chain never grew, but a fresh KEL gather sees the anchor
    the chain lacks, so heti refuses to call the old head current (@3rgwvpsj). Until that rule
    this row asserted "issued", which was tick 4plr's hole seen from the holder's side."""
    await _admitted(issuer, holder, issuance)
    await issuer.revoke(said=_said(issuance))

    with raises_code(errors.REGISTRY_WITHHELD):
        await holder.recheck(said=_said(issuance), recency=60)


async def test_r6_recheck_wants_a_recency_bound_and_a_said_it_kept(issuer, issuance,
                                                                   raises_code):
    with raises_code(errors.NOT_RETAINED):
        await issuer.recheck(said=A_DIGEST, recency=60)
    with pytest.raises(TypeError):
        await issuer.recheck(said=_said(issuance), recency=0)
    with pytest.raises(TypeError):
        await issuer.recheck(said=42, recency=60)


# --- R7, R8: where retention lives, and what a closed lockbox answers ---


async def test_r7_retention_survives_the_lockbox_closing_and_reopening(home, passcode, recovery):
    """R7. It lives on disk inside the lockbox's own home, like every other store heti keeps
    (@3qsuwul8) — never in an object heti handed out."""
    box = produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    issuer = await box.mint(**NONE)
    learned = box.learn_schema(raw=SCHEMA_RAW)
    issuance = await issuer.issue(schema=learned, attributes=ATTRS)
    box.close()

    with produce.Lockbox.open(path=home, passcode=passcode) as reopened:
        survivor = reopened.facet(aid=issuer.aid).credentials()
        assert [entry.said for entry in survivor] == [_said(issuance)]
        assert survivor[0].acdc == issuance.acdc and survivor[0].tel == issuance.chain

        verdict = await reopened.facet(aid=issuer.aid).recheck(said=_said(issuance), recency=60)
        assert verdict.state == "issued"


async def test_r8_the_retention_verbs_on_a_closed_lockbox_raise(home, passcode, raises_code, recovery):
    box = produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    issuer = await box.mint(**NONE)
    box.close()

    with raises_code(errors.LOCKBOX_CLOSED):
        issuer.credentials()
    with raises_code(errors.LOCKBOX_CLOSED):
        issuer.forget(said=A_DIGEST)
    with raises_code(errors.LOCKBOX_CLOSED):
        await issuer.recheck(said=A_DIGEST, recency=60)


# --- R9: the verifier accumulates nothing ---


async def test_r9_verify_acdc_stays_memoryless(box, issuer, verifier, issuance):
    """R9. A verifier that accumulated a store would become the presentation log the next
    decision refuses (@368skmjs), so the bytes path judges and forgets."""
    await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60,
                          blinders=issuance.blinder)

    assert verifier.credentials() == ()
    assert len(issuer.credentials()) == 1, "the issuer's own retention is the issuing act's"


# --- R10: the evidence a facet holds may grow, and forgetting stays forgotten ---


async def test_r10_revoking_renews_the_retained_chain(issuer, issuance, raises_code):
    """R10. The issuer's own act grew the evidence it holds about this credential, and the
    grown chain is evidence rather than a judgment — so it replaces the chain it grew from."""
    await issuer.revoke(said=_said(issuance))

    entry = issuer.credentials()[0]
    assert len(_events(entry.tel)) == 3, "rip, issue, revoke"
    assert entry.acdc == issuance.acdc, "the credential itself never changes"

    with raises_code(errors.ACDC_REVOKED):
        await issuer.recheck(said=_said(issuance), recency=60)


async def test_r10_revoking_what_a_facet_has_forgotten_resurrects_nothing(issuer, issuance,
                                                                          raises_code):
    """Forgetting is this lockbox ceasing to remember, and a later act on the registry is not
    an invitation to remember again. ``revoke`` finds a credential's registry through the
    issuer's own retained copy, so a forgotten credential is one this facet can no longer name a
    registry for, and the refusal is the one any never-issued credential gets."""
    issuer.forget(said=_said(issuance))

    with raises_code(errors.NOT_RETAINED):
        await issuer.revoke(said=_said(issuance))

    assert issuer.credentials() == ()


# --- R11: the programmer's mistakes, and an attribute block heti cannot read ---


async def test_r11_the_programmer_errors_are_type_errors(issuer):
    with pytest.raises(TypeError):
        issuer.forget(said=42)
    with pytest.raises(TypeError):
        issuer.credentials(role=b"held")


async def test_r11_a_compacted_attribute_block_is_read_as_no_attributes(box, issuer):
    """heti reads what the retained bytes say and never fills a gap in: a credential whose
    attribute section arrived compacted to a SAID states no fields, no issuee and no issuance
    time, and an entry that invented any of them would be describing bytes nobody holds."""
    compacted = messaging.acdcmap(israid=issuer.aid, regid=A_DIGEST, schema=A_DIGEST,
                                  attribute=A_DIGEST)
    credentials.keep(lockbox=box, aid=issuer.aid, role=credentials.HELD,
                     acdc=GENUS + compacted.raw, tel=GENUS)

    entry = issuer.credentials()[0]
    assert entry.attributes == ()
    assert entry.issuee is None and entry.issued_at is None
    assert entry.said == compacted.said and entry.schema == A_DIGEST
