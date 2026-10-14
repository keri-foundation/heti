"""The produce half's registry lifecycle (plan group `Y`, tick `2ett`, `this.i` @7wd9j4m4).

A registry is one credential's own rip/bup chain, anchored into its issuer's key history: issuing
incepts it and blinds the credential's ``issued`` state in its first ``bup``, and revoking or
churning grows it by further blinded updates (@7dcltme4, @52nmpc23, @7xcwp495). Nothing about a
registry is chosen by a person any more, so every row here reaches a registry through the
credential it exists for. The group's standing oracle is the fork's own verifier: everything the
produce half issues must verify through ``keri.acdc.regeventing.vet()`` or ``vetBinds()`` given
the disclosure, so "verifies" below always means "through the fork's verifier" and never through
produce-side bookkeeping.

Two disciplines carry over from the rest of the produce suite. Settling completes at toad off
receipt counts, with real witnesses behind relays wherever settling matters (Y1, Y4). And every
mutator obeys settle-then-stop (@0jqunqv7): a prior act short of toad is settled, never doubled.
For issuing that means the retry refuses by name rather than incepting a second registry for the
same credential — what the settled act committed to is recorded first, so the caller finds it —
and an act that settles somebody else's prior work refuses by name rather than quietly doing two
things in one call.
"""

import asyncio
import dataclasses
import json

import pytest
from keri import kering
from keri.acdc import messaging
from keri.acdc.regeventing import vet, vetBinds
from keri.core import Blinder, Counter, Salter, scheming, serdering
from keri.help import nowIso8601
from keri.kering import Version

from heti.anchored import produce
from heti.anchored.consume import Evidence, Segment, resolve_key_state
from heti.anchored.produce import blinding, errors, registries, witnessing

from . import issuing
from .witnesses import DROP, PASS, Pool

NONE = dict(witnesses=(), toad=0)

GENUS = bytes(Counter.makeGVC(version=Version))
"""The genus pin every artifact heti emits must open with (@4ixjgb)."""

A_DIGEST = "EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z"
"""A well-formed SAID that names nothing in any registry, for the cross-verb cases."""

ATTRS = {"name": "Zork"}


def _schema_raw() -> bytes:
    """A self-addressing schema over the whole ACDC shape, built with keripy's own Schemer."""
    sed = {
        "$id": "",
        "title": "What this suite issues about",
        "type": "object",
        "properties": {
            "a": {
                "type": "object",
                "properties": {"name": {"type": "string"}},
                "required": ["name"],
            },
        },
        "required": ["a"],
    }
    return scheming.Schemer(sed=sed).raw


SCHEMA_RAW = _schema_raw()


def _events(pinned: bytes) -> list[bytes]:
    """Split a genus-pinned stream of ACDC events into one raw serialization per event."""
    assert pinned.startswith(GENUS), "an artifact heti emits opens with the genus pin"
    rest, found = pinned[len(GENUS):], []
    while rest:
        serder = serdering.SerderACDC(raw=rest)
        found.append(rest[:serder.size])
        rest = rest[serder.size:]
    return found


def _acdc_raw(issuance) -> bytes:
    assert issuance.acdc.startswith(GENUS)
    return issuance.acdc[len(GENUS):]


def _disclosed(facet, said):
    """Every disclosure the issuer can give for its credential's chain as it stands now."""
    return blinding.parsed(issuing.disclosures(facet, said))


@pytest.fixture
async def pool():
    running = await Pool(count=2).start()
    try:
        yield running
    finally:
        await running.stop()


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
async def facet(box):
    return await box.mint(**NONE)


@pytest.fixture
def schema(box):
    return box.learn_schema(raw=SCHEMA_RAW)


async def _witnessed(box, pool):
    witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    return await box.mint(witnesses=witnesses, toad=2), witnesses


# --- Y1, Y2: issuing incepts a registry, blinds the credential's state, and settles both ---


async def test_y1_issuing_anchors_the_rip_and_its_bup_together_and_settles_them_at_toad(
        box, pool, schema):
    """Y1. The credential's registry and its first state exist at the same key event or not at
    all: one interaction carrying the ``{i, s, d}`` seal of the rip and of the bup, settled at
    toad, and an ``Issuance`` whose ``regid`` is the rip's SAID."""
    facet, _ = await _witnessed(box, pool)

    issuance = await facet.issue(schema=schema, attributes=ATTRS, timeout=8.0)

    assert witnessing.receipts(box._hab(facet.aid)) >= 2, "the anchoring event settled at toad"
    rip, bup = (serdering.SerderACDC(raw=raw) for raw in _events(issuance.chain))
    assert (rip.ilk, bup.ilk) == ("rip", "bup")
    assert rip.said == issuance.regid and bup.sad["rd"] == issuance.regid

    sealed = box._hab(facet.aid).kever.serder.ked["a"]
    assert sealed == [{"i": rip.said, "s": "0", "d": rip.said},
                      {"i": rip.said, "s": "1", "d": bup.said}], "the v2 event seal, in order"

    record = vet(_events(issuance.chain)[0], db=box._hby.db)
    assert record.regid == issuance.regid
    assert record.issuer == facet.aid
    assert record.sn == 0 and record.ilk == "rip"
    assert [held.regid for held in facet.registries()] == [issuance.regid]


async def test_y2_issue_returns_genus_pinned_artifacts_that_vet_to_issued(box, facet, schema):
    """Y2. An acm/JSON ACDC (``rd`` present, most-compact SAID) plus an anchored bup blinding
    ``issued``; the returned artifacts are genus-pinned bytes, and the whole package vets to
    *issued* given the disclosure the issuance carries — and to nothing without it."""
    holder = await box.mint(**NONE)

    issuance = await facet.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)

    assert dataclasses.is_dataclass(issuance) and issuance.__dataclass_params__.frozen
    for part in (issuance.acdc, issuance.chain, issuance.kel):
        assert isinstance(part, bytes) and part.startswith(GENUS)

    acdc = serdering.SerderACDC(raw=_acdc_raw(issuance))
    assert isinstance(issuance.said, str) and issuance.said == acdc.said
    assert acdc.ilk == "acm" and acdc.kind == "JSON"
    assert acdc.sad["rd"] == issuance.regid, "heti-issued ACDCs always carry rd (@89kk7cft)"
    assert acdc.sad["s"] == schema
    assert acdc.sad["a"]["name"] == "Zork" and acdc.sad["a"]["i"] == holder.aid
    assert "u" not in acdc.sad, "this schema declares no u slot, so heti mints none (@8znj834r)"

    rip, bup = _events(issuance.chain)
    assert acdc.said.encode() not in bup, "the update commits the state without naming it"
    record = vet(rip, [bup], db=box._hby.db, acdc=_acdc_raw(issuance), blinder=issuance.blinder)
    assert record.state == "issued" and record.sn == 1
    assert record.acdc == acdc.said
    assert record.binding == "mutual", "the blinded td == acdc.d and acdc.rd == rip.d both hold"


async def test_an_issue_during_anothers_witness_await_refuses_and_the_first_keeps_its_chain(
        box, facet, schema, monkeypatch, raises_code):
    """A later issue may arrive during the first one's witness await. It finds the first issue in
    flight, records it — its anchor is written, so its update is ingested and its chain settled —
    and refuses by name, retryably, rather than incepting a registry beside an act it has just
    finished somebody else's half of. The first comes back with its own registry, and the retry
    of the second gets one of its own: two credentials never share a chain now."""
    from heti.anchored.produce import facets

    written = asyncio.Event()
    resume = asyncio.Event()
    original = facets.OwnFacet._demand_witnessed
    calls = 0

    async def pause_first(self, timeout):
        nonlocal calls
        calls += 1
        if calls == 1:
            written.set()
            await resume.wait()
        else:
            await original(self, timeout)

    monkeypatch.setattr(facets.OwnFacet, "_demand_witnessed", pause_first)
    first = asyncio.create_task(facet.issue(schema=schema, attributes={"name": "first"}))
    await written.wait()
    with raises_code(errors.PRIOR_SETTLED) as caught:
        await facet.issue(schema=schema, attributes={"name": "second"})
    assert caught.value.retryable
    resume.set()
    issued = await first
    second = await facet.issue(schema=schema, attributes={"name": "second"})

    assert issued.said != second.said and issued.regid != second.regid
    for issuance in (issued, second):
        rip, bup = (serdering.SerderACDC(raw=raw) for raw in _events(issuance.chain))
        assert rip.said == issuance.regid and bup.sad["rd"] == issuance.regid
        assert serdering.SerderACDC(raw=_acdc_raw(issuance)).sad["rd"] == issuance.regid
    assert {entry.said for entry in facet.credentials(role="issued")} == {issued.said,
                                                                         second.said}


async def test_a_registrys_retained_chain_follows_hex_sequence_numbers(box, facet, schema):
    """The tenth update has n=a. Each act builds on the head at ``prior + 1`` read as hex, so a
    registry churned past nine still grows by one, and the issuer's retained chain reaches it."""
    issuance = await facet.issue(schema=schema, attributes=ATTRS)
    for _ in range(9):
        churned = await facet.churn(said=issuance.said)
    assert serdering.SerderACDC(raw=_events(churned.chain)[-1]).sad["n"] == "a"
    assert len(_events(churned.chain)) == 11
    (kept,) = facet.credentials(role="issued")
    assert kept.tel == churned.chain
    rip, *updates = _events(churned.chain)
    record = vetBinds(rip, updates, db=box._hby.db, blinders=_disclosed(facet, issuance.said),
                      target=issuance.said)
    assert record.state == "issued", "nine vacuous updates later, the state reads through"


# --- Y3: revoking grows the credential's own registry ---


async def test_y3_revoke_anchors_an_update_that_vets_to_revoked_at_the_new_head(
        box, facet, schema):
    """Y3. An anchored bup blinding ``revoked``; ``vetBinds()`` reports *revoked* at the new head
    given the disclosures the issuer derives from the registry's salt."""
    issuance = await facet.issue(schema=schema, attributes=ATTRS)

    revocation = await facet.revoke(said=issuance.said)

    assert dataclasses.is_dataclass(revocation) and revocation.__dataclass_params__.frozen
    assert isinstance(revocation.chain, bytes) and isinstance(revocation.kel, bytes)

    rip, *updates = _events(revocation.chain)
    record = vetBinds(rip, updates, db=box._hby.db, blinders=_disclosed(facet, issuance.said),
                      target=issuance.said)
    assert record.state == "revoked" and record.sn == 2
    assert record.acdc == issuance.said


# --- Y4: settle-then-stop, the registry's version of the M-group discipline ---


async def test_y4_an_issue_short_of_toad_is_settled_recorded_and_refused_on_retry(
        box, pool, schema, raises_code):
    """Y4. The registry exists the moment its anchor is written, as a facet short of toad exists,
    and the retry settles it rather than incepting a second one (@0jqunqv7). A per-credential
    registry has no earlier act of this verb to resume, so the retry refuses by name once it has
    recorded what the settled act committed to — and the caller finds that credential in
    ``credentials(role="issued")`` with its settled chain."""
    facet, witnesses = await _witnessed(box, pool)
    pool.set(witnesses[1], DROP)

    with pytest.raises(errors.BakoboError) as caught:
        await facet.issue(schema=schema, attributes=ATTRS, timeout=4.0)
    assert caught.value.code == errors.PENDING_WITNESS.code
    assert box._hab(facet.aid).kever.sner.num == 1, "the anchoring event is in the local KEL"

    pending = facet.registries()
    assert len(pending) == 1, "the registry exists, as a facet short of toad exists"
    assert pending[0].chain() == GENUS, "and its chain holds nothing settled yet"

    pool.set(witnesses[1], PASS)
    with raises_code(errors.PRIOR_SETTLED):
        await facet.issue(schema=schema, attributes=ATTRS, timeout=8.0)

    assert box._hab(facet.aid).kever.sner.num == 1, "no second event was written"
    assert witnessing.receipts(box._hab(facet.aid)) >= 2
    assert [held.regid for held in facet.registries()] == [pending[0].regid]
    (kept,) = facet.credentials(role="issued")
    rip, *updates = _events(kept.tel)
    assert len(updates) == 1, "one bup, not a doubled issuance"
    record = vetBinds(rip, updates, db=box._hby.db, blinders=_disclosed(facet, kept.said),
                      target=kept.said, acdc=kept.acdc[len(GENUS):])
    assert record.state == "issued" and record.binding == "mutual"


async def test_y4_a_revocation_short_of_toad_is_settled_recorded_and_refused_on_retry(
        box, pool, schema, raises_code):
    """Y4 for revoke: the retry settles the earlier revocation, renews the retained chain with
    it, and refuses rather than revoking twice."""
    facet, witnesses = await _witnessed(box, pool)
    issuance = await facet.issue(schema=schema, attributes=ATTRS, timeout=8.0)
    pool.set(witnesses[1], DROP)

    with pytest.raises(errors.BakoboError) as caught:
        await facet.revoke(said=issuance.said, timeout=4.0)
    assert caught.value.code == errors.PENDING_WITNESS.code
    written = box._hab(facet.aid).kever.sner.num

    pool.set(witnesses[1], PASS)
    with raises_code(errors.PRIOR_SETTLED):
        await facet.revoke(said=issuance.said, timeout=8.0)

    assert box._hab(facet.aid).kever.sner.num == written
    (kept,) = facet.credentials(role="issued")
    rip, *updates = _events(kept.tel)
    assert len(updates) == 2, "issued then revoked, nothing doubled"
    record = vetBinds(rip, updates, db=box._hby.db, blinders=_disclosed(facet, issuance.said),
                      target=issuance.said)
    assert record.state == "revoked" and record.sn == 2
    with raises_code(errors.ALREADY_REVOKED):
        await facet.revoke(said=issuance.said, timeout=8.0)


async def test_y4_settling_somebody_elses_prior_act_refuses_by_name(box, pool, schema,
                                                                    raises_code):
    """Y4's other edge. A registry verb that finds a *different* act pending settles it and then
    refuses by name, because doing the settled work and the asked-for work in one call is the
    stacking @0jqunqv7 forbids — and a verb that returns an artifact has no key state to hand
    back instead. The refusal is retryable, and the retry is clean.
    """
    facet, witnesses = await _witnessed(box, pool)
    issuance = await facet.issue(schema=schema, attributes=ATTRS, timeout=8.0)

    # a rotation left short of toad, then issue: not an anchoring act at all
    pool.set(witnesses[1], DROP)
    with pytest.raises(errors.BakoboError):
        await facet.rotate(timeout=4.0)
    pool.set(witnesses[1], PASS)
    with raises_code(errors.PRIOR_SETTLED):
        await facet.issue(schema=schema, attributes=ATTRS, timeout=8.0)
    assert len(facet.registries()) == 1, "nothing new was created"
    assert len(facet.credentials(role="issued")) == 1, "and nothing new was kept"
    assert witnessing.receipts(box._hab(facet.aid)) >= 2, "and the rotation was settled"

    # an anchor of an unrelated digest left short of toad, then revoke: sealed, no registry act
    pool.set(witnesses[1], DROP)
    with pytest.raises(errors.BakoboError):
        await facet.anchor(seals=({"d": A_DIGEST},), timeout=4.0)
    pool.set(witnesses[1], PASS)
    with raises_code(errors.PRIOR_SETTLED):
        await facet.revoke(said=issuance.said, timeout=8.0)

    # a registry seal with no digest field at all, then churn: the rd shape has no `d` to match
    pool.set(witnesses[1], DROP)
    with pytest.raises(errors.BakoboError):
        await facet.anchor(seals=({"rd": A_DIGEST},), timeout=4.0)
    pool.set(witnesses[1], PASS)
    with raises_code(errors.PRIOR_SETTLED):
        await facet.churn(said=issuance.said, timeout=8.0)

    assert len(_events(facet.credentials(role="issued")[0].tel)) == 2, "rip, issue: untouched"
    revocation = await facet.revoke(said=issuance.said, timeout=8.0)
    assert len(_events(revocation.chain)) == 3, "and the clean retry revokes"


# --- Y5: the registry outlives the lockbox handle ---


async def test_y5_a_registry_survives_the_lockbox_closing_and_reopening(home, passcode, recovery):
    """Y5. The registry, its chain, its salt and its settle state live in the lockbox's
    environment — RegBaser on disk, tels/heads the settle state — not in any object heti handed
    out, so a reopened lockbox revokes what the closed one issued."""
    box = produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    facet = await box.mint(**NONE)
    schema = box.learn_schema(raw=SCHEMA_RAW)
    issuance = await facet.issue(schema=schema, attributes=ATTRS)
    (registry,) = facet.registries()
    chain = registry.chain()
    box.close()

    with produce.Lockbox.open(path=home, passcode=passcode) as reopened:
        again = reopened.facet(aid=facet.aid)
        survivor = again.registries()
        assert [held.regid for held in survivor] == [issuance.regid]
        assert survivor[0].chain() == chain == issuance.chain

        revocation = await again.revoke(said=issuance.said)
        rip, *updates = _events(revocation.chain)
        record = vetBinds(rip, updates, db=reopened._hby.db,
                          blinders=_disclosed(again, issuance.said), target=issuance.said)
        assert record.state == "revoked" and record.sn == 2


# --- Y6: facet isolation extends to registries ---


async def test_y6_registries_are_enumerable_per_facet_only(box, schema):
    """Y6. Two credentials on one facet, one on another: each facet lists its own registries and
    only its own — an enumeration that crossed facets would be the correlation handle @3v6pr7st
    denies."""
    first = await box.mint(**NONE)
    second = await box.mint(**NONE)
    mine = {(await first.issue(schema=schema, attributes=ATTRS)).regid,
            (await first.issue(schema=schema, attributes=ATTRS)).regid}
    other = (await second.issue(schema=schema, attributes=ATTRS)).regid

    assert len(mine) == 2, "every credential has a registry of its own"
    assert {held.regid for held in first.registries()} == mine
    assert {held.regid for held in second.registries()} == {other}
    assert other in repr(second.registries()[0]), "a handle says which registry it is"


def test_registry_verbs_sit_on_own_facets_only():
    """Y6's structural half: a credential is issued into a key history, so the verbs live where
    the keys are — absent from the base and from other people's facets at the type level. The
    retired person-created registry is gone from every one of them."""
    for verb in ("issue", "revoke", "churn", "registries"):
        assert hasattr(produce.OwnFacet, verb)
        for klass in (produce.Facet, produce.OtherFacet):
            assert not hasattr(klass, verb)
    for klass in (produce.OwnFacet, produce.Facet, produce.OtherFacet):
        assert not hasattr(klass, "create_registry")


# --- Y7, Y8: the named refusals ---


async def test_y7_issuing_against_an_unknown_schema_is_refused_before_anything_anchors(
        facet, box, raises_code):
    """Y7. An issuer that cannot validate its own ACDC must not commit it, nor incept a registry
    for it."""
    before = box._hab(facet.aid).kever.sner.num

    with raises_code(errors.UNKNOWN_SCHEMA):
        await facet.issue(schema=A_DIGEST, attributes=ATTRS)

    assert box._hab(facet.aid).kever.sner.num == before, "nothing anchored"
    assert facet.registries() == () and facet.credentials() == (), "and nothing was kept"


async def test_y8_revoking_an_already_revoked_credential_gains_the_chain_nothing(
        box, facet, schema, raises_code):
    """Y8."""
    issuance = await facet.issue(schema=schema, attributes=ATTRS)
    await facet.revoke(said=issuance.said)
    before = box._hab(facet.aid).kever.sner.num

    with raises_code(errors.ALREADY_REVOKED):
        await facet.revoke(said=issuance.said)

    assert box._hab(facet.aid).kever.sner.num == before
    (registry,) = facet.registries()
    assert len(_events(registry.chain())) == 3, "rip, issue, revoke — and nothing more"


async def test_revoking_what_this_facet_never_issued_is_refused(facet, schema, raises_code):
    """The other unhappy revocation: a chain-valid revocation of a credential this facet never
    issued would attest a state nothing established, so it is refused before it exists."""
    with raises_code(errors.NOT_RETAINED):
        await facet.revoke(said=A_DIGEST)

    await facet.issue(schema=schema, attributes=ATTRS)
    with raises_code(errors.NOT_RETAINED):
        await facet.revoke(said=A_DIGEST)


# --- Y9: the artifacts stand alone ---


async def test_y9_the_artifact_bytes_stand_alone_for_a_fresh_consumer(box, facet, schema):
    """Y9. A fresh consumer establishes issuer KEL, chain, and state from the bytes alone — the
    caller-carries-the-bytes shape (@8vhr5458) — with the disclosure as the one extra it needs
    to read a blinded state. Nothing below touches the issuing lockbox."""
    issuance = await facet.issue(schema=schema, attributes=ATTRS)

    # the KEL evidence alone establishes the issuer, through the consume half's own replay
    verdict = resolve_key_state(
        aid=facet.aid,
        evidence=Evidence(parts=(Segment(stream=issuance.kel, source=None),)),
    )
    assert verdict.key_state.aid == facet.aid

    # and a fresh keripy database built from those same bytes carries the anchors vet() needs
    from keri.core import eventing, parsing
    from keri.db import basing

    fresh = basing.Baser(name="fresh-consumer", temp=True, reopen=True)
    try:
        kevery = eventing.Kevery(db=fresh, lax=True, local=False)
        parsing.Parser(framed=True, kvy=kevery).parse(ims=bytearray(issuance.kel))

        rip, bup = _events(issuance.chain)
        record = vet(rip, [bup], db=fresh, acdc=_acdc_raw(issuance), blinder=issuance.blinder)
        assert record.state == "issued" and record.binding == "mutual"
        assert record.issuer == facet.aid
    finally:
        fresh.close(clear=True)


# --- Y10: the K3 rule reaches registries ---


async def test_y10_issuing_on_an_unapproved_delegated_facet_is_refused(box, schema, raises_code):
    """Y10. Nothing a validator could accept may be emitted under an unapproved delegated AID,
    and a registry inception is exactly such an emission (@8vhr5458)."""
    delegator = await box.mint(**NONE)
    delegated = await box.mint(delegator=delegator.aid, **NONE)
    assert not delegated.approved

    with raises_code(errors.PENDING_APPROVAL):
        await delegated.issue(schema=schema, attributes=ATTRS)

    assert delegated.registries() == ()
    assert box._hab(delegated.aid).kever.sner.num == 0, "no anchoring event was written"


# --- the schema tier: immutable, SAID-keyed, refused when it does not self-address ---


def test_learning_a_schema_returns_its_said_and_is_idempotent(box):
    said = box.learn_schema(raw=SCHEMA_RAW)
    assert said == scheming.Schemer(raw=SCHEMA_RAW).said
    assert box.learn_schema(raw=SCHEMA_RAW) == said, "content-addressed, so learning twice is one"


def test_a_schema_that_does_not_self_address_is_refused(box, raises_code):
    tampered = dict(json.loads(SCHEMA_RAW), title="Not what the SAID was computed over")
    for bad in (b'{"type": "object"}', json.dumps(tampered).encode()):
        with raises_code(errors.MALFORMED_SCHEMA):
            box.learn_schema(raw=bad)


def test_learn_schema_takes_bytes_and_nothing_else(box):
    with pytest.raises(TypeError):
        box.learn_schema(raw='{"type": "object"}')


async def test_attributes_that_do_not_fit_the_schema_issue_nothing(box, facet, schema,
                                                                   raises_code):
    """The issuer validates its own ACDC before committing to it, and a misfit is the caller's
    input, refused before anything anchors."""
    before = box._hab(facet.aid).kever.sner.num

    with raises_code(errors.SCHEMA_MISMATCH):
        await facet.issue(schema=schema, attributes={"name": 314})

    assert box._hab(facet.aid).kever.sner.num == before
    assert facet.registries() == ()


async def test_the_programmer_errors_are_type_errors(box, facet, schema):
    """Wrong Python types are the calling programmer's mistake, not conditions to code."""
    with pytest.raises(TypeError):
        await facet.issue(schema=42, attributes=ATTRS)
    with pytest.raises(TypeError):
        await facet.issue(schema=schema, attributes=[("name", "Zork")])
    with pytest.raises(TypeError):
        await facet.issue(schema=schema, attributes=ATTRS, rules=[("usage", "binding")])


async def test_revoke_and_churn_take_a_said_and_nothing_else(facet):
    """A SAID is a str. Anything else is the calling programmer's mistake, as it is for
    ``forget`` and ``recheck``, not a credential this facet happens not to have issued."""
    for verb in (facet.revoke, facet.churn):
        with pytest.raises(TypeError):
            await verb(said=42)


# --- a registry is not a facet ---


async def test_a_registrys_said_is_never_an_address_book_entry(box, facet, schema, raises_code):
    """A registry's SAID must never surface as a contact: a facet is mine or theirs, and a
    registry is neither."""
    issuance = await facet.issue(schema=schema, attributes=ATTRS)

    assert all(entry.aid != issuance.regid for entry in box.facets())
    with raises_code(errors.NO_SUCH_FACET):
        box.facet(aid=issuance.regid)


# --- the refusals every mutator shares ---


async def test_registry_verbs_on_a_closed_lockbox_raise(home, passcode, raises_code, recovery):
    box = produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    facet = await box.mint(**NONE)
    schema = box.learn_schema(raw=SCHEMA_RAW)
    issuance = await facet.issue(schema=schema, attributes=ATTRS)
    (registry,) = facet.registries()
    box.close()

    with raises_code(errors.LOCKBOX_CLOSED):
        await facet.issue(schema=schema, attributes=ATTRS)
    with raises_code(errors.LOCKBOX_CLOSED):
        facet.registries()
    with raises_code(errors.LOCKBOX_CLOSED):
        await facet.revoke(said=issuance.said)
    with raises_code(errors.LOCKBOX_CLOSED):
        await facet.churn(said=issuance.said)
    with raises_code(errors.LOCKBOX_CLOSED):
        registry.chain()
    with raises_code(errors.LOCKBOX_CLOSED):
        registry.alias


async def test_issuing_on_an_establishment_only_facet_names_the_trait(box, schema, raises_code):
    """The EO trait forbids interaction events, and a registry cannot be anchored without one."""
    facet = await box.mint(establishment_only=True, **NONE)
    with raises_code(errors.TRAIT_FORBIDS):
        await facet.issue(schema=schema, attributes=ATTRS)
    assert facet.registries() == (), "nothing was ingested on the way to the refusal"


async def test_issuing_on_an_abandoned_facet_is_refused(box, schema, raises_code):
    facet = await box.mint(**NONE)
    await facet.abandon()
    with raises_code(errors.ABANDONED):
        await facet.issue(schema=schema, attributes=ATTRS)


# --- the retired upd, and the seams of the registry store ---


async def test_a_presented_chain_carrying_an_upd_is_refused_by_name(box, facet, schema,
                                                                    raises_code):
    """The public-state update is retired (@52nmpc23): a chain carrying one refuses
    ``MALFORMED_REGISTRY`` naming it, even when its issuer anchored it properly and whatever
    keripy is pinned, so the verdict cannot turn on which keripy a verifier runs."""
    rip = await issuing.raw_registry(facet)
    acdc = messaging.acdcmap(israid=facet.aid, regid=rip.said, schema=schema, attribute=ATTRS)
    upd = messaging.update(regid=rip.said, prior=rip.said, acdc=acdc.said, state="issued",
                           sn=1, stamp=nowIso8601())
    await facet.anchor(seals=(issuing.tel_seal(upd),))

    with raises_code(errors.MALFORMED_REGISTRY) as caught:
        await box.verify_acdc(acdc=GENUS + acdc.raw, tel=GENUS + rip.raw + upd.raw, recency=60)
    assert "upd" in caught.value.detail and upd.said in caught.value.detail


async def test_a_registry_event_with_no_local_issuer_is_refused_by_the_store(box):
    """heti's registry store runs only this lockbox's own events, bound to the hab whose KEL
    anchors them. An inception naming an issuer no hab here holds, and an update whose registry
    the store has never seen, have no such hab, and the engine is never built for them."""
    stranger = messaging.regcept(israid=A_DIGEST, uuid=Salter().qb64, stamp=nowIso8601())
    with pytest.raises(kering.ValidationError, match="no local issuer"):
        box._ingest(stranger)

    orphan = messaging.blindate(regid=A_DIGEST, prior=A_DIGEST,
                                blid=Blinder.blind(salt=Salter().qb64, sn=1).said, sn=1,
                                stamp=nowIso8601())
    with pytest.raises(kering.ValidationError, match="no local issuer"):
        box._ingest(orphan)


async def test_draining_skips_an_escrowed_registry_this_lockbox_cannot_anchor(
        box, facet, schema):
    """An escrow entry whose inception is absent, or names an issuer with no hab here, is
    nothing this lockbox can anchor and so nothing it can accept: the drain passes over it and
    still settles the registries it can."""
    reger = box._reger
    reger.maes.add(keys=A_DIGEST, on=0, val=A_DIGEST)
    foreign = messaging.regcept(israid=A_DIGEST, uuid=Salter().qb64, stamp=nowIso8601())
    reger.evts.put(keys=foreign.said, val=foreign)
    reger.maes.add(keys=foreign.said, on=0, val=foreign.said)

    box._drain()
    issuance = await facet.issue(schema=schema, attributes=ATTRS)

    pending = {keys[0] for keys, _, _ in reger.maes.getTopItemIter()}
    assert {A_DIGEST, foreign.said} <= pending, "left where they were, unjudged"
    assert len(_events(issuance.chain)) == 2, "and this lockbox's own registry still settled"


async def test_committed_state_reads_only_through_a_salt_and_an_accepted_inception(
        box, facet, schema):
    """The state a registry leaves its credential in is read through the salt the asking facet
    holds. A facet with no salt for the registry reads nothing, and so does one holding a salt
    for a registry the store never accepted — there is no chain to read."""
    issuance = await facet.issue(schema=schema, attributes=ATTRS)
    other = await box.mint(**NONE)

    assert registries.committed_state(box, facet.aid, issuance.regid, issuance.said) == "issued"
    assert registries.committed_state(box, other.aid, issuance.regid, issuance.said) is None

    blinding.keep(lockbox=box, aid=facet.aid, regid=A_DIGEST, salt=blinding.mint())
    assert registries.committed_state(box, facet.aid, A_DIGEST, issuance.said) is None

    await facet.revoke(said=issuance.said)
    assert registries.committed_state(box, facet.aid, issuance.regid, issuance.said) \
        == "revoked"


def test_the_tel_seal_names_the_registry_for_an_inception_and_an_update():
    """The ``{i, s, d}`` seal keripy's issuer engine finds an anchor by: ``i`` is the registry,
    which a rip is and a bup names in ``rd``."""
    rip = messaging.regcept(israid=A_DIGEST, uuid=Salter().qb64, stamp=nowIso8601())
    bup = messaging.blindate(regid=rip.said, prior=rip.said,
                             blid=Blinder.blind(salt=Salter().qb64, sn=1).said, sn=1,
                             stamp=nowIso8601())

    assert registries._tel_seal(rip) == {"i": rip.said, "s": "0", "d": rip.said}
    assert registries._tel_seal(bup) == {"i": rip.said, "s": "1", "d": bup.said}
    assert issuing.tel_seal(bup) == registries._tel_seal(bup), "the suite seals as heti does"


# --- what the per-credential model leaves for the refusals that remain ---


async def test_a_registry_that_binds_nothing_to_that_credential_cannot_revoke_it(
        box, facet, schema, raises_code):
    """The salt reads the chain, and a chain binding nothing to the named SAID leaves it in no
    state at all, so the shared revocability check refuses rather than revoking a credential
    the registry never committed to (Y8)."""
    issuance = await facet.issue(schema=schema, attributes=ATTRS)
    with raises_code(errors.NOT_ISSUED):
        registries._demand_revocable(box, facet.aid, issuance.regid, A_DIGEST)
    registries._demand_revocable(box, facet.aid, issuance.regid, issuance.said)


async def test_renewing_a_forgotten_credential_retains_nothing(box, facet, schema):
    """A later act on a registry is not an invitation to remember a credential this facet
    forgot (@368skmjs): renewing its chain writes nothing."""
    from heti.anchored.produce import credentials

    issuance = await facet.issue(schema=schema, attributes=ATTRS)
    facet.forget(said=issuance.said)
    credentials.renew(lockbox=box, aid=facet.aid, role=credentials.ISSUED, said=issuance.said,
                      tel=issuance.chain)
    assert facet.credentials() == ()


# --- a registry incepted ahead of its credential (@0w8jq8p5) ---


async def test_an_incepted_registry_is_empty_salted_and_anchored_alone(box, pool):
    """A registry whose SAID a caller needs before the credential it will hold: its inception is
    sealed alone with the ``{i, s, d}`` seal, settled at toad, and its chain is that and nothing
    more; the salt every later update derives from is held here, as an issue holds its own."""
    facet, _ = await _witnessed(box, pool)

    registry = await facet.incept_registry(timeout=8.0)

    assert witnessing.receipts(box._hab(facet.aid)) >= 2, "the anchoring event settled at toad"
    (rip,) = (serdering.SerderACDC(raw=raw) for raw in _events(registry.chain()))
    assert rip.ilk == "rip" and rip.said == registry.regid and rip.sad["i"] == facet.aid
    assert box._hab(facet.aid).kever.serder.ked["a"] == [
        {"i": rip.said, "s": "0", "d": rip.said}], "the inception alone, nothing committed"
    assert blinding.held(lockbox=box, aid=facet.aid, regid=registry.regid) is not None
    assert [held.regid for held in facet.registries()] == [registry.regid]
    assert facet.credentials(role="issued") == ()


async def test_issuing_into_an_incepted_registry_commits_one_update_anchored_alone(
        box, facet, schema):
    """The credential lands in the registry incepted for it, under the inception that was
    already anchored, with one blinded update sealed by an event of its own. Everything after is
    an ordinary credential: it vets, its issuee opens the salt from the grant, and it revokes."""
    holder = await box.mint(**NONE)
    registry = await facet.incept_registry()
    (rip,) = _events(registry.chain())

    issuance = await facet.issue(schema=schema, attributes=ATTRS, issuee=holder.aid,
                                 registry=registry.regid)

    assert issuance.regid == registry.regid
    assert serdering.SerderACDC(raw=_acdc_raw(issuance)).sad["rd"] == registry.regid
    first, bup = _events(issuance.chain)
    assert first == rip, "the inception is the one incepted earlier, not a second"
    bup = serdering.SerderACDC(raw=bup)
    assert box._hab(facet.aid).kever.serder.ked["a"] == [
        {"i": registry.regid, "s": "1", "d": bup.said}], "the update, anchored alone"
    record = vet(first, [bup.raw], db=box._hby.db, acdc=_acdc_raw(issuance),
                 blinder=issuance.blinder)
    assert record.state == "issued" and record.sn == 1

    result = await holder.admit(grant=facet.grant(recipient=holder.aid, issuance=issuance),
                                recency=60)
    assert result.verdict.state == "issued"
    assert blinding.held(lockbox=box, aid=holder.aid, regid=registry.regid) == \
        blinding.held(lockbox=box, aid=facet.aid, regid=registry.regid)

    revocation = await facet.revoke(said=issuance.said)
    rip, *updates = _events(revocation.chain)
    record = vetBinds(rip, updates, db=box._hby.db, blinders=_disclosed(facet, issuance.said),
                      target=issuance.said)
    assert record.state == "revoked" and record.sn == 2


async def test_a_registry_that_already_carries_a_credential_takes_no_other(
        box, facet, schema, raises_code):
    """One credential per registry (@7dcltme4), whichever way the registry was made: one
    incepted ahead and since used, and one an ordinary issue incepted for itself, both refuse
    before anything is kept or anchored."""
    registry = await facet.incept_registry()
    await facet.issue(schema=schema, attributes=ATTRS, registry=registry.regid)
    own = await facet.issue(schema=schema, attributes=ATTRS)
    written = box._hab(facet.aid).kever.sner.num

    for regid in (registry.regid, own.regid):
        with raises_code(errors.USED_REGISTRY) as caught:
            await facet.issue(schema=schema, attributes=ATTRS, registry=regid)
        assert regid in caught.value.detail

    assert box._hab(facet.aid).kever.sner.num == written, "nothing anchored"
    assert len(facet.credentials(role="issued")) == 2, "and nothing kept"


async def test_only_a_registry_this_facet_incepted_is_accepted(box, facet, schema, raises_code):
    """Another facet's registry, a SAID this lockbox never saw, the empty string and the SAID of
    an update rather than an inception all refuse alike, so the answer never tells a caller with
    one facet what another facet here owns (@3v6pr7st)."""
    other = await box.mint(**NONE)
    theirs = await other.incept_registry()
    used = await facet.issue(schema=schema, attributes=ATTRS)
    _, update = _events(used.chain)
    written = box._hab(facet.aid).kever.sner.num

    for regid in (theirs.regid, A_DIGEST, "", serdering.SerderACDC(raw=update).said):
        with raises_code(errors.FOREIGN_REGISTRY) as caught:
            await facet.issue(schema=schema, attributes=ATTRS, registry=regid)
        assert facet.aid in caught.value.detail and regid in caught.value.detail
    with pytest.raises(TypeError, match="registry is a registry's SAID"):
        await facet.issue(schema=schema, attributes=ATTRS, registry=theirs)

    assert box._hab(facet.aid).kever.sner.num == written
    assert other.credentials(role="issued") == ()


async def test_a_registry_whose_inception_never_anchored_is_refused(box, facet, schema,
                                                                    raises_code):
    """An inception in the store with its salt kept and no anchor written — the state an
    inception interrupted between ingesting and anchoring leaves — exists for nobody else, so a
    credential is not committed to it."""
    rip = messaging.regcept(israid=facet.aid, uuid=Salter().qb64, stamp=nowIso8601())
    blinding.keep(lockbox=box, aid=facet.aid, regid=rip.said, salt=blinding.mint())
    box._ingest(rip)

    with raises_code(errors.UNSETTLED_REGISTRY) as caught:
        await facet.issue(schema=schema, attributes=ATTRS, registry=rip.said)
    assert rip.said in caught.value.detail
    assert facet.credentials(role="issued") == ()


async def test_a_registry_with_no_salt_here_is_refused(box, facet, schema, raises_code):
    """Every later update, and the issuee's handoff, derive from the registry's salt, so one
    this facet does not hold is refused before anything is built."""
    registry = await facet.incept_registry()
    blinding.store(reger=box._reger).salts.rem(keys=(facet.aid, registry.regid))

    with raises_code(errors.NO_REGISTRY_SALT):
        await facet.issue(schema=schema, attributes=ATTRS, registry=registry.regid)
    assert len(_events(registry.chain())) == 1


async def test_an_inception_short_of_toad_is_settled_and_refused_on_retry(
        box, pool, schema, raises_code):
    """Y4 for incept_registry. The registry exists once its anchor is written; the retry
    settles it and refuses rather than incepting a second the caller would not know of, and the
    settled registry, found in ``registries()``, takes its credential."""
    facet, witnesses = await _witnessed(box, pool)
    pool.set(witnesses[1], DROP)

    with pytest.raises(errors.BakoboError) as caught:
        await facet.incept_registry(timeout=4.0)
    assert caught.value.code == errors.PENDING_WITNESS.code
    (pending,) = facet.registries()
    assert pending.chain() == GENUS, "its chain holds nothing settled yet"

    pool.set(witnesses[1], PASS)
    with raises_code(errors.PRIOR_SETTLED):
        await facet.incept_registry(timeout=8.0)
    assert [held.regid for held in facet.registries()] == [pending.regid]
    assert len(_events(pending.chain())) == 1

    issuance = await facet.issue(schema=schema, attributes=ATTRS, registry=pending.regid,
                                 timeout=8.0)
    assert issuance.regid == pending.regid


async def test_incepting_on_an_establishment_only_facet_names_the_trait(box, raises_code):
    facet = await box.mint(establishment_only=True, **NONE)
    with raises_code(errors.TRAIT_FORBIDS):
        await facet.incept_registry()
    assert facet.registries() == (), "nothing was ingested on the way to the refusal"
