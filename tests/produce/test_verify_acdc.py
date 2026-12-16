"""verify_acdc: the party-side wrap over the fork's registry verifier (plan group `F`,
`this.i` @5j6lwe52, closing `2lpy`, `3bz4`, `5hmx`).

The party verifies from bytes it was handed plus KELs it gathered itself; every registry
judgment routes through ``keri.acdc.regeventing.vet()`` — the T2 core — so these rows test
heti's wrap: gathering, recency, verdict honesty, and the error taxonomy, never a second
implementation of the V rows (docs/history/acdc-tdd.md §4).

Two parties are real wherever gathering matters: one lockbox issues behind real witnesses,
a second lockbox resolves the issuer's OOBI and verifies. Where a row is about refusal
*before* any gather, or about the issuer-side use of the bytes path (@8wgrc4ld names it),
a single lockbox verifying its own facet's issuance keeps the suite honest and fast.
"""

import dataclasses
import json

import pytest
from keri.acdc import messaging
from keri.core import Blinder, scheming, serdering
from keri.core.mapping import Compactor
from keri.core.signing import Salter
from keri.help import nowIso8601
from keri.kering import Kinds, MisbindingError

from heti.anchored import produce
from heti.anchored.produce import errors

from . import issuing
from .test_compaction import _raw as _nested_schema_raw
from .test_registries import ATTRS, GENUS, SCHEMA_RAW, _acdc_raw, _events
from .witnesses import DROP, PASS, Pool

NONE = dict(witnesses=(), toad=0)

E = "EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z"
"""A well-formed AID/SAID that names nobody this suite knows."""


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
def verifier(tmp_path, passcode, recovery):
    with produce.Lockbox.create(path=str(tmp_path / "verifier"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
async def facet(box):
    return await box.mint(**NONE)


@pytest.fixture
def schema(box):
    return box.learn_schema(raw=SCHEMA_RAW)


@pytest.fixture
def direct_schema(box):
    """The suite's schema closed for direct issuance: its top level forbids rd (@8k0xerwm)."""
    return box.learn_schema(raw=issuing.direct(SCHEMA_RAW))


@pytest.fixture
async def issuance(box, facet, schema):
    return await facet.issue(schema=schema, attributes=ATTRS)


async def _issuing_party(box, pool, *, toad=None):
    """A witnessed facet on the issuing lockbox, designating every witness in the pool."""
    witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    facet = await box.mint(witnesses=witnesses, toad=len(witnesses) if toad is None else toad)
    return facet, witnesses


def _witness_oobi(pool, aid, witness):
    return f"{pool.relays[witness].url}oobi/{aid}/witness/{witness}"


def _said(issuance) -> str:
    return serdering.SerderACDC(raw=_acdc_raw(issuance)).said


async def _manual_issue(facet, rip, acdc, *, state="issued", sn=1, prior=None, salt=None):
    """Anchor a blinded update for an ACDC heti's own `issue` will not build (CBOR, rd-less,
    rules-bearing, foreign states), and return it with the disclosure that reads it — keripy's
    own builders throughout, nothing hand-rolled. ``rip`` comes from ``issuing.raw_registry``,
    so the ACDC can name it in ``rd`` before this commits to the ACDC's SAID."""
    blinder = Blinder.blind(salt=salt or Salter().qb64, sn=sn, acdc=acdc.said, state=state)
    bup = messaging.blindate(regid=rip.said, prior=prior or rip.said, blid=blinder.said, sn=sn,
                             stamp=nowIso8601())
    await facet.anchor(seals=(issuing.tel_seal(bup),))
    return bup, blinder


# --- F3, F7, F12: the refusals that come before any gather ---


async def test_f3_recency_is_required_with_no_default(box, issuance):
    """F3. A revocation-consulting call with no recency is a TypeError — the C3 row from
    anchored-tdd.md, finally exercised (@3t2th0fp, @j5r4mt)."""
    with pytest.raises(TypeError):
        await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain)


async def test_recency_is_a_positive_number_of_seconds_and_nothing_else(box, issuance):
    """A recency that cannot bound anything is the calling programmer's mistake."""
    for wrong in ("60", 0, -1, True, None):
        with pytest.raises(TypeError):
            await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=wrong)


def _edge(operator, *, name="identity"):
    """One hand-built edge section carrying ``operator``. Hand-built rather than issued, because
    these rows refuse before any gather and several shapes `issue` will not build at all."""
    return {"d": "", name: {"d": "", "n": E, "s": E, "o": operator}}


NOWHERE = {"identity": {"n": "E" + "Z" * 43, "s": "E" + "Y" * 43, "o": "E1E"}}
"""An E1E edge whose far node is a SAID no credential anywhere has. heti resolves no far node,
so this verifies exactly as a real one does — which is the point of the row that uses it."""


async def test_f7_an_edge_heti_cannot_accept_unwalked_is_refused_by_name(verifier, raises_code):
    """F7, narrowed by @7glgxqpp rather than retired. What this row asserted is still true of
    every operator except ``E1E``: heti walks no chain, so an edge that asserts DELEGATED
    AUTHORITY is one it must not surface as though it had checked it.

    ``NI2I`` is the member a reader will question. keripy classifies it delegative
    (vdr/verifying.py:47, "each constrains the near ACDC's issuer relative to the far node's
    issuee"), and heti holds no second opinion about the fork's own grouping — the reasoning
    that not-issuer-to-issuee asserts nothing would be exactly that second opinion.

    The verifier below holds no schema and no contacts, so anything past the edge check would
    refuse differently."""
    for operator in ("I2I", "NI2I", "DI2I", "NOT", "E2E", ""):
        acdc = messaging.acdcmap(israid=E, schema=E, attribute=dict(ATTRS),
                                 edge=_edge(operator))
        with raises_code(errors.EDGE_BEARING):
            await verifier.verify_acdc(acdc=GENUS + acdc.raw, recency=60)


async def test_an_edge_heti_cannot_read_refuses_rather_than_being_assumed_safe(
        verifier, raises_code):
    """An operator heti cannot read is not an operator heti has checked. Three ways to be
    opaque, all fail closed: the whole section compacted to a SAID, one edge withheld inside an
    expanded section, and an edge declaring no operator at all. Admitting any of them would mean
    accepting a credential whose edges might every one of them be ``I2I``."""
    compacted = messaging.acdcmap(israid=E, schema=E, attribute=dict(ATTRS),
                                  edge=_edge("E1E"), compactify=True)
    withheld = messaging.acdcmap(israid=E, schema=E, attribute=dict(ATTRS),
                                 edge={"d": "", "identity": E})
    silent = messaging.acdcmap(israid=E, schema=E, attribute=dict(ATTRS),
                               edge={"d": "", "identity": {"d": "", "n": E}})
    for acdc in (compacted, withheld, silent):
        with raises_code(errors.EDGE_BEARING):
            await verifier.verify_acdc(acdc=GENUS + acdc.raw, recency=60)


async def test_a_delegative_edge_cannot_hide_in_a_reserved_member(verifier, raises_code):
    """Found by the adversarial panel's non-Claude security lenses, codex and gemini, both
    independently, and reproduced before being believed.

    heti skipped ``d`` and ``u`` by NAME, on the assumption that both hold scalars. keripy's own
    edge walker skips ``d`` and ``o`` and treats **every other member as an edge**, reading
    ``node["n"]`` from it (vdr/verifying.py). So a section whose ``u`` is an edge-shaped map is
    one heti waved through as "every operator is E1E" — vacuously, having checked none — while
    keripy reads a delegative ``I2I`` out of the same bytes. A name-based skip with no type
    assertion is a sanctuary, and the divergence between the two readings is the whole attack.

    The fix asserts the shape rather than widening the skip list: a reserved member IS a string,
    and anything that is not one is an edge and must answer for its operator."""
    for section in ({"d": "", "u": {"d": "", "n": E, "s": E, "o": "I2I"}},
                    {"d": "", "u": {"d": "", "n": E, "s": E, "o": "E1E"},
                     "identity": {"d": "", "n": E, "s": E, "o": "E1E"}},
                    {"d": {"n": E, "o": "I2I"}, "identity": {"d": "", "n": E, "s": E,
                                                             "o": "E1E"}}):
        acdc = messaging.acdcmap(israid=E, schema=E, attribute=dict(ATTRS), edge=section)
        with raises_code(errors.EDGE_BEARING):
            await verifier.verify_acdc(acdc=GENUS + acdc.raw, recency=60)


async def test_a_list_valued_operator_refuses_even_when_it_contains_e1e(verifier, raises_code):
    """keripy resolves a list-valued ``o`` latest-wins among the delegative ops. Choosing among
    them is a resolution rule heti would be REIMPLEMENTING to answer, and the answer would decide
    whether a delegation claim is surfaced — so heti declines the question instead."""
    acdc = messaging.acdcmap(israid=E, schema=E, attribute=dict(ATTRS),
                             edge=_edge(["I2I", "E1E"]))
    with raises_code(errors.EDGE_BEARING):
        await verifier.verify_acdc(acdc=GENUS + acdc.raw, recency=60)


async def test_one_bad_edge_condemns_the_section(verifier, raises_code):
    """The row that catches an implementation checking only the first edge. A section mixing an
    acceptable E1E with an I2I is refused whole, in either order, because the credential asserts
    both and heti is judging neither."""
    for section in ({"d": "", "identity": {"d": "", "n": E, "s": E, "o": "E1E"},
                     "boss": {"d": "", "n": E, "s": E, "o": "I2I"}},
                    {"d": "", "boss": {"d": "", "n": E, "s": E, "o": "I2I"},
                     "identity": {"d": "", "n": E, "s": E, "o": "E1E"}}):
        acdc = messaging.acdcmap(israid=E, schema=E, attribute=dict(ATTRS), edge=section)
        with raises_code(errors.EDGE_BEARING):
            await verifier.verify_acdc(acdc=GENUS + acdc.raw, recency=60)


async def test_an_e1e_edge_is_accepted_and_surfaced_unwalked(box, facet, schema):
    """@7glgxqpp's whole point, and the row arf-interop was blocked on. E1E constrains the
    ISSUEE rather than the issuer, so surfacing one unwalked asserts no authority; the section
    rides the verdict as text heti never interprets, the posture @3pszqp already established for
    rules."""
    issuance = await facet.issue(schema=schema, attributes=ATTRS,
                                 edge={"identity": {"n": E, "s": E, "o": "E1E"}})

    verdict = await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60,
                                    blinders=issuance.blinder)

    assert json.loads(verdict.unwalked_edges)["identity"]["o"] == "E1E"
    assert verdict.said == serdering.SerderACDC(raw=_acdc_raw(issuance)).said


@pytest.mark.parametrize("operator", (["E1E", "NI2I"], ["NI2I", "E1E"]))
async def test_sams_e1e_with_ni2i_pair_is_surfaced_unwalked(box, facet, schema, operator):
    """Sam Smith's Age edges to Core with this pair. NI2I suppresses the default I2I and asserts
    no authority, so the pair claims less than a bare E1E and is surfaced as one is."""
    issuance = await facet.issue(schema=schema, attributes=ATTRS,
                                 edge={"identity": {"n": E, "s": E, "o": operator}})

    verdict = await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60,
                                    blinders=issuance.blinder)

    assert json.loads(verdict.unwalked_edges)["identity"]["o"] == operator


@pytest.mark.parametrize("operator", (["E1E", "NI2I", "NI2I"], ["E1E", "E1E"], ["NI2I"],
                                      ["E1E", "NOT"], ["E1E", "NI2I", "I2I"], ["E1E"], [],
                                      ["E1E", None], [1, "E1E"]))
async def test_any_other_operator_list_still_refuses(verifier, raises_code, operator):
    acdc = messaging.acdcmap(israid=E, schema=E, attribute=dict(ATTRS), edge=_edge(operator))
    with raises_code(errors.EDGE_BEARING):
        await verifier.verify_acdc(acdc=GENUS + acdc.raw, recency=60)


async def test_a_credential_with_no_edges_surfaces_none_rather_than_an_empty_section(
        box, issuance):
    """An ``acm`` with no edges carries no ``e``; an ``acg`` carries it as an empty map. Neither
    is an edge, and both report ``None`` — presence was the wrong question for this section once
    already (@4czy0v2y) and the verdict must not re-introduce it."""
    verdict = await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60,
                                    blinders=issuance.blinder)

    assert verdict.unwalked_edges is None


async def test_the_verdict_does_not_claim_a_chain_it_never_walked(box, facet, schema):
    """@7glgxqpp's negative requirement, given a POSITIVE oracle rather than a docstring. heti
    resolves no far node and applies no operator rule, so an E1E edge naming a credential that
    does not exist anywhere verifies exactly as one naming a real credential does. That is the
    honest consequence of surfacing without walking, and asserting it is what keeps the claim
    from quietly becoming false: an implementation that started resolving far nodes turns this
    row red and forces the record to be corrected rather than drifting.

    The field is ``unwalked_edges`` and deliberately not ``edges``, because the name is what
    carries the caveat to a caller who never reads the docstring."""
    issuance = await facet.issue(schema=schema, attributes=ATTRS, edge=NOWHERE)

    verdict = await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60,
                                    blinders=issuance.blinder)

    assert json.loads(verdict.unwalked_edges)["identity"]["n"] == NOWHERE["identity"]["n"]
    assert not hasattr(verdict, "edges"), "the unqualified name would invite the belief"


async def test_f12_a_schema_absent_from_the_immutable_tier_refuses_before_gathering(
        verifier, raises_code):
    """F12. A verifier that cannot validate a credential's shape must not gather for it.
    The refusal names the schema; it is not the missing-KEL error a gather would raise,
    because no gather happens."""
    acdc = messaging.acdcmap(israid=E, regid=E, schema=E, attribute=dict(ATTRS))
    with raises_code(errors.UNKNOWN_SCHEMA):
        await verifier.verify_acdc(acdc=GENUS + acdc.raw, recency=60)


async def test_an_acdc_that_misfits_its_schema_is_refused_before_gathering(
        verifier, raises_code):
    """The schema is validated where it is resolved: a credential whose attributes do not fit
    the schema it names refuses by name, still before any gather."""
    said = verifier.learn_schema(raw=SCHEMA_RAW)
    acdc = messaging.acdcmap(israid=E, regid=E, schema=said, attribute={"name": 314})
    with raises_code(errors.MISFIT_ACDC):
        await verifier.verify_acdc(acdc=GENUS + acdc.raw, recency=60)


# --- what the bytes must read as ---


async def test_the_bytes_must_read_as_an_acdc(box, schema, raises_code):
    """Garbage, a registry event, an expanded schema section, and trailing bytes are each
    refused as not-an-ACDC: fail closed on the artifact before touching anything else. (An
    issuer-less ACDC needs no branch here: the parse itself refuses one, measured.)"""
    with raises_code(errors.NOT_AN_ACDC):
        await box.verify_acdc(acdc=b"this is not an ACDC", recency=60)

    rip = messaging.regcept(israid=E, stamp=nowIso8601())
    with raises_code(errors.NOT_AN_ACDC):
        await box.verify_acdc(acdc=GENUS + rip.raw, recency=60)

    embedded = messaging.acdcmap(israid=E, attribute=dict(ATTRS))
    assert isinstance(embedded.sad["s"], dict), "the builder embeds a whole schema by default"
    with raises_code(errors.NOT_AN_ACDC):
        await box.verify_acdc(acdc=GENUS + embedded.raw, recency=60)

    fine = messaging.acdcmap(israid=E, schema=schema, attribute=dict(ATTRS))
    with raises_code(errors.NOT_AN_ACDC):
        await box.verify_acdc(acdc=GENUS + fine.raw + b"trailing", recency=60)


async def test_the_programmer_errors_are_type_errors(box, issuance):
    with pytest.raises(TypeError):
        await box.verify_acdc(acdc="not bytes", recency=60)
    with pytest.raises(TypeError):
        await box.verify_acdc(acdc=issuance.acdc, tel="not bytes", recency=60)


async def test_an_oversized_credential_or_chain_is_refused_before_anything_is_read(
        box, issuance, raises_code):
    """The near node is bounded like every far node, before any parse (@7x58x34w, @43yrwwmz).

    The credential takes the far node's bound; its registry evidence takes the Observer's answer
    bound, because one registry's chain grows with every act a busy issuer commits to it.
    """
    from heti.anchored.produce import verifying

    cases = (
        (b"x" * (verifying.ACDC_BYTES_LIMIT + 1), issuance.chain, "credential",
         verifying.ACDC_BYTES_LIMIT),
        (issuance.acdc, b"x" * (verifying.TEL_BYTES_LIMIT + 1), "registry evidence",
         verifying.TEL_BYTES_LIMIT),
    )
    for acdc, tel, part, limit in cases:
        with raises_code(errors.ACDC_OVERSIZE) as caught:
            await box.verify_acdc(acdc=acdc, tel=tel, recency=60)
        assert part in caught.value.detail and str(limit) in caught.value.detail


async def test_a_near_node_at_its_bounds_is_not_refused_for_its_size(box, issuance, raises_code):
    from heti.anchored.produce import verifying

    with raises_code(errors.NOT_AN_ACDC):
        await box.verify_acdc(acdc=b"x" * verifying.ACDC_BYTES_LIMIT, recency=60)
    with raises_code(errors.MALFORMED_REGISTRY):
        await box.verify_acdc(acdc=issuance.acdc, tel=b"x" * verifying.TEL_BYTES_LIMIT,
                              recency=60)


async def test_the_bounds_hold_the_near_node_and_the_shipped_values(box, raises_code):
    """The credential bound is the far node's; the chain bound is what an Observer may answer,
    so verify_current_acdc never refuses a chain its own Observer was allowed to deliver."""
    from heti.anchored.produce import observed, verifying

    assert verifying.ACDC_BYTES_LIMIT == verifying.FAR_BYTES_LIMIT == 256 * 1024
    assert verifying.TEL_BYTES_LIMIT == observed.MAX_ANSWER == 16 * 1024 * 1024

    class Unasked:
        async def read(self, regid):
            raise AssertionError("an oversized credential must refuse before the Observer")

    with raises_code(errors.ACDC_OVERSIZE):
        await box.verify_current_acdc(acdc=b"x" * (verifying.ACDC_BYTES_LIMIT + 1),
                                      source=Unasked(), freshness=60, recency=60)


async def test_verify_acdc_on_a_closed_lockbox_raises(home, passcode, raises_code, recovery):
    box = produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    facet = await box.mint(**NONE)
    schema = box.learn_schema(raw=SCHEMA_RAW)
    issuance = await facet.issue(schema=schema, attributes=ATTRS)
    box.close()
    with raises_code(errors.LOCKBOX_CLOSED):
        await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60,
                                    blinders=issuance.blinder)


# --- F1, F4: the two-party rows, with real witnesses ---


async def test_f1_a_real_issuance_verifies_to_issued_for_a_second_party(
        box, verifier, pool):
    """F1. A Y2 issuance's artifacts, issuer's witnesses live: a second lockbox gathers the
    issuer's KEL itself and the verdict carries head position, mutual binding, and the
    issuer KEL's as-of (@5j6lwe52)."""
    facet, witnesses = await _issuing_party(box, pool)
    schema = box.learn_schema(raw=SCHEMA_RAW)
    issuance = await facet.issue(schema=schema, attributes=ATTRS, timeout=8.0)

    verifier.learn_schema(raw=SCHEMA_RAW)
    await verifier.add_other(oobi=_witness_oobi(pool, facet.aid, witnesses[0]))

    verdict = await verifier.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60,
                                    blinders=issuance.blinder)

    assert dataclasses.is_dataclass(verdict) and verdict.__dataclass_params__.frozen
    assert verdict.said == _said(issuance)
    assert verdict.schema == schema
    assert verdict.state == "issued"
    assert verdict.registry == issuance.regid
    assert verdict.head_sn == 1
    assert verdict.head_said == serdering.SerderACDC(raw=_events(issuance.chain)[1]).said
    assert verdict.binding == "mutual"
    assert verdict.anchored_at[0] >= 1, "the issuer-KEL couple behind the head's seal"
    assert verdict.rules is None

    observation, = verdict.observed
    assert observation.aid == facet.aid
    assert observation.age == 0.0, "gathered fresh, so the as-of is heti's own now"
    assert observation.silent == ()


async def test_f4_kel_evidence_older_than_recency_refuses_retryably(
        box, verifier, pool, raises_code):
    """F4. When the gather fails and the last observation is older than the caller's bound,
    the refusal is retryable and names the bound; a fresh gather clears it."""
    import asyncio

    facet, witnesses = await _issuing_party(box, pool)
    schema = box.learn_schema(raw=SCHEMA_RAW)
    issuance = await facet.issue(schema=schema, attributes=ATTRS, timeout=8.0)

    verifier.learn_schema(raw=SCHEMA_RAW)
    await verifier.add_other(oobi=_witness_oobi(pool, facet.aid, witnesses[0]))

    for witness in witnesses:
        pool.set(witness, DROP)
    await asyncio.sleep(0.25)

    with raises_code(errors.STALE_OBSERVATION) as caught:
        await verifier.verify_acdc(acdc=issuance.acdc, tel=issuance.chain,
                                   recency=0.1, timeout=2.0, blinders=issuance.blinder)
    assert caught.value.retryable is True
    assert "0.1" in caught.value.detail, "the refusal names the bound the caller set"

    for witness in witnesses:
        pool.set(witness, PASS)
    verdict = await verifier.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=0.1,
                                         blinders=issuance.blinder)
    assert verdict.state == "issued", "a fresh gather clears it"


async def test_evidence_within_recency_serves_when_the_gather_fails_and_the_age_is_reported(
        box, verifier, pool):
    """@3t2th0fp's meaning, the accepting half: recency bounds the observation age, so KEL
    evidence observed within the window still serves when the issuer's witnesses are dark —
    and the verdict reports the true age rather than pretending freshness."""
    facet, witnesses = await _issuing_party(box, pool)
    schema = box.learn_schema(raw=SCHEMA_RAW)
    issuance = await facet.issue(schema=schema, attributes=ATTRS, timeout=8.0)

    verifier.learn_schema(raw=SCHEMA_RAW)
    await verifier.add_other(oobi=_witness_oobi(pool, facet.aid, witnesses[0]))

    for witness in witnesses:
        pool.set(witness, DROP)
    verdict = await verifier.verify_acdc(acdc=issuance.acdc, tel=issuance.chain,
                                         recency=3600, timeout=2.0, blinders=issuance.blinder)
    assert verdict.state == "issued"
    assert verdict.observed[0].age > 0.0, "the as-of is the stored observation's, honestly"


async def test_a_reopened_lockbox_has_no_observation_to_lean_on(
        tmp_path, passcode, box, pool, raises_code, recovery):
    """Observation instants are heti's own (@5j6lwe52), so they are this process's memory of
    its own gathers, not a persisted assertion: after a reopen, a failed gather has nothing
    within any bound and the gather's own error surfaces."""
    facet, witnesses = await _issuing_party(box, pool)
    schema = box.learn_schema(raw=SCHEMA_RAW)
    issuance = await facet.issue(schema=schema, attributes=ATTRS, timeout=8.0)

    where = str(tmp_path / "reopening")
    verifier = produce.Lockbox.create(path=where, passcode=passcode, timeout=8.0, recovery=recovery)
    verifier.learn_schema(raw=SCHEMA_RAW)
    await verifier.add_other(oobi=_witness_oobi(pool, facet.aid, witnesses[0]))
    verifier.close()

    for witness in witnesses:
        pool.set(witness, DROP)
    with produce.Lockbox.open(path=where, passcode=passcode, timeout=8.0) as reopened:
        with raises_code(errors.OOBI_UNANSWERED):
            await reopened.verify_acdc(acdc=issuance.acdc, tel=issuance.chain,
                                       recency=3600, timeout=2.0, blinders=issuance.blinder)


async def test_the_silence_caveat_names_a_witness_that_was_asked_and_gave_nothing(
        box, verifier, pool3):
    """@3t2th0fp's caveat, carried as data: a designated witness that was asked during the
    gather and contributed nothing is named on the observation, the same omission honesty
    as Agreement.silent."""
    facet, witnesses = await _issuing_party(box, pool3, toad=2)
    schema = box.learn_schema(raw=SCHEMA_RAW)
    issuance = await facet.issue(schema=schema, attributes=ATTRS, timeout=8.0)

    verifier.learn_schema(raw=SCHEMA_RAW)
    pool3.set(witnesses[0], DROP)
    await verifier.add_other(oobi=_witness_oobi(pool3, facet.aid, witnesses[2]))

    verdict = await verifier.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60,
                                    blinders=issuance.blinder)
    assert verdict.state == "issued", "one silent witness is what the others are for"
    assert verdict.observed[0].silent == (witnesses[0],)


async def test_an_issuer_this_lockbox_never_met_cannot_be_gathered(
        verifier, facet, issuance, raises_code):
    """The issuer is neither an own facet nor a contact with an OOBI, so there is no way to
    gather — the retryable missing-KEL condition, and add_other is the remedy."""
    verifier.learn_schema(raw=SCHEMA_RAW)
    with raises_code(errors.MISSING_KEL) as caught:
        await verifier.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60,
                                    blinders=issuance.blinder)
    assert caught.value.retryable is True


async def test_a_permanent_gather_failure_is_never_dressed_as_staleness(
        verifier, facet, issuance, monkeypatch, raises_code):
    """Duplicity found during the gather is a finding about the controller; falling back to
    stored evidence would fail open, so the permanent error surfaces unchanged."""
    verifier.learn_schema(raw=SCHEMA_RAW)
    verifier._contacts.set(pre=facet.aid, field="oobi", val="http://127.0.0.1:1/oobi/x/witness")

    async def forked(*, aid, oobi=None, timeout=10.0):
        raise errors.DUPLICITY(aid=aid, sn=0)

    monkeypatch.setattr(verifier, "_resolve_other", forked)
    with raises_code(errors.DUPLICITY):
        await verifier.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=3600,
                                   blinders=issuance.blinder)


# --- F2, F5, F6 and the registry judgments, routed through vet() ---


async def test_f2_a_revoked_credential_is_refused_by_name(box, facet, schema, raises_code):
    """F2. Revoked is a refusal, never a warning — the anti-keripy-L3 row."""
    issuance = await facet.issue(schema=schema, attributes=ATTRS)
    revocation = await facet.revoke(said=issuance.said)

    with raises_code(errors.ACDC_REVOKED) as caught:
        await box.verify_acdc(acdc=issuance.acdc, tel=revocation.chain, recency=60,
                              blinders=issuing.disclosures(facet, issuance.said))
    assert caught.value.retryable is False
    assert issuance.regid in caught.value.detail


async def test_f5_the_substitution_is_refused_through_the_wire_path(
        box, facet, schema, raises_code):
    """F5. V14 re-taken through verify_acdc: revoked ACDC-A presented with credential B's
    genuine issued chain and B's own disclosure, same issuer — refused because A's ``rd`` names
    A's registry, not the one presented, so nothing in B's chain binds A."""
    issued_a = await facet.issue(schema=schema, attributes=ATTRS)
    await facet.revoke(said=issued_a.said)
    issued_b = await facet.issue(schema=schema, attributes={"name": "Mordor"})

    with raises_code(errors.MISBOUND):
        await box.verify_acdc(acdc=issued_a.acdc, tel=issued_b.chain, recency=60,
                              blinders=issued_b.blinder)


async def test_f6_an_rd_less_acdc_verifies_and_the_verdict_names_the_weaker_binding(
        box, facet, schema):
    """F6. An ACDC carrying no rd has only the registry→ACDC commitment, and the verdict
    names the one-directional basis so the caller's policy can care (@89kk7cft, PRV-F4)."""
    rip = await issuing.raw_registry(facet)
    acdc = messaging.acdcmap(israid=facet.aid, schema=schema, attribute=dict(ATTRS))
    assert "rd" not in acdc.sad
    bup, blinder = await _manual_issue(facet, rip, acdc)

    verdict = await box.verify_acdc(acdc=GENUS + acdc.raw, tel=GENUS + rip.raw + bup.raw,
                                    recency=60, blinders=blinder)
    assert verdict.state == "issued"
    assert verdict.binding == "oneway"


async def test_an_update_whose_anchor_is_not_in_evidence_establishes_nothing_retryably(
        box, facet, schema, raises_code):
    """The maes posture through the wire path: a presented update never anchored in the KEL
    heti holds establishes nothing, retryably — the anchor may be in flight."""
    from heti.anchored.produce import blinding

    issuance = await facet.issue(schema=schema, attributes=ATTRS)
    head = serdering.SerderACDC(raw=_events(issuance.chain)[1])
    salt = blinding.salt(lockbox=box, aid=facet.aid, regid=issuance.regid)
    revoked = blinding.blind(salt=salt, sn=2, acdc=issuance.said, state="revoked")
    unanchored = messaging.blindate(regid=issuance.regid, prior=head.said, blid=revoked.said,
                                    sn=2, stamp=nowIso8601())

    with raises_code(errors.UNANCHORED) as caught:
        await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain + unanchored.raw,
                              recency=60, blinders=[issuance.blinder, revoked])
    assert caught.value.retryable is True


async def test_a_gapped_chain_is_refused_as_malformed(box, facet, schema, raises_code):
    """n = prior + 1 exactly (@89kk7cft): a chain missing its middle is malformed, not an
    escrow candidate, and the fork's own sentence rides the refusal."""
    issuance = await facet.issue(schema=schema, attributes=ATTRS)
    revocation = await facet.revoke(said=issuance.said)
    rip, _, revoked = _events(revocation.chain)

    with raises_code(errors.MALFORMED_REGISTRY):
        await box.verify_acdc(acdc=issuance.acdc, tel=GENUS + rip + revoked, recency=60,
                              blinders=issuing.disclosures(facet, issuance.said))


async def test_a_chain_with_no_registry_inception_is_refused(box, issuance, raises_code):
    with raises_code(errors.MALFORMED_REGISTRY):
        await box.verify_acdc(acdc=issuance.acdc, tel=GENUS, recency=60)
    with raises_code(errors.MALFORMED_REGISTRY):
        await box.verify_acdc(acdc=issuance.acdc, tel=b"not a chain", recency=60)


async def test_two_anchored_events_at_one_n_are_registry_duplicity(
        box, facet, schema, raises_code):
    """V18's discipline reaching the wire path: two verifying events at equal n, both
    anchored, refuse as a conflict — in both evidence orders (@d6gxvs applied to TELs)."""
    rip = await issuing.raw_registry(facet)
    acdc = messaging.acdcmap(israid=facet.aid, regid=rip.said, schema=schema,
                             attribute=dict(ATTRS))
    first = await _manual_issue(facet, rip, acdc, state="issued")
    second = await _manual_issue(facet, rip, acdc, state="revoked")

    for order in ((first, second), (second, first)):
        with raises_code(errors.REGISTRY_CONFLICT):
            await box.verify_acdc(
                acdc=GENUS + acdc.raw,
                tel=GENUS + rip.raw + b"".join(bup.raw for bup, _ in order), recency=60,
                blinders=[blinder for _, blinder in order])


async def test_a_registry_anchored_in_somebody_elses_kel_is_refused(
        box, facet, schema, raises_code):
    """An endorsement is not a commitment (@89kk7cft): a rip whose only seal sits in a KEL
    other than its issuer's refuses permanently, through the fork's own discrimination."""
    other = await box.mint(**NONE)
    rip = messaging.regcept(israid=facet.aid, stamp=nowIso8601())
    await other.anchor(seals=(issuing.tel_seal(rip),))
    acdc = messaging.acdcmap(israid=facet.aid, regid=rip.said, schema=schema,
                             attribute=dict(ATTRS))

    with raises_code(errors.MISANCHORED):
        await box.verify_acdc(acdc=GENUS + acdc.raw, tel=GENUS + rip.raw, recency=60)


async def test_a_transaction_state_heti_does_not_recognize_is_surfaced_not_judged(
        box, facet, schema):
    """heti holds no policy seam (@3pszqp): only `revoked` refuses; any other transaction
    state the chain verifies to is reported as-is for the caller's policy to weigh."""
    rip = await issuing.raw_registry(facet)
    acdc = messaging.acdcmap(israid=facet.aid, regid=rip.said, schema=schema,
                             attribute=dict(ATTRS))
    bup, blinder = await _manual_issue(facet, rip, acdc, state="suspended")

    verdict = await box.verify_acdc(acdc=GENUS + acdc.raw, tel=GENUS + rip.raw + bup.raw,
                                    recency=60, blinders=blinder)
    assert verdict.state == "suspended"


async def test_registry_judgment_routes_through_the_forks_vet(
        box, issuance, monkeypatch, raises_code):
    """The standing oracle, checked structurally: the registry judgment is the fork's
    verifier, not a reimplementation — what the fork raises is what heti translates. With a
    disclosure the judgment is ``vetBinds``, which reads the blinded head; without one it is
    ``vet``, which leaves the head unread."""
    from heti.anchored.produce import verifying

    def routed(*args, **kwargs):
        raise MisbindingError("routed through the fork")

    monkeypatch.setattr(verifying.regeventing, "vet", routed)
    monkeypatch.setattr(verifying.regeventing, "vetBinds", routed)
    for blinders in (issuance.blinder, None):
        with raises_code(errors.MISBOUND) as caught:
            await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60,
                                  blinders=blinders)
        assert "routed through the fork" in caught.value.detail


# --- F9, F10: direct versus indirect ---


async def test_f9_a_direct_registry_less_acdc_verifies_as_anchored(box, facet, direct_schema):
    """F9. The seal is the ACDC's own SAID in the issuer's KEL: one state, no TEL required
    (@89kk7cft's direct case, spec :1667)."""
    acdc = messaging.acdcmap(israid=facet.aid, schema=direct_schema, attribute=dict(ATTRS))
    await facet.anchor(seals=({"d": acdc.said},))

    verdict = await box.verify_acdc(acdc=GENUS + acdc.raw, recency=60)
    assert verdict.state == "anchored"
    assert verdict.registry is None
    assert verdict.head_sn is None and verdict.head_said is None
    assert verdict.binding is None
    assert verdict.anchored_at[0] == box._hab(facet.aid).kever.sner.num


async def test_a_direct_acdc_with_no_seal_anywhere_establishes_nothing_retryably(
        box, facet, direct_schema, raises_code):
    """No registry evidence presented and no direct seal found: the anchor may be in
    flight, so nothing is established, retryably."""
    acdc = messaging.acdcmap(israid=facet.aid, schema=direct_schema, attribute=dict(ATTRS))
    with raises_code(errors.UNANCHORED) as caught:
        await box.verify_acdc(acdc=GENUS + acdc.raw, recency=60)
    assert caught.value.retryable is True


async def test_a_direct_seal_in_somebody_elses_kel_is_an_endorsement_not_a_commitment(
        box, facet, direct_schema, raises_code):
    """The direct case holds the same line the registry case does (@89kk7cft, :2015)."""
    other = await box.mint(**NONE)
    acdc = messaging.acdcmap(israid=facet.aid, schema=direct_schema, attribute=dict(ATTRS))
    await other.anchor(seals=({"d": acdc.said},))

    with raises_code(errors.MISANCHORED):
        await box.verify_acdc(acdc=GENUS + acdc.raw, recency=60)


@pytest.mark.parametrize("shape", ("sd", "isd", "bare"))
async def test_a_seal_of_another_shape_does_not_commit_a_direct_credential(
        box, facet, direct_schema, raises_code, shape):
    """kcs ACDC-0210 (sedi-1 direct-issuance, @8k0xerwm): only the digest seal {d} of the SAID
    commits a direct credential. A registry event's {s, d} or {i, s, d}, or a bare digest another
    implementation might write, names the SAID and still commits nothing, permanently."""
    acdc = messaging.acdcmap(israid=facet.aid, schema=direct_schema, attribute=dict(ATTRS))
    if shape == "bare":
        # heti's own anchor refuses a bare digest, so write it as keripy would.
        box._hab(facet.aid).interact(data=[acdc.said])
    else:
        seal = {"s": "0", "d": acdc.said}
        await facet.anchor(seals=({"i": E, **seal} if shape == "isd" else seal,))

    with raises_code(errors.DIRECT_SEAL_SHAPE) as caught:
        await box.verify_acdc(acdc=GENUS + acdc.raw, recency=60)
    assert caught.value.retryable is False
    assert {"sd": "{s, d}", "isd": "{i, s, d}", "bare": "a bare digest"}[shape] in str(caught.value)


async def test_a_digest_seal_commits_a_direct_credential_beside_seals_of_other_shapes(
        box, facet, direct_schema):
    """A seal of another shape is not a refusal while the {d} seal is also there: the {d} seal
    commits it, wherever it stands in the KEL, and the verdict names the event that carries it."""
    acdc = messaging.acdcmap(israid=facet.aid, schema=direct_schema, attribute=dict(ATTRS))
    await facet.anchor(seals=({"d": E}, {"s": "0", "d": acdc.said}))
    await facet.anchor(seals=({"d": E}, {"d": acdc.said}))
    sealed_at = box._hab(facet.aid).kever.sner.num

    verdict = await box.verify_acdc(acdc=GENUS + acdc.raw, recency=60)
    assert verdict.state == "anchored" and verdict.anchored_at[0] == sealed_at


def _schema(box, **top):
    """A schema over the suite's attributes whose top level is ``top`` plus the attribute block."""
    sed = json.loads(issuing.direct(SCHEMA_RAW))
    sed["$id"] = ""
    sed.update(top)
    return box.learn_schema(raw=scheming.Schemer(sed=sed).raw)


async def test_a_direct_credential_under_a_schema_that_admits_rd_is_uncommitted(
        box, facet, schema, raises_code):
    """kcs ACDC-0211 (sedi-1 direct-issuance, @8k0xerwm): a credential with no rd is issued
    directly only when its schema forbids rd. Under one that would admit rd — left open, listing
    rd, or closing with a subschema — the issuer could have named a registry and did not, so the
    {d} seal does not commit it and the refusal is permanent. The schema is judged first, so no
    seal at all refuses the same way rather than waiting for an anchor."""
    closed = json.loads(issuing.direct(SCHEMA_RAW))
    admitting = (schema,
                 _schema(box, properties=dict(closed["properties"], rd={"type": "string"})),
                 _schema(box, additionalProperties={"type": "string"}),
                 _schema(box, patternProperties={"^r": {"type": "string"}}))
    for each in admitting:
        acdc = messaging.acdcmap(israid=facet.aid, schema=each, attribute=dict(ATTRS))
        with raises_code(errors.DIRECT_REGISTRY_ADMITTED) as caught:
            await box.verify_acdc(acdc=GENUS + acdc.raw, recency=60)
        assert caught.value.retryable is False and each in str(caught.value)
        await facet.anchor(seals=({"d": acdc.said},))
        with raises_code(errors.DIRECT_REGISTRY_ADMITTED):
            await box.verify_acdc(acdc=GENUS + acdc.raw, recency=60)


async def test_a_pattern_that_cannot_match_rd_leaves_the_schema_forbidding_it(
        box, facet, raises_code):
    """A closed schema's patternProperties admit rd only when a pattern matches it, so one that
    cannot keeps the credential direct (@8k0xerwm)."""
    each = _schema(box, patternProperties={"^x-": {"type": "string"}})
    acdc = messaging.acdcmap(israid=facet.aid, schema=each, attribute=dict(ATTRS))
    await facet.anchor(seals=({"d": acdc.said},))
    assert (await box.verify_acdc(acdc=GENUS + acdc.raw, recency=60)).state == "anchored"


async def test_a_credential_naming_a_registry_does_not_stand_on_a_direct_seal(
        box, facet, schema, raises_code):
    """A credential carrying rd, presented without its registry, cannot borrow a direct seal:
    its schema admits rd, since it fits, so it stands only on its registry (@8k0xerwm)."""
    rip = await issuing.raw_registry(facet)
    acdc = messaging.acdcmap(israid=facet.aid, regid=rip.said, schema=schema,
                             attribute=dict(ATTRS))
    await facet.anchor(seals=({"d": acdc.said},))
    with raises_code(errors.DIRECT_REGISTRY_ADMITTED):
        await box.verify_acdc(acdc=GENUS + acdc.raw, recency=60)


async def test_a_direct_credential_whose_schema_is_withheld_is_unknown_not_invalid(
        box, facet, verifier, raises_code):
    """While its schema is withheld the verifier cannot tell which rule commits the credential,
    so it refuses for the missing schema and not for either direct-issuance rule (@8k0xerwm)."""
    held = box.learn_schema(raw=issuing.direct(SCHEMA_RAW))
    acdc = messaging.acdcmap(israid=facet.aid, schema=held, attribute=dict(ATTRS))
    await facet.anchor(seals=({"s": "0", "d": acdc.said},))
    with raises_code(errors.UNKNOWN_SCHEMA):
        await verifier.verify_acdc(acdc=GENUS + acdc.raw, recency=60)


async def test_strict_direct_false_reads_direct_issuance_as_acdc_v1_does(
        box, facet, schema, raises_code):
    """With ``strict_direct=False`` the caller asks for ACDC v1.0 line 1667 rather than sedi-1's
    rule (@8k0xerwm, Q-VKDE): any schema, and any seal of the issuer's whose digest is the SAID.
    It loosens only the direct rule, so no seal at all still establishes nothing, retryably."""
    sealed = messaging.acdcmap(israid=facet.aid, schema=schema, attribute=dict(ATTRS))
    await facet.anchor(seals=({"s": "0", "d": sealed.said},))
    verdict = await box.verify_acdc(acdc=GENUS + sealed.raw, recency=60, strict_direct=False)
    assert verdict.state == "anchored"
    assert verdict.anchored_at[0] == box._hab(facet.aid).kever.sner.num

    unsealed = messaging.acdcmap(israid=facet.aid, schema=schema, attribute={"name": "Else"})
    with raises_code(errors.UNANCHORED):
        await box.verify_acdc(acdc=GENUS + unsealed.raw, recency=60, strict_direct=False)
    with raises_code(errors.DIRECT_REGISTRY_ADMITTED):
        await box.verify_acdc(acdc=GENUS + sealed.raw, recency=60)


async def test_strict_direct_is_a_bool_and_nothing_else(box, facet, direct_schema):
    """A rule a caller meant to loosen must not be loosened, or kept, by a truthy accident."""
    acdc = messaging.acdcmap(israid=facet.aid, schema=direct_schema, attribute=dict(ATTRS))
    for wrong in ("no", 0, None, 1):
        with pytest.raises(TypeError, match="strict_direct must be a bool"):
            await box.verify_acdc(acdc=GENUS + acdc.raw, recency=60, strict_direct=wrong)


async def test_f10_direct_seal_plus_registry_evidence_is_refused_as_a_conflict(
        box, facet, schema, raises_code):
    """F10. Evidence of both a direct seal and a registry for one SAID is duplicity one
    level up, refused by name (@89kk7cft)."""
    issuance = await facet.issue(schema=schema, attributes=ATTRS)
    await facet.anchor(seals=({"d": _said(issuance)},))

    with raises_code(errors.DIRECT_REGISTRY_CONFLICT) as caught:
        await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60,
                              blinders=issuance.blinder)
    assert issuance.regid in caught.value.detail


async def test_somebody_elses_endorsement_does_not_conflict_with_the_registry(
        box, facet, schema):
    """A third party sealing the ACDC's SAID in its own KEL is an endorsement; it neither
    verifies the ACDC nor poisons the registry path."""
    other = await box.mint(**NONE)
    issuance = await facet.issue(schema=schema, attributes=ATTRS)
    await other.anchor(seals=({"d": _said(issuance)},))

    verdict = await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60,
                                    blinders=issuance.blinder)
    assert verdict.state == "issued" and verdict.binding == "mutual"


# --- F8, F11, F13: kinds, verdict honesty, rules ---


@pytest.mark.parametrize("kind", (Kinds.json, Kinds.cbor, Kinds.mgpk))
async def test_f8_the_same_credential_in_each_kind_verifies_identically(box, facet, schema,
                                                                        kind):
    """F8. The verify path is wider than the mint choice (@2ce9tr0y): a CBOR ACDC issued
    through the same registry machinery verifies to the same verdict shape — and the genus
    pin is accepted but not demanded, since the presenter chooses the wire form."""
    rip = await issuing.raw_registry(facet)
    acdc = messaging.acdcmap(israid=facet.aid, regid=rip.said, schema=schema,
                             attribute=dict(ATTRS), kind=kind)
    bup, blinder = await _manual_issue(facet, rip, acdc)
    tel = GENUS + rip.raw + bup.raw

    for presented in (GENUS + acdc.raw, acdc.raw):
        verdict = await box.verify_acdc(acdc=presented, tel=tel, recency=60, blinders=blinder)
        assert verdict.said == acdc.said
        assert verdict.state == "issued"
        assert verdict.binding == "mutual"
        assert verdict.claims["name"] == "Zork"
        assert "d" not in verdict.claims


@pytest.mark.parametrize("kind", (Kinds.cbor, Kinds.mgpk))
async def test_nested_said_credential_issued_in_own_kind_verifies(box, facet, kind):
    """The verifier accepts nested block SAIDs derived in the wire kind. heti's own
    ``OwnFacet.issue`` builds JSON only, so anchor keripy's CBOR/MGPK output directly.
    """
    schema = box.learn_schema(raw=_nested_schema_raw(nested=True))
    rip = await issuing.raw_registry(facet)
    details = {"d": "", "u": "0AAAAAAAAAAAAAAAAAAAAAAA", "recipientName": "Ada Lovelace",
               "citation": "for the first algorithm"}
    nested = Compactor(mad=dict(details), makify=True, kind=kind)
    nested.compact()
    details["d"] = nested.said
    json_nested = Compactor(mad={**details, "d": ""}, makify=True, kind=Kinds.json)
    json_nested.compact()
    assert nested.said != json_nested.said
    attributes = {"d": "", "awardName": "Widget of the Year", "details": details}
    section = Compactor(mad=dict(attributes), makify=True, kind=kind)
    section.compact()
    attributes["d"] = section.said

    acdc = messaging.acdcmap(israid=facet.aid, regid=rip.said, schema=schema,
                             attribute=attributes, kind=kind)
    bup, blinder = await _manual_issue(facet, rip, acdc)
    verdict = await box.verify_acdc(acdc=GENUS + acdc.raw, tel=GENUS + rip.raw + bup.raw,
                                    recency=60, blinders=blinder)

    assert verdict.state == "issued"
    assert verdict.claims == {
        "awardName": "Widget of the Year",
        "details": {"u": "0AAAAAAAAAAAAAAAAAAAAAAA", "recipientName": "Ada Lovelace",
                    "citation": "for the first algorithm"},
    }


async def test_f11_the_verdict_carries_no_presenter_binding_field_at_all(
        box, facet, schema):
    """F11. A bytes call has no presenter, so the field is absent rather than false
    (@8wgrc4ld, @5j6lwe52) — checked against the exact field sets."""
    holder = await box.mint(**NONE)
    issuance = await facet.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)

    verdict = await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60,
                                    blinders=issuance.blinder)

    fields = {field.name for field in dataclasses.fields(verdict)}
    assert fields == {"said", "schema", "state", "registry", "head_sn", "head_said",
                      "anchored_at", "binding", "observed", "rules", "unwalked_edges",
                      "walked", "ward_authorization", "claims", "links", "rule"}
    assert verdict.ward_authorization is None
    assert verdict.claims["name"] == "Zork"
    assert "d" not in verdict.claims
    observed = {field.name for field in dataclasses.fields(verdict.observed[0])}
    assert observed == {"aid", "age", "silent", "fresh"}
    for name in fields | observed:
        assert "presenter" not in name and "issuee" not in name


async def test_f13_rules_are_said_verified_and_surfaced_never_interpreted(
        box, facet, schema):
    """F13. The rules section rides the ACDC's own SAID discipline — a tampered rule text
    fails the parse — and the verdict surfaces the text without reading it (@3pszqp)."""
    rip = await issuing.raw_registry(facet)
    rule = {"d": "", "usage": "Not transferable. The text is binding."}
    from keri.core.mapping import Compactor
    derived = Compactor(mad=rule, makify=True, kind=Kinds.json)
    derived.compact()
    rule["d"] = derived.said
    acdc = messaging.acdcmap(israid=facet.aid, regid=rip.said, schema=schema,
                             attribute=dict(ATTRS), rule=rule)
    bup, blinder = await _manual_issue(facet, rip, acdc)

    verdict = await box.verify_acdc(acdc=GENUS + acdc.raw, tel=GENUS + rip.raw + bup.raw,
                                    recency=60, blinders=blinder)
    assert verdict.rules == json.dumps(acdc.sad["r"])
    assert "The text is binding." in verdict.rules


@pytest.mark.parametrize("section,path,expected", (
    ("e", ("e", "d"), errors.MISFIT_ACDC),
    ("e", ("e", "identity", "d"), errors.MISFIT_ACDC),
    ("r", ("r", "d"), errors.MISSAIDED_RULES),
))
async def test_expanded_edge_and_rule_blocks_refuse_false_saids(
        box, facet, schema, section, path, expected):
    if section == "e":
        issued = await facet.issue(schema=schema, attributes=ATTRS,
                                   edge={"identity": {"n": E, "s": E, "o": "E1E"}})
        raw, tel, blinders = issued.acdc, issued.chain, issued.blinder
    else:
        rule = {"d": "", "usage": "A named rule."}
        from keri.core.mapping import Compactor
        derived = Compactor(mad=rule, makify=True, kind=Kinds.json)
        derived.compact()
        rule["d"] = derived.said
        rip = await issuing.raw_registry(facet)
        acdc = messaging.acdcmap(israid=facet.aid, regid=rip.said, schema=schema,
                                 attribute=dict(ATTRS), rule=rule)
        bup, blinders = await _manual_issue(facet, rip, acdc)
        raw, tel = GENUS + acdc.raw, GENUS + rip.raw + bup.raw
    sad = serdering.SerderACDC(raw=raw[len(GENUS):]).sad
    target = sad
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = "E" + "A" * 43
    forged = GENUS + json.dumps(sad, separators=(",", ":")).encode()
    assert serdering.SerderACDC(raw=forged[len(GENUS):]).said == sad["d"]
    with pytest.raises(errors.BakoboError) as failure:
        await box.verify_acdc(acdc=forged, tel=tel, recency=60, blinders=blinders)
    assert failure.value.code == expected.code


async def test_a_tampered_rules_section_fails_the_said_check(box, facet, schema,
                                                             raises_code):
    """F13's teeth: the surfaced text is exactly what the SAID committed to."""
    acdc = messaging.acdcmap(israid=facet.aid, regid=E, schema=schema,
                             attribute=dict(ATTRS),
                             rule={"d": "", "usage": "The text is binding."})
    tampered = GENUS + acdc.raw.replace(b"binding", b"optional")
    with raises_code(errors.NOT_AN_ACDC):
        await box.verify_acdc(acdc=tampered, recency=60)


async def test_compacted_rules_surface_as_the_said_they_are(box, facet, direct_schema):
    """A compacted rules section is the SAID the issuer committed to; heti surfaces what is
    there and invents nothing behind it."""
    acdc = messaging.acdcmap(israid=facet.aid, schema=direct_schema, attribute=dict(ATTRS),
                             rule={"d": "", "usage": "The text is binding."},
                             compactify=True)
    assert isinstance(acdc.sad["r"], str)
    await facet.anchor(seals=({"d": acdc.said},))

    verdict = await box.verify_acdc(acdc=GENUS + acdc.raw, recency=60)
    assert verdict.rules == acdc.sad["r"]


# --- F11: the aggregate form (`acg`), and the label keripy does not check (~26iw) ---


def _aggregate_schema() -> bytes:
    """A schema over the aggregate shape rather than the attribute one.

    `acm` may carry either section — its field domain declares `alts={'a': 'A'}` — but `acg`
    carries only `A`, and a fixed-field ACDC requires every field, so the schema must also admit
    the empty `e` and `r` that such a credential always has (keripy #1576 says the same).
    """
    from keri.core import scheming

    return scheming.Schemer(sed={
        "$id": "",
        "title": "An aggregate this suite verifies",
        "type": "object",
        "properties": {
            "A": {"type": "array"},
            "e": {"type": ["object", "string"]},
            "r": {"type": ["object", "string"]},
        },
        "required": ["A"],
    }).raw


def _ael(holder: str, thresholds=(18, 21), age: int = 21) -> list:
    """An aggregate element list shaped as keripy's own SEDI worked example builds one:
    element 0 is the AGID placeholder, element 1 carries the issuee, the rest are blinded
    boolean blocks (tests/acdc/test_bulk_issuance_precreated_registry.py:841)."""
    from keri.core import Noncer

    elements = ["", dict(d="", u=Noncer().qb64, i=holder)]
    for threshold in thresholds:
        elements.append(dict(d="", u=Noncer().qb64, **{f"over{threshold}": age >= threshold}))
    return elements


@pytest.fixture
def aggregate_schema(box):
    return box.learn_schema(raw=_aggregate_schema())


async def _aggregated(facet, schema, ael, **kwargs):
    """An aggregate issued through a registry of its own, with its chain and disclosure. A
    fixed-field ``acg`` always carries ``rd``, so its schema admits ``rd`` and it can never stand
    on a direct seal (@8k0xerwm)."""
    from keri.acdc.messaging import acdcagg

    rip = await issuing.raw_registry(facet)
    acdc = acdcagg(israid=facet.aid, regid=rip.said, schema=schema, aggregate=ael, **kwargs)
    bup, blinder = await _manual_issue(facet, rip, acdc)
    return acdc, GENUS + rip.raw + bup.raw, blinder


async def test_an_aggregate_never_stands_on_a_direct_seal(box, facet, aggregate_schema,
                                                         raises_code):
    """An ``acg`` with no registry still carries ``rd``, empty, because every field of a
    fixed-field ACDC is required, so its schema cannot forbid ``rd`` and a direct seal does not
    commit it (@8k0xerwm)."""
    from keri.acdc.messaging import acdcagg
    from keri.core.mapping import Aggor

    acdc = acdcagg(israid=facet.aid, schema=aggregate_schema,
                   aggregate=Aggor(ael=_ael(E), makify=True, kind=Kinds.json).ael)
    assert acdc.sad["rd"] == "", "the premise: no registry, and still an rd"
    await facet.anchor(seals=({"d": acdc.said},))
    with raises_code(errors.DIRECT_REGISTRY_ADMITTED):
        await box.verify_acdc(acdc=GENUS + acdc.raw, recency=60)


async def test_f11_an_aggregate_acdc_verifies_as_anchored(box, facet, aggregate_schema):
    """F11. `acg` is one of the three ACDC message types the spec names — "either `acm`,
    `act` or `acg`" (spec-body.md:3067) — and heti admitted two of them.

    Nothing in verify reads the attribute section, so admitting the third is not a new
    verification path; it is the whitelist catching up with the spec (@43f5l56f's sibling).
    """
    from keri.core.mapping import Aggor

    aggor = Aggor(ael=_ael(E), makify=True, kind=Kinds.json)
    acdc, tel, blinder = await _aggregated(facet, aggregate_schema, aggor.ael, kind=Kinds.json)

    verdict = await box.verify_acdc(acdc=GENUS + acdc.raw, tel=tel, blinders=blinder,
                                    recency=60)

    assert verdict.state == "issued"
    assert verdict.said == acdc.said
    assert verdict.claims["A"]["2"]["over18"] is True
    assert verdict.claims["A"]["3"]["over21"] is True
    assert all("d" not in block for block in verdict.claims["A"].values())


async def test_aggregate_verdict_omits_withheld_blocks(box, facet, aggregate_schema):
    from keri.core.mapping import Aggor

    aggor = Aggor(ael=_ael(E), makify=True, kind=Kinds.json)
    acdc, tel, blinder = await _aggregated(facet, aggregate_schema, aggor.ael)
    reduced = produce.disclose(acdc=GENUS + acdc.raw, reveal=(2,))

    verdict = await box.verify_acdc(acdc=reduced, tel=tel, blinders=blinder, recency=60)

    assert verdict.claims["A"]["2"] == {"u": acdc.sad["A"][2]["u"], "over18": True}
    assert "d" not in verdict.claims["A"]["1"]
    assert "3" not in verdict.claims["A"]
    with pytest.raises(TypeError):
        verdict.claims["A"] = {}
    verdict.claims["A"]["2"]["over18"] = False
    assert verdict.claims["A"]["2"]["over18"] is True


async def test_an_aggregate_refuses_a_false_disclosed_block_said(box, facet, aggregate_schema):
    from keri.core.mapping import Aggor

    acdc, tel, blinder = await _aggregated(
        facet, aggregate_schema, Aggor(ael=_ael(E), makify=True, kind=Kinds.json).ael)
    sad = json.loads(acdc.raw)
    sad["A"][2]["d"] = "E" + "A" * 43
    forged = GENUS + json.dumps(sad, separators=(",", ":")).encode()
    assert serdering.SerderACDC(raw=forged[len(GENUS):]).said == acdc.said
    with pytest.raises(errors.BakoboError) as failure:
        await box.verify_acdc(acdc=forged, tel=tel, blinders=blinder, recency=60)
    assert failure.value.code == errors.MISSAIDED_ATTRIBUTES.code


async def test_an_aggregate_block_without_a_said_exposes_its_value(box, facet,
                                                                    aggregate_schema):
    from keri.core.mapping import Aggor

    blocks = Aggor(ael=["", {"over18": True}], makify=True, kind=Kinds.json).ael
    acdc, tel, blinder = await _aggregated(facet, aggregate_schema, blocks)

    verdict = await box.verify_acdc(acdc=GENUS + acdc.raw, tel=tel, blinders=blinder,
                                    recency=60)
    assert verdict.claims == {"A": {"1": {"over18": True}}}


async def test_an_aggregate_that_lies_about_its_own_identifier_is_refused(
        box, facet, aggregate_schema, raises_code):
    """~26iw, and the one row in this file that guards a gap heti cannot inherit.

    Measured 2026-08-28: an expanded aggregate whose `A[0]` is corrupted parses cleanly, the
    corrupted value survives into `sad["A"][0]`, and the ACDC's SAID is BYTE-IDENTICAL to the
    honest one — because the SAID commits to the aggregate's contents and not to the label
    presented for them. The compact form is refused, so this only bites in a disclosure, which
    is the form a verifier actually receives. heti therefore recomputes and compares.
    """
    from keri.core.mapping import Aggor

    aggor = Aggor(ael=_ael(E), makify=True, kind=Kinds.json)
    acdc, tel, blinder = await _aggregated(facet, aggregate_schema, aggor.ael, kind=Kinds.json)

    honest = acdc.sad["A"][0]
    lying = dict(acdc.sad)
    lying["A"] = [honest[:-1] + ("A" if honest[-1] != "A" else "B")] + list(acdc.sad["A"][1:])
    raw = json.dumps(lying, separators=(",", ":")).encode()
    assert len(raw) == len(acdc.raw), "the probe must not change the length, or size catches it"

    with raises_code(errors.MISAGGREGATED) as caught:
        await box.verify_acdc(acdc=GENUS + raw, tel=tel, blinders=blinder, recency=60)
    assert honest in str(caught.value), "the refusal names what the blocks actually derive"


async def test_a_tampered_aggregate_block_is_refused_before_heti_looks(
        box, facet, aggregate_schema, raises_code):
    """The other half of the same defence, and it is keripy's rather than heti's.

    Recorded as a row because the division of labour is the point: keripy's round-trip covers
    block content, heti covers the AGID label and each block's stated d. This row fails if
    keripy's content check ever stops being true.
    """
    from keri.acdc.messaging import acdcagg
    from keri.core.mapping import Aggor

    aggor = Aggor(ael=_ael(E), makify=True, kind=Kinds.json)
    acdc = acdcagg(israid=facet.aid, schema=aggregate_schema, aggregate=aggor.ael,
                   kind=Kinds.json)

    tampered = json.loads(acdc.raw)
    block = tampered["A"][1]
    block["i"] = block["i"][:-1] + ("A" if block["i"][-1] != "A" else "B")
    raw = json.dumps(tampered, separators=(",", ":")).encode()
    assert len(raw) == len(acdc.raw)

    with raises_code(errors.NOT_AN_ACDC) as caught:
        await box.verify_acdc(acdc=GENUS + raw, recency=60)
    assert "ilk" not in str(caught.value), "refused for the tamper, not for being an acg"


async def test_an_empty_rules_section_is_no_rules_rather_than_two_characters(
        box, facet, aggregate_schema):
    """A fixed-field ACDC requires every field, so a rules-free one carries `r` as an empty
    map rather than omitting it. Reading absence with ``.get`` therefore reported the rules as
    the literal string "{}" — a section that says nothing, rendered as if it said something.
    """
    from keri.core.mapping import Aggor

    aggor = Aggor(ael=_ael(E), makify=True, kind=Kinds.json)
    acdc, tel, blinder = await _aggregated(facet, aggregate_schema, aggor.ael, kind=Kinds.json)
    assert acdc.sad["r"] == {}, "the premise: the section is present and empty"

    verdict = await box.verify_acdc(acdc=GENUS + acdc.raw, tel=tel, blinders=blinder,
                                    recency=60)

    assert verdict.rules is None
