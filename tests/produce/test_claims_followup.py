"""Authenticated claims omit every concealed block, including nested disclosures.

These rows extend the verdict contract at this.i @59m2mwe5 through the anchored path.
"""

import json

import pytest
from keri.acdc import messaging
from keri.core import scheming, serdering
from keri.core.mapping import Compactor
from keri.kering import Kinds

from heti.anchored import produce
from heti.anchored.produce import errors

from . import issuing
from .test_county_presentation import AGE_RAW, CORE_RAW, RULES, _graph
from .test_compaction import _raw as _nested_schema_raw
from .test_registries import GENUS
from .test_verify_acdc import _manual_issue


NONE = {"witnesses": (), "toad": 0}
REFERENCE = "E" + "B" * 43


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        yield opened


def _disclosure_schema(*, aggregate=False, untyped=None):
    proof = {"oneOf": [
        {"type": "string"},
        {"type": "object", "required": ["d", "u", "value"],
         "properties": {"d": {"type": "string"}, "u": {"type": "string"},
                        "value": {"type": "string"}}},
    ]}
    if untyped == "proof":
        proof["oneOf"][1].pop("type")
        proof["oneOf"][1]["not"] = {"type": "string"}
    if aggregate:
        properties = {"A": {"oneOf": [{"type": "string"},
                                     {"type": "array", "items": {"oneOf": [
                                         {"type": "string"},
                                         {"type": "object", "properties": {
                                             "proof": proof,
                                             "reference": {"type": "string"}}},
                                     ]}}]}}
        if untyped == "aggregate-block":
            properties["A"]["oneOf"][1]["items"]["oneOf"][1].pop("type")
            properties["A"]["oneOf"][1]["items"]["oneOf"][1]["not"] = {"type": "string"}
    else:
        properties = {"a": {"oneOf": [{"type": "string"},
                                     {"type": "object", "properties": {
                                         "d": {"type": "string"},
                                         "container": {"type": "object", "properties": {
                                             "public": {"type": "string"}, "proof": proof,
                                             "reference": {"type": "string"},
                                             "rows": {"type": "array", "items": {
                                                 "type": "object", "properties": {
                                                     "public": {"type": "string"},
                                                     "proof": proof}}}}},
                                     }}]}}
        if untyped == "attribute":
            properties["a"]["oneOf"][1].pop("type")
        if untyped == "container":
            properties["a"]["oneOf"][1]["properties"]["container"].pop("type")
    return scheming.Schemer(sed={"$id": "", "type": "object", "properties": properties,
                                "required": ["A" if aggregate else "a"]}).raw


def _proof():
    proof = {"d": "", "u": "0AAAAAAAAAAAAAAAAAAAAAAA", "value": "private result"}
    derived = Compactor(mad=dict(proof), makify=True, kind=Kinds.json)
    derived.compact()
    proof["d"] = derived.said
    return proof


async def test_deeper_concealed_attribute_block_is_absent_from_claims(box):
    issuer = await box.mint(**NONE)
    schema = box.learn_schema(raw=_disclosure_schema())
    issued = await issuer.issue(schema=schema, attributes={
        "container": {"public": "visible", "proof": _proof()["d"],
                      "reference": REFERENCE,
                      "rows": [{"public": "row visible", "proof": _proof()["d"]}]}})

    verdict = await box.verify_acdc(acdc=issued.acdc, tel=issued.chain, recency=60,
                                    blinders=issued.blinder)
    assert verdict.claims == {"container": {"public": "visible", "reference": REFERENCE,
                                            "rows": [{"public": "row visible"}]}}


@pytest.mark.parametrize("untyped", ("attribute", "container", "proof"))
async def test_typeless_object_arms_still_hide_concealed_attribute_blocks(box, untyped):
    """heti reads `properties` as the object arm; `not: string` keeps `oneOf` unambiguous."""
    issuer = await box.mint(**NONE)
    schema = box.learn_schema(raw=_disclosure_schema(untyped=untyped))
    issued = await issuer.issue(schema=schema, attributes={
        "container": {"public": "visible", "proof": _proof()["d"]}})

    verdict = await box.verify_acdc(acdc=issued.acdc, tel=issued.chain, recency=60,
                                    blinders=issued.blinder)
    assert verdict.claims == {"container": {"public": "visible"}}


async def test_concealed_block_inside_disclosed_aggregate_block_is_absent(box):
    issuer = await box.mint(**NONE)
    schema = box.learn_schema(raw=_disclosure_schema(aggregate=True))
    issued = await issuer.issue(schema=schema,
                                aggregate=({"proof": _proof()["d"],
                                            "reference": REFERENCE},))
    blocks = serdering.SerderACDC(raw=issued.acdc[len(GENUS):]).sad["A"]

    verdict = await box.verify_acdc(acdc=issued.acdc, tel=issued.chain, recency=60,
                                    blinders=issued.blinder)
    assert verdict.claims == {"A": {"1": {"u": blocks[1]["u"],
                                          "reference": REFERENCE}}}


async def test_typeless_aggregate_block_still_hides_its_concealed_child(box):
    issuer = await box.mint(**NONE)
    schema = box.learn_schema(raw=_disclosure_schema(aggregate=True,
                                                     untyped="aggregate-block"))
    issued = await issuer.issue(schema=schema, aggregate=({"proof": _proof()["d"]},))
    blocks = serdering.SerderACDC(raw=issued.acdc[len(GENUS):]).sad["A"]

    verdict = await box.verify_acdc(acdc=issued.acdc, tel=issued.chain, recency=60,
                                    blinders=issued.blinder)
    assert verdict.claims == {"A": {"1": {"u": blocks[1]["u"]}}}


# BLOCKED: needs test_county_presentation._graph (not this worker's file) migrated off create_registry.
@pytest.mark.parametrize("path", (("a", "d"), ("a", "givenName", "d")))
async def test_far_node_with_a_false_attribute_said_is_refused(box, path):
    verifier = await box.mint(**NONE)
    graph = await _graph(box, verifier.aid)
    original = serdering.SerderACDC(raw=graph.core.acdc[len(GENUS):])
    forged = json.loads(json.dumps(original.sad))
    target = forged
    for label in path[:-1]:
        target = target[label]
    target[path[-1]] = "E" + "A" * 43
    tampered = GENUS + json.dumps(forged,
                                  separators=(",", ":")).encode()
    assert serdering.SerderACDC(raw=tampered[len(GENUS):]).said == original.said
    far = ((graph.residence_county, graph.residence.chain),
           (graph.agent.acdc, graph.agent.chain), (tampered, graph.core.chain))

    with pytest.raises(errors.BakoboError) as caught:
        await box.verify_acdc(acdc=graph.presentation.acdc,
                              tel=graph.presentation.chain, far=far, recency=60,
                              blinders=graph.presentation.blinder)
    assert caught.value.code == errors.MISSAIDED_ATTRIBUTES.code


async def test_anchored_claims_agree_across_json_cbor_and_mgpk(box):
    issuer = await box.mint(**NONE)
    schema = box.learn_schema(raw=_nested_schema_raw(nested=True))
    claims = []
    for kind in (Kinds.json, Kinds.cbor, Kinds.mgpk):
        rip = await issuing.raw_registry(issuer)
        details = {"d": "", "u": "0AAAAAAAAAAAAAAAAAAAAAAA",
                   "recipientName": "Ada Lovelace", "citation": "first algorithm"}
        nested = Compactor(mad=dict(details), makify=True, kind=kind)
        nested.compact()
        details["d"] = nested.said
        attributes = {"d": "", "awardName": "Widget of the Year", "details": details}
        section = Compactor(mad=dict(attributes), makify=True, kind=kind)
        section.compact()
        attributes["d"] = section.said
        acdc = messaging.acdcmap(israid=issuer.aid, regid=rip.said,
                                 schema=schema, attribute=attributes, kind=kind)
        update, blinder = await _manual_issue(issuer, rip, acdc)
        verdict = await box.verify_acdc(acdc=GENUS + acdc.raw,
                                        tel=GENUS + rip.raw + update.raw, recency=60,
                                        blinders=blinder)
        assert verdict.state == "issued"
        claims.append(dict(verdict.claims))
    assert claims == [{"awardName": "Widget of the Year",
                       "details": {"u": "0AAAAAAAAAAAAAAAAAAAAAAA",
                                   "recipientName": "Ada Lovelace",
                                   "citation": "first algorithm"}}] * 3


# BLOCKED on src: verifying.py:1132-1141 `_standing` vets far nodes' blinded chains with no disclosures; also needs test_county_presentation._graph migrated.
async def test_current_sedi_age_with_expanded_rules_issues_and_verifies(box):
    verifier = await box.mint(**NONE)
    graph = await _graph(box, verifier.aid)
    age_schema = box.learn_schema(raw=AGE_RAW)
    core_schema = box.learn_schema(raw=CORE_RAW)
    issued = await graph.sue.issue(
        schema=age_schema, issuee=graph.holder.aid,
        aggregate=({"issuedDate": "2026-09-23T00:00:00.000000+00:00"},
                   {"expirationDate": "2028-09-01T00:00:00.000000+00:00"},
                   {"over21": True}),
        edge={"coreIdentity": {"n": graph.core.said, "s": core_schema,
                               "o": ["E1E", "NI2I"]}},
        rules=RULES)

    verdict = await box.verify_acdc(
        acdc=issued.acdc, tel=issued.chain, recency=60, blinders=issued.blinder,
        far=((graph.core.acdc, graph.core.chain),
             (graph.agent.acdc, graph.agent.chain)))
    assert verdict.state == "issued"
    assert verdict.claims["A"]["4"]["over21"] is True
    assert json.loads(verdict.rules) == RULES
