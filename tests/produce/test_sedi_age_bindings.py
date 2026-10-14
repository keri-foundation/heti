"""Sam Smith's Age leaves its identity binding open; heti's verifier closes it (@3njsju7c)."""

import json
from types import SimpleNamespace

import pytest
from keri.core import Noncer, scheming

from heti.anchored import produce
from heti.anchored.produce import errors, verifying

from .test_county_presentation import (AGE_RAW, CORE_RAW, CORE_VALUES, NONE, RESIDENCE_RAW,
                                       _graph)
from .test_sam_credential_vectors import RULES, _attributes
from .test_verify_chain import AGENCY_RAW

SAM_AGE = "EPqXrwPT6b0_KghrrMuIdmuD68Aytv1XK6jU86EumgJV"
SAM_CORE = "EN0JtdzBmFuTUzyJG9CXZhtdu-bW0V6L95bsVBzi-cY-"


def _age(**changes):
    sad = {"t": "acg", "s": SAM_AGE, "e": {"d": "E", "u": "0A", "coreIdentity": {
        "d": "E", "u": "0A", "n": "Ecore", "s": SAM_CORE, "o": ["E1E", "NI2I"]}}}
    sad.update(changes)
    return SimpleNamespace(said="Eage", sad=sad)


def test_a_well_bound_age_and_any_other_credential_pass():
    verifying._demand_sedi_age_binding(_age())
    verifying._demand_sedi_age_binding(_age(e={"d": "E", "coreIdentity": {
        "n": "Ecore", "s": SAM_CORE, "o": "E1E"}}))
    verifying._demand_sedi_age_binding(SimpleNamespace(said="Eother", sad={
        "t": "acm", "s": SAM_CORE, "e": "Ecompact"}))


@pytest.mark.parametrize("changes,cause", [
    ({"t": "acm"}, "acg"),
    ({"e": "Ecompact"}, "expanded"),
    ({"e": {"d": "E"}}, "coreIdentity"),
    ({"e": {"d": "E", "coreIdentity": "Ecompact"}}, "coreIdentity"),
    ({"e": {"d": "E", "coreIdentity": {"n": "E", "s": "Eresidence", "o": ["E1E"]}}},
     "Core"),
    ({"e": {"d": "E", "coreIdentity": {"n": "E", "s": SAM_CORE, "o": ["NI2I"]}}}, "E1E"),
    ({"e": {"d": "E", "coreIdentity": {"n": "E", "s": SAM_CORE, "o": "NI2I"}}}, "E1E"),
    ({"e": {"d": "E", "coreIdentity": {"n": "E", "s": SAM_CORE}}}, "E1E"),
    ({"e": {"d": "E", "coreIdentity": {"n": "E", "s": SAM_CORE, "o": ["E1E", "NOT"]}}},
     "NOT"),
])
def test_an_age_that_leaves_its_identity_open_is_refused(raises_code, changes, cause):
    with raises_code(errors.SEDI_AGE_UNBOUND) as caught:
        verifying._demand_sedi_age_binding(_age(**changes))
    assert "Eage" in caught.value.detail
    assert cause in caught.value.detail


# BLOCKED: needs test_county_presentation._graph (not this worker's file) migrated off create_registry.
async def test_a_far_age_naming_another_schema_refuses_the_presentation(home, passcode,
                                                                        raises_code, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
        verifier = await box.mint(**NONE)
        graph = await _graph(box, verifier.aid)
        residence_schema = box.learn_schema(raw=RESIDENCE_RAW)
        unbound = await graph.sue.issue(
            schema=box.learn_schema(raw=AGE_RAW), issuee=graph.holder.aid,
            aggregate=({"over21": True},),
            edge={"coreIdentity": {"n": graph.residence.said, "s": residence_schema,
                                   "o": ["NI2I"]}},
            rules=RULES["d"])
        with raises_code(errors.SEDI_AGE_UNBOUND) as caught:
            await box.verify_acdc(acdc=unbound.acdc, tel=unbound.chain, recency=60,
                                  blinders=unbound.blinder,
                                  far=((graph.residence.acdc, graph.residence.chain),
                                       (graph.core.acdc, graph.core.chain),
                                       (graph.agent.acdc, graph.agent.chain)))
        assert unbound.said in caught.value.detail
        assert box.learn_schema(raw=CORE_RAW) == SAM_CORE


# BLOCKED on src: verifying.py:1132-1141 `_standing` vets far nodes' blinded chains with no disclosures; also needs test_county_presentation._graph (not this worker's file) migrated.
async def test_a_far_core_issued_under_another_schema_cannot_satisfy_coreidentity(
        home, passcode, raises_code, recovery):
    """Codex on heti#28: the fork checks a far node's shape against the edge's s, not its own s."""
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
        verifier = await box.mint(**NONE)
        graph = await _graph(box, verifier.aid)
        lookalike = json.loads(CORE_RAW)
        lookalike["$id"], lookalike["title"] = "", "Not SEDI Core"
        lookalike_schema = box.learn_schema(raw=scheming.Schemer(sed=lookalike).raw)
        assert lookalike_schema != SAM_CORE
        ues = [Noncer().qb64 for _ in range(16)]
        attrs = _attributes(graph.holder.aid, graph.presentation_registry.regid, ues,
                            (1, tuple(CORE_VALUES.items())), primary=False)
        fake = await graph.sue.issue(
            schema=lookalike_schema, attributes=attrs, issuee=graph.holder.aid,
            edge={"utahAgent": {"n": graph.agent.said,
                                "s": box.learn_schema(raw=AGENCY_RAW), "o": "I2I"}},
            rules=RULES)
        age = await graph.sue.issue(
            schema=box.learn_schema(raw=AGE_RAW), issuee=graph.holder.aid,
            aggregate=({"over21": True},),
            edge={"coreIdentity": {"n": fake.said, "s": SAM_CORE, "o": ["E1E", "NI2I"]}},
            rules=RULES["d"])
        with raises_code(errors.EDGE_UNSATISFIED) as caught:  # @2zf2zue9, for every edge
            await box.verify_acdc(acdc=age.acdc, tel=age.chain, recency=60,
                                  blinders=age.blinder,
                                  far=((fake.acdc, fake.chain),
                                       (graph.agent.acdc, graph.agent.chain)))
        assert fake.said in caught.value.detail


# BLOCKED on src: verifying.py:1132-1141 `_standing` vets far nodes' blinded chains with no disclosures; also needs test_county_presentation._graph (not this worker's file) migrated.
async def test_a_lookalike_age_cannot_back_an_age_portrait_claim(home, passcode, raises_code, recovery):
    """Codex on heti#28 (@2zf2zue9): the presentation's age edge names Sam's Age, the far node is
    issued under a lookalike schema, so @3njsju7c's checks would never run on it."""
    from .test_county_presentation import AGE_PORTRAIT_RAW

    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
        verifier = await box.mint(**NONE)
        graph = await _graph(box, verifier.aid)
        lookalike = json.loads(AGE_RAW)
        lookalike["$id"], lookalike["title"] = "", "Not SEDI Age"
        lookalike_schema = box.learn_schema(raw=scheming.Schemer(sed=lookalike).raw)
        assert lookalike_schema != SAM_AGE
        unbound = await graph.sue.issue(
            schema=lookalike_schema, issuee=graph.holder.aid, aggregate=({"over21": True},),
            edge={"coreIdentity": {"n": graph.residence.said,
                                   "s": box.learn_schema(raw=RESIDENCE_RAW), "o": ["NI2I"]}},
            rules=RULES["d"])
        portrait = await graph.presentation_registry.issue(
            schema=box.learn_schema(raw=AGE_PORTRAIT_RAW), attributes={"ageOver21": True},
            issuee=verifier.aid,
            edge={"identity": {"n": graph.core.said, "s": SAM_CORE, "o": "I2I"},
                  "age": {"n": unbound.said, "s": SAM_AGE, "o": "I2I"}},
            rules=RULES["d"])
        with raises_code(errors.EDGE_UNSATISFIED) as caught:
            await box.verify_acdc(acdc=portrait.acdc, tel=portrait.chain, recency=60,
                                  blinders=portrait.blinder,
                                  far=((unbound.acdc, unbound.chain),
                                       (graph.residence.acdc, graph.residence.chain),
                                       (graph.core_hidden, graph.core.chain),
                                       (graph.agent.acdc, graph.agent.chain)))
        assert unbound.said in caught.value.detail
        assert lookalike_schema in caught.value.detail


def _node(said, schema, e=None):
    return SimpleNamespace(said=said, sad={"s": schema, "e": e})


@pytest.mark.parametrize("edges,table", [
    ("Ecompact", {}),  # a compact edge section names nothing to compare
    ({"coreIdentity": "Ewithheld"}, {}),  # a withheld edge, which the fork names
    ({"coreIdentity": {"n": "Eabsent", "s": SAM_CORE}}, {}),  # a far node not presented
    ({"coreIdentity": {"n": "Ecore", "s": SAM_CORE}}, {"Ecore": _node("Ecore", SAM_CORE)}),
    ({"coreIdentity": {"n": "Ecore", "s": {"$id": "Einline"}}},
     {"Ecore": _node("Ecore", "Eother")}),  # an inline pin is the fork's to judge
])
def test_a_profile_edge_that_cannot_or_need_not_be_compared_passes(edges, table):
    verifying._far_schemas_named(_node("Eage", SAM_AGE, edges), (), table)


def test_a_non_profile_credential_is_not_held_to_schema_identity():
    """Elsewhere the fork's pins are constraints, which a stricter schema may satisfy."""
    other = _node("Eother", "Enot-a-profile",
                  {"link": {"n": "Efar", "s": SAM_CORE}})
    verifying._far_schemas_named(other, (), {"Efar": _node("Efar", "Elookalike")})


def test_a_reached_profile_node_is_held_to_it_too(raises_code):
    age = _node("Eage", SAM_AGE, {"coreIdentity": {"n": "Efar", "s": SAM_CORE}})
    root = _node("Eroot", "Enot-a-profile")
    with raises_code(errors.EDGE_UNSATISFIED) as caught:
        verifying._far_schemas_named(root, ("Eage",), {
            "Eage": age, "Efar": _node("Efar", "Elookalike")})
    assert "Eage" in caught.value.detail and "Elookalike" in caught.value.detail


@pytest.mark.parametrize("profile,label", [
    (profile, label) for profile, labels in verifying._SAME_SCHEMA_EDGES.items()
    for label in labels])
def test_every_reviewed_profile_edge_is_held_to_schema_identity(raises_code, profile, label):
    """Codex on heti#28: the guardian's authorization and Ward Core's utahAgent were first missed."""
    node = _node("Enear", profile, {label: {"n": "Efar", "s": "Epinned"}})
    with raises_code(errors.EDGE_UNSATISFIED):
        verifying._far_schemas_named(node, (), {"Efar": _node("Efar", "Elookalike")})
    verifying._far_schemas_named(node, (), {"Efar": _node("Efar", "Epinned")})


def test_the_reviewed_profile_edges_are_every_edge_those_schemas_declare():
    from pathlib import Path

    fixtures = Path(__file__).parents[1] / "fixtures" / "sedi"
    for name in ("core", "residence", "age", "county", "age-portrait", "guardian",
                 "ward-authz"):
        schema = json.loads((fixtures / f"current-{name}.schema.json").read_text())
        edges = schema["properties"]["e"]["oneOf"][1]["properties"]
        declared = tuple(label for label in edges if label not in ("d", "u"))
        assert verifying._SAME_SCHEMA_EDGES[schema["$id"]] == declared, name
