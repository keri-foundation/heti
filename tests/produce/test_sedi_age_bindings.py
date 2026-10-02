"""Sam Smith's Age leaves its identity binding open; heti's verifier closes it (@qemq7k3l)."""

from types import SimpleNamespace

import pytest
from heti.anchored import produce
from heti.anchored.produce import errors, verifying

from .test_county_presentation import AGE_RAW, CORE_RAW, NONE, RESIDENCE_RAW, _graph
from .test_sam_credential_vectors import RULES

SAM_AGE = "EH-ZOEzzWm5hw351zL3IBJiEMDnJiKrv17lQp2JFj8Sb"
SAM_CORE = "EAyyREL1r5OL8Z9HGl47df26rn_JRLsC7PVDBH5RtwLs"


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
])
def test_an_age_that_leaves_its_identity_open_is_refused(raises_code, changes, cause):
    with raises_code(errors.SEDI_AGE_UNBOUND) as caught:
        verifying._demand_sedi_age_binding(_age(**changes))
    assert "Eage" in caught.value.detail
    assert cause in caught.value.detail


async def test_a_far_age_naming_another_schema_refuses_the_presentation(home, passcode,
                                                                        raises_code):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0) as box:
        verifier = await box.mint(**NONE)
        graph = await _graph(box, verifier.aid)
        residence_schema = box.learn_schema(raw=RESIDENCE_RAW)
        unbound = await (await graph.sue.create_registry()).issue(
            schema=box.learn_schema(raw=AGE_RAW), issuee=graph.holder.aid,
            aggregate=({"over21": True},),
            edge={"coreIdentity": {"n": graph.residence.said, "s": residence_schema,
                                   "o": ["NI2I"]}},
            rules=RULES["d"])
        with raises_code(errors.SEDI_AGE_UNBOUND) as caught:
            await box.verify_acdc(acdc=unbound.acdc, tel=unbound.chain, recency=60,
                                  far=((graph.residence.acdc, graph.residence.chain),
                                       (graph.core.acdc, graph.core.chain),
                                       (graph.agent.acdc, graph.agent.chain)))
        assert unbound.said in caught.value.detail
        assert box.learn_schema(raw=CORE_RAW) == SAM_CORE
