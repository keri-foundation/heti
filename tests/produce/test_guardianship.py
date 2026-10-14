"""MG: Sam Smith's guardianship, ward Core and Bakobo's ward authorization as one live graph.

The fixtures are byte copies of bakobo/schema's re-pin to keripy 927c0cb8 (@9js7t84x). What a
guardian's role may do is the verifier's policy; the route and capability are checked against the
verified credentials, never inferred from the route string.
"""

import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from keri.core import Noncer, scheming, serdering

from heti.anchored import produce
from heti.anchored.produce import errors, verifying

from . import issuing
from .test_sam_credential_vectors import RULES, _attributes
from .test_registries import SCHEMA_RAW
from .test_verify_acdc import _witness_oobi
from .test_verify_chain import AGENCY, AGENCY_RAW
from .witnesses import Pool


FIXTURES = Path(__file__).parents[1] / "fixtures" / "sedi"
CORE_RAW = (FIXTURES / "current-core.schema.json").read_bytes()
GUARDIAN_RAW = (FIXTURES / "current-guardian.schema.json").read_bytes()
WARD_AUTHZ_RAW = (FIXTURES / "current-ward-authz.schema.json").read_bytes()
NONE = {"witnesses": (), "toad": 0}
CLAIMS = (("givenName", "Wyn"), ("middleName", ""), ("familyName", "Brown"),
          ("birthDate", "2015-08-22T00:00:00+00:00"),
          ("facialImageProof", "EIQw_2CqmmC96YYUFXTW8XSkLQU2-v9bDCyItazmKhTW"),
          ("legalPresenceStatus", "citizen"),
          ("issuedDate", "2026-09-23T00:00:00+00:00"),
          ("expirationDate", "2028-09-01T00:00:00+00:00"))
CORE_CLAIMS = (*CLAIMS[:3], ("nameSuffix", ""), *CLAIMS[3:])
"""Sam Smith's Core blocks, for Gal's Core and, since keripy 80f77b73, for Wyn's ward Core."""


def _pair(issuance, chain=None, blinders=None):
    """One far node as verify_acdc takes it: the credential, its registry evidence, and the
    disclosures that read its blinded state (@2esspycr) — the issuance's own unless ``chain``
    has grown past it, when the caller passes what covers the new head."""
    if chain is None:
        return issuance.acdc, issuance.chain, issuance.blinder
    return issuance.acdc, chain, blinders


async def _outer_authz(box, graph):
    """A generic root whose E1E edge reaches the entire ward authorization graph."""
    schema = box.learn_schema(raw=SCHEMA_RAW)
    return await graph.wyn.issue(
        schema=schema, attributes={"name": "Wyn presentation"}, issuee=graph.wyn.aid,
        edge={"wardAuthz": {"n": graph.authz.said, "s": graph.ward_authz_schema,
                            "o": "E1E"}})


def _hide_edge(acdc, label):
    full = verifying._acdc(acdc)
    edges = copy.deepcopy(full.sad["e"])
    edges[label] = edges[label]["d"]
    hidden = serdering.SerderACDC(sad={**full.sad, "e": edges}, makify=True)
    assert hidden.said == full.said
    return hidden.raw


def _guardian_attrs(guardian, ward, *, role="parent"):
    """Sam Smith's parent guardianship (keripy 927c0cb8): a.ward is the ward's AID."""
    ues = [Noncer().qb64 for _ in range(3)]
    return {"d": "", "u": ues[0], "i": guardian, "role": role, "ward": ward,
            "issuedDate": {"d": "", "u": ues[1], "value": "2015-08-22T00:00:00.000000+00:00"},
            "expirationDate": {"d": "", "u": ues[2],
                               "value": "2033-08-22T00:00:00.000000+00:00"}}


POLICY = {"parent": {"health/records": ("read", "message")}}
"""A sample county policy: what each guardian role may do, by route. Never a heti verdict."""


def _action_allowed(facts, *, route, capability):
    """A sample consuming policy over authenticated facts, never a heti verdict."""
    granted = POLICY.get(facts.role, {})
    return (all(cap in granted.get(name, ()) for name, caps in facts.routes for cap in caps)
            and capability in dict(facts.routes).get(route, ()))


@pytest.mark.parametrize("credential_type,version", (
    ("SEDI_Guardian", "3.0.0"),
    ("SEDI_Ward_Core_ACDC_acm_message", "1.0.0"),
    ("SEDI_Ward_AuthZ", "1.0.0"),
    ("SEDI_CountyPresentation", "2.0.0"),
    ("SEDI_AgePortraitPresentation", "4.0.0"),
))
async def test_lookalike_sedi_schema_cannot_select_profile_by_type_alone(
        box, raises_code, credential_type, version):
    raw = scheming.Schemer(sed={
        "$id": "", "title": "An unreviewed look-alike", "type": "object",
        "credentialType": credential_type, "version": version,
        "properties": {"a": {"type": "object"}}, "required": ["a"],
    }).raw
    schema = box.learn_schema(raw=raw)
    issuer = await box.mint(**NONE)
    issuance = await issuer.issue(
        schema=schema, attributes={"name": "unreviewed"})

    with raises_code(errors.UNSUPPORTED_SEDI_PROFILE):
        await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain,
                              blinders=issuance.blinder, recency=60)


async def test_lookalike_authz_missing_rc_refuses_before_evidence_projection(
        box, raises_code):
    graph = await _graph(box)
    raw = scheming.Schemer(sed={
        "$id": "", "title": "An incomplete ward authorization", "type": "object",
        "credentialType": "SEDI_Ward_AuthZ", "version": "1.0.0",
        "properties": {"a": {"type": "object"}}, "required": ["a"],
    }).raw
    schema = box.learn_schema(raw=raw)
    impostor = await graph.gal.issue(
        schema=schema, issuee=graph.wyn.aid, attributes={"issuedAt": "2026-09-23"},
        edge={"authority": {"n": graph.guardian.said, "s": graph.guardian_schema,
                             "o": "I2I"},
              "subject": {"n": graph.ward_core.said, "s": graph.ward_core_schema,
                          "o": "E1E"}})
    with raises_code(errors.UNSUPPORTED_SEDI_PROFILE):
        await box.verify_acdc(acdc=impostor.acdc, tel=impostor.chain, blinders=impostor.blinder,
                              far=graph.far, recency=60)


def _guardians(*guardianships, operator="OR"):
    """Sam Smith's Core guardians group (keripy 80f77b73): each guardianship by NI2I."""
    members = dict(zip(("first", "second", "third", "fourth"),
                       ({"n": said, "s": schema, "o": "NI2I"} for said, schema in
                        zip(guardianships[::2], guardianships[1::2]))))
    return {"guardians": {"o": operator, **members}}


async def _graph(box, *, guardian_ward=None, authz_powers=("read", "message"),
                 authz_guardian=None, witness=None):
    """Sam Smith's ward graph, issued for real, every credential in a registry of its own with its
    state blinded: the agency credential, Gal's Core, a parent guardianship of Wyn, Wyn's ward
    Core naming it, and Gal's authorization over Wyn."""
    opts = NONE if witness is None else {"witnesses": (witness,), "toad": 1}
    utah, sue, gal, wyn = [await box.mint(**opts) for _ in range(4)]
    agency_schema = box.learn_schema(raw=AGENCY_RAW)
    core_schema = box.learn_schema(raw=CORE_RAW)
    guardian_schema = box.learn_schema(raw=GUARDIAN_RAW)
    ward_core_schema = core_schema  # Sam Smith's Core with its guardians group (@4xtrpk5s)
    ward_authz_schema = box.learn_schema(raw=WARD_AUTHZ_RAW)
    assert scheming.Schemer(raw=CORE_RAW).said == \
        "EN0JtdzBmFuTUzyJG9CXZhtdu-bW0V6L95bsVBzi-cY-"
    assert scheming.Schemer(raw=GUARDIAN_RAW).said == \
        "EDJzXg34opr6-odFix6lpiccfHF7ksITHuIES_MQRH4b"
    assert scheming.Schemer(raw=WARD_AUTHZ_RAW).said == \
        "EEDcDtWJYUy5tCjobSl2SSb65qIvsIsAKF1NPecepNIF"

    agent = await utah.issue(schema=agency_schema, attributes=AGENCY, issuee=sue.aid)
    ues = [Noncer().qb64 for _ in range(24)]
    gal_attrs = _attributes(gal.aid, "", ues, (1, CORE_CLAIMS), primary=True)
    gal_core = await sue.issue(
        schema=core_schema, attributes=gal_attrs, issuee=gal.aid,
        edge={"utahAgent": {"n": agent.said, "s": agency_schema, "o": "DI2I"}},
        rules=RULES)
    # Sam Smith's guardianship: issued by the State's agent, as his are by Sue (keripy 927c0cb8).
    guardian = await sue.issue(
        schema=guardian_schema,
        attributes=_guardian_attrs(gal.aid, wyn.aid if guardian_ward is None else guardian_ward),
        issuee=gal.aid,
        edge={"utahAgent": {"n": agent.said, "s": agency_schema, "o": "DI2I"}},
        rules=RULES["d"])
    ward_attrs = _attributes(wyn.aid, "", ues, (12, CORE_CLAIMS), primary=False)
    ward_core = await sue.issue(
        schema=ward_core_schema, attributes=ward_attrs, issuee=wyn.aid,
        edge={"utahAgent": {"n": agent.said, "s": agency_schema, "o": "DI2I"},
              **_guardians(guardian.said, guardian_schema)},
        rules=RULES)
    alternate = None
    if authz_guardian == "alternate":
        alternate = await sue.issue(
            schema=guardian_schema, attributes=_guardian_attrs(gal.aid, wyn.aid),
            issuee=gal.aid,
            edge={"utahAgent": {"n": agent.said, "s": agency_schema, "o": "DI2I"}},
            rules=RULES["d"])
    authority = alternate or guardian
    authz = await gal.issue(
        schema=ward_authz_schema, issuee=wyn.aid,
        attributes={"authz": {"rc": [{"route": "health/records",
                                       "caps": list(authz_powers)}]},
                    "issuedAt": "2026-09-23T12:00:00+00:00"},
        edge={"authority": {"n": authority.said, "s": guardian_schema, "o": "I2I"},
              "subject": {"n": ward_core.said, "s": ward_core_schema, "o": "E1E"}},
        rules=RULES["d"])
    far = (_pair(ward_core), _pair(guardian), _pair(agent))
    if alternate is not None:
        far += (_pair(alternate),)
    return SimpleNamespace(utah=utah, sue=sue, gal=gal, wyn=wyn,
                           agency_schema=agency_schema, core_schema=core_schema,
                           guardian_schema=guardian_schema, ward_core_schema=ward_core_schema,
                           ward_authz_schema=ward_authz_schema, agent=agent,
                           gal_core=gal_core, guardian=guardian, ward_core=ward_core,
                           alternate=alternate, authz=authz, far=far)


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
async def pool():
    running = await Pool(count=1).start()
    try:
        yield running
    finally:
        await running.stop()


async def test_official_ward_graph_verifies_with_real_issuers_and_registries(box):
    graph = await _graph(box)
    verdict = await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                                    blinders=graph.authz.blinder,
                                    far=graph.far, recency=60)
    assert verdict.state == "issued"
    assert set(verdict.walked) == {node.said for node in
                                   (graph.ward_core, graph.guardian, graph.agent)}
    facts = verdict.ward_authorization
    assert facts.guardian == graph.guardian.said
    assert facts.ward_core == graph.ward_core.said
    assert facts.ward == graph.wyn.aid
    assert facts.role == "parent"
    assert (facts.issued, facts.expires) == ("2015-08-22T00:00:00.000000+00:00",
                                             "2033-08-22T00:00:00.000000+00:00")
    assert facts.routes == (("health/records", ("read", "message")),)

    assert _action_allowed(facts, route="health/records", capability="read")
    assert not _action_allowed(facts, route="school/records", capability="read")
    assert not _action_allowed(facts, route="health/records", capability="purchase")


async def test_consumer_rejects_an_overdelegated_capability(box):
    graph = await _graph(box, authz_powers=("read", "purchase"))
    verdict = await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                                    blinders=graph.authz.blinder,
                                    far=graph.far, recency=60)
    assert verdict.state == "issued", "heti verifies evidence without deciding policy"
    assert not _action_allowed(verdict.ward_authorization, route="health/records",
                               capability="read")


async def test_gal_presents_ward_authz_to_a_separate_verifier(
        home, tmp_path, passcode, pool, recovery):
    with (produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as issuer_box,
          produce.Lockbox.create(path=str(tmp_path / "verifier"), passcode=passcode,
                                 timeout=8.0, recovery=recovery) as verifier_box):
        witness = await issuer_box.learn_witness(oobi=pool.oobi(pool.aids[0]))
        await verifier_box.learn_witness(oobi=pool.oobi(pool.aids[0]))
        verifier = await verifier_box.mint(**NONE)
        graph = await _graph(issuer_box, witness=witness)
        for raw in (AGENCY_RAW, CORE_RAW, GUARDIAN_RAW, WARD_AUTHZ_RAW):
            verifier_box.learn_schema(raw=raw)
        for party in (graph.utah, graph.sue, graph.gal):
            await verifier_box.add_other(oobi=_witness_oobi(pool, party.aid, witness))

        grant = graph.gal.grant(issuance=graph.authz, recipient=verifier.aid,
                                far=graph.far)
        accepted = await verifier.admit(grant=grant, recency=60)
        assert accepted.presenter == graph.gal.aid
        assert accepted.verdict.ward_authorization.guardian == graph.guardian.said
        assert accepted.verdict.ward_authorization.ward == graph.wyn.aid


async def test_ward_core_refuses_a_guardian_that_names_another_ward(box, raises_code):
    graph = await _graph(box, guardian_ward=Noncer().qb64)
    with raises_code(errors.WARD_ISSUEE_MISMATCH):
        await box.verify_acdc(acdc=graph.ward_core.acdc, tel=graph.ward_core.chain,
                              blinders=graph.ward_core.blinder,
                              far=(_pair(graph.guardian),
                                   _pair(graph.agent)), recency=60)


async def test_authz_refuses_a_different_guardian_than_ward_core(box, raises_code):
    graph = await _graph(box, authz_guardian="alternate")
    with raises_code(errors.WARD_AUTHORITY_MISMATCH):
        await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                              blinders=graph.authz.blinder,
                              far=graph.far, recency=60)


async def test_reached_authz_binds_the_same_guardian_as_its_ward_core(box, raises_code):
    graph = await _graph(box, authz_guardian="alternate")
    outer = await _outer_authz(box, graph)
    with raises_code(errors.WARD_AUTHORITY_MISMATCH):
        await box.verify_acdc(acdc=outer.acdc, tel=outer.chain, blinders=outer.blinder,
                              far=(_pair(graph.authz), *graph.far), recency=60)


async def test_reached_ward_core_binds_its_guardian_to_its_issuee(box, raises_code):
    graph = await _graph(box, guardian_ward=Noncer().qb64)
    outer = await _outer_authz(box, graph)
    with raises_code(errors.WARD_ISSUEE_MISMATCH):
        await box.verify_acdc(acdc=outer.acdc, tel=outer.chain, blinders=outer.blinder,
                              far=(_pair(graph.authz), *graph.far), recency=60)


async def test_reached_valid_authz_does_not_claim_root_action_facts(box):
    graph = await _graph(box)
    outer = await _outer_authz(box, graph)
    verdict = await box.verify_acdc(acdc=outer.acdc, tel=outer.chain, blinders=outer.blinder,
                                    far=(_pair(graph.authz), *graph.far), recency=60)
    assert verdict.state == "issued"
    assert verdict.ward_authorization is None


async def test_ward_core_requires_the_disclosed_ward_aid(box, raises_code):
    """Sam Smith's a.ward is a plain AID, not a block, so it is withheld with the whole section."""
    graph = await _graph(box)
    hidden = produce.disclose(acdc=graph.guardian.acdc, conceal=("a",))
    with raises_code(errors.WARD_ISSUEE_MISMATCH):
        await box.verify_acdc(acdc=graph.ward_core.acdc, tel=graph.ward_core.chain,
                              blinders=graph.ward_core.blinder,
                              far=((hidden, graph.guardian.chain, graph.guardian.blinder),
                                   _pair(graph.agent)), recency=60)


async def test_ward_core_missing_guardian_keeps_the_named_far_node_refusal(box, raises_code):
    graph = await _graph(box)
    with raises_code(errors.FAR_NODE_MISSING):
        await box.verify_acdc(acdc=graph.ward_core.acdc, tel=graph.ward_core.chain,
                              blinders=graph.ward_core.blinder,
                              far=(_pair(graph.agent),), recency=60)


async def test_ward_authz_missing_core_keeps_the_named_far_node_refusal(box, raises_code):
    graph = await _graph(box)
    with raises_code(errors.FAR_NODE_MISSING):
        await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                              blinders=graph.authz.blinder,
                              far=(_pair(graph.guardian),
                                   _pair(graph.agent)), recency=60)


async def test_withheld_authority_edge_remains_undecidable(box, raises_code):
    graph = await _graph(box)
    hidden = _hide_edge(graph.authz.acdc, "authority")
    with raises_code(errors.EDGE_UNDECIDABLE):
        await box.verify_acdc(acdc=hidden, tel=graph.authz.chain, blinders=graph.authz.blinder,
                              far=graph.far, recency=60)


async def test_withheld_ward_core_guardian_edge_remains_undecidable(box, raises_code):
    """Sam's Core offers no compact arm for the guardians group alone, so the ward withholds its
    guardianship by compacting the whole edge section; the authorization still cannot verify."""
    graph = await _graph(box)
    full = verifying._acdc(graph.ward_core.acdc)
    compacted = serdering.SerderACDC(sad={**full.sad, "e": full.sad["e"]["d"]}, makify=True)
    assert compacted.said == full.said
    hidden = compacted.raw
    far = ((hidden, graph.ward_core.chain, graph.ward_core.blinder), *graph.far[1:])
    with raises_code(errors.EDGE_UNDECIDABLE):
        await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                              blinders=graph.authz.blinder,
                              far=far, recency=60)


async def test_a_compact_authz_cannot_supply_issuee_or_action_facts(box, raises_code):
    graph = await _graph(box)
    hidden = produce.disclose(acdc=graph.authz.acdc, conceal=("a",))
    with raises_code(errors.EDGE_UNSATISFIED):
        await box.verify_acdc(acdc=hidden, tel=graph.authz.chain, blinders=graph.authz.blinder,
                              far=graph.far, recency=60)


async def test_revoked_guardian_invalidates_old_authz_and_ward_core_but_new_core_verifies(
        box, raises_code):
    graph = await _graph(box)
    revoked = await graph.sue.revoke(said=graph.guardian.said)
    moved = _pair(graph.guardian, revoked.chain,
                  issuing.disclosures(graph.sue, graph.guardian.said))
    far = tuple(moved if node[0] == graph.guardian.acdc else node for node in graph.far)
    with raises_code(errors.FAR_NODE_REVOKED):
        await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                              blinders=graph.authz.blinder, far=far, recency=60)
    with raises_code(errors.FAR_NODE_REVOKED):
        await box.verify_acdc(acdc=graph.ward_core.acdc, tel=graph.ward_core.chain,
                              blinders=graph.ward_core.blinder,
                              far=(moved, _pair(graph.agent)), recency=60)

    new_guardian = await _issue_guardianship(graph)
    new_core = await graph.sue.issue(
        schema=graph.ward_core_schema, issuee=graph.wyn.aid,
        attributes=_attributes(graph.wyn.aid, "", [Noncer().qb64 for _ in range(12)],
                               (1, CORE_CLAIMS), primary=False),
        edge={"utahAgent": {"n": graph.agent.said, "s": graph.agency_schema, "o": "DI2I"},
              **_guardians(new_guardian.said, graph.guardian_schema)},
        rules=RULES)
    verdict = await box.verify_acdc(
        acdc=new_core.acdc, tel=new_core.chain, blinders=new_core.blinder, recency=60,
        far=(_pair(new_guardian), _pair(graph.agent)))
    assert verdict.state == "issued"
    assert verdict.said != graph.ward_core.said


async def test_revoked_authz_refuses_action_but_leaves_guardianship_live(box, raises_code):
    """The authorization is revoked and refuses by name; the guardianship it rested on, a
    credential in its own right, still verifies."""
    graph = await _graph(box)
    revoked = await graph.gal.revoke(said=graph.authz.said)
    with raises_code(errors.ACDC_REVOKED):
        await box.verify_acdc(acdc=graph.authz.acdc, tel=revoked.chain,
                              blinders=issuing.disclosures(graph.gal, graph.authz.said),
                              far=graph.far, recency=60)
    verdict = await box.verify_acdc(acdc=graph.guardian.acdc, tel=graph.guardian.chain,
                                    blinders=graph.guardian.blinder, recency=60,
                                    far=(_pair(graph.agent),))
    assert verdict.state == "issued"


async def _issue_guardianship(graph, *, schema=None, ward=None):
    """Another parent guardianship of Wyn from the State's agent, Sam Smith's shape."""
    return await graph.sue.issue(
        schema=graph.guardian_schema if schema is None else schema,
        attributes=_guardian_attrs(graph.gal.aid, graph.wyn.aid if ward is None else ward),
        issuee=graph.gal.aid,
        edge={"utahAgent": {"n": graph.agent.said, "s": graph.agency_schema, "o": "DI2I"}},
        rules=RULES["d"])


async def _second_guardianship(graph):
    return await _issue_guardianship(graph)


async def _ward_core(graph, edge):
    return await graph.sue.issue(
        schema=graph.core_schema, issuee=graph.wyn.aid,
        attributes=_attributes(graph.wyn.aid, "", [Noncer().qb64 for _ in range(12)],
                               (1, CORE_CLAIMS), primary=False),
        edge={"utahAgent": {"n": graph.agent.said, "s": graph.agency_schema, "o": "DI2I"},
              **edge},
        rules=RULES)


async def _authz(graph, authority, core):
    return await graph.gal.issue(
        schema=graph.ward_authz_schema, issuee=graph.wyn.aid,
        attributes={"authz": {"rc": [{"route": "health/records", "caps": ["read"]}]},
                    "issuedAt": "2026-09-23T12:00:00+00:00"},
        edge={"authority": {"n": authority.said, "s": graph.guardian_schema, "o": "I2I"},
              "subject": {"n": core.said, "s": graph.core_schema, "o": "E1E"}},
        rules=RULES["d"])


async def test_an_authorization_may_rest_on_any_guardianship_the_group_names(box):
    """@4xtrpk5s: Sam's guardians group names up to four guardianships under its operator."""
    graph = await _graph(box)
    second = await _second_guardianship(graph)
    core = await _ward_core(graph, _guardians(graph.guardian.said, graph.guardian_schema,
                                              second.said, graph.guardian_schema))
    assert set(verifying._acdc(core.acdc).sad["e"]["guardians"]) >= {"first", "second"}
    authz = await _authz(graph, second, core)
    far = (_pair(core), _pair(graph.guardian), _pair(second),
           _pair(graph.agent))
    verdict = await box.verify_acdc(acdc=authz.acdc, tel=authz.chain,
                                    blinders=authz.blinder, far=far, recency=60)
    assert verdict.ward_authorization.guardian == second.said


async def test_an_authorization_over_a_core_with_no_guardians_refuses(box, raises_code):
    """Fail closed: a Core without the group names no guardianship to rest an authority on."""
    graph = await _graph(box)
    core = await _ward_core(graph, {})
    authz = await _authz(graph, graph.guardian, core)
    far = (_pair(core), _pair(graph.guardian),
           _pair(graph.agent))
    with raises_code(errors.WARD_AUTHORITY_MISMATCH) as caught:
        await box.verify_acdc(acdc=authz.acdc, tel=authz.chain,
                              blinders=authz.blinder, far=far, recency=60)
    assert "no guardianship" in caught.value.detail


async def test_a_group_member_reaching_a_lookalike_guardianship_refuses(box, raises_code):
    """@2zf2zue9 walks into Sam's guardians group: each member pins its far node's schema."""
    graph = await _graph(box)
    lookalike = json.loads(GUARDIAN_RAW)
    lookalike["$id"], lookalike["title"] = "", "Not SEDI Guardian"
    del lookalike["credentialType"]  # a label would already refuse; this is the quieter lookalike
    other = box.learn_schema(raw=scheming.Schemer(sed=lookalike).raw)
    fake = await _issue_guardianship(graph, schema=other)
    core = await _ward_core(graph, _guardians(fake.said, graph.guardian_schema))
    with raises_code(errors.EDGE_UNSATISFIED) as caught:
        await box.verify_acdc(acdc=core.acdc, tel=core.chain, blinders=core.blinder, recency=60,
                              far=(_pair(fake),
                                   _pair(graph.agent)))
    assert fake.said in caught.value.detail


@pytest.mark.parametrize("change,cause", [
    ({"o": "NOT"}, "operator"),
    ({"first": {"n": "Eg", "s": "Eresidence", "o": "NI2I"}}, "guardianship schema"),
    ({"first": {"n": "Eg", "s": verifying._GUARDIAN_SAID, "o": "I2I"}}, "NI2I"),
    ({"fifth": {"n": "Eg", "s": verifying._GUARDIAN_SAID, "o": "NI2I"}}, "fifth"),
    ({"first": "Ewithheld"}, "withheld"),
])
def test_a_cores_guardians_group_is_held_to_guardianship(raises_code, change, cause):
    """Codex on schema#16: Sam leaves the group's operator and members' schema and operator open."""
    group = {"d": "E", "u": "0A", "o": "OR",
             "first": {"n": "Eg", "s": verifying._GUARDIAN_SAID, "o": "NI2I"}, **change}
    core = SimpleNamespace(said="Ecore", sad={"s": verifying._SAM_CORE_SAID,
                                              "e": {"d": "E", "guardians": group}})
    with raises_code(errors.SEDI_GUARDIANS_UNBOUND) as caught:
        verifying._demand_sedi_guardians(core)
    assert cause in caught.value.detail


@pytest.mark.parametrize("sad", [
    {"s": "Eother", "e": {"guardians": "anything"}},
    {"e": "Ecompact"},
    {"e": {"d": "E", "utahAgent": {}}},
    {"e": {"d": "E", "guardians": {"d": "E", "u": "0A", "o": "AND",
                                   "first": {"n": "E", "o": "NI2I"},
                                   "second": {"n": "E", "o": "NI2I"}}}},
])
def test_other_credentials_and_well_bound_groups_pass(sad):
    sad = {"s": verifying._SAM_CORE_SAID, **sad}
    for member in ("first", "second"):
        group = sad.get("e", {}).get("guardians") if isinstance(sad.get("e"), dict) else None
        if isinstance(group, dict) and member in group:
            group[member]["s"] = verifying._GUARDIAN_SAID
    verifying._demand_sedi_guardians(SimpleNamespace(said="Ecore", sad=sad))


async def test_a_group_member_may_not_arrive_with_its_own_said(box):
    """heti derives every member's SAID, as it does every edge's (@4xtrpk5s)."""
    graph = await _graph(box)
    with pytest.raises(TypeError, match="guardians.'first'"):
        await _ward_core(graph, {"guardians": {"o": "OR", "first": {
            "d": "Eclaimed", "n": graph.guardian.said, "s": graph.guardian_schema,
            "o": "NI2I"}}})


async def test_a_groups_inline_schema_pin_is_kept_as_given(box):
    """Codex on #30: a group's `s` is a reserved label, never a member to be nonced."""
    from heti.anchored.produce.registries import _edge_block
    pin = {"$id": "Epin", "type": "object"}
    block = _edge_block("guardians", {"o": "OR", "s": pin, "first": {"n": "Eg", "o": "NI2I"}},
                        None, {})
    assert block["s"] == pin
    assert set(block["first"]) == {"d", "u", "n", "o"}


async def test_ward_evidence_carries_the_guardianships_dates_and_never_judges_them(box):
    """Hostile pass on #43 (@9js7t84x): an expired guardianship still verifies, because heti
    judges no clock (an archived act stands as of its positions, @5lt7thzh), but its dates are
    handed back so the caller's policy can refuse an act outside them."""
    graph = await _graph(box)
    attrs = _guardian_attrs(graph.gal.aid, graph.wyn.aid)
    attrs["expirationDate"]["value"] = "2020-01-01T00:00:00.000000+00:00"
    lapsed = await graph.sue.issue(
        schema=graph.guardian_schema, attributes=attrs, issuee=graph.gal.aid,
        edge={"utahAgent": {"n": graph.agent.said, "s": graph.agency_schema, "o": "DI2I"}},
        rules=RULES["d"])
    core = await _ward_core(graph, _guardians(lapsed.said, graph.guardian_schema))
    authz = await _authz(graph, lapsed, core)
    verdict = await box.verify_acdc(acdc=authz.acdc, tel=authz.chain,
                                    blinders=authz.blinder, recency=60,
                                    far=(_pair(core), _pair(lapsed), _pair(graph.agent)))
    assert verdict.ward_authorization.expires == "2020-01-01T00:00:00.000000+00:00"


async def test_a_guardianship_without_an_expiry_hands_back_none(box):
    graph = await _graph(box)
    attrs = _guardian_attrs(graph.gal.aid, graph.wyn.aid)
    del attrs["expirationDate"]
    open_ended = await graph.sue.issue(
        schema=graph.guardian_schema, attributes=attrs, issuee=graph.gal.aid,
        edge={"utahAgent": {"n": graph.agent.said, "s": graph.agency_schema, "o": "DI2I"}},
        rules=RULES["d"])
    core = await _ward_core(graph, _guardians(open_ended.said, graph.guardian_schema))
    authz = await _authz(graph, open_ended, core)
    verdict = await box.verify_acdc(acdc=authz.acdc, tel=authz.chain,
                                    blinders=authz.blinder, recency=60,
                                    far=(_pair(core), _pair(open_ended), _pair(graph.agent)))
    assert verdict.ward_authorization.expires is None


@pytest.mark.parametrize("withheld,missing", [
    ("a/issuedDate", "issuedDate"), ("a/expirationDate", "expirationDate")])
async def test_a_guardianship_withholding_its_dates_refuses(box, raises_code, withheld, missing):
    """Fail closed: a date the caller cannot see is an authority window it cannot judge."""
    graph = await _graph(box)
    hidden = produce.disclose(acdc=graph.guardian.acdc, conceal=(withheld,))
    far = tuple((hidden, *node[1:]) if node[0] == graph.guardian.acdc else node
                for node in graph.far)
    with raises_code(errors.WARD_GUARDIANSHIP_UNDATED) as caught:
        await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                              blinders=graph.authz.blinder, far=far,
                              recency=60)
    assert missing in caught.value.detail


@pytest.mark.parametrize("field,value", [
    ("issuedDate", ""), ("issuedDate", "tomorrow"), ("expirationDate", "never"),
    ("issuedDate", "2015-08-22T00:00:00"), ("issuedDate", "2015-08-22\x0000:00:00+00:00"),
    ("expirationDate", "2033-08-22T00:00:00+00:00:30"), ("issuedDate", "2015-02-30T00:00:00Z"),
    ("issuedDate", "2015-08-22")])
async def test_a_guardianship_with_unreadable_dates_refuses(box, raises_code, field, value):
    """Hostile pass on #43: a date no caller could judge is no window, so it refuses as withheld
    dates do; a date-time must carry its offset."""
    graph = await _graph(box)
    attrs = _guardian_attrs(graph.gal.aid, graph.wyn.aid)
    attrs[field]["value"] = value
    odd = await graph.sue.issue(
        schema=graph.guardian_schema, attributes=attrs, issuee=graph.gal.aid,
        edge={"utahAgent": {"n": graph.agent.said, "s": graph.agency_schema, "o": "DI2I"}},
        rules=RULES["d"])
    core = await _ward_core(graph, _guardians(odd.said, graph.guardian_schema))
    authz = await _authz(graph, odd, core)
    with raises_code(errors.WARD_GUARDIANSHIP_UNDATED) as caught:
        await box.verify_acdc(acdc=authz.acdc, tel=authz.chain, blinders=authz.blinder, recency=60,
                              far=(_pair(core), _pair(odd), _pair(graph.agent)))
    assert field in caught.value.detail
