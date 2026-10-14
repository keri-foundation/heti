"""The holder's county presentation and the verifier's disclosure footprint.

The schema fixtures are bakobo/schema's after its re-pin to Sam Smith's keripy 9a8b7aa7
(schema this.i @3x2jtfxc): Core, Residence and Age are Sam's, the county presentation has ``rd``,
and Residence can withhold its named blocks.
"""

from pathlib import Path
from types import SimpleNamespace

import pytest
from keri.core import Noncer, serdering

from heti.anchored import produce
from heti.anchored.produce import errors, ipex, verifying

from . import issuing
from .test_registries import GENUS
from .test_sam_credential_vectors import RULES, _attributes
from .test_verify_acdc import _manual_issue, _witness_oobi
from .test_verify_chain import AGENCY, AGENCY_RAW
from .witnesses import Pool


FIXTURES = Path(__file__).parents[1] / "fixtures" / "sedi"
CORE_RAW = (FIXTURES / "current-core.schema.json").read_bytes()
AGE_RAW = (FIXTURES / "current-age.schema.json").read_bytes()
RESIDENCE_RAW = (FIXTURES / "current-residence.schema.json").read_bytes()
COUNTY_RAW = (FIXTURES / "current-county.schema.json").read_bytes()
AGE_PORTRAIT_RAW = (FIXTURES / "current-age-portrait.schema.json").read_bytes()
NONE = {"witnesses": (), "toad": 0}
CORE_HIDDEN = ("givenName", "middleName", "familyName", "nameSuffix", "birthDate",
               "facialImageProof", "legalPresenceStatus", "issuedDate",
               "expirationDate")
RESIDENCE_HIDDEN = ("street", "city", "state", "postcode", "country", "issuedDate")
CORE_VALUES = {
    "givenName": "Aster-Given-91f0",
    "middleName": "Marlow-Middle-3a11",
    "familyName": "Quill-Family-8bc2",
    "nameSuffix": "Suffix-5e07",
    "birthDate": "2002-08-22T01:02:03+00:00",
    "facialImageProof": "EIQw_2CqmmC96YYUFXTW8XSkLQU2-v9bDCyItazmKhTW",
    "legalPresenceStatus": "citizen-59e7",
    "issuedDate": "2020-08-22T04:05:06+00:00",
    "expirationDate": "2028-09-01T07:08:09+00:00",
}
RESIDENCE_VALUES = {
    "street": "157 E 300 N, Unit 73",
    "city": "Milford-City-6d21",
    "county": "Beaver",
    "state": "Utah-State-42a1",
    "postcode": "84713-3f92",
    "country": "United States-Country-81d0",
    "issuedDate": "2020-08-23T10:11:12+00:00",
}


_SAME = object()


async def _present(box, holder, rip, *, schema, attributes, issuee, edge):
    """One presentation in the holder's presentation registry, built by heti's own builder.

    Its identity sources name that registry in ``a.rd`` (@4t2zqly8), so the registry must exist
    before they are issued, and ``OwnFacet.issue`` incepts a registry only as it issues into it.
    So the registry is incepted first by hand, and the presentation is committed to it with one
    blinded update; one presentation per registry, as every credential now has its own.
    """
    from heti.anchored.produce.registries import Issuance, Registry

    acdc, _ = Registry(lockbox=box, aid=holder.aid, regid=rip.said)._built(
        schema=schema, schemer=box._schema(schema), attributes=attributes, aggregate=None,
        issuee=issuee, rule=RULES["d"], nonce=None, edge=edge)
    bup, blinder = await _manual_issue(holder, rip, acdc)
    return Issuance(acdc=GENUS + acdc.raw, chain=GENUS + rip.raw + bup.raw, kel=holder.kel(),
                    said=acdc.said, regid=rip.said, blinder=blinder.qb64)


async def _graph(box, verifier_aid, *, witness=None, core_rd=_SAME,
                 residence_rd=_SAME, presentation_county="Beaver", county=True):
    """Issue the Utah -> Sue -> copy holder -> county graph with real ACDCs, each credential in a
    registry of its own with its state blinded. The holder's presentation registry is incepted
    first, so Core and Residence can name it; ``county=False`` leaves it empty for an age
    portrait to be presented into instead."""
    opts = NONE if witness is None else {"witnesses": (witness,), "toad": 1}
    utah, sue, holder = [await box.mint(**opts) for _ in range(3)]
    agent_schema = box.learn_schema(raw=AGENCY_RAW)
    core_schema = box.learn_schema(raw=CORE_RAW)
    age_schema = box.learn_schema(raw=AGE_RAW)
    residence_schema = box.learn_schema(raw=RESIDENCE_RAW)
    county_schema = box.learn_schema(raw=COUNTY_RAW)
    presentation_rip = await issuing.raw_registry(holder)

    agent = await utah.issue(schema=agent_schema, attributes=AGENCY, issuee=sue.aid)
    ues = [Noncer().qb64 for _ in range(32)]
    core_attrs = _attributes(holder.aid, presentation_rip.said, ues,
                             (1, tuple(CORE_VALUES.items())), primary=False)
    if core_rd is not _SAME:
        if core_rd is None:
            core_attrs.pop("rd")
        else:
            core_attrs["rd"] = core_rd
    core = await sue.issue(
        schema=core_schema, attributes=core_attrs, issuee=holder.aid,
        edge={"u": ues[10], "utahAgent": {"u": ues[11], "n": agent.said,
                                          "s": agent_schema, "o": "I2I"}},
        rules=RULES, nonce=ues[0])
    age = await sue.issue(
        schema=age_schema, issuee=holder.aid,
        aggregate=({"issuedDate": "2026-09-23T00:00:00.000000+00:00"},
                   {"expirationDate": "2028-09-01T00:00:00.000000+00:00"},
                   {"over21": True}, {"over65": False}),
        edge={"coreIdentity": {"n": core.said, "s": core_schema, "o": ["E1E", "NI2I"]}},
        rules=RULES["d"])
    age_disclosed = produce.disclose(acdc=age.acdc, reveal=(4,))
    age_blocks = verifying._acdc(age_disclosed).sad["A"]
    assert age_blocks[4]["over21"] is True
    assert isinstance(age_blocks[5], str)
    residence_attrs = _attributes(holder.aid, presentation_rip.said, ues,
                                  (12, tuple(RESIDENCE_VALUES.items())))
    if residence_rd is not _SAME:
        if residence_rd is None:
            residence_attrs.pop("rd")
        else:
            residence_attrs["rd"] = residence_rd
    residence = await sue.issue(
        schema=residence_schema, attributes=residence_attrs, issuee=holder.aid,
        edge={"u": ues[21], "coreIdentity": {"u": ues[22], "n": core.said,
                                             "s": core_schema, "o": ["E1E", "NI2I"]}},
        rules=RULES, nonce=ues[23])

    core_hidden = produce.disclose(
        acdc=core.acdc, conceal=tuple(f"a/{field}" for field in CORE_HIDDEN))
    core_photo = produce.disclose(
        acdc=core.acdc,
        conceal=tuple(f"a/{field}" for field in CORE_HIDDEN
                      if field != "facialImageProof"))
    residence_county = produce.disclose(
        acdc=residence.acdc,
        conceal=tuple(f"a/{field}" for field in RESIDENCE_HIDDEN))
    assert RESIDENCE_VALUES["street"].encode() not in residence_county
    assert RESIDENCE_VALUES["postcode"].encode() not in residence_county

    presentation = None
    if county:
        presentation = await _present(
            box, holder, presentation_rip, schema=county_schema, issuee=verifier_aid,
            attributes={"county": presentation_county, "venue": "County desk"},
            edge={"identity": {"n": core.said, "s": core_schema, "o": "I2I"},
                  "residence": {"n": residence.said, "s": residence_schema, "o": "I2I"}})
    far = ((residence_county, residence.chain, residence.blinder),
           (agent.acdc, agent.chain, agent.blinder),
           (core_hidden, core.chain, core.blinder))
    return SimpleNamespace(utah=utah, sue=sue, holder=holder, agent=agent,
                           core=core, age=age, age_disclosed=age_disclosed,
                           residence=residence, presentation=presentation,
                           presentation_rip=presentation_rip,
                           presentation_regid=presentation_rip.said,
                           core_hidden=core_hidden, core_photo=core_photo,
                           residence_county=residence_county, far=far)


async def _portrait(box, graph, verifier_aid, *, age_over21=True):
    """An age portrait in the graph's presentation registry, which ``_graph(county=False)``
    left empty for it."""
    return await _present(
        box, graph.holder, graph.presentation_rip, schema=box.learn_schema(raw=AGE_PORTRAIT_RAW),
        attributes={"ageOver21": age_over21}, issuee=verifier_aid,
        edge={"identity": {"n": graph.core.said, "s": box.learn_schema(raw=CORE_RAW),
                           "o": "I2I"},
              "age": {"n": graph.age.said, "s": box.learn_schema(raw=AGE_RAW),
                      "o": "I2I"}})


def _withheld_absent(home, *values):
    """Read every LMDB data file, including pages that are no longer live."""
    files = tuple(Path(home).rglob("data.mdb"))
    assert files, "a verifier lockbox must have LMDB data files to scan"
    for data in files:
        raw = data.read_bytes()
        for value in values:
            assert value.encode() not in raw, f"{value!r} persisted in {data}"


async def test_holder_issues_county_presentation_and_grant_carries_all_sources(home,
                                                                               passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
        verifier = await box.mint(**NONE)
        graph = await _graph(box, verifier.aid)
        assert verifying._acdc(graph.presentation.acdc).sad["rd"] == graph.presentation_regid
        grant = graph.holder.grant(issuance=graph.presentation, recipient=verifier.aid,
                                   far=graph.far, blinders=graph.presentation.blinder)
        manifest = ipex._exn(grant).serder.sad["a"]
        assert manifest["o"] == [graph.presentation.said]
        assert {entry["acdc"] for entry in manifest["far"]} == \
            {graph.residence.said, graph.core.said, graph.agent.said}
        admitted = await verifier.admit(grant=grant, recency=60)
        assert admitted.verdict.state == "issued"
        assert set(admitted.verdict.walked) == \
            {graph.core.said, graph.residence.said, graph.agent.said}


@pytest.mark.parametrize("source,rd", (("core", None), ("core", "other"),
                                       ("residence", None), ("residence", "other")))
async def test_county_requires_each_identity_source_to_name_the_presentation_registry(
        home, passcode, raises_code, source, rd, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
        verifier = await box.mint(**NONE)
        supplied = Noncer().qb64 if rd == "other" else None
        graph = await _graph(box, verifier.aid, **{f"{source}_rd": supplied})
        with raises_code(errors.PRESENTATION_REGISTRY_MISMATCH) as caught:
            await box.verify_acdc(acdc=graph.presentation.acdc,
                                  tel=graph.presentation.chain, far=graph.far, recency=60,
                                  blinders=graph.presentation.blinder)
        assert getattr(graph, source).said in caught.value.detail


async def test_county_refuses_a_core_whose_registry_name_is_withheld(
        home, passcode, raises_code, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
        verifier = await box.mint(**NONE)
        graph = await _graph(box, verifier.aid)
        compact_core = produce.disclose(acdc=graph.core.acdc, conceal=("a",))
        far = ((graph.residence_county, graph.residence.chain, graph.residence.blinder),
               (graph.agent.acdc, graph.agent.chain, graph.agent.blinder),
               (compact_core, graph.core.chain, graph.core.blinder))
        with raises_code(errors.PRESENTATION_REGISTRY_MISMATCH) as caught:
            await box.verify_acdc(acdc=graph.presentation.acdc,
                                  tel=graph.presentation.chain, far=far, recency=60,
                                  blinders=graph.presentation.blinder)
        assert graph.core.said in caught.value.detail


async def test_county_still_names_a_missing_core_far_node(home, passcode, raises_code, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
        verifier = await box.mint(**NONE)
        graph = await _graph(box, verifier.aid)
        far = ((graph.residence_county, graph.residence.chain, graph.residence.blinder),
               (graph.agent.acdc, graph.agent.chain, graph.agent.blinder))
        with raises_code(errors.FAR_NODE_MISSING):
            await box.verify_acdc(acdc=graph.presentation.acdc,
                                  tel=graph.presentation.chain, far=far, recency=60,
                                  blinders=graph.presentation.blinder)


async def test_county_still_names_a_withheld_edge_section(home, passcode, raises_code, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
        verifier = await box.mint(**NONE)
        graph = await _graph(box, verifier.aid)
        full = verifying._acdc(graph.presentation.acdc)
        hidden_edges = serdering.SerderACDC(
            sad={**full.sad, "e": full.sad["e"]["d"]}, makify=True)
        assert hidden_edges.said == full.said
        with raises_code(errors.EDGE_UNDECIDABLE):
            await box.verify_acdc(acdc=hidden_edges.raw, tel=graph.presentation.chain,
                                  far=graph.far, recency=60,
                                  blinders=graph.presentation.blinder)


async def test_county_refuses_a_claim_different_from_disclosed_residence(
        home, passcode, raises_code, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
        verifier = await box.mint(**NONE)
        graph = await _graph(box, verifier.aid, presentation_county="Garfield")
        grant = graph.holder.grant(issuance=graph.presentation, recipient=verifier.aid,
                                   far=graph.far, blinders=graph.presentation.blinder)
        with raises_code(errors.EDGE_UNSATISFIED) as caught:
            await verifier.admit(grant=grant, recency=60)
        assert "a.county" in caught.value.detail
        assert graph.residence.said in caught.value.detail
        assert verifier.credentials(role="held") == ()


async def test_county_refuses_a_claim_without_disclosed_residence_county(
        home, passcode, raises_code, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
        verifier = await box.mint(**NONE)
        graph = await _graph(box, verifier.aid)
        compact = produce.disclose(
            acdc=graph.residence.acdc,
            conceal=tuple(f"a/{field}" for field in (*RESIDENCE_HIDDEN, "county")))
        far = ((compact, graph.residence.chain, graph.residence.blinder),
               graph.far[1], graph.far[2])
        grant = graph.holder.grant(issuance=graph.presentation, recipient=verifier.aid,
                                   far=far, blinders=graph.presentation.blinder)
        with raises_code(errors.EDGE_UNSATISFIED) as caught:
            await verifier.admit(grant=grant, recency=60)
        assert "a.county" in caught.value.detail
        assert "disclosed" in caught.value.detail


async def test_county_refuses_to_assert_a_wholly_withheld_presentation_claim(
        home, passcode, raises_code, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
        verifier = await box.mint(**NONE)
        graph = await _graph(box, verifier.aid)
        hidden = produce.disclose(acdc=graph.presentation.acdc, conceal=("a",))
        with raises_code(errors.EDGE_UNSATISFIED) as caught:
            await box.verify_acdc(acdc=hidden, tel=graph.presentation.chain,
                                  far=graph.far, recency=60,
                                  blinders=graph.presentation.blinder)
        assert "a.county" in caught.value.detail
        assert "disclosed" in caught.value.detail


@pytest.mark.parametrize("core_rd", (_SAME, None, "other"),
                         ids=("matching-core", "missing-core-rd", "different-core-rd"))
async def test_age_portrait_binds_core_registry_but_not_the_age_far_node(
        home, passcode, raises_code, core_rd, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
        verifier = await box.mint(**NONE)
        bound = Noncer().qb64 if core_rd == "other" else core_rd
        graph = await _graph(box, verifier.aid, core_rd=bound, county=False)
        portrait = await _portrait(box, graph, verifier.aid)
        far = ((graph.age_disclosed, graph.age.chain, graph.age.blinder),
               (graph.core_hidden, graph.core.chain, graph.core.blinder),
               (graph.agent.acdc, graph.agent.chain, graph.agent.blinder))
        grant = graph.holder.grant(issuance=portrait, recipient=verifier.aid, far=far,
                                   blinders=portrait.blinder)
        if core_rd is _SAME:
            assert (await verifier.admit(grant=grant, recency=60)).verdict.state == "issued"
        else:
            with raises_code(errors.PRESENTATION_REGISTRY_MISMATCH) as caught:
                await verifier.admit(grant=grant, recency=60)
            assert graph.core.said in caught.value.detail


async def test_age_portrait_refuses_a_claim_different_from_disclosed_age(
        home, passcode, raises_code, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
        verifier = await box.mint(**NONE)
        graph = await _graph(box, verifier.aid, county=False)
        portrait = await _portrait(box, graph, verifier.aid, age_over21=False)
        far = ((graph.age_disclosed, graph.age.chain, graph.age.blinder),
               (graph.core_hidden, graph.core.chain, graph.core.blinder),
               (graph.agent.acdc, graph.agent.chain, graph.agent.blinder))
        grant = graph.holder.grant(issuance=portrait, recipient=verifier.aid, far=far,
                                   blinders=portrait.blinder)
        with raises_code(errors.EDGE_UNSATISFIED) as caught:
            await verifier.admit(grant=grant, recency=60)
        assert "ageOver21" in caught.value.detail
        assert graph.age.said in caught.value.detail
        assert verifier.credentials(role="held") == ()


async def test_age_portrait_refuses_a_claim_without_disclosed_age_block(
        home, passcode, raises_code, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
        verifier = await box.mint(**NONE)
        graph = await _graph(box, verifier.aid, county=False)
        portrait = await _portrait(box, graph, verifier.aid)
        withheld = produce.disclose(acdc=graph.age.acdc, reveal=(2,))
        far = ((withheld, graph.age.chain, graph.age.blinder),
               (graph.core_hidden, graph.core.chain, graph.core.blinder),
               (graph.agent.acdc, graph.agent.chain, graph.agent.blinder))
        grant = graph.holder.grant(issuance=portrait, recipient=verifier.aid, far=far,
                                   blinders=portrait.blinder)
        with raises_code(errors.EDGE_UNSATISFIED) as caught:
            await verifier.admit(grant=grant, recency=60)
        assert "ageOver21" in caught.value.detail
        assert "disclosed" in caught.value.detail


@pytest.fixture
async def pool():
    running = await Pool(count=1).start()
    try:
        yield running
    finally:
        await running.stop()


async def test_verifier_lmdb_holds_no_withheld_values_after_each_disclosure(
        home, tmp_path, passcode, pool, recovery):
    verifier_home = tmp_path / "verifier"
    with (produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as issuer_box,
          produce.Lockbox.create(path=str(verifier_home), passcode=passcode,
                                 timeout=8.0, recovery=recovery) as verifier_box):
        witness = await issuer_box.learn_witness(oobi=pool.oobi(pool.aids[0]))
        await verifier_box.learn_witness(oobi=pool.oobi(pool.aids[0]))
        verifier = await verifier_box.mint(**NONE)
        graph = await _graph(issuer_box, verifier.aid, witness=witness)
        for raw in (AGENCY_RAW, CORE_RAW, AGE_RAW, RESIDENCE_RAW, COUNTY_RAW):
            verifier_box.learn_schema(raw=raw)
        for party in (graph.utah, graph.sue, graph.holder):
            await verifier_box.add_other(oobi=_witness_oobi(pool, party.aid, witness))

        core_far = ((graph.agent.acdc, graph.agent.chain, graph.agent.blinder),)
        core = verifying._acdc(graph.core.acdc).sad["a"]
        residence = verifying._acdc(graph.residence.acdc).sad["a"]
        core_hidden = {field: core[field]["value"] for field in CORE_HIDDEN}
        residence_hidden = {field: residence[field]["value"] for field in RESIDENCE_HIDDEN}
        all_hidden = (*core_hidden.values(), *residence_hidden.values())
        assert len(set(all_hidden)) == len(all_hidden), "each withheld fixture value is unique"
        after_photo = (value for field, value in core_hidden.items()
                       if field != "facialImageProof")
        hidden_after_photo = (*after_photo, *residence_hidden.values())
        first = graph.holder.grant(acdc=graph.age_disclosed, tel=graph.age.chain,
                                   far=((graph.core_hidden, graph.core.chain, graph.core.blinder),
                                        *core_far),
                                   recipient=verifier.aid, blinders=graph.age.blinder)
        assert (await verifier.admit(grant=first, recency=60)).verdict.walked == \
            (graph.core.said, graph.agent.said)
        _withheld_absent(verifier_home, *all_hidden)

        second = graph.holder.grant(acdc=graph.core_photo, tel=graph.core.chain,
                                    far=core_far, recipient=verifier.aid,
                                    blinders=graph.core.blinder)
        assert CORE_VALUES["facialImageProof"].encode() in graph.core_photo
        assert (await verifier.admit(grant=second, recency=60)).verdict.walked == \
            (graph.agent.said,)
        _withheld_absent(verifier_home, *hidden_after_photo)

        third = graph.holder.grant(issuance=graph.presentation, recipient=verifier.aid,
                                   far=graph.far, blinders=graph.presentation.blinder)
        verdict = (await verifier.admit(grant=third, recency=60)).verdict
        assert verdict.state == "issued"
        assert set(verdict.walked) == {graph.core.said, graph.residence.said,
                                       graph.agent.said}
        _withheld_absent(verifier_home, *hidden_after_photo)
