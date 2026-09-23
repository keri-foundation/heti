"""The holder's county presentation and the verifier's disclosure footprint.

The schema fixtures are from bakobo/schema presentation-rd at f536bba: the
county presentation has ``rd`` and Residence can withhold its named blocks.
"""

from pathlib import Path
from types import SimpleNamespace

import pytest
from keri.core import Noncer

from heti.anchored import produce
from heti.anchored.produce import ipex, verifying

from .test_sam_credential_vectors import RULES, _attributes
from .test_verify_acdc import _witness_oobi
from .test_verify_chain import AGENCY, AGENCY_RAW
from .witnesses import Pool


FIXTURES = Path(__file__).parents[1] / "fixtures" / "sedi"
CORE_RAW = (FIXTURES / "current-core.schema.json").read_bytes()
AGE_RAW = (FIXTURES / "current-age.schema.json").read_bytes()
RESIDENCE_RAW = (FIXTURES / "current-residence.schema.json").read_bytes()
COUNTY_RAW = (FIXTURES / "current-county.schema.json").read_bytes()
NONE = {"witnesses": (), "toad": 0}
CORE_HIDDEN = ("givenName", "middleName", "familyName", "birthDate",
               "facialImageProof", "legalPresenceStatus", "issuedDate",
               "expirationDate")
RESIDENCE_HIDDEN = ("street", "city", "state", "postcode", "country",
                    "issuedDate", "expirationDate")


async def _graph(box, verifier_aid, *, witness=None):
    """Issue the Utah -> Sue -> copy holder -> county graph with real ACDCs."""
    opts = NONE if witness is None else {"witnesses": (witness,), "toad": 1}
    utah, sue, holder = [await box.mint(**opts) for _ in range(3)]
    agent_schema = box.learn_schema(raw=AGENCY_RAW)
    core_schema = box.learn_schema(raw=CORE_RAW)
    age_schema = box.learn_schema(raw=AGE_RAW)
    residence_schema = box.learn_schema(raw=RESIDENCE_RAW)
    county_schema = box.learn_schema(raw=COUNTY_RAW)
    presentation_registry = await holder.create_registry()

    agent = await (await utah.create_registry()).issue(
        schema=agent_schema, attributes=AGENCY, issuee=sue.aid)
    ues = [Noncer().qb64 for _ in range(32)]
    core_attrs = _attributes(holder.aid, presentation_registry.regid, ues, (1, (
        ("givenName", "Guy"), ("middleName", "Marty McFly"),
        ("familyName", "Brown"), ("birthDate", "2002-08-22T00:00:00+00:00"),
        ("facialImageProof", "EIQw_2CqmmC96YYUFXTW8XSkLQU2-v9bDCyItazmKhTW"),
        ("legalPresenceStatus", "citizen"), ("issuedDate", "2020-08-22T00:00:00+00:00"),
        ("expirationDate", "2028-09-01T00:00:00+00:00"))))
    core = await (await sue.create_registry()).issue(
        schema=core_schema, attributes=core_attrs, issuee=holder.aid,
        edge={"u": ues[10], "utahAgent": {"u": ues[11], "n": agent.said,
                                          "s": agent_schema, "o": "I2I"}},
        rules=RULES, nonce=ues[0])
    age = await (await sue.create_registry()).issue(
        schema=age_schema, issuee=holder.aid,
        aggregate=({"asOf": "2026-09-23"}, {"ageOver21": True}, {"ageOver65": False}),
        edge={"identity": {"n": core.said, "s": core_schema, "o": "E1E"}},
        rules=RULES["d"])
    age_disclosed = produce.disclose(acdc=age.acdc, reveal=(2, 3))
    age_blocks = verifying._acdc(age_disclosed).sad["A"]
    assert age_blocks[3]["ageOver21"] is True
    assert isinstance(age_blocks[4], str)
    residence_attrs = _attributes(holder.aid, presentation_registry.regid, ues, (12, (
        ("street", "157 E 300 N"), ("city", "Beaver"), ("county", "Beaver"),
        ("state", "Utah"), ("postcode", "84713"),
        ("country", "United States"), ("issuedDate", "2020-08-22T00:00:00+00:00"),
        ("expirationDate", "2028-09-01T00:00:00+00:00"))))
    residence = await (await sue.create_registry()).issue(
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
    assert b"157 E 300 N" not in residence_county
    assert b"84713" not in residence_county

    presentation = await presentation_registry.issue(
        schema=county_schema, issuee=verifier_aid,
        attributes={"county": "Beaver", "venue": "County desk"},
        edge={"identity": {"n": core.said, "s": core_schema, "o": "I2I"},
              "residence": {"n": residence.said, "s": residence_schema, "o": "I2I"}},
        rules=RULES["d"])
    far = ((residence_county, residence.chain), (agent.acdc, agent.chain),
           (core_hidden, core.chain))
    return SimpleNamespace(utah=utah, sue=sue, holder=holder, agent=agent,
                           core=core, age=age, age_disclosed=age_disclosed,
                           residence=residence, presentation=presentation,
                           presentation_registry=presentation_registry,
                           core_hidden=core_hidden, core_photo=core_photo,
                           residence_county=residence_county, far=far)


def _withheld_absent(home, *values):
    """Read every LMDB data file, including pages that are no longer live."""
    files = tuple(Path(home).rglob("data.mdb"))
    assert files, "a verifier lockbox must have LMDB data files to scan"
    for data in files:
        raw = data.read_bytes()
        for value in values:
            assert value.encode() not in raw, f"{value!r} persisted in {data}"


async def test_holder_issues_county_presentation_and_grant_carries_all_sources(home,
                                                                               passcode):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0) as box:
        verifier = await box.mint(**NONE)
        graph = await _graph(box, verifier.aid)
        assert verifying._acdc(graph.presentation.acdc).sad["rd"] == \
            graph.presentation_registry.regid
        grant = graph.holder.grant(issuance=graph.presentation,
                                   recipient=verifier.aid, far=graph.far)
        manifest = ipex._exn(grant).serder.sad["a"]
        assert manifest["o"] == [graph.presentation.said]
        assert {entry["acdc"] for entry in manifest["far"]} == \
            {graph.residence.said, graph.core.said, graph.agent.said}
        admitted = await verifier.admit(grant=grant, recency=60)
        assert admitted.verdict.state == "issued"
        assert set(admitted.verdict.walked) == \
            {graph.core.said, graph.residence.said, graph.agent.said}


@pytest.fixture
async def pool():
    running = await Pool(count=1).start()
    try:
        yield running
    finally:
        await running.stop()


async def test_verifier_lmdb_holds_no_withheld_values_after_each_disclosure(
        home, tmp_path, passcode, pool):
    verifier_home = tmp_path / "verifier"
    with (produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0) as issuer_box,
          produce.Lockbox.create(path=str(verifier_home), passcode=passcode,
                                 timeout=8.0) as verifier_box):
        witness = await issuer_box.learn_witness(oobi=pool.oobi(pool.aids[0]))
        await verifier_box.learn_witness(oobi=pool.oobi(pool.aids[0]))
        verifier = await verifier_box.mint(**NONE)
        graph = await _graph(issuer_box, verifier.aid, witness=witness)
        for raw in (AGENCY_RAW, CORE_RAW, AGE_RAW, RESIDENCE_RAW, COUNTY_RAW):
            verifier_box.learn_schema(raw=raw)
        for party in (graph.utah, graph.sue, graph.holder):
            await verifier_box.add_other(oobi=_witness_oobi(pool, party.aid, witness))

        core_far = ((graph.agent.acdc, graph.agent.chain),)
        hidden = ("Marty McFly", "2002-08-22T00:00:00+00:00", "157 E 300 N", "84713")
        first = graph.holder.grant(acdc=graph.age_disclosed, tel=graph.age.chain,
                                   far=((graph.core_hidden, graph.core.chain), *core_far),
                                   recipient=verifier.aid)
        assert (await verifier.admit(grant=first, recency=60)).verdict.walked == \
            (graph.core.said, graph.agent.said)
        _withheld_absent(verifier_home, *hidden)

        second = graph.holder.grant(acdc=graph.core_photo, tel=graph.core.chain,
                                    far=core_far, recipient=verifier.aid)
        assert b"EIQw_2CqmmC96YYUFXTW8XSkLQU2-v9bDCyItazmKhTW" in graph.core_photo
        assert (await verifier.admit(grant=second, recency=60)).verdict.walked == \
            (graph.agent.said,)
        _withheld_absent(verifier_home, *hidden)

        third = graph.holder.grant(issuance=graph.presentation,
                                   recipient=verifier.aid, far=graph.far)
        verdict = (await verifier.admit(grant=third, recency=60)).verdict
        assert verdict.state == "issued"
        assert set(verdict.walked) == {graph.core.said, graph.residence.said,
                                       graph.agent.said}
        _withheld_absent(verifier_home, *hidden)
