"""Reproduce Sam Smith's credential bytes without treating his KEL as valid.

The source is WebOfTrust/keripy 80f77b73:tests/sedi/test_sedi.py (test_sedi_acdcs), the
frozen re-pin of heti this.i @4xtrpk5s (only Core's schema changed since 9a8b7aa7). Its inception events put a raw next public key in ``n``;
keripy cannot validate those as a KEL. These construction vectors deliberately use Sam's AID
strings, and his Core now names a real far node, Sue's Issuing Agent credential, by SAID. Live
issuance uses digest commitments, fresh per-copy holder AIDs, and a real Utah-agent credential,
so its whole SAIDs must differ.
"""

from pathlib import Path

import pytest
from keri.core import coring, scheming, signing

from heti.anchored import produce
from heti.anchored.produce import errors
from heti.anchored.produce.registries import Registry

from .test_verify_chain import AGENCY, AGENCY_RAW


FIXTURES = Path(__file__).parents[1] / "fixtures" / "sedi"
SUE = "EKBCU6u_xObNhFc9uuz1VdntNt99xmB2fA5qz7Li-Sl-"
SAM_AGENT = "EM62a9na-h-m81HgCPOJpx3h9iJHVmNeIb3n1EGV24HS"
SAM_AGENT_SCHEMA = "EMnswUTHQ11HzWlqYVUJGVVtOelwW_bRckn622CkObDQ"
CORE_SCHEMA = "ECxPtf9IpBUT1pRZK4eaLA8O2jlc1oXYioYjcHo09eUC"
RESIDENCE_SCHEMA = "EH7ayivQLHwfBKwFhg7mcpOzHEWcvvJ24EO0OyzvPVKQ"
AGE_SCHEMA = "EH-ZOEzzWm5hw351zL3IBJiEMDnJiKrv17lQp2JFj8Sb"
RULES = {"d": "EFPxq4WPl29szUqbrQIviOh_Ls_RlrYbp4L-fdQH0XrX", "l": ""}
PRESENTATION_RIDS = (
    "ELUW5D0X0pMFM30ZHZKB997lad86PISushrKkKzlhQrl",  # Guy's first
    "EETKKNEzII7RVeqrIBWsSUifdAPYRp5qdTOQnsG_zzcm",  # Gal's first
)
SUE_RIDS = (
    "EDOfxmEeOsWdi5ZQyuy98W4s15vmV1RWVFuqm4GZflTn",
    "EJv5HZo45iTHxlfDXzGubim62AjlPWNST11iCmfTG5LZ",
    "EFiRTnCtLIUpKItzniCeWq0Bpw7smsnEKvj98dd0fDSz",
    "EMx7NkW6UUgS-RT0DyFcU_vR7ud_F2oz8x0lGwi2T4-s",
    "ED69oluOxaPx6sNYF6w2qklDrOu21WAOHv5NK25D4lUg",
)

PEOPLE = (
    ("Guy", "EDB8gKNwzurf33pV2hsyGR9XFOmitDhc0LUzDamcU2JR",
     "Marty McFly", "Jr", "2002-08-22T00:00:00.000000+00:00",
     "2020-08-22T00:00:00.000000+00:00", "2020-08-22T00:00:00.000000+00:00",
     "EIQw_2CqmmC96YYUFXTW8XSkLQU2-v9bDCyItazmKhTW",
     "EPIuMf4tkzdqVMSuq59rBD14LZpmFtFjhnh8Io1BWdbt",
     "EPTENGZEjGwW1CucdYRWGGfEi7StJgh24L7lzHcblsqA",
     "EMpm7D9f-U9sV_s4xje1kuC3LclwftjFh_g2OvaK15Jd",
     "EOKNZS3kf6ikpxx6oXgzOYnL6dOUr1HMg2MPuvuAL2AW"),
    ("Gal", "EIaSWASllNlAuAFcDG1xbXGEkVw_oL0CX8_o1XkFTegY",
     "Parker", "", "2002-11-01T00:00:00.000000+00:00",
     "2020-08-23T00:00:00.000000+00:00", "2020-08-25T00:00:00.000000+00:00",
     "EGh8sVJumVosTZVgT95YAb0Vor_7JRKGjgCX_2C7I9h4",
     "EAOShXJ0qsL90sE1-zoWFXyV7dKYDNhQ9wTzBw8yu2XE",
     "EFku8VLyTCX2PxavSU2dQNwFXNeK0l8LnwpqQR1JjjO6",
     "EFOYWWemPCfkHO2-rzU_5zqPnz6F-WUj-D7WBrI3KHRv",
     "EInILRpkV9gWuYn5imzFfqA_RY5ucj4yxyvloqkS3tH4"),
)


def _ues(name):
    salter = signing.Salter(raw=f"{name.lower()}scoresedisalt".encode())
    return [coring.Noncer(raw=salter.stretch(size=16, path=f"{i:x}", temp=True)).qb64
            for i in range(64)]


def _attributes(aid, presentation_rid, ues, labels, primary=None):
    """An attribute section in Sam's field order: d, u, i, rd, then Core's primary, then blocks."""
    attrs = {"d": "", "u": ues[labels[0]], "i": aid, "rd": presentation_rid}
    if primary is not None:
        attrs["primary"] = primary
    for index, (label, value) in enumerate(labels[1], start=labels[0] + 1):
        attrs[label] = {"d": "", "u": ues[index], "value": value}
    return attrs


@pytest.mark.parametrize("index,person", tuple(enumerate(PEOPLE)), ids=("guy", "gal"))
def test_sam_core_and_residence_said_construction_is_byte_compatible(index, person):
    (name, aid, middle, suffix, birth, core_issued, residence_issued, image,
     core_attrs_said, core_said, residence_attrs_said, residence_said) = person
    ues = _ues(name)
    core_schema = scheming.Schemer(raw=(FIXTURES / "sam-core.schema.json").read_bytes())
    residence_schema = scheming.Schemer(raw=(FIXTURES / "sam-residence.schema.json").read_bytes())
    assert core_schema.said == CORE_SCHEMA
    assert residence_schema.said == RESIDENCE_SCHEMA

    core_attrs = _attributes(aid, PRESENTATION_RIDS[index], ues, (1, (
        ("givenName", name), ("middleName", middle), ("familyName", "Brown"),
        ("nameSuffix", suffix), ("birthDate", birth), ("facialImageProof", image),
        ("legalPresenceStatus", "citizen"), ("issuedDate", core_issued),
        ("expirationDate", "2028-09-01T00:00:00.000000+00:00"))), primary=True)
    core_registry = Registry(lockbox=None, aid=SUE, regid=SUE_RIDS[index])
    core, _ = core_registry._built(
        schema=CORE_SCHEMA, schemer=core_schema, attributes=core_attrs, aggregate=None,
        issuee=aid, edge={"u": ues[11], "utahAgent": {
            "u": ues[12], "n": SAM_AGENT, "s": SAM_AGENT_SCHEMA, "o": "I2I"}},
        rule=RULES, nonce=ues[0])
    core_schema.verify(raw=core.raw)
    assert isinstance(core.sad["a"]["birthDate"], dict)
    assert core.sad["a"]["primary"] is True
    assert core.sad["a"]["d"] == core_attrs_said
    assert core.said == core_said

    residence_attrs = _attributes(aid, PRESENTATION_RIDS[index], ues, (13, (
        ("street", "157 E 300 N"), ("city", "Beaver"), ("county", "Beaver"),
        ("state", "Utah"), ("postcode", "84713"), ("country", "United States"),
        ("issuedDate", residence_issued))))
    del residence_attrs["rd"]  # Sam's Residence vectors omit the optional a.rd
    residence_registry = Registry(lockbox=None, aid=SUE, regid=SUE_RIDS[index + 2])
    residence, _ = residence_registry._built(
        schema=RESIDENCE_SCHEMA, schemer=residence_schema, attributes=residence_attrs,
        aggregate=None, issuee=aid, edge={"u": ues[21], "coreIdentity": {
            "u": ues[22], "n": core.said, "s": CORE_SCHEMA, "o": ["E1E", "NI2I"]}},
        rule=RULES, nonce=ues[23])
    residence_schema.verify(raw=residence.raw)
    assert isinstance(residence.sad["a"]["county"], dict)
    assert residence.sad["a"]["d"] == residence_attrs_said
    assert residence.said == residence_said


def test_sam_age_said_construction_is_byte_compatible():
    """Guy's Age, an acg aggregate of blinded thresholds edged to his Core (E1E, NI2I)."""
    ues = _ues("Guy")
    age_schema = scheming.Schemer(raw=(FIXTURES / "sam-age.schema.json").read_bytes())
    assert age_schema.said == AGE_SCHEMA
    thresholds = (("over13", True), ("over14", True), ("over15", True), ("over16", True),
                  ("over18", True), ("over21", True), ("over40", True), ("over62", False),
                  ("over65", False), ("over67", False), ("over70", False))
    blocks = (
        {"u": ues[28], "issuedDate": "2020-08-22T00:00:00.000000+00:00"},
        {"u": ues[29], "expirationDate": "20400-08-31T00:00:00.000000+00:00"},
        *({"u": ues[31 + offset], label: value}
          for offset, (label, value) in enumerate(thresholds)),
    )
    registry = Registry(lockbox=None, aid=SUE, regid=SUE_RIDS[4])
    age, _ = registry._built(
        schema=AGE_SCHEMA, schemer=age_schema, attributes=None, aggregate=blocks,
        issuee=PEOPLE[0][1], edge={"u": ues[25], "coreIdentity": {
            "u": ues[26], "n": PEOPLE[0][9], "s": CORE_SCHEMA, "o": ["E1E", "NI2I"]}},
        rule=RULES, nonce=ues[24],
        prior={"A": ["", {"u": ues[27]}]})  # Sam's issuee-block nonce, which heti places
    age_schema.verify(raw=age.raw)
    assert age.sad["t"] == "acg"
    assert age.sad["A"][0] == "EPq_ss81RMpzgVaPLdnB8s1qK7yoSpocwPGVeoJ4Ew1L"
    assert age.said == "EJpJdvPFzWEYRHDmSGo_KdBd0-17Op9GGgXUfPnfduci"


def test_a_supplied_sam_nested_block_said_cannot_be_wrong():
    core_schema = scheming.Schemer(raw=(FIXTURES / "sam-core.schema.json").read_bytes())
    ues = _ues("Guy")
    attrs = _attributes(PEOPLE[0][1], PRESENTATION_RIDS[0], ues,
                        (1, (("givenName", "Guy"),)))
    attrs["givenName"]["d"] = SAM_AGENT
    registry = Registry(lockbox=None, aid=SUE, regid=SUE_RIDS[0])

    with pytest.raises(errors.BakoboError) as caught:
        registry._built(schema=CORE_SCHEMA, schemer=core_schema, attributes=attrs,
                        aggregate=None, issuee=PEOPLE[0][1], edge=None,
                        rule=RULES, nonce=ues[0])
    assert caught.value.code == errors.MISSAIDED_ATTRIBUTES.code


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        yield opened


async def test_live_copy_uses_a_fresh_holder_and_a_real_utah_agent(box):
    utah = await box.mint(witnesses=(), toad=0)
    sue = await box.mint(witnesses=(), toad=0)
    sma = await box.mint(witnesses=(), toad=0)
    copy_holder = await box.mint(witnesses=(), toad=0)
    assert copy_holder.aid != sma.aid
    presentation_registry = await copy_holder.create_registry()

    agency_schema = box.learn_schema(raw=AGENCY_RAW)
    core_schema = box.learn_schema(raw=(FIXTURES / "sam-core.schema.json").read_bytes())
    residence_schema = box.learn_schema(raw=(FIXTURES / "sam-residence.schema.json").read_bytes())
    agent_registry = await utah.create_registry()
    agent = await agent_registry.issue(schema=agency_schema, attributes=AGENCY,
                                       issuee=sue.aid)

    ues = [coring.Noncer().qb64 for _ in range(32)]
    core_attrs = _attributes(copy_holder.aid, presentation_registry.regid, ues, (1, (
        ("givenName", "Guy"), ("middleName", "Marty McFly"),
        ("familyName", "Brown"), ("nameSuffix", "Jr"),
        ("birthDate", "2002-08-22T00:00:00.000000+00:00"),
        ("facialImageProof", "EIQw_2CqmmC96YYUFXTW8XSkLQU2-v9bDCyItazmKhTW"),
        ("legalPresenceStatus", "citizen"),
        ("issuedDate", "2020-08-22T00:00:00.000000+00:00"),
        ("expirationDate", "2028-09-01T00:00:00.000000+00:00"))), primary=False)
    core_registry = await sue.create_registry()
    core = await core_registry.issue(
        schema=core_schema, attributes=core_attrs, issuee=copy_holder.aid,
        edge={"u": ues[11], "utahAgent": {"u": ues[12], "n": agent.said,
                                           "s": agency_schema, "o": "I2I"}},
        rules=RULES, nonce=ues[0])
    assert core.said != PEOPLE[0][9]

    residence_attrs = _attributes(copy_holder.aid, presentation_registry.regid, ues, (13, (
        ("street", "157 E 300 N"), ("city", "Beaver"), ("county", "Beaver"),
        ("state", "Utah"), ("postcode", "84713"), ("country", "United States"),
        ("issuedDate", "2020-08-22T00:00:00.000000+00:00"))))
    residence_registry = await sue.create_registry()
    residence = await residence_registry.issue(
        schema=residence_schema, attributes=residence_attrs, issuee=copy_holder.aid,
        edge={"u": ues[21], "coreIdentity": {"u": ues[22], "n": core.said,
                                               "s": core_schema, "o": ["E1E", "NI2I"]}},
        rules=RULES, nonce=ues[23])
    assert residence.said != PEOPLE[0][11]

    verdict = await box.verify_acdc(acdc=residence.acdc, tel=residence.chain,
                                    recency=60, far=[(core.acdc, core.chain),
                                                     (agent.acdc, agent.chain)])
    assert verdict.walked == (core.said, agent.said)
