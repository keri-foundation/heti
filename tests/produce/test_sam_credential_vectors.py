"""Reproduce Sam Smith's credential bytes without treating his KEL as valid.

The source is WebOfTrust/keripy ec307cd74:tests/sedi/test_sedi.py. Its inception
events put a raw next public key in ``n``; keripy cannot validate those as a KEL.
These construction vectors deliberately use Sam's AID strings and placeholder
Utah-agent digest. Live issuance uses digest commitments, fresh per-copy holder
AIDs, and a real Utah-agent credential, so its whole SAIDs must differ.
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
SAM_AGENT = "EE-Lz-snXwc5VCKOZSQGVXeCO0HfrpXLabNqYP9QWgj_"
SAM_AGENT_SCHEMA = "EPclO424AuAiGqlvfCfzrgsCirXA2Rj6fg5vo4Wv3I4m"
CORE_SCHEMA = "ED7zRxzpuvv89c6jDwgyBNOoW06Ut0wm_8jJQRqKYv_5"
RESIDENCE_SCHEMA = "EEgFNN1XH90koG5J5pbXKlRNU6TnibizaTQmJcRfEcop"
RULES = {"d": "EFPxq4WPl29szUqbrQIviOh_Ls_RlrYbp4L-fdQH0XrX", "l": ""}
PRESENTATION_RIDS = (
    "ELVWDaNYJW8uOv-_D92PvlTO7Syyy2MH04q2wi7cd-zK",
    "ELb9THYBfn68rUybNhAc-7ZHhJHSlfJ7WxNEN2zLAgtF",
)
SUE_RIDS = (
    "ECvi_BgZw_Jp3qaVoNC-kOjW7X33i7fVQ0vIITy8Nfr5",
    "EKiYJEme4gPNPN3EVQ5NQ3zTzayYMKor9rTf71dKYVm7",
    "EE-dON8M_BQv-OQEnxfsxJWO_g4E4Q_MH9p28idecq17",
    "EHq3TC1dC2egK5yQvJlyFk1q6wLKdfNykHt2nWOq9bXK",
)

PEOPLE = (
    ("Guy", "EDB8gKNwzurf33pV2hsyGR9XFOmitDhc0LUzDamcU2JR",
     "Marty McFly", "2002-08-22T00:00:00.000000+00:00",
     "2020-08-22T00:00:00.000000+00:00", "2020-08-22T00:00:00.000000+00:00",
     "EIQw_2CqmmC96YYUFXTW8XSkLQU2-v9bDCyItazmKhTW",
     "EDuCEY2WL4SG9D3VHvXjR75Rm0P4Gt-glmnWEMaKWUBn",
     "EOU6bsr-dpy37kzCj7OsNu28pxbqXnnriH_UyXKiFVfw",
     "EB26AGZ37bqlhrITXZOdOv1uRXy1ObL0yH7qcTTZTdfH",
     "EEWFX2LFhixIf6Jyxypr1xIv7G3Xni27Wa_z6jl1dakf"),
    ("Gal", "EIaSWASllNlAuAFcDG1xbXGEkVw_oL0CX8_o1XkFTegY",
     "Parker", "2002-11-01T00:00:00.000000+00:00",
     "2020-08-23T00:00:00.000000+00:00", "2020-08-25T00:00:00.000000+00:00",
     "EGh8sVJumVosTZVgT95YAb0Vor_7JRKGjgCX_2C7I9h4",
     "EMGjZ6llanUn4qvbPsKb8uuAnFKRbST6HLJvyJU8lGyL",
     "EOEsu3Gr3PLe6Zy71DK7I3NSWrS1TM21-Odsny0u8fG8",
     "EAt6GhtQyN2IeK1z7yKUtFQKIwkkDzxlyMTMs9qcRUQK",
     "ECxSLBUg2vKUGOuMrMqHXpDdyLzvTkZbHP8b5xF8MXYc"),
)


def _ues(name):
    salter = signing.Salter(raw=f"{name.lower()}scoresedisalt".encode())
    return [coring.Noncer(raw=salter.stretch(size=16, path=f"{i:x}", temp=True)).qb64
            for i in range(32)]


def _attributes(aid, presentation_rid, ues, labels):
    attrs = {"d": "", "u": ues[labels[0]], "i": aid, "rd": presentation_rid}
    for index, (label, value) in enumerate(labels[1], start=labels[0] + 1):
        attrs[label] = {"d": "", "u": ues[index], "value": value}
    return attrs


@pytest.mark.parametrize("index,person", tuple(enumerate(PEOPLE)), ids=("guy", "gal"))
def test_sam_core_and_residence_said_construction_is_byte_compatible(index, person):
    (name, aid, middle, birth, core_issued, residence_issued, image,
     core_attrs_said, core_said, residence_attrs_said, residence_said) = person
    ues = _ues(name)
    core_schema = scheming.Schemer(raw=(FIXTURES / "sam-core.schema.json").read_bytes())
    residence_schema = scheming.Schemer(raw=(FIXTURES / "sam-residence.schema.json").read_bytes())
    assert core_schema.said == CORE_SCHEMA
    assert residence_schema.said == RESIDENCE_SCHEMA

    core_attrs = _attributes(aid, PRESENTATION_RIDS[index], ues, (1, (
        ("givenName", name), ("middleName", middle), ("familyName", "Brown"),
        ("birthDate", birth), ("facialImageProof", image),
        ("legalPresenceStatus", "citizen"), ("issuedDate", core_issued),
        ("expirationDate", "2028-09-01T00:00:00.000000+00:00"))))
    core_registry = Registry(lockbox=None, aid=SUE, regid=SUE_RIDS[index])
    core, _ = core_registry._built(
        schema=CORE_SCHEMA, schemer=core_schema, attributes=core_attrs, aggregate=None,
        issuee=aid, edge={"u": ues[10], "utahAgent": {
            "u": ues[11], "n": SAM_AGENT, "s": SAM_AGENT_SCHEMA, "o": "I2I"}},
        rule=RULES, nonce=ues[0])
    core_schema.verify(raw=core.raw)
    assert isinstance(core.sad["a"]["birthDate"], dict)
    assert core.sad["a"]["d"] == core_attrs_said
    assert core.said == core_said

    residence_attrs = _attributes(aid, PRESENTATION_RIDS[index], ues, (12, (
        ("street", "157 E 300 N"), ("city", "Beaver"), ("county", "Beaver"),
        ("state", "Utah"), ("postcode", "84713"), ("country", "United States"),
        ("issuedDate", residence_issued),
        ("expirationDate", "2028-09-01T00:00:00.000000+00:00"))))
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
def box(home, passcode):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0) as opened:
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
        ("familyName", "Brown"), ("birthDate", "2002-08-22T00:00:00.000000+00:00"),
        ("facialImageProof", "EIQw_2CqmmC96YYUFXTW8XSkLQU2-v9bDCyItazmKhTW"),
        ("legalPresenceStatus", "citizen"),
        ("issuedDate", "2020-08-22T00:00:00.000000+00:00"),
        ("expirationDate", "2028-09-01T00:00:00.000000+00:00"))))
    core_registry = await sue.create_registry()
    core = await core_registry.issue(
        schema=core_schema, attributes=core_attrs, issuee=copy_holder.aid,
        edge={"u": ues[10], "utahAgent": {"u": ues[11], "n": agent.said,
                                           "s": agency_schema, "o": "I2I"}},
        rules=RULES, nonce=ues[0])
    assert core.said != PEOPLE[0][8]

    residence_attrs = _attributes(copy_holder.aid, presentation_registry.regid, ues, (12, (
        ("street", "157 E 300 N"), ("city", "Beaver"), ("county", "Beaver"),
        ("state", "Utah"), ("postcode", "84713"), ("country", "United States"),
        ("issuedDate", "2020-08-22T00:00:00.000000+00:00"),
        ("expirationDate", "2028-09-01T00:00:00.000000+00:00"))))
    residence_registry = await sue.create_registry()
    residence = await residence_registry.issue(
        schema=residence_schema, attributes=residence_attrs, issuee=copy_holder.aid,
        edge={"u": ues[21], "coreIdentity": {"u": ues[22], "n": core.said,
                                               "s": core_schema, "o": ["E1E", "NI2I"]}},
        rules=RULES, nonce=ues[23])
    assert residence.said != PEOPLE[0][10]

    verdict = await box.verify_acdc(acdc=residence.acdc, tel=residence.chain,
                                    recency=60, far=[(core.acdc, core.chain),
                                                     (agent.acdc, agent.chain)])
    assert verdict.walked == (core.said, agent.said)
