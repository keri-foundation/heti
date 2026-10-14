"""A public producer for signed, unanchored IAR evidence (@83gk46h3)."""

import pytest
from keri.core import signing
from keri.core import scheming

from heti.anchored.produce import errors
from heti.anchored.produce import facets, verifying
from heti.anchored.produce.verifying import SIGNED_ACDC_BYTES_LIMIT

from .test_signed_iar import box, parties  # noqa: F401
from .test_sam_iar_vectors import RESIDENCE, SCHEMA, VECTORS


def _attributes(guy):
    vector = VECTORS[0]
    return {
        "d": "", "i": guy.aid, "givenName": vector[0], "middleName": vector[1],
        "familyName": "Brown", "nameSuffix": vector[2], "birthDate": vector[3],
        "facialImageProof": vector[4],
        "legalPresenceStatus": "citizen", "residence": dict(RESIDENCE),
        "proofingDatetime": vector[5], "sediURL": "https://example.com/sedi/here",
    }


async def test_issue_signed_round_trips_and_does_not_anchor(box, parties):
    pat, guy, schema = parties
    nonce = signing.Salter(raw=VECTORS[0][6]).qb64
    before = pat._kever().sn
    attributes = _attributes(guy)
    wire = pat.issue_signed(schema=schema, issuee=guy.aid,
                            attributes=attributes, nonce=nonce)
    verdict = await box.verify_signed_acdc(acdc=wire, recency=60)
    assert verdict.issuer == pat.aid and verdict.issuee == guy.aid
    assert verdict.schema == schema and verdict.u == nonce
    assert verdict.current_establishment is True
    expected = dict(attributes)
    expected.pop("d")
    assert dict(verdict.claims) == expected
    assert pat._kever().sn == before
    assert pat.credentials(role="issued") == ()


@pytest.mark.parametrize("wrong", [None, "not-a-nonce"])
async def test_issue_signed_refuses_bad_challenge_before_signing(box, parties, wrong):
    pat, guy, schema = parties
    before = pat._kever().sn
    with pytest.raises(errors.BakoboError) as failure:
        pat.issue_signed(schema=schema, issuee=guy.aid,
                         attributes=_attributes(guy), nonce=wrong)
    assert failure.value.code == errors.SIGNED_ACDC_FIELDS.code
    assert pat._kever().sn == before


@pytest.mark.parametrize("stamp", [None, "2026-09-01T12:00:00"])
async def test_issue_signed_refuses_missing_or_offsetless_time(box, parties, stamp):
    pat, guy, schema = parties
    attributes = _attributes(guy)
    if stamp is None:
        del attributes["proofingDatetime"]
    else:
        attributes["proofingDatetime"] = stamp
    with pytest.raises(errors.BakoboError) as failure:
        pat.issue_signed(schema=schema, issuee=guy.aid, attributes=attributes,
                         nonce=signing.Salter(raw=VECTORS[0][6]).qb64)
    assert failure.value.code == errors.SIGNED_ACDC_PROOFING_TIME.code


async def test_issue_signed_refuses_invalid_nested_said(box, parties):
    pat, guy, schema = parties
    attributes = _attributes(guy)
    attributes["residence"]["d"] = "bad"
    with pytest.raises(errors.BakoboError) as failure:
        pat.issue_signed(schema=schema, issuee=guy.aid, attributes=attributes,
                         nonce=signing.Salter(raw=VECTORS[0][6]).qb64)
    assert failure.value.code == errors.UNDECLARED_ATTRIBUTE_SAID.code


async def test_issue_signed_refuses_non_mapping_attributes(box, parties):
    pat, guy, schema = parties
    with pytest.raises(TypeError, match="attributes must be a mapping"):
        pat.issue_signed(schema=schema, issuee=guy.aid, attributes=[], nonce="unused")


async def test_issue_signed_enforces_schema_formats(box, parties):
    pat, guy, _ = parties
    schema = box.learn_schema(raw=scheming.Schemer(sed={
        "$id": "", "type": "object", "required": ["u", "a"],
        "properties": {
            "u": {"type": "string"},
            "a": {"type": "object", "required": ["i", "proofingDatetime", "validFrom"],
                  "properties": {"i": {"type": "string"},
                                 "proofingDatetime": {"type": "string"},
                                 "validFrom": {"type": "string", "format": "date-time"}}},
        },
    }).raw)
    with pytest.raises(errors.BakoboError) as failure:
        pat.issue_signed(schema=schema, issuee=guy.aid, nonce=signing.Salter().qb64,
                         attributes={"proofingDatetime": "2026-09-24T12:00:00+00:00",
                                     "validFrom": "2026-09-24T12:00:00"})
    assert failure.value.code == errors.MISFIT_ACDC.code


async def test_issue_signed_refuses_abandoned_facet(box):
    pat = await box.mint(witnesses=(), toad=0)
    guy = await box.mint(witnesses=(), toad=0)
    schema = box.learn_schema(raw=SCHEMA.read_bytes())
    await pat.abandon()
    assert pat.key_state.abandoned
    with pytest.raises(errors.BakoboError) as failure:
        pat.issue_signed(schema=schema, issuee=guy.aid, attributes=_attributes(guy),
                         nonce=signing.Salter(raw=VECTORS[0][6]).qb64)
    assert failure.value.code == errors.ABANDONED.code
    assert pat.credentials(role="issued") == ()


async def test_issue_signed_refuses_a_stream_its_verifier_would_find_oversized(box, parties,
                                                                              monkeypatch):
    """Content inside the issuance bound can still make a stream past the verifier's, since the
    stream adds the envelope and the signature; the bound here is lowered so a row can reach that
    gap without carrying content past the issuance door (@48xdg2s2), which refuses first."""
    pat, guy, schema = parties
    monkeypatch.setattr(verifying, "SIGNED_ACDC_BYTES_LIMIT", 2048)
    attributes = _attributes(guy)
    attributes["facialImageProof"] = "x" * 2049
    before = pat.key_state.sn
    with pytest.raises(errors.BakoboError) as failure:
        pat.issue_signed(schema=schema, issuee=guy.aid, attributes=attributes,
                         nonce=signing.Salter(raw=VECTORS[0][6]).qb64)
    assert failure.value.code == facets.SIGNED_ACDC_TOO_LARGE.code
    assert pat.key_state.sn == before
    assert pat.credentials(role="issued") == ()


async def test_issue_signed_content_past_the_issuance_bound_refuses_at_the_door(box, parties):
    pat, guy, schema = parties
    attributes = _attributes(guy)
    attributes["facialImageProof"] = "x" * (SIGNED_ACDC_BYTES_LIMIT + 1)
    before = pat.key_state.sn
    with pytest.raises(errors.BakoboError) as failure:
        pat.issue_signed(schema=schema, issuee=guy.aid, attributes=attributes,
                         nonce=signing.Salter(raw=VECTORS[0][6]).qb64)
    assert failure.value.code == errors.ISSUANCE_OVERSIZE.code
    assert pat.key_state.sn == before
