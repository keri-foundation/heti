"""Reproduce Sam's IAR SAIDs from his exact bytes, including invalid KEL AIDs.

These are construction vectors from WebOfTrust/keripy
80f77b73:tests/sedi/test_sedi.py (test_sedi_acdcs, guyIarMad and galIarMad). Sam's AIDs put raw next public
keys in ``n``, so these strings are not valid live KERI identifiers. Direct
issuance tests use valid AIDs and seal the credential in the issuer's KEL.
"""

from pathlib import Path

import pytest
from keri.acdc import messaging
from keri.core import scheming, signing

from heti.anchored.produce.registries import _minted

from .test_sam_vectors import AIDS


SCHEMA = Path(__file__).parents[1] / "fixtures" / "sedi" / "sam-iar.schema.json"
SCHEMA_SAID = "EFAB6k77bXHs6bg9PORW7UYF79GD_OuEcEjmBpwhcfRN"
RESIDENCE = {
    "street": "157 E 300 N", "city": "Beaver", "county": "Beaver",
    "state": "Utah", "postcode": "84713", "country": "United States",
}
VECTORS = (
    ("Guy", "Marty McFly", "2002-08-22T00:00:00.000000+00:00",
     "2026-09-01T09:30:00.000000+00:00", b"guysedichallenge", AIDS[2],
     "EBvyK6QLiBkJqsCTCvPzP24Gb9BBEJRHsp6DGHDwQJOm",
     "EOci_-BIIESmZ_TbIkc4UZO2ic0e-_RqGzVxAMYNvnO_"),
    ("Gal", "Parker", "2002-11-01T00:00:00.000000+00:00",
     "2026-09-02T09:45:00.000000+00:00", b"galsedichallenge", AIDS[3],
     "ECL3hRdthn1d2m_wklWeX9P6ngpOxtf-x6bWUQgEpLBv",
     "EBTgH9X0yI56qOWePTRjbd1DMkhY-3pm0DdPn2tOmO_F"),
)


@pytest.mark.parametrize("vector", VECTORS, ids=("guy", "gal"))
def test_sam_iar_construction_is_byte_compatible_but_not_a_valid_kel(vector):
    name, middle, birth, proofed, salt, issuee, attr_said, whole_said = vector
    schemer = scheming.Schemer(raw=SCHEMA.read_bytes())
    assert schemer.said == SCHEMA_SAID
    challenge = signing.Salter(raw=salt).qb64
    attributes = {
        "d": "", "i": issuee, "givenName": name, "middleName": middle,
        "familyName": "Brown", "nameSuffix": "", "birthDate": birth, "facialImageProof": "",
        "legalPresenceStatus": "citizen", "residence": RESIDENCE,
        "proofingDatetime": proofed, "sediURL": "https://example.com/sedi/here",
    }
    uuid, saidified, nonced = _minted(schemer, attributes, challenge, issuee=issuee)
    acdc = messaging.acdcmap(israid=AIDS[1], schema=schemer.said, uuid=uuid,
                             attribute=saidified, iseaid=issuee)
    schemer.verify(raw=acdc.raw)
    assert nonced == ()
    assert saidified["d"] == attr_said
    assert acdc.said == whole_said
