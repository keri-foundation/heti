"""Reproduce Sam's IAR SAIDs from his exact bytes, including invalid KEL AIDs.

These are construction vectors from WebOfTrust/keripy
927c0cb8:tests/sedi/test_sedi.py (test_sedi_acdcs, guyIarMad and galIarMad), where each IAR
now carries its holder's name suffix and a non-empty facial image proof. Sam's AIDs put raw next public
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
    ("Guy", "Marty McFly", "Jr", "2002-08-22T00:00:00.000000+00:00",
     "EIQw_2CqmmC96YYUFXTW8XSkLQU2-v9bDCyItazmKhTW",
     "2026-09-01T09:30:00.000000+00:00", b"guysedichallenge", AIDS[2],
     "EM6r7vSi3Egpp0KB5O6WjB2g-wfwLey1J_NI3K1vJ_PR", "EByqzW5jFrrXhC_b9jYkHJaWAoc3L5GTqmmWUnq4KGQ9"),
    ("Gal", "Parker", "", "2002-11-01T00:00:00.000000+00:00",
     "EGh8sVJumVosTZVgT95YAb0Vor_7JRKGjgCX_2C7I9h4",
     "2026-09-02T09:45:00.000000+00:00", b"galsedichallenge", AIDS[3],
     "EABdFp9rdBlbUydYr1t_NMuNgvjL5jVwfBCNsa1fTqj-", "EIkWgUAtmGQQf3N4MZxW780LCE_E3GVDR1sp21RX9rs6"),
)


@pytest.mark.parametrize("vector", VECTORS, ids=("guy", "gal"))
def test_sam_iar_construction_is_byte_compatible_but_not_a_valid_kel(vector):
    name, middle, suffix, birth, image, proofed, salt, issuee, attr_said, whole_said = vector
    schemer = scheming.Schemer(raw=SCHEMA.read_bytes())
    assert schemer.said == SCHEMA_SAID
    challenge = signing.Salter(raw=salt).qb64
    attributes = {
        "d": "", "i": issuee, "givenName": name, "middleName": middle,
        "familyName": "Brown", "nameSuffix": suffix, "birthDate": birth,
        "facialImageProof": image,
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
