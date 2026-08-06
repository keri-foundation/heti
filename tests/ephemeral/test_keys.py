"""Ephemeral keys — an EphemeralKey is a bare Ed25519 keypair rendered as a
non-transferable AID (`B…`), whose verifying key is recoverable from the AID alone."""

from keri.core.coring import Cigar, Verfer

from heti.ephemeral.keys import EphemeralKey

# Known-answer: seed bytes(range(32)) → this non-transferable AID (keripy Ed25519N derivation).
_FIXED_SEED = bytes(range(32))
_FIXED_AID = "BAOhB7_zzhC-HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4"


def test_generate_produces_a_nontransferable_aid():
    key = EphemeralKey.generate()
    assert key.aid.startswith("B")            # Ed25519N (non-transferable) prefix
    assert Verfer(qb64=key.aid).code == "B"   # the AID *is* a non-transferable verkey


def test_generate_is_random():
    assert EphemeralKey.generate().aid != EphemeralKey.generate().aid


def test_from_seed_is_deterministic_and_matches_keripy():
    assert EphemeralKey.from_seed(_FIXED_SEED).aid == _FIXED_AID
    assert EphemeralKey.from_seed(_FIXED_SEED).aid == EphemeralKey.from_seed(_FIXED_SEED).aid


def test_from_seed_distinct_seeds_produce_distinct_aids():
    a = EphemeralKey.from_seed(bytes(range(32))).aid
    b = EphemeralKey.from_seed(bytes(range(1, 33))).aid
    assert a != b


def test_aid_roundtrips_through_a_verfer():
    key = EphemeralKey.from_seed(_FIXED_SEED)
    # The verkey reconstructed from the AID verifies what the key signs — the "keyless recovery".
    verfer = Verfer(qb64=key.aid)
    signature = key.sign(b"hello")
    assert verfer.verify(Cigar(qb64b=signature).raw, b"hello")


def test_sign_returns_qb64_bytes_so_no_keripy_type_crosses_the_boundary():
    # @nh3txp: EphemeralKey.sign returns qb64 bytes, keeping Cigar internal, so heti's public
    # surface trades only plain data.
    signature = EphemeralKey.from_seed(_FIXED_SEED).sign(b"hello")
    assert type(signature) is bytes
    assert signature.startswith(b"0B")        # CESR Ed25519 non-indexed signature code
