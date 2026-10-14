"""A facet's signing algorithm: stated at mint, kept for life (plan group `G`, @xln7d5dw).

heti minted Ed25519 facets and nothing else, because that is keripy's default and nothing had
needed otherwise. The EU digital identity ecosystem needs otherwise — ARF v3.0.0 `OIA_03` binds
every actor to the ECCG Agreed Cryptographic Mechanisms v2.0, and that list omits EdDSA — so
``mint`` takes an algorithm and the identifier keeps it.

These rows prove the three properties that make the knob worth having rather than dangerous: the
algorithm asked for is the algorithm minted, it survives rotation (the substrate bug @xln7d5dw
records, fixed in the pinned fork), and silence still means Ed25519 for every caller that never
heard of this.

The signature checks run through the consume half rather than through keripy, for the reason
``test_sign.py`` gives: a produced signature that only heti's own producer believes in has not
been shown to leave the building.
"""

import pytest

from heti.anchored import produce
from heti.anchored.consume import Evidence, Segment, verify
from heti.anchored.produce import errors
from heti.anchored.produce.algorithms import Algorithm

NONE = dict(witnesses=(), toad=0)


def evidence_from(facet) -> Evidence:
    """A facet's own KEL, as the consume half wants it — the shape ``test_sign.py`` established."""
    return Evidence(parts=(Segment(stream=facet.kel(), source=None),))


@pytest.fixture
async def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as opened:
        yield opened


# --- G1, G2: the algorithm asked for is the algorithm minted ---

async def test_minting_without_an_algorithm_gives_ed25519(box):
    """G1. Silence means Ed25519, so no existing caller changes behaviour by upgrading."""
    facet = await box.mint(**NONE)
    assert facet.algorithm is Algorithm.ED25519


@pytest.mark.parametrize("algorithm", list(Algorithm))
async def test_minting_with_an_algorithm_reports_that_algorithm(box, algorithm):
    """G2. Every member of the enum is actually reachable, not just the two we had in mind."""
    facet = await box.mint(algorithm=algorithm, **NONE)
    assert facet.algorithm is algorithm


# --- G3: it survives rotation, which is the property the knob rests on ---

@pytest.mark.parametrize("algorithm", list(Algorithm))
async def test_the_algorithm_survives_rotation(box, algorithm):
    """G3. **The row this whole node exists for.**

    keripy accepted an inception code and then moved the identifier to Ed25519 at its first
    rotation, silently, because ``Hab.incept`` never forwarded ``ncode``. A facet that changed
    curve mid-life would break every verifier holding a certificate over the old key, at a moment
    nobody chose. The pinned fork carries the algorithm forward; this asserts it rather than
    trusting the pin.
    """
    facet = await box.mint(algorithm=algorithm, **NONE)
    await facet.rotate()

    assert facet.key_state.sn == 1
    assert facet.algorithm is algorithm


@pytest.mark.parametrize("algorithm", list(Algorithm))
async def test_signatures_still_verify_after_rotation(box, algorithm):
    """G4. The rotated key works, rather than merely carrying the right label."""
    facet = await box.mint(algorithm=algorithm, **NONE)
    await facet.rotate()

    data = b"an assertion made after the keys moved"
    verdict = verify(
        aid=facet.aid,
        data=data,
        signature=facet.sign(data=data),
        evidence=evidence_from(facet),
    )
    assert verdict.aid == facet.aid
    assert verdict.key_state.sn == 1


async def test_the_algorithm_survives_repeated_rotation(box):
    """G5. Not just the first rotation — the commitment has to keep being remade correctly."""
    facet = await box.mint(algorithm=Algorithm.P256, **NONE)
    for expected in (1, 2, 3):
        await facet.rotate()
        assert facet.key_state.sn == expected
        assert facet.algorithm is Algorithm.P256


# --- G6: a P-256 facet is a P-256 facet all the way down to the wire ---

async def test_a_p256_facet_carries_the_p256_key_code(box):
    """G6. The claim is about the key material, so read it off the key state and not off us."""
    facet = await box.mint(algorithm=Algorithm.P256, **NONE)
    assert all(key.startswith("1AAJ") for key in facet.key_state.keys), facet.key_state.keys


async def test_an_ed25519_facet_carries_the_ed25519_key_code(box):
    """G6b. The contrast, so G6 is evidence rather than a coincidence of prefixes."""
    facet = await box.mint(**NONE)
    assert all(key.startswith("D") for key in facet.key_state.keys), facet.key_state.keys


# --- G7: the refusals ---

async def test_an_unknown_algorithm_is_refused_by_name(box, raises_code):
    """G7. A string that is not an Algorithm is a caller error, not a silent fallback to Ed25519.

    The whole hazard @xln7d5dw names is an algorithm being chosen quietly, so the one thing this
    must never do is shrug and mint the default.
    """
    with raises_code(errors.UNKNOWN_ALGORITHM):
        await box.mint(algorithm="ed448", **NONE)


async def test_an_algorithm_of_the_wrong_type_is_a_type_error(box):
    """G7b. ``mint`` already type-checks ``alias`` this way; the new argument matches it."""
    with pytest.raises(TypeError, match="algorithm"):
        await box.mint(algorithm=7, **NONE)


# --- G8: reading an algorithm back off a key heti did not mint ---

def test_a_key_code_heti_has_no_name_for_reads_as_none():
    """G8. ``of_key`` describes; it does not judge.

    A key carrying a code outside ``Algorithm`` -- Ed448, say, which keripy supports and heti does
    not name -- belongs to an identifier that is working perfectly well. heti having no name for it
    is a gap in this module, so the honest answer is None rather than a refusal.
    """
    from heti.anchored.produce import algorithms

    assert algorithms.of_key("KAAAnotanalgorithmheticannname") is None


@pytest.mark.parametrize("algorithm", list(Algorithm))
def test_every_algorithm_names_itself_from_each_of_its_key_codes(algorithm):
    """G8b. The transferable and non-transferable codes both name the same algorithm.

    Only the transferable one arises from a facet, so without this the other half of the mapping
    would be asserted by nothing and could rot unnoticed.
    """
    from heti.anchored.produce import algorithms

    for code in algorithm.key_codes:
        assert algorithms.of_key(code + "x" * 20) is algorithm


def test_an_algorithm_can_be_named_by_its_string(box):
    """G9. ``Algorithm.P256`` and ``"p256"`` reach the same place, so a config file can say it."""
    from heti.anchored.produce import algorithms

    assert algorithms.named("p256") is Algorithm.P256
    assert algorithms.named(Algorithm.P256) is Algorithm.P256
