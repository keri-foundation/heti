"""Signing, and the row where the two halves finally meet (plan group `S`).

S2 is the head of the whole suite. Everything else in this repo has tested one half against
fixtures; this is the first test where a signature *heti produced* is checked by *heti's verifier*,
over a KEL heti exported, and it is what proves the produce half emits something the ecosystem can
actually consume.

It is deliberately **not** the external oracle the consume half is still owed. Produce and the
verifier are both heti, so a bug shared between them hides in both; the oracle has to be keripy's
own fixtures or a captured keria KEL (`docs/history/produce-tdd.md` §6).
"""

import pytest

from heti.anchored import produce
from heti.anchored.consume import Evidence, Segment, verify
from heti.anchored import errors as anchored_errors
from heti.anchored.produce import errors

NONE = dict(witnesses=(), toad=0)


def evidence_from(facet) -> Evidence:
    """A facet's own KEL, as the consume half wants it: one segment, genus-pinned, unattributed.

    ``source=None`` is honest here — nothing establishes who supplied these bytes, so the segment
    counts toward no threshold. They still verify, which is the whole property (@4ixjgb).
    """
    return Evidence(parts=(Segment(stream=facet.kel(), source=None),))


@pytest.fixture
async def facet(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        yield await box.mint(alias="signer", **NONE)


# --- S1, S2: the loop closes ---

async def test_sign_returns_qb64_bytes_and_no_keripy_type(facet):
    """S1. ``Siger`` stays inside, exactly as ``EphemeralKey.sign`` established one bundle down."""
    signature = facet.sign(data=b"the thing I am saying")
    assert isinstance(signature, bytes)
    assert signature.decode().isprintable(), "qb64 is text-safe by construction"


async def test_a_produced_signature_verifies_through_the_consume_half(facet):
    """S2. **The loop closes.** Produce emits; consume judges; nothing in between is a fixture."""
    data = b"an assertion worth being held to"
    verdict = verify(
        aid=facet.aid,
        data=data,
        signature=facet.sign(data=data),
        evidence=evidence_from(facet),
    )
    assert verdict.aid == facet.aid
    assert verdict.key_state.sn == 0
    assert verdict.key_state.keys == facet.key_state.keys
    assert not verdict.key_state.abandoned


async def test_a_signature_over_other_data_does_not_verify(facet, raises_code):
    """The other side of S2: the loop closing must mean something, so it has to be able to fail."""
    with raises_code(anchored_errors.DATA_SIG_MISMATCH):
        verify(
            aid=facet.aid,
            data=b"what I actually said",
            signature=facet.sign(data=b"what somebody claims I said"),
            evidence=evidence_from(facet),
        )


# --- S4, S5, S6, S7: the ordinary arms ---

async def test_signing_the_same_bytes_twice_verifies_both_times(facet):
    """S4. Ed25519 is deterministic, so this also pins that heti adds no nonce of its own."""
    data = b"said twice"
    first, second = facet.sign(data=data), facet.sign(data=data)
    for signature in (first, second):
        verify(aid=facet.aid, data=data, signature=signature, evidence=evidence_from(facet))
    assert first == second


async def test_empty_bytes_sign_and_verify(facet):
    """S5. Zero-length is a message, not a missing one, and the caller decides whether it means
    anything."""
    verify(aid=facet.aid, data=b"", signature=facet.sign(data=b""), evidence=evidence_from(facet))


@pytest.mark.parametrize("bad", ["a string", None, bytearray(b"nearly"), 7])
async def test_signing_anything_but_bytes_is_a_programmer_error(facet, bad):
    """S6. ``str`` especially: whose encoding, decided silently, is a signature over the wrong bytes."""
    with pytest.raises(TypeError):
        facet.sign(data=bad)


async def test_signing_on_a_closed_lockbox_raises(home, passcode, raises_code, recovery):
    """S7. Also M19's shape: the whole surface shuts, not only the mutators."""
    box = produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    facet = await box.mint(**NONE)
    box.close()
    with raises_code(errors.LOCKBOX_CLOSED):
        facet.sign(data=b"too late")


# --- S8, S9: signatures and rotation ---

async def test_a_signature_made_after_a_rotation_verifies_under_the_new_key_state(facet):
    """S8."""
    before = facet.key_state.keys
    await facet.rotate()
    assert facet.key_state.keys != before

    data = b"signed with the current key"
    verdict = verify(aid=facet.aid, data=data, signature=facet.sign(data=data),
                     evidence=evidence_from(facet))
    assert verdict.key_state.sn == 1
    assert verdict.key_state.keys == facet.key_state.keys


async def test_a_signature_made_before_a_rotation_still_verifies_as_of_the_earlier_state(facet):
    """S9. The parameter only anchored evidence can offer, exercised end to end for the first time.

    It says the signature verifies under the keys authoritative at sn 0 — never that the artifact
    *dates from* sn 0, which only a seal can establish (@vky5rj).
    """
    data = b"signed before the keys changed"
    signature = facet.sign(data=data)
    await facet.rotate()

    verdict = verify(aid=facet.aid, data=data, signature=signature,
                     evidence=evidence_from(facet), as_of=0)
    assert verdict.key_state.sn == 0

    with pytest.raises(Exception):  # the same signature against the current state must not pass
        verify(aid=facet.aid, data=data, signature=signature, evidence=evidence_from(facet))


# --- S10: what is absent, and where ---

def test_signing_is_absent_from_other_peoples_facets():
    """S10. At the type level, not as a method that exists and raises (@9ezdh7cn)."""
    assert hasattr(produce.OwnFacet, "sign")
    assert not hasattr(produce.OtherFacet, "sign")
    assert not hasattr(produce.Facet, "sign")


# --- the exported KEL itself ---

async def test_an_exported_kel_is_genus_pinned_and_names_only_this_facet(home, passcode, recovery):
    """X3's cryptographic half: a KEL carrying a sibling's AID is a leak no signature check sees."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        mine = await box.mint(alias="mine", **NONE)
        sibling = await box.mint(alias="sibling", **NONE)
        await mine.rotate()

        stream = mine.kel()
        assert stream.startswith(b"-"), "a segment must carry its genus-version code (@4ixjgb)"
        assert mine.aid.encode() in stream
        assert sibling.aid.encode() not in stream


async def test_a_facet_prints_as_its_aid(facet):
    """Diagnosis reads this in a traceback, so it says the one thing that identifies the facet."""
    assert facet.aid in repr(facet)
    assert type(facet).__name__ in repr(facet)


def test_a_lockbox_reports_where_it_lives(home, passcode, recovery):
    """Resolved, because that is what the open-path guard compares and a caller may want to see."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        assert box.path == home
