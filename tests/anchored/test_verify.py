"""Verifying a signature against the key state that was authoritative at a place in the history.

This is what the ephemeral bundle cannot do at all. It is **historical key-state resolution**, not
retrograde immunity — that is a property of seal-anchored artifacts, where the position is fixed by
a seal rather than posed by the caller, and heti does not verify those yet (`this.i` @vky5rj).
"""

import pytest

from heti.anchored import errors
from heti.anchored.consume import verify
from heti.testing import Baseline


@pytest.fixture(scope="module")
def signed():
    """A witnessed identifier, plus what it signed at sn 1 and again after rotating."""
    return Baseline.inception(witnesses=3, tally=2).interact()


def test_a_signature_made_under_the_current_keys_verifies(signed):
    data = b"a thing worth signing"
    verdict = verify(
        aid=signed.aid, data=data, signature=signed.sign(data), evidence=signed.evidence(),
    )
    assert verdict.aid == signed.aid
    assert verdict.key_state.sn == 1


def test_a_verdict_from_verify_covers_no_request_components(signed):
    data = b"x"
    verdict = verify(
        aid=signed.aid, data=data, signature=signed.sign(data), evidence=signed.evidence(),
    )
    assert verdict.covered == ()


def test_a_signature_over_other_bytes_does_not_verify(signed):
    with pytest.raises(Exception) as caught:
        verify(
            aid=signed.aid, data=b"what was signed", signature=signed.sign(b"something else"),
            evidence=signed.evidence(),
        )
    assert caught.value.code == errors.DATA_SIG_MISMATCH.code
    assert caught.value.retryable is False


def test_a_signature_from_a_stranger_does_not_verify(signed):
    stranger = Baseline.inception(salt=b"not-the-same-one")
    with pytest.raises(Exception) as caught:
        verify(
            aid=signed.aid, data=b"x", signature=stranger.sign(b"x"),
            evidence=signed.evidence(),
        )
    assert caught.value.code == errors.DATA_SIG_MISMATCH.code


def test_something_that_is_not_a_signature_at_all_is_a_caller_mistake(signed):
    # A malformed signature never crosses a wire as evidence — it is the calling programmer
    # handing heti the wrong thing, caught before any evidence is read (@cohnne).
    with pytest.raises(ValueError):
        verify(aid=signed.aid, data=b"x", signature=b"not a signature",
               evidence=signed.evidence())


# --- the reason the bundle exists ---

def test_a_signature_valid_before_a_rotation_fails_against_the_state_after_it(signed):
    """E11, the case the ephemeral bundle cannot express.

    The signature was good at sn 1. The evidence has since advanced past a rotation, so under the
    current key state it is not — which is the fail-closed default, because a request carries a
    self-asserted timestamp and defaulting to the moment it *claims* would let an attacker
    nominate the key state to be judged against.
    """
    data = b"signed before the rotation"
    signature = signed.sign(data)
    rotated = signed.rotate()

    with pytest.raises(Exception) as caught:
        verify(aid=signed.aid, data=data, signature=signature, evidence=rotated.evidence())
    assert caught.value.code == errors.DATA_SIG_MISMATCH.code


def test_the_same_signature_verifies_against_the_state_it_was_made_under(signed):
    """And the other half: auditing a past artifact is an explicit, visible argument."""
    data = b"signed before the rotation"
    signature = signed.sign(data)
    rotated = signed.rotate()

    verdict = verify(
        aid=signed.aid, data=data, signature=signature, evidence=rotated.evidence(), as_of=1,
    )
    assert verdict.key_state.sn == 1


def test_the_verdict_says_which_state_it_judged_against_not_when_the_artifact_is_from(signed):
    # @vky5rj: key_state reporting sn 1 says the signature verifies under the keys authoritative
    # at sn 1, never that the artifact dates from there. Only a seal could establish that.
    data = b"x"
    verdict = verify(
        aid=signed.aid, data=data, signature=signed.sign(data),
        evidence=signed.rotate().evidence(), as_of=1,
    )
    assert verdict.key_state.sn == 1
    assert verdict.key_state.said == verdict.key_state.said


def test_verification_still_refuses_a_wall_clock(signed):
    with pytest.raises(Exception) as caught:
        verify(aid=signed.aid, data=b"x", signature=signed.sign(b"x"),
               evidence=signed.evidence(), as_of="2026-03-03T00:00:00Z")
    assert caught.value.code == errors.UNSUPPORTED_TIME_ADDRESSING.code


def test_verification_needs_evidence_like_everything_else(signed):
    from heti.anchored.consume import Evidence

    with pytest.raises(Exception) as caught:
        verify(aid=signed.aid, data=b"x", signature=signed.sign(b"x"), evidence=Evidence())
    assert caught.value.code == errors.MISSING_EVIDENCE.code
