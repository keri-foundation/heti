"""Verifying a signature against the key state that was authoritative at a place in the history.

This is what the ephemeral bundle cannot do at all. It is **historical key-state resolution**, not
retrograde immunity — that is a property of seal-anchored artifacts, where the position is fixed by
a seal rather than posed by the caller, and heti does not verify those yet (`this.i` @vky5rj).
"""

import pytest
from keri.core import signing

from heti.anchored import errors
from heti.anchored.consume import resolve, verify
from heti.anchored.consume.types import KeyState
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
    rotated = signed.rotate()
    verdict = verify(
        aid=signed.aid, data=data, signature=signed.sign(data),
        evidence=rotated.evidence(), as_of=1,
    )
    before = resolve.resolve_key_state(aid=signed.aid, evidence=signed.evidence()).key_state
    after = resolve.resolve_key_state(aid=signed.aid, evidence=rotated.evidence()).key_state
    assert verdict.key_state.sn == 1
    assert verdict.key_state.said == before.said, "the state it judged against is sn 1's"
    assert verdict.key_state.said != after.said, "not the rotation the evidence runs on to"


def _grouped(*, threshold):
    """A two-key identifier at ``threshold``, and the two signers behind it."""
    a, b = signing.Signer(transferable=True), signing.Signer(transferable=True)
    state = KeyState(
        aid="EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z", sn=0,
        said="EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z",
        keys=(a.verfer.qb64, b.verfer.qb64), threshold=threshold,
        next_keys=(), next_threshold="0", witnesses=(), witness_threshold=0,
        traits=(), delegator=None,
        established_at="EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z", latest_ilk="icp",
    )
    return state, a, b


def test_one_signature_presented_twice_cannot_meet_a_numeric_threshold():
    """A holder of ONE key in a numeric m-of-n must not satisfy the whole threshold by handing
    over their own signature m times.

    ``satisfied_by`` answers *which key positions signed*, which is a set question, and it used to
    answer it with a list that could repeat. keripy's numeric ``Tholder.satisfy`` decides on the
    list's LENGTH — measured, ``Tholder('2').satisfy([0,0])`` is True — so the two together turned
    one member into a quorum. Reachable from the public ``verify``/``session.verify`` surface and
    from ``ipex.admit``, which is what made it worth a row rather than a note.

    Found by the adversarial panel 2026-09-15 and reproduced before it was believed."""
    state, a, _ = _grouped(threshold="2")
    data = b"a grant the group is presenting"
    alone = a.sign(data, index=0).qb64

    satisfied = resolve.satisfied_by(state, data, [alone, alone])

    assert satisfied == [0], "one signer is one position, however many times they present it"
    assert not resolve.meets_threshold(state, satisfied)
    assert not resolve.meets_threshold(state, resolve.satisfied_by(state, data, [alone]))


def test_a_genuine_quorum_still_meets_the_threshold():
    """The other half of the row above: deduplicating must not break the honest path, which is
    the mutation an over-eager fix would introduce and nothing else would catch."""
    state, a, b = _grouped(threshold="2")
    data = b"a grant the group is presenting"

    satisfied = resolve.satisfied_by(state, data,
                                     [a.sign(data, index=0).qb64, b.sign(data, index=1).qb64])

    assert satisfied == [0, 1]
    assert resolve.meets_threshold(state, satisfied)


def test_a_weighted_threshold_is_unaffected_either_way():
    """Weighted thresholds already deduplicated inside keripy, so they were never exposed. Pinned
    so the fix is understood as closing the NUMERIC hole rather than inventing dedup wholesale."""
    state, a, b = _grouped(threshold=["1/2", "1/2"])
    data = b"a grant the group is presenting"
    alone = a.sign(data, index=0).qb64

    assert not resolve.meets_threshold(state, resolve.satisfied_by(state, data, [alone, alone]))
    assert resolve.meets_threshold(
        state, resolve.satisfied_by(state, data, [alone, b.sign(data, index=1).qb64]))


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
