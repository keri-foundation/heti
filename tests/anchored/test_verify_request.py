"""Verifying an HTTP request from a *transferable* identifier.

This is the call the ephemeral bundle refuses. A transferable AID's current key can only be
established by replaying its key history, so the ephemeral bundle hands it over rather than
"verifying now" against whatever the AID string encodes (`this.i` @p3w5kq). The two surfaces are
deliberately the same name and nearly the same signature, so the handoff reads as one call.
"""

import pytest

from heti.anchored import errors
from heti.anchored.consume import Evidence, verify_request
from heti.ephemeral import errors as ephemeral_errors
from heti.ephemeral import verify_request as ephemeral_verify_request
from heti.testing import Baseline


@pytest.fixture(scope="module")
def party():
    return Baseline.inception(witnesses=3, tally=2).interact()


@pytest.fixture(scope="module")
def signed(party):
    return party.sign_request(method="POST", path="/things")


def test_the_ephemeral_bundle_refuses_this_very_request(signed):
    """The handoff, from the other side: same call, and an error that names where to go."""
    with pytest.raises(Exception) as caught:
        ephemeral_verify_request(method="POST", path="/things", headers=signed)
    assert caught.value.code == ephemeral_errors.TRANSFERABLE_AID.code


def test_the_anchored_bundle_verifies_it_given_the_key_history(party, signed):
    verdict = verify_request(
        method="POST", path="/things", headers=signed, evidence=party.evidence(),
    )
    assert verdict.aid == party.aid
    assert verdict.key_state.sn == 1


def test_the_verdict_names_the_components_the_signature_covers(party, signed):
    verdict = verify_request(
        method="POST", path="/things", headers=signed, evidence=party.evidence(),
    )
    assert verdict.covered == ("signify-resource", "@method", "@path", "signify-timestamp")


def test_a_request_replayed_against_a_different_route_does_not_verify(party, signed):
    with pytest.raises(Exception) as caught:
        verify_request(
            method="POST", path="/somewhere-else", headers=signed, evidence=party.evidence(),
        )
    assert caught.value.code == errors.DATA_SIG_MISMATCH.code


def test_a_request_replayed_with_a_different_method_does_not_verify(party, signed):
    with pytest.raises(Exception) as caught:
        verify_request(
            method="GET", path="/things", headers=signed, evidence=party.evidence(),
        )
    assert caught.value.code == errors.DATA_SIG_MISMATCH.code


def test_a_covered_header_that_was_tampered_with_does_not_verify(party, signed):
    tampered = {**signed, "Signify-Timestamp": "2099-01-01T00:00:00.000000+00:00"}
    with pytest.raises(Exception) as caught:
        verify_request(
            method="POST", path="/things", headers=tampered, evidence=party.evidence(),
        )
    assert caught.value.code == errors.DATA_SIG_MISMATCH.code


# --- the wire faults are the ephemeral bundle's, because the wire is the same wire ---

def test_a_request_with_no_signature_fails_the_way_it_does_in_either_bundle(party, signed):
    del signed["Signature"]  # module-scoped fixture is restored below
    try:
        with pytest.raises(Exception) as caught:
            verify_request(
                method="POST", path="/things", headers=signed, evidence=party.evidence(),
            )
        assert caught.value.code == ephemeral_errors.MISSING_SIG.code
    finally:
        signed.update(party.sign_request(method="POST", path="/things"))


def test_evidence_is_still_required(party, signed):
    with pytest.raises(Exception) as caught:
        verify_request(method="POST", path="/things", headers=signed, evidence=Evidence())
    assert caught.value.code == errors.MISSING_EVIDENCE.code


# --- and the whole point: a request can be judged against a past key state ---

def test_a_request_signed_before_a_rotation_is_judged_against_the_state_it_names(party, signed):
    rotated = party.rotate()
    with pytest.raises(Exception) as caught:
        verify_request(
            method="POST", path="/things", headers=signed, evidence=rotated.evidence(),
        )
    assert caught.value.code == errors.DATA_SIG_MISMATCH.code

    verdict = verify_request(
        method="POST", path="/things", headers=signed, evidence=rotated.evidence(), as_of=1,
    )
    assert verdict.key_state.sn == 1


def test_a_transferable_signature_below_the_covered_floor_is_refused(party):
    """The floor binds the anchored path too, because both rebuild through one function
    (@6he8xqk8): a genuine signature that leaves out @path would otherwise verify for
    every route, judged against a perfectly good key history."""
    from keri.end import ending

    timestamp = "2026-01-01T00:00:00.000000+00:00"
    with party._open() as (hab, _):
        hdrs = {"signify-resource": hab.pre, "signify-timestamp": timestamp}
        siginput, siger = ending.siginput(
            "signify", "POST", "/things", hdrs, hab=hab, alg="ed25519", keyid=hab.pre,
            fields=["signify-resource", "@method", "signify-timestamp"],
        )
        signage = ending.Signage(markers={"signify": siger}, indexed=False,
                                 signer=None, ordinal=None, digest=None, kind=None)
        headers = {"Signify-Resource": hab.pre, "Signify-Timestamp": timestamp, **siginput,
                   **ending.signature([signage])}
    with pytest.raises(Exception) as caught:
        verify_request(
            method="POST", path="/anywhere-at-all", headers=headers, evidence=party.evidence(),
        )
    assert caught.value.code == ephemeral_errors.INSUFFICIENT_COVERAGE.code
