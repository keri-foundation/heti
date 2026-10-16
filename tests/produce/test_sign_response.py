"""A transferable facet signs an RFC 9421 response through fiki (@43y5stmw)."""

import base64

import fiki
import pytest

from heti.anchored import produce
from heti.anchored.produce import errors as produce_errors
from heti.anchored.produce import facets
from heti.anchored.produce import algorithms
from heti.anchored.produce.algorithms import Algorithm
from heti.errors import BakoboError

BODY = b'{"said":"Esaid"}'


@pytest.fixture
async def signer(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        yield await box.mint(witnesses=(), toad=0)


def _resolver(signer):
    """What a verifier holding this facet's key state does: map the AID to its CURRENT key."""
    # A one-character CESR code over 32 bytes: one lead pad byte, which the code character replaces.
    current = base64.urlsafe_b64decode("A" + signer.key_state.keys[0][1:])[1:]
    return lambda keyid: current if keyid == signer.aid else None


def _request(**kw):
    signed = fiki.sign_request(key=fiki.Key.generate(), method="POST",
                               url="https://example.test/v1/imbu/revocations", body=b"{}")
    return fiki.Request(method="POST", url="https://example.test/v1/imbu/revocations",
                        headers=signed, body=b"{}", **kw)


def _verify(signer, status, headers, request, body=BODY, resolve=None):
    return fiki.verify_response(
        status=status, headers=headers, body=body, request=request, max_age=300,
        resolve=resolve or _resolver(signer), minimum=fiki.RESPONSE_MINIMUM,
        expected_keyid=signer.aid,
    )


async def test_a_signed_response_round_trips_under_the_facets_aid(signer):
    request = _request()
    headers = signer.sign_response(status=200, request=request,
                                   headers={"Content-Type": "application/json"}, body=BODY)
    verdict = _verify(signer, 200, dict(headers, **{"Content-Type": "application/json"}), request)
    assert verdict.keyid == signer.aid
    assert "@status" in verdict.covered
    assert "content-digest" in verdict.covered


async def test_a_response_binds_the_request_signature_it_was_asked_to(signer):
    """imbu's anti-replay binding (@50sps0h3): the answer names the one request it answers."""
    request = _request()
    covered = ["@status", "content-digest", fiki.req("@method"), fiki.req("@path"), fiki.req("@query"),
               fiki.req("content-digest"), fiki.req("signature")]
    headers = signer.sign_response(status=200, request=request, body=BODY, covered=covered)
    assert fiki.req("signature") in _verify(signer, 200, headers, request).covered
    other = _request()
    with pytest.raises(fiki.FikiError):
        _verify(signer, 200, headers, other)


async def test_by_default_a_response_binds_the_signature_of_the_request_it_answers(signer):
    """Without it, one answer verifies against an identical request from any other signer."""
    request = _request()
    headers = signer.sign_response(status=200, request=request, body=BODY)
    assert fiki.req("signature") in _verify(signer, 200, headers, request).covered
    with pytest.raises(fiki.FikiError):
        _verify(signer, 200, headers, _request())


async def test_a_bodiless_answer_to_a_signed_request_still_binds_its_signature(signer):
    request = _request()
    headers = signer.sign_response(status=204, request=request)
    verdict = _verify(signer, 204, headers, request, body=None)
    assert fiki.req("signature") in verdict.covered and "content-digest" not in verdict.covered


async def test_an_empty_answer_to_a_signed_request_is_signed_and_bound(signer):
    request = _request()
    headers = signer.sign_response(status=200, request=request, body=b"")
    covered = _verify(signer, 200, headers, request, body=b"").covered
    assert "content-digest" in covered and fiki.req("signature") in covered


async def test_a_signed_request_with_no_body_binds_no_request_digest(signer):
    url = "https://example.test/v1/imbu/preferences"
    request = fiki.Request(method="GET", url=url,
                           headers=fiki.sign_request(key=fiki.Key.generate(), method="GET",
                                                     url=url))
    headers = signer.sign_response(status=200, request=request, body=BODY)
    covered = _verify(signer, 200, headers, request).covered
    assert fiki.req("signature") in covered and fiki.req("content-digest") not in covered


async def test_a_request_that_carried_no_signature_has_none_to_bind(signer):
    request = fiki.Request(method="GET", url="https://example.test/v1/imbu/preferences")
    headers = signer.sign_response(status=200, request=request, body=BODY)
    assert fiki.req("signature") not in _verify(signer, 200, headers, request).covered


async def test_a_changed_status_or_body_does_not_verify(signer):
    request = _request()
    headers = signer.sign_response(status=403, request=request, body=BODY)
    with pytest.raises(fiki.FikiError):
        _verify(signer, 200, headers, request)
    with pytest.raises(fiki.FikiError):
        _verify(signer, 403, headers, request, body=b'{"said":"Eother"}')


async def test_a_response_signed_before_rotation_fails_against_the_new_key(signer):
    request = _request()
    headers = signer.sign_response(status=200, request=request, body=BODY)
    await signer.rotate()
    with pytest.raises(fiki.FikiError):
        _verify(signer, 200, headers, request)


async def test_a_response_with_no_request_and_no_body_still_signs(signer):
    headers = signer.sign_response(status=204)
    # With no request there are no req components to cover, so the verifier opts out of fiki's
    # response floor exactly as the signer did; fiki 0.10 applies RESPONSE_MINIMUM otherwise.
    verdict = fiki.verify_response(status=204, headers=headers, max_age=300, minimum=None,
                                   resolve=_resolver(signer), expected_keyid=signer.aid)
    assert verdict.covered == ("@status",)


async def test_sign_response_refuses_an_abandoned_facet(signer):
    await signer.abandon()
    with pytest.raises(BakoboError) as failure:
        signer.sign_response(status=200)
    assert failure.value.code == produce_errors.ABANDONED.code


async def test_sign_response_refuses_a_key_fiki_cannot_sign_with(home, passcode, recovery):
    """fiki is Ed25519 only, so a P-256 facet refuses by name instead of signing unverifiably."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        signer = await box.mint(algorithm=Algorithm.P256, witnesses=(), toad=0)
        with pytest.raises(BakoboError) as failure:
            signer.sign_response(status=200)
    assert failure.value.code == facets.UNSUPPORTED_RESPONSE_ALGORITHM.code


async def test_sign_response_refuses_an_unrecognized_key_algorithm(signer, monkeypatch):
    monkeypatch.setattr(algorithms, "of_key", lambda key: None)
    with pytest.raises(BakoboError) as failure:
        signer.sign_response(status=200)
    assert failure.value.code == facets.UNSUPPORTED_RESPONSE_ALGORITHM.code
