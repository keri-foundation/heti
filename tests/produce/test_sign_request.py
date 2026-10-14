"""Transferable HTTP signing for the imbu control plane (@7cfnvqme)."""

import base64
import hashlib

import pytest

from heti.anchored import produce
from heti.anchored.consume import Evidence, Segment, verify_request
from heti.anchored import errors as anchored_errors
from heti.anchored.produce import errors as produce_errors
from heti.anchored.produce import facets
from heti.anchored.produce import algorithms
from heti.anchored.produce.algorithms import Algorithm
from heti.errors import BakoboError


@pytest.fixture
async def signer(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        yield await box.mint(witnesses=(), toad=0)


def _evidence(signer):
    return Evidence(parts=(Segment(stream=signer.kel(), source=None),))


def _verify(signer, headers):
    return verify_request(method="POST", path="/v1/iar", headers=headers,
                          evidence=_evidence(signer))


async def test_signed_request_covers_body_and_round_trips(signer):
    body = b'{"challenge":"one"}'
    headers = signer.sign_request(method="POST", url="https://example.test/v1/iar",
                                  headers={"Content-Type": "application/json"}, body=body)
    digest = "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode() + ":"
    assert headers["content-digest"] == digest
    assert headers["content-type"] == "application/json"
    verdict = _verify(signer, headers)
    assert verdict.aid == signer.aid
    assert "content-digest" in tuple(item.lower() for item in verdict.covered)
    assert "@method" in verdict.covered and "@path" in verdict.covered
    assert "signify-timestamp" in tuple(item.lower() for item in verdict.covered)


async def test_signed_request_refuses_changed_digest_or_covered_header(signer):
    headers = signer.sign_request(method="POST", url="https://example.test/v1/iar",
                                  headers={"Content-Type": "application/json"}, body=b"first")
    altered_body = b"second"
    altered_digest = "sha-256=:" + base64.b64encode(
        hashlib.sha256(altered_body).digest()).decode() + ":"
    changed = dict(headers, **{"content-digest": altered_digest})
    with pytest.raises(BakoboError) as failure:
        _verify(signer, changed)
    assert failure.value.code == anchored_errors.DATA_SIG_MISMATCH.code
    changed = dict(headers, **{"signify-timestamp": "2026-01-01T00:00:00+00:00"})
    with pytest.raises(BakoboError) as failure:
        _verify(signer, changed)
    assert failure.value.code == anchored_errors.DATA_SIG_MISMATCH.code


async def test_signed_request_old_key_refused_after_rotation(signer):
    headers = signer.sign_request(method="POST", url="/v1/iar", body=b"first")
    await signer.rotate()
    with pytest.raises(BakoboError) as failure:
        _verify(signer, headers)
    assert failure.value.code == anchored_errors.DATA_SIG_MISMATCH.code


async def test_signed_request_without_body_has_no_digest(signer):
    headers = signer.sign_request(method="GET", url="/v1/iar", headers={})
    assert "content-digest" not in headers
    verdict = verify_request(method="GET", path="/v1/iar", headers=headers,
                             evidence=_evidence(signer))
    assert "content-digest" not in tuple(item.lower() for item in verdict.covered)


async def test_empty_body_still_gets_a_covered_digest(signer):
    headers = signer.sign_request(method="POST", url="/v1/iar", body=b"")
    assert headers["content-digest"] == (
        "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:")
    assert "content-digest" in _verify(signer, headers).covered


async def test_root_url_signs_slash_path(signer):
    headers = signer.sign_request(method="GET", url="https://example.test")
    verdict = verify_request(method="GET", path="/", headers=headers,
                             evidence=_evidence(signer))
    assert verdict.aid == signer.aid


@pytest.mark.parametrize("url", (
    "https://example.test/v1/iar?limit=1",
    "https://example.test/v1/iar#section",
))
async def test_sign_request_refuses_url_components_it_cannot_cover(signer, url):
    with pytest.raises(BakoboError) as failure:
        signer.sign_request(method="GET", url=url)
    assert failure.value.code == facets.UNSIGNED_REQUEST_URL.code


async def test_sign_request_refuses_abandoned_facet(signer):
    await signer.abandon()
    with pytest.raises(BakoboError) as failure:
        signer.sign_request(method="GET", url="/v1/iar")
    assert failure.value.code == produce_errors.ABANDONED.code


@pytest.mark.parametrize(("algorithm", "named"), (
    (Algorithm.ED25519, "ed25519"),
    (Algorithm.P256, "ecdsa-p256-sha256"),
))
async def test_sign_request_names_its_actual_key_algorithm(home, passcode, algorithm, named, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        signer = await box.mint(algorithm=algorithm, witnesses=(), toad=0)
        headers = signer.sign_request(method="GET", url="/v1/iar")
        assert f'alg="{named}"' in headers["signature-input"]
        verdict = verify_request(method="GET", path="/v1/iar", headers=headers,
                                 evidence=_evidence(signer))
        assert verdict.aid == signer.aid


async def test_sign_request_refuses_an_unrecognized_key_algorithm(signer, monkeypatch):
    monkeypatch.setattr(algorithms, "of_key", lambda key: None)
    with pytest.raises(BakoboError) as failure:
        signer.sign_request(method="GET", url="/v1/iar")
    assert failure.value.code == facets.UNSUPPORTED_REQUEST_ALGORITHM.code
