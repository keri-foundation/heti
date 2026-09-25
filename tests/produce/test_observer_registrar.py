"""The Observer's side of its subscription: signed by its own key, for its own callback
(@4fgkgc3t; witness this.i @o64bkgtl)."""

import json

import fiki
import httpx
import pytest

from heti.anchored.produce import errors
from heti.errors import BakoboError
from heti.observer.registrar import RegistrarClient

REGISTRAR = "http://127.0.0.1:7500"
CALLBACK = "http://127.0.0.1:7600/v1/observer/batch"
NONCE = "subscription-nonce-000000"


def _client(handler, key=None):
    key = key or fiki.Key.generate()
    return key, RegistrarClient(REGISTRAR, key=key, callback=CALLBACK,
                                transport=httpx.MockTransport(handler))


def _verified(request, key):
    verdict = fiki.verify_request(method=request.method, url=str(request.url),
                                  headers=dict(request.headers), body=request.content or None,
                                  max_age=60)
    assert verdict.aid == key.aid
    return verdict


async def test_subscribing_posts_the_callback_signed_by_the_observers_key():
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, json={"subscriber": "x", "registrar": "BReg"})

    key, client = _client(handler)
    assert await client.subscribe(NONCE) == {"subscriber": "x", "registrar": "BReg"}
    (request,) = seen
    assert request.method == "POST"
    assert str(request.url) == f"{REGISTRAR}/v1/registrar/subscription"
    assert json.loads(request.content) == {"callback": CALLBACK, "nonce": NONCE}
    assert "content-digest" in _verified(request, key).covered


async def test_unsubscribing_deletes_signed_and_tolerates_no_subscription():
    seen, statuses = [], [204, 404]

    def handler(request):
        seen.append(request)
        return httpx.Response(statuses.pop(0))

    key, client = _client(handler)
    await client.unsubscribe()
    await client.unsubscribe()  # nothing to end is what an unsubscribe wanted anyway
    assert [request.method for request in seen] == ["DELETE", "DELETE"]
    _verified(seen[0], key)


@pytest.mark.parametrize("act", ["subscribe", "unsubscribe"])
async def test_a_registrar_that_cannot_be_reached_is_retryable(act):
    def handler(request):
        raise httpx.ConnectError("refused", request=request)

    _, client = _client(handler)
    with pytest.raises(BakoboError) as caught:
        await (client.subscribe(NONCE) if act == "subscribe" else client.unsubscribe())
    assert caught.value.code == errors.REGISTRAR_UNAVAILABLE.code
    assert caught.value.retryable


@pytest.mark.parametrize("status,retryable", [(503, True), (500, True), (401, False),
                                              (400, False)])
async def test_a_registrar_refusal_is_named_and_carries_its_code(status, retryable):
    def handler(request):
        return httpx.Response(status, json={"code": "e.id.invalid.registrar.f"})

    _, client = _client(handler)
    with pytest.raises(BakoboError) as caught:
        await client.subscribe(NONCE)
    expected = errors.REGISTRAR_UNAVAILABLE if retryable else errors.REGISTRAR_REFUSED
    assert caught.value.code == expected.code
    if not retryable:
        assert "e.id.invalid.registrar.f" in str(caught.value)


async def test_a_refusal_without_a_json_body_still_names_the_status():
    def handler(request):
        return httpx.Response(403, content=b"<html>no</html>")

    _, client = _client(handler)
    with pytest.raises(BakoboError) as caught:
        await client.unsubscribe()
    assert caught.value.code == errors.REGISTRAR_REFUSED.code
    assert "403" in str(caught.value)


async def test_a_subscription_answer_that_is_not_json_is_unavailable():
    def handler(request):
        return httpx.Response(200, content=b"not json")

    _, client = _client(handler)
    with pytest.raises(BakoboError) as caught:
        await client.subscribe(NONCE)
    assert caught.value.code == errors.REGISTRAR_UNAVAILABLE.code


def test_the_registrar_url_must_be_http():
    with pytest.raises(ValueError, match="http"):
        RegistrarClient("ftp://x", key=fiki.Key.generate(), callback=CALLBACK)
