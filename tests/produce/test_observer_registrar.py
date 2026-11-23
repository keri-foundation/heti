"""The Observer's side of its subscription: signed by its own key, for its own callback
(@4fgkgc3t; witness this.i @o64bkgtl)."""

import json
import fiki
import httpx
import pytest

from heti.anchored.produce import errors
from heti.errors import BakoboError
from heti.observer.registrar import PAGE_SIZE, RegistrarClient


def _streamed(status, *, document=None, content=b"", headers=None):
    """A mock answer that arrives as a stream, the way a real one does. httpx reads a bytes body
    into the Response when it is built, after which aiter_raw() refuses it as consumed; heti reads
    every answer raw (tick 4jvf), so a mock must not arrive pre-read."""
    if document is not None:
        content = json.dumps(document).encode()
    if isinstance(content, bytes):
        whole = content

        async def chunks():
            yield whole

        content = chunks()
    return httpx.Response(status, content=content, headers=headers)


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
                                  max_age=60, authorities=None)
    assert verdict.aid == key.aid
    return verdict


async def test_subscribing_posts_the_callback_signed_by_the_observers_key():
    seen = []

    def handler(request):
        seen.append(request)
        return _streamed(200, document={"subscriber": "x", "registrar": "BReg"})

    key, client = _client(handler)
    assert await client.subscribe(NONCE) == {"subscriber": "x", "registrar": "BReg"}
    (request,) = seen
    assert request.method == "POST"
    assert str(request.url) == f"{REGISTRAR}/v1/registrar/subscription"
    assert json.loads(request.content) == {"callback": CALLBACK, "nonce": NONCE,
                                           "pages": PAGE_SIZE}
    assert "content-digest" in _verified(request, key).covered


async def test_unsubscribing_deletes_signed_and_tolerates_no_subscription():
    seen, statuses = [], [204, 404]

    def handler(request):
        seen.append(request)
        return _streamed(statuses.pop(0))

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
        return _streamed(status, document={"code": "e.id.invalid.registrar.f"})

    _, client = _client(handler)
    with pytest.raises(BakoboError) as caught:
        await client.subscribe(NONCE)
    expected = errors.REGISTRAR_UNAVAILABLE if retryable else errors.REGISTRAR_REFUSED
    assert caught.value.code == expected.code
    if not retryable:
        assert "e.id.invalid.registrar.f" in str(caught.value)


async def test_a_refusal_without_a_json_body_still_names_the_status():
    def handler(request):
        return _streamed(403, content=b"<html>no</html>")

    _, client = _client(handler)
    with pytest.raises(BakoboError) as caught:
        await client.unsubscribe()
    assert caught.value.code == errors.REGISTRAR_REFUSED.code
    assert "403" in str(caught.value)


async def test_a_subscription_answer_that_is_not_json_is_unavailable():
    def handler(request):
        return _streamed(200, content=b"not json")

    _, client = _client(handler)
    with pytest.raises(BakoboError) as caught:
        await client.subscribe(NONCE)
    assert caught.value.code == errors.REGISTRAR_UNAVAILABLE.code


def test_the_registrar_url_must_be_http():
    with pytest.raises(ValueError, match="http"):
        RegistrarClient("ftp://x", key=fiki.Key.generate(), callback=CALLBACK)


async def test_a_registrar_answer_past_the_bound_is_refused_while_it_is_read():
    """Tick 4jvf: the Registrar is remote, so its answer is counted as it arrives and the read
    stops at the cap; an endless body is never held whole."""
    from heti.observer import registrar

    sent = []

    async def endless():  # 8 MiB, so an unbounded read fails this row rather than hanging it
        for _ in range(2048):
            chunk = b"x" * 4096
            sent.append(len(chunk))
            yield chunk

    def handler(request):
        return _streamed(200, content=endless())

    _, client = _client(handler)
    with pytest.raises(BakoboError) as caught:
        await client.subscribe(NONCE)
    assert caught.value.code == errors.REGISTRAR_UNAVAILABLE.code
    assert sum(sent) <= registrar.ANSWER_CAP + 4096


async def test_a_refusal_body_past_the_bound_still_refuses_by_status():
    def handler(request):
        return _streamed(401, content=b"x" * (512 * 1024))

    _, client = _client(handler)
    with pytest.raises(BakoboError) as caught:
        await client.subscribe(NONCE)
    assert caught.value.code == errors.REGISTRAR_REFUSED.code


async def test_a_registrar_answer_that_is_not_identity_encoded_is_refused():
    def handler(request):
        return _streamed(200, content=b"{}", headers={"Content-Encoding": "gzip"})

    _, client = _client(handler)
    with pytest.raises(BakoboError) as caught:
        await client.subscribe(NONCE)
    assert caught.value.code == errors.REGISTRAR_UNAVAILABLE.code


@pytest.mark.parametrize("status", [302, 401])
async def test_an_oversized_non_200_answer_is_judged_by_its_status(status):
    """Copilot on #25: only a 200 needs a body, so an oversized refusal stays a refusal rather
    than turning retryable because of its length."""
    def handler(request):
        return _streamed(status, content=b"x" * (128 * 1024))

    _, client = _client(handler)
    with pytest.raises(BakoboError) as caught:
        await client.subscribe(NONCE)
    assert caught.value.code == errors.REGISTRAR_REFUSED.code


async def test_an_oversized_204_still_unsubscribes():
    def handler(request):
        return _streamed(204, content=b"x" * (128 * 1024))

    _, client = _client(handler)
    await client.unsubscribe()


async def test_a_compressed_non_200_answer_is_judged_by_its_status():
    """Copilot on #25: the encoding refusal is for a body heti would read, which only a 200 has."""
    def handler(request):
        status = 401 if request.method == "POST" else 204
        return _streamed(status, content=b"\x1f\x8b", headers={"Content-Encoding": "gzip"})

    _, client = _client(handler)
    with pytest.raises(BakoboError) as caught:
        await client.subscribe(NONCE)
    assert caught.value.code == errors.REGISTRAR_REFUSED.code
    await client.unsubscribe()
