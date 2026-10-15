"""Reading key history from the enterprise's own watcher (@58m9nwx0, @w3r5nk's phase 2).

RemoteWatcher is the consume half's client for bakobo/watcher's v1 read. It sits behind the same
one-method port as WitnessWatcher, so everything downstream of a Segment is unchanged; what it adds
is the watcher's signature over each answer, bound to a nonce heti chose, and the ages a verifier
measures recency from (watcher @05q2kqc4, @8zlvnr79). Tested against a double that signs the way the
real service does, because what is checked is that heti speaks the watcher's contract.
"""

from types import SimpleNamespace

import fiki
import pytest

from heti.anchored import consume
from heti.anchored.consume import Watcher
from heti.anchored.consume.resolve import genusify
from heti.testing import Baseline
from watcher_double import WatcherDouble


def _code(code):
    return SimpleNamespace(code=code)


UNAVAILABLE = _code("e.env.watcher.unavailable.r")
UNAUTHENTICATED = _code("e.id.invalid.watcher.f")
UNWATCHED = _code("e.state.missing.watch.f")
PENDING = _code("e.state.pending.poll.r")
DUPLICITY = _code("e.state.conflict.duplicity.f")


@pytest.fixture(scope="module")
def kel():
    return Baseline.inception(witnesses=3, tally=2).interact().rotate()


@pytest.fixture
def client_key():
    return fiki.Key.generate()


@pytest.fixture
def double(client_key):
    running = WatcherDouble(clients=(client_key.aid,)).start()
    yield running
    running.stop()


def _remote(double, client_key, **overrides):
    return consume.RemoteWatcher(url=overrides.pop("url", double.url),
                                 aid=overrides.pop("aid", double.aid), key=client_key,
                                 **overrides)


def test_a_remote_watcher_satisfies_the_port(double, client_key):
    assert isinstance(_remote(double, client_key), Watcher)


def test_its_source_is_the_watcher_it_is_pinned_to(double, client_key):
    assert _remote(double, client_key).aid == double.aid


def test_construction_is_keyword_only(double, client_key):
    with pytest.raises(TypeError):
        consume.RemoteWatcher(double.url, double.aid, client_key)


async def test_it_returns_the_watchers_kel_as_one_segment(double, client_key, kel):
    double.hold(kel.aid, kel.stream(), age=12.0, attempt_age=12.0)
    segment = await _remote(double, client_key).key_state(aid=kel.aid)
    assert segment.stream == genusify(kel.stream())
    assert segment.source.aid == double.aid
    assert double.asked == [kel.aid]


async def test_the_segment_carries_the_watchers_ages(double, client_key, kel):
    """Ages, not timestamps (watcher @8zlvnr79): heti adds its own round trip, never less."""
    double.hold(kel.aid, kel.stream(), age=12.0, attempt_age=3.0)
    segment = await _remote(double, client_key).key_state(aid=kel.aid)
    assert 12.0 <= segment.age < 14.0
    assert 3.0 <= segment.attempt_age < 5.0


async def test_what_it_returns_verifies(double, client_key, kel):
    double.hold(kel.aid, kel.stream())
    evidence = await consume.gather(aid=kel.aid, watchers=[_remote(double, client_key)])
    assert consume.resolve_key_state(aid=kel.aid, evidence=evidence).key_state.sn == 2


async def test_each_read_carries_a_fresh_nonce(double, client_key, kel, monkeypatch):
    import httpx

    sent = []
    send = httpx.AsyncClient.send

    async def record(client, request, *args, **kwargs):
        sent.append(request)
        return await send(client, request, *args, **kwargs)

    monkeypatch.setattr(httpx.AsyncClient, "send", record)
    double.hold(kel.aid, kel.stream())
    remote = _remote(double, client_key)
    await remote.key_state(aid=kel.aid)
    await remote.key_state(aid=kel.aid)
    nonces = [request.url.params["nonce"] for request in sent]
    assert len(set(nonces)) == 2 and all(16 <= len(nonce) <= 64 for nonce in nonces)
    assert all("signature" in request.headers for request in sent), "every read is signed"


# --- refusals the watcher signs ---

async def test_an_unenrolled_aid_refuses_by_the_watchers_own_code(double, client_key, kel,
                                                                raises_code):
    with raises_code(UNWATCHED) as caught:
        await _remote(double, client_key).key_state(aid=kel.aid)
    assert caught.value.retryable is False


async def test_a_poll_still_pending_is_retryable(double, client_key, kel, raises_code):
    double.enrol(kel.aid)
    with raises_code(PENDING) as caught:
        await _remote(double, client_key).key_state(aid=kel.aid)
    assert caught.value.retryable is True


async def test_an_aid_never_successfully_polled_is_pending(double, client_key, kel, raises_code):
    """A null age reads as never polled (watcher @8zlvnr79), which no recency can accept."""
    double.hold(kel.aid, kel.stream(), age=None, attempt_age=5.0)
    with raises_code(PENDING):
        await _remote(double, client_key).key_state(aid=kel.aid)


async def test_duplicity_at_the_watcher_is_heti_duplicity(double, client_key, kel, raises_code):
    double.refusals[kel.aid] = (409, "e.state.conflict.duplicity.f")
    with raises_code(DUPLICITY) as caught:
        await _remote(double, client_key).key_state(aid=kel.aid)
    assert caught.value.retryable is False


async def test_a_client_the_watcher_does_not_list_is_refused(kel, raises_code, client_key):
    double = WatcherDouble(clients=()).start()
    try:
        double.hold(kel.aid, kel.stream())
        with raises_code(UNAVAILABLE):
            await _remote(double, client_key).key_state(aid=kel.aid)
    finally:
        double.stop()


# --- answers heti must not believe ---

@pytest.mark.parametrize("tamper", ["unsigned", "wrong-key", "stale-nonce", "no-digest"])
async def test_an_answer_not_signed_by_the_pinned_watcher_over_this_read_is_refused(
        double, client_key, kel, raises_code, tamper):
    double.hold(kel.aid, kel.stream())
    double.tamper = tamper
    with raises_code(UNAUTHENTICATED) as caught:
        await _remote(double, client_key).key_state(aid=kel.aid)
    assert caught.value.retryable is False


async def test_an_answer_pinned_to_another_watcher_is_refused(double, client_key, kel,
                                                             raises_code):
    double.hold(kel.aid, kel.stream())
    with raises_code(UNAUTHENTICATED):
        await _remote(double, client_key, aid=fiki.Key.generate().aid).key_state(aid=kel.aid)


async def test_an_answer_about_another_aid_is_refused(double, client_key, kel, raises_code):
    double.hold(kel.aid, kel.stream())
    double.tamper = "other-aid"
    with raises_code(UNAUTHENTICATED):
        await _remote(double, client_key).key_state(aid=kel.aid)


@pytest.mark.parametrize("age", [-1.0, float("nan"), float("inf")])
async def test_an_age_that_is_not_a_finite_nonnegative_number_is_refused(
        double, client_key, kel, raises_code, age):
    double.hold(kel.aid, kel.stream(), age=age, attempt_age=0.0)
    with raises_code(UNAVAILABLE):
        await _remote(double, client_key).key_state(aid=kel.aid)


async def test_an_unreachable_watcher_is_retryable(client_key, kel, raises_code):
    remote = consume.RemoteWatcher(url="http://127.0.0.1:1", aid=fiki.Key.generate().aid,
                                   key=client_key)
    with raises_code(UNAVAILABLE) as caught:
        await remote.key_state(aid=kel.aid)
    assert caught.value.retryable is True


def test_a_malformed_pinned_aid_fails_at_construction(double, client_key):
    """At construction rather than at the first read, as RegistrySource does."""
    with pytest.raises((ValueError, fiki.FikiError)):
        consume.RemoteWatcher(url=double.url, aid="not-an-aid", key=client_key)


# --- what arrives malformed, through a client the caller supplied ---

def _signed_by(key, status, body, headers=None):
    """A transport answering every read with ``body``, signed by ``key`` over that very read."""
    import httpx

    def answer(request):
        out = dict(headers or {})
        out |= fiki.sign_response(
            key=key, status=status, headers=dict(out), body=body,
            request=fiki.Request(method="GET", url=str(request.url),
                                 headers=dict(request.headers)),
            minimum=fiki.RESPONSE_MINIMUM)
        return httpx.Response(status, headers=out, stream=httpx.ByteStream(body))

    return httpx.AsyncClient(transport=httpx.MockTransport(answer))


def _through(client, client_key, watcher_key):
    return consume.RemoteWatcher(url="http://watcher.example", aid=watcher_key.aid,
                                 key=client_key, client=client)


async def test_a_supplied_client_is_used_and_its_answer_still_verified(client_key, kel):
    import base64
    import json

    watcher_key = fiki.Key.generate()
    body = json.dumps({"aid": kel.aid, "kel": base64.b64encode(kel.stream()).decode(),
                       "state": {}, "age": 1.0, "attempt_age": 1.0, "witnesses": {}}).encode()
    async with _signed_by(watcher_key, 200, body) as client:
        segment = await _through(client, client_key, watcher_key).key_state(aid=kel.aid)
    assert segment.stream == genusify(kel.stream())


async def test_a_signed_answer_that_is_not_the_documented_shape_is_unavailable(
        client_key, kel, raises_code):
    watcher_key = fiki.Key.generate()
    async with _signed_by(watcher_key, 200, b'{"aid": "nope"}') as client:
        with raises_code(UNAVAILABLE):
            await _through(client, client_key, watcher_key).key_state(aid=kel.aid)


async def test_a_signed_refusal_whose_body_is_not_json_is_unavailable(
        client_key, kel, raises_code):
    watcher_key = fiki.Key.generate()
    async with _signed_by(watcher_key, 500, b"upstream fell over") as client:
        with raises_code(UNAVAILABLE) as caught:
            await _through(client, client_key, watcher_key).key_state(aid=kel.aid)
    assert caught.value.retryable is True


async def test_a_compressed_answer_is_refused_unread(client_key, kel, raises_code):
    watcher_key = fiki.Key.generate()
    async with _signed_by(watcher_key, 200, b"\x1f\x8b",
                          {"Content-Encoding": "gzip"}) as client:
        with raises_code(UNAVAILABLE):
            await _through(client, client_key, watcher_key).key_state(aid=kel.aid)


async def test_an_answer_past_the_bound_is_refused_while_it_arrives(
        client_key, kel, raises_code, monkeypatch):
    from heti.anchored.consume import remote

    monkeypatch.setattr(remote, "BODY_CAP", 16)
    watcher_key = fiki.Key.generate()
    async with _signed_by(watcher_key, 200, b"x" * 64) as client:
        with raises_code(UNAVAILABLE):
            await _through(client, client_key, watcher_key).key_state(aid=kel.aid)


async def test_a_signed_refusal_whose_code_is_not_text_is_unavailable(
        client_key, kel, raises_code):
    """Signed by the pinned watcher, but not a code: a failing watcher, never a crash (hostile
    pass on heti#57)."""
    watcher_key = fiki.Key.generate()
    async with _signed_by(watcher_key, 500, b'{"code": []}') as client:
        with raises_code(UNAVAILABLE):
            await _through(client, client_key, watcher_key).key_state(aid=kel.aid)
