"""The Observer: judges every pushed chain itself, keeps order, recovers from gaps, and serves a
verifier over loopback (@4fgkgc3t, @0yw7j8jp, @9xdqkfzx)."""

import asyncio
import base64
import json

import fiki
import httpx
import pytest

from heti.anchored import produce
from heti.anchored.produce import errors
from heti.anchored.produce.observed import RegistrySource
from heti.observer.server import ObserverServer
from heti.observer.service import Observer
from heti.observer.store import ObserverStore

from .test_registries import ATTRS, SCHEMA_RAW

NONE = dict(witnesses=(), toad=0)


class FakeRegistrar:
    """Records what the Observer asks of its Registrar."""

    def __init__(self):
        self.calls = []

    async def subscribe(self):
        self.calls.append("subscribe")

    async def unsubscribe(self):
        self.calls.append("unsubscribe")


def _head(regid, issuer, chain):
    return {"registry": regid, "issuer": issuer, "digest": chain.hex()[:64],
            "chain": base64.b64encode(chain).decode(), "kel": base64.b64encode(b"k").decode()}


def _batch(number, heads=(), *, full=False):
    return {"registrar": "BRegistrar", "number": number, "full": full,
            "window_end": "2026-11-17T10:00:00+00:00", "heads": list(heads)}


@pytest.fixture
async def world(home, passcode, tmp_path):
    """One lockbox plays issuer and Observer, so the issuer's KEL needs no gathering here."""
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0) as box:
        issuer = await box.mint(**NONE)
        schema = box.learn_schema(raw=SCHEMA_RAW)
        registry = await issuer.create_registry()
        issuance = await registry.issue(schema=schema, attributes=ATTRS, issuee=issuer.aid)
        store = ObserverStore(tmp_path / "observer" / "observer.sqlite3")
        registrar = FakeRegistrar()
        observer = Observer(store=store, lockbox=box, registrar=registrar, recency=60)
        yield box, issuer, registry, issuance, store, registrar, observer
        store.close()


async def test_a_full_first_batch_is_judged_and_kept(world):
    box, issuer, registry, issuance, store, _, observer = world
    report = await observer.receive(_batch(1, [_head(registry.regid, issuer.aid,
                                                     issuance.chain)], full=True), now=100.0)
    assert report == {"kept": [registry.regid], "refused": {}}
    assert store.held(registry.regid) == issuance.chain
    assert store.sequence() == (1, 100.0, False)


async def test_a_revocation_extends_the_head_and_a_late_older_chain_is_refused(world):
    box, issuer, registry, issuance, store, _, observer = world
    await observer.receive(_batch(1, [_head(registry.regid, issuer.aid, issuance.chain)],
                                  full=True), now=100.0)
    revoked = await registry.revoke(said=issuance.said)
    await observer.receive(_batch(2, [_head(registry.regid, issuer.aid, revoked.chain)]),
                           now=105.0)
    late = await observer.receive(_batch(3, [_head(registry.regid, issuer.aid,
                                                   issuance.chain)]), now=110.0)
    assert late["refused"] == {registry.regid: "stale"}, "truncation never replaces a head"
    assert store.held(registry.regid) == revoked.chain


async def test_the_regression_is_refused_after_a_restart_too(world, tmp_path):
    box, issuer, registry, issuance, store, registrar, observer = world
    revoked = await registry.revoke(said=issuance.said)
    await observer.receive(_batch(1, [_head(registry.regid, issuer.aid, revoked.chain)],
                                  full=True), now=100.0)
    store.close()
    reopened = ObserverStore(tmp_path / "observer" / "observer.sqlite3")
    try:
        again = Observer(store=reopened, lockbox=box, registrar=registrar, recency=60)
        report = await again.receive(_batch(2, [_head(registry.regid, issuer.aid,
                                                      issuance.chain)]), now=105.0)
        assert report["refused"] == {registry.regid: "stale"}
        assert reopened.held(registry.regid) == revoked.chain
    finally:
        reopened.close()


async def test_a_chain_that_does_not_verify_is_refused_and_nothing_is_kept(world):
    box, issuer, registry, issuance, store, _, observer = world
    other = await issuer.create_registry()
    mixed = registry.chain() + other.chain()[len(produce_genus()):]
    report = await observer.receive(_batch(1, [_head(registry.regid, issuer.aid, mixed)],
                                           full=True), now=100.0)
    assert registry.regid in report["refused"]
    assert report["refused"][registry.regid].startswith("e.")
    assert store.held(registry.regid) is None


async def test_a_head_whose_issuer_kel_is_unknown_is_refused(world, home, passcode, tmp_path):
    box, issuer, registry, issuance, store, registrar, _ = world
    with produce.Lockbox.create(path=str(tmp_path / "stranger"), passcode=passcode,
                                timeout=8.0) as stranger_box:
        stranger = Observer(store=store, lockbox=stranger_box, registrar=registrar, recency=60)
        report = await stranger.receive(_batch(1, [_head(registry.regid, issuer.aid,
                                                         issuance.chain)], full=True),
                                        now=100.0)
    assert report["refused"] == {registry.regid: errors.MISSING_KEL.code}


async def test_a_gap_opens_triggers_unsubscribe_then_subscribe_and_closes_on_a_full_batch(world):
    box, issuer, registry, issuance, store, registrar, observer = world
    await observer.receive(_batch(1, full=True), now=100.0)
    await observer.receive(_batch(3), now=110.0)
    assert store.sequence()[2] is True
    assert registrar.calls == ["unsubscribe", "subscribe"]
    assert store.sequence()[0] == 0, "a new subscription starts again at 1"
    await observer.receive(_batch(1, [_head(registry.regid, issuer.aid, issuance.chain)],
                                  full=True), now=120.0)
    assert store.sequence() == (1, 120.0, False)


class DownRegistrar(FakeRegistrar):
    async def unsubscribe(self):
        self.calls.append("unsubscribe")
        raise errors.REGISTRAR_UNAVAILABLE(url="http://127.0.0.1:1", cause="ConnectError")


async def test_a_registrar_down_during_recovery_leaves_the_gap_open_and_says_so(world):
    *_, store, _, observer = world
    observer.registrar = DownRegistrar()
    report = await observer.receive(_batch(2), now=100.0)
    assert report == {"gap": True, "recovering": errors.REGISTRAR_UNAVAILABLE.code}
    assert store.sequence()[2] is True


async def test_resync_asks_again_only_while_a_gap_is_open(world):
    box, issuer, registry, issuance, store, registrar, observer = world
    assert await observer.resync() == "resubscribed"
    assert registrar.calls == ["unsubscribe", "subscribe"]
    await observer.receive(_batch(1, full=True), now=100.0)
    assert await observer.resync() is None
    assert registrar.calls == ["unsubscribe", "subscribe"]
    observer.registrar = DownRegistrar()
    store.open_gap()
    assert await observer.resync() == errors.REGISTRAR_UNAVAILABLE.code


async def test_a_first_batch_that_is_not_full_does_not_close_the_gap(world):
    *_, store, registrar, observer = world
    await observer.receive(_batch(1, full=False), now=100.0)
    assert store.sequence()[2] is True
    assert registrar.calls == ["unsubscribe", "subscribe"]


async def test_a_replayed_older_batch_is_ignored_without_opening_a_gap(world):
    *_, store, registrar, observer = world
    await observer.receive(_batch(1, full=True), now=100.0)
    await observer.receive(_batch(2), now=105.0)
    assert await observer.receive(_batch(2), now=106.0) == {"ignored": "old"}
    assert store.sequence() == (2, 105.0, False)
    assert registrar.calls == []


async def test_the_store_holds_no_credential_body_and_no_holder(world, tmp_path):
    """What the Observer holds is the public registry. An unblinded upd names its credential's
    SAID, as every verifier sees too, so the SAID is there; the credential's body, its attribute
    values and the holder's AID are not (@0yw7j8jp). A blinded (bup) registry hides the SAID."""
    box, issuer, registry, _, store, _, observer = world
    holder = await box.mint(**NONE)
    schema = box.learn_schema(raw=SCHEMA_RAW)
    other = await issuer.create_registry()
    issuance = await other.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    await observer.receive(_batch(1, [_head(other.regid, issuer.aid, issuance.chain)],
                                  full=True), now=100.0)
    raw = b"".join(path.read_bytes() for path in (tmp_path / "observer").iterdir()
                   if path.is_file())
    assert store.held(other.regid) == issuance.chain
    assert holder.aid.encode() not in raw, "the holder's AID is not in the store"
    for value in ATTRS.values():
        assert str(value).encode() not in raw, "no attribute value is in the store"
    assert issuance.acdc not in raw, "the credential itself is not in the store"


# --- the HTTP surface: a signed batch in, a registry read out ---------------------------------

@pytest.fixture
async def served(world):
    box, issuer, registry, issuance, store, registrar, observer = world
    key = fiki.Key.generate()
    server = ObserverServer(observer=observer, registrar_aid=key.aid, host="127.0.0.1", port=0,
                            max_age=60)
    server.start()
    try:
        yield server, key, world
    finally:
        server.stop()


async def _post_batch(server, key, batch, *, sign=True, raw=None):
    body = raw if raw is not None else json.dumps(batch).encode()
    headers = fiki.sign_request(key=key, method="POST", url=server.callback, body=body) \
        if sign else {}
    async with httpx.AsyncClient(timeout=10) as client:
        return await client.post(server.callback, content=body,
                                 headers={**headers, "Content-Type": "application/json"})


async def test_a_signed_batch_is_received_and_a_verifier_reads_it(served):
    server, key, (box, issuer, registry, issuance, *_) = served
    answer = await _post_batch(server, key, _batch(1, [_head(registry.regid, issuer.aid,
                                                             issuance.chain)], full=True))
    assert answer.status_code == 204
    verdict = await box.verify_current_acdc(acdc=issuance.acdc,
                                            source=RegistrySource(server.url),
                                            freshness=30, recency=60)
    assert verdict.state == "issued"


async def test_a_batch_not_signed_by_the_pinned_registrar_is_refused(served):
    server, _, world = served
    for signer, sign in ((fiki.Key.generate(), True), (fiki.Key.generate(), False)):
        answer = await _post_batch(server, signer, _batch(1, full=True), sign=sign)
        assert (answer.status_code, answer.json()["code"]) == (401, errors.BATCH_UNAUTHENTICATED.code)
    assert world[4].sequence() == (0, None, True)


@pytest.mark.parametrize("raw", [b"not json", b"[1]", b'{"number": "one"}',
                                 b'{"number": 1, "full": true, "heads": [{"chain": 5}]}',
                                 b'{"number": 1, "full": "yes", "heads": []}'])
async def test_a_malformed_batch_is_refused(served, raw):
    server, key, _ = served
    answer = await _post_batch(server, key, None, raw=raw)
    assert (answer.status_code, answer.json()["code"]) == (400, errors.BATCH_MALFORMED.code)


async def test_an_old_batch_is_answered_as_already_seen(served):
    server, key, _ = served
    await _post_batch(server, key, _batch(1, full=True))
    answer = await _post_batch(server, key, _batch(1, full=True))
    assert (answer.status_code, answer.json()["code"]) == (409, errors.BATCH_OLD.code)


async def test_the_read_of_an_unknown_registry_is_404_and_only_get_and_post_exist(served):
    server, *_ = served
    async with httpx.AsyncClient(timeout=10) as client:
        unknown = await client.get(f"{server.url}/v1/observer/registry/EUnknown")
        assert (unknown.status_code, unknown.json()["code"]) == (
            404, errors.OBSERVED_REGISTRY_UNKNOWN.code)
        assert (await client.get(f"{server.url}/elsewhere")).status_code == 404
        assert (await client.post(f"{server.url}/elsewhere")).status_code == 404
        assert (await client.put(f"{server.url}/v1/observer/batch")).status_code == 405


async def test_an_oversized_batch_is_refused_unread(served, monkeypatch):
    from heti.observer import server as module
    monkeypatch.setattr(module, "MAX_BATCH", 10)
    server, key, _ = served
    answer = await _post_batch(server, key, _batch(1, full=True))
    assert (answer.status_code, answer.json()["code"]) == (400, errors.BATCH_MALFORMED.code)


def produce_genus():
    from keri.core import Counter
    from keri.kering import Version
    return bytes(Counter.makeGVC(version=Version))


async def test_a_chain_sent_under_another_registrys_name_is_refused(world):
    box, issuer, registry, issuance, store, _, observer = world
    report = await observer.receive(_batch(1, [_head("EOther", issuer.aid, issuance.chain)],
                                           full=True), now=100.0)
    assert report == {"kept": [], "refused": {"EOther": errors.BATCH_MALFORMED.code}}
    assert store.held(registry.regid) is None


async def _raw(server, request: bytes) -> bytes:
    reader, writer = await asyncio.open_connection(server.host, server.port)
    writer.write(request)
    await writer.drain()
    answer = await reader.read()
    writer.close()
    return answer


async def test_an_unreadable_length_or_request_line_is_a_coded_refusal(served):
    server, *_ = served
    length = await _raw(server, b"POST /v1/observer/batch HTTP/1.1\r\nHost: x\r\n"
                                b"Content-Length: many\r\nConnection: close\r\n\r\n")
    assert length.startswith(b"HTTP/1.0 400") and errors.BATCH_MALFORMED.code.encode() in length
    garbage = await _raw(server, b"GET / HTTP/1.1 extra\r\n\r\n")
    # A request line http.server cannot parse gets an HTTP/0.9-style answer: the body alone.
    assert errors.BATCH_MALFORMED.code.encode() in garbage
