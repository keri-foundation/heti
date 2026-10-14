"""verify_current_acdc answers from a local Observer and nothing else (@347crmn4, @9xdqkfzx).

The Observer here is a stub HTTP server serving what an Observer's registry read returns, signed
the way an Observer signs it, so these rows pin the verifier's side: which answers accept, which
refuse and with what, and that the verifier asks the Observer exactly once and asks nobody else.
"""

import base64
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import fiki
import pytest

from heti.anchored import produce
from heti.anchored.produce import errors
from heti.anchored.produce.observed import _DOMAIN, RegistrySource

from . import issuing
from .test_registries import ATTRS, SCHEMA_RAW

NONE = dict(witnesses=(), toad=0)


OBSERVER_KEY = fiki.Key.generate()
"""The key the stub Observer signs with, and the AID every RegistrySource here is pinned to."""


def _signed(answer: bytes, *, key=OBSERVER_KEY) -> bytes:
    return json.dumps({"answer": base64.b64encode(answer).decode(),
                       "signature": base64.b64encode(key.sign(_DOMAIN + answer)).decode()
                       }).encode()


def _source(url):
    return RegistrySource(url=url, aid=OBSERVER_KEY.aid)


class _Stub(BaseHTTPRequestHandler):
    answers: dict = {}
    asked: list = []
    headers_out: dict = {}

    def log_message(self, *args):
        pass

    def do_GET(self):
        parts = urlsplit(self.path)
        type(self).asked.append(parts.path)
        status, document = type(self).answers.get(parts.path, (404, {"code": "unknown"}))
        if callable(document):  # a row that builds its own answer from the nonce sent
            body = document(parse_qs(parts.query)["nonce"][0])
        elif status == 200:  # a signed answer over the nonce sent, whatever it holds
            if isinstance(document, dict):
                document = {"nonce": parse_qs(parts.query)["nonce"][0], **document}
            raw = document if isinstance(document, bytes) else json.dumps(document).encode()
            body = _signed(raw)
        else:
            body = json.dumps(document).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for name, value in type(self).headers_out.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def observer():
    _Stub.answers, _Stub.asked, _Stub.headers_out = {}, [], {}
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Stub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def _serve(regid, chain, *, arrived=None, gap=False):
    _Stub.answers[f"/v1/observer/registry/{regid}"] = (200, {
        "registry": regid, "chain": base64.b64encode(chain).decode(),
        "arrived": time.time() if arrived is None else arrived, "gap": gap})


@pytest.fixture
async def issued(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
        issuer = await box.mint(**NONE)
        schema = box.learn_schema(raw=SCHEMA_RAW)
        issuance = await issuer.issue(schema=schema, attributes=ATTRS)
        yield box, issuer, issuance.regid, issuance


async def test_a_current_credential_verifies_from_the_observer_alone(issued, observer):
    box, issuer, regid, issuance = issued
    _serve(regid, issuance.chain)
    verdict = await box.verify_current_acdc(acdc=issuance.acdc, source=_source(observer),
                                            freshness=30, recency=60,
                                            blinders=issuance.blinder)
    assert verdict.state == "issued"
    assert _Stub.asked == [f"/v1/observer/registry/{regid}"], "one read, nothing else"


async def test_a_withheld_revocation_is_still_refused(issued, observer, raises_code):
    """The holder keeps an issuance-era TEL; the Observer holds the revocation. A holder who
    discloses the revocation is refused by name, and one who shows only the issuance-era
    disclosure is refused too, because that disclosure no longer covers the Observer's head."""
    box, issuer, regid, issuance = issued
    revoked = await issuer.revoke(said=issuance.said)
    _serve(regid, revoked.chain)
    with raises_code(errors.ACDC_REVOKED):
        await box.verify_current_acdc(acdc=issuance.acdc, source=_source(observer),
                                      freshness=30, recency=60,
                                      blinders=issuing.disclosures(issuer, issuance.said))
    with raises_code(errors.UNVERIFIED_BLIND):
        await box.verify_current_acdc(acdc=issuance.acdc, source=_source(observer),
                                      freshness=30, recency=60, blinders=issuance.blinder)


async def test_an_unknown_registry_is_a_named_refusal_and_fetches_nothing(issued, observer,
                                                                         raises_code):
    box, issuer, regid, issuance = issued
    with raises_code(errors.OBSERVED_REGISTRY_UNKNOWN):
        await box.verify_current_acdc(acdc=issuance.acdc, source=_source(observer),
                                      freshness=30, recency=60)
    assert _Stub.asked == [f"/v1/observer/registry/{regid}"]


async def test_a_head_older_than_the_freshness_bound_is_refused(issued, observer, raises_code):
    box, issuer, regid, issuance = issued
    _serve(regid, issuance.chain, arrived=time.time() - 100)
    with raises_code(errors.OBSERVER_STALE) as caught:
        await box.verify_current_acdc(acdc=issuance.acdc, source=_source(observer),
                                      freshness=30, recency=60)
    assert "30" in caught.value.detail


async def test_an_observer_in_a_gap_is_refused(issued, observer, raises_code):
    box, issuer, regid, issuance = issued
    _serve(regid, issuance.chain, gap=True)
    with raises_code(errors.OBSERVER_GAP):
        await box.verify_current_acdc(acdc=issuance.acdc, source=_source(observer),
                                      freshness=30, recency=60)


async def test_an_observer_that_is_down_is_a_refusal_never_an_acceptance(issued, raises_code):
    box, _, _, issuance = issued
    import socket
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        closed = probe.getsockname()[1]
    with raises_code(errors.OBSERVER_UNAVAILABLE):
        await box.verify_current_acdc(
            acdc=issuance.acdc, source=_source(f"http://127.0.0.1:{closed}"),
            freshness=30, recency=60)


@pytest.mark.parametrize("answer", [
    b"not json", [1], {"registry": "x"},
    {"chain": "!!", "arrived": 1.0, "gap": False},
    {"chain": "", "arrived": "soon", "gap": False},
    {"chain": "", "arrived": 1.0, "gap": "no"},
])
async def test_a_malformed_observer_answer_is_a_refusal(issued, observer, raises_code, answer):
    box, issuer, regid, issuance = issued
    if isinstance(answer, dict):
        answer = {"registry": regid, **answer}
    _Stub.answers[f"/v1/observer/registry/{regid}"] = (200, answer)
    with raises_code(errors.OBSERVER_UNAVAILABLE):
        await box.verify_current_acdc(acdc=issuance.acdc, source=_source(observer),
                                      freshness=30, recency=60)


async def test_an_answer_about_another_registry_is_a_refusal(issued, observer, raises_code):
    box, issuer, regid, issuance = issued
    _Stub.answers[f"/v1/observer/registry/{regid}"] = (200, {
        "registry": "Eother", "chain": base64.b64encode(issuance.chain).decode(),
        "arrived": time.time(), "gap": False})
    with raises_code(errors.OBSERVER_UNAVAILABLE):
        await box.verify_current_acdc(acdc=issuance.acdc, source=_source(observer),
                                      freshness=30, recency=60)


async def test_an_observer_error_status_is_a_refusal(issued, observer, raises_code):
    box, issuer, regid, issuance = issued
    _Stub.answers[f"/v1/observer/registry/{regid}"] = (500, {"code": "boom"})
    with raises_code(errors.OBSERVER_UNAVAILABLE):
        await box.verify_current_acdc(acdc=issuance.acdc, source=_source(observer),
                                      freshness=30, recency=60)


async def test_an_observer_answer_past_the_bound_is_refused_while_it_is_read(
        observer, monkeypatch, raises_code):
    """Tick 4jvf: the body is counted as it arrives and the read stops at MAX_ANSWER, rather than
    being taken whole and measured afterwards. Lowered here so an ordinary answer exceeds it."""
    from heti.anchored.produce import observed

    _Stub.answers["/v1/observer/registry/Ereg"] = (200, {"registry": "Ereg", "chain": "",
                                                         "arrived": 1.0, "gap": False})
    monkeypatch.setattr(observed, "MAX_ANSWER", 64)
    with raises_code(errors.OBSERVER_UNAVAILABLE) as caught:
        await _source(observer).read(regid="Ereg")
    assert "64" in caught.value.detail


async def test_an_observer_answer_that_is_not_identity_encoded_is_refused(observer, raises_code):
    """A compressed body would be counted after heti expanded it, so it is never decoded."""
    _Stub.answers["/v1/observer/registry/Ereg"] = (200, {"registry": "Ereg", "chain": "",
                                                         "arrived": 1.0, "gap": False})
    _Stub.headers_out = {"Content-Encoding": "gzip"}
    with raises_code(errors.OBSERVER_UNAVAILABLE) as caught:
        await _source(observer).read(regid="Ereg")
    assert "DecodingError" in caught.value.detail


async def test_a_credential_with_no_registry_cannot_be_current(home, passcode, observer,
                                                             raises_code, recovery):
    from keri.core import scheming
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
        issuer = await box.mint(**NONE)
        schema = box.learn_schema(raw=scheming.Schemer(sed={
            "$id": "", "type": "object", "additionalProperties": False,
            "properties": {name: {} for name in ("v", "t", "d", "i", "s", "a")},
            "required": ["v", "t", "d", "i", "s", "a"]}).raw)
        direct = await issuer.issue_direct(schema=schema, attributes=ATTRS)
        with raises_code(errors.NO_REGISTRY):
            await box.verify_current_acdc(acdc=direct.acdc, source=_source(observer),
                                          freshness=30, recency=60)
    assert _Stub.asked == []


@pytest.mark.parametrize("freshness", [None, 0, -1, float("inf"), True, "30"])
async def test_the_freshness_bound_is_the_callers_and_has_no_default(issued, observer,
                                                                    freshness):
    box, _, _, issuance = issued
    with pytest.raises(TypeError, match="freshness"):
        await box.verify_current_acdc(acdc=issuance.acdc, source=_source(observer),
                                      freshness=freshness, recency=60)


def test_a_registry_source_takes_only_a_loopback_http_url_and_a_pinned_aid(raises_code):
    for url in ("https://observer.example", "ftp://127.0.0.1:1", "http://10.0.0.1:1"):
        with raises_code(errors.OBSERVER_NOT_LOCAL):
            _source(url)
    assert _source("http://127.0.0.1:9/").url == "http://127.0.0.1:9"
    assert _source("http://localhost:9").url == "http://localhost:9"
    with pytest.raises(fiki.FikiError):
        RegistrySource(url="http://127.0.0.1:9", aid="not an AID")


def _answer(regid, chain, nonce, **changes):
    return json.dumps({"registry": regid, "chain": base64.b64encode(chain).decode(),
                       "arrived": time.time(), "gap": False, "nonce": nonce,
                       **changes}).encode()


@pytest.mark.parametrize("forge", [
    pytest.param(lambda regid, chain, nonce: _answer(regid, chain, nonce), id="unsigned"),
    pytest.param(lambda regid, chain, nonce: _signed(_answer(regid, chain, nonce),
                                                     key=fiki.Key.generate()), id="another key"),
    pytest.param(lambda regid, chain, nonce: _signed(_answer(regid, chain, "an-earlier-read")),
                 id="replayed read"),
    pytest.param(lambda regid, chain, nonce: json.dumps({"answer": "!!", "signature": ""})
                 .encode(), id="garbled envelope"),
])
async def test_anything_but_the_pinned_observer_answering_this_read_is_refused(
        issued, observer, raises_code, forge):
    """An old, genuinely anchored issuance marked current is exactly what an impostor on the
    port would serve (Codex on heti#21); none of it is believed."""
    box, issuer, regid, issuance = issued
    await issuer.revoke(said=issuance.said)
    _Stub.answers[f"/v1/observer/registry/{regid}"] = (
        200, lambda nonce: forge(regid, issuance.chain, nonce))
    with raises_code(errors.OBSERVER_UNAUTHENTICATED):
        await box.verify_current_acdc(acdc=issuance.acdc, source=_source(observer),
                                      freshness=30, recency=60)
