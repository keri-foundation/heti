"""Fetching key state from a witness, over a real HTTP round trip.

Two routes, both keripy's own and both unauthenticated on the same bare falcon app, and heti asks
them in order (`this.i` @pskhoz, @9ffgeyjj):

- `GET /oobi/<aid>/witness/<eid>` — `hab.replay`, which begins with a recursive `db.cloneDelegation`
  and so carries a delegated identifier's whole chain, root-first. Asked first, because it is the
  only one that can establish a delegated AID at all.
- `GET /query?typ=kel&pre=<AID>` — `clonePreIter`. Asked when the first answers 404, which keripy's
  OOBI end does whenever the latest event is not yet fully witnessed.

Nothing here holds a keystore, and nothing here touches hio — plain HTTP is asyncio natively.
Tested against a real server rather than a mocked client, because what is being checked is that heti
speaks the convention keripy serves, and a mock would only prove heti agrees with itself.
"""

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from heti.anchored import errors
from heti.anchored.consume import Watcher, WitnessWatcher, gather, resolve_key_state
from heti.testing import Baseline


@pytest.fixture(scope="module")
def kel():
    return Baseline.inception(witnesses=3, tally=2).interact().rotate()


@pytest.fixture(scope="module")
def chain():
    return Baseline.inception(witnesses=1, tally=1).delegate()


@pytest.fixture
def witness(kel, chain):
    """A stand-in for keripy's witness, serving both routes the way keripy's own ends do.

    `oobi` holds what `hab.replay` would serve — for a delegated AID, the chain root-first — and
    `query` holds what `clonePreIter` would, which for the same AID is the subject's KEL alone. That
    difference is the whole reason the route moved, so the fixture has to reproduce it rather than
    serve one body from both paths.

    `withheld` is the case measured against real keripy: the OOBI end 404s an identifier whose
    latest event is not yet fully witnessed, while the query end serves it.
    """
    served = {
        "oobi": {kel.aid: kel.stream(), chain.aid: chain.stream()},
        "query": {kel.aid: kel.stream(), chain.aid: chain.unapproved().stream()},
        "withheld": set(),
    }

    asked = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append(self.path)
            url = urlparse(self.path)
            params = parse_qs(url.query)
            parts = [part for part in url.path.split("/") if part]
            if parts[:1] == ["oobi"]:
                aid = parts[1] if len(parts) > 1 else ""
                body = None if aid in served["withheld"] else served["oobi"].get(aid)
            elif url.path == "/query" and params.get("typ") == ["kel"]:
                body = served["query"].get(params.get("pre", [""])[0])
            else:
                self.send_error(400, "'typ' query param is required")
                return
            if body is None:
                self.send_error(404, "unknown identifier")
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/cesr")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass  # keep the suite's output the suite's

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    server.served = served
    server.asked = asked
    yield server
    server.shutdown()


@pytest.fixture
def url(witness):
    return f"http://127.0.0.1:{witness.server_port}"


def test_a_witness_watcher_satisfies_the_port(url):
    assert isinstance(WitnessWatcher(aid="BWit", url=url), Watcher)


async def test_it_fetches_the_key_history_over_http(kel, url):
    segment = await WitnessWatcher(aid="BWit", url=url).key_state(aid=kel.aid)
    assert segment.stream == kel.stream()
    assert segment.source.aid == "BWit"


async def test_what_it_fetched_is_first_hand(kel, url):
    # heti opened the connection and saw what came back, so attribution is its own observation
    # and needs no endorsement to count (@hba6o7).
    segment = await WitnessWatcher(aid="BWit", url=url).key_state(aid=kel.aid)
    assert segment.source.first_hand is True


async def test_what_it_fetched_verifies(kel, url):
    evidence = await gather(aid=kel.aid, watchers=[WitnessWatcher(aid="BWit", url=url)])
    verdict = resolve_key_state(aid=kel.aid, evidence=evidence)
    assert verdict.key_state.sn == 2
    assert verdict.agreement.agreed == ("BWit",)


async def test_the_posture_is_a_set_of_them_rather_than_one_component(kel, url):
    """@oiuds2 in code: a watcher is a posture toward evidence, and pooling is what takes it."""
    evidence = await gather(aid=kel.aid, watchers=[
        WitnessWatcher(aid="BOne", url=url), WitnessWatcher(aid="BTwo", url=url),
    ])
    assert [part.source.aid for part in evidence.parts] == ["BOne", "BTwo"]


async def test_an_identifier_the_witness_does_not_hold_is_silence_not_a_crash(kel, url):
    other = Baseline.inception(salt=b"unknown-to-this!")
    with pytest.raises(Exception) as caught:
        await gather(aid=other.aid, watchers=[WitnessWatcher(aid="BWit", url=url)])
    assert caught.value.code == errors.WATCHER_TIMEOUT.code, (
        "nobody answered, which is the one case with nothing to judge"
    )


async def test_a_witness_that_is_not_there_is_silence_too(kel, url):
    evidence = await gather(aid=kel.aid, watchers=[
        WitnessWatcher(aid="BGone", url="http://127.0.0.1:1"),
        WitnessWatcher(aid="BWit", url=url),
    ])
    assert evidence.silent == ("BGone",)
    assert len(evidence.parts) == 1


async def test_a_caller_may_supply_a_client_to_reuse(kel, url):
    """A session fetching from many witnesses should not open a connection pool per request."""
    import httpx

    async with httpx.AsyncClient() as client:
        watcher = WitnessWatcher(aid="BWit", url=url, client=client)
        first = await watcher.key_state(aid=kel.aid)
        second = await watcher.key_state(aid=kel.aid)
    assert first.stream == second.stream == kel.stream()


# --- the OOBI route, and the fallback (@9ffgeyjj) ---

async def test_it_asks_the_oobi_route_first(kel, url, witness):
    """Only that route carries a delegation chain, so it is the one worth asking first."""
    await WitnessWatcher(aid="BWit", url=url).key_state(aid=kel.aid)
    assert witness.asked and witness.asked[0].startswith("/oobi/"), (
        f"expected the OOBI route first, got {witness.asked}"
    )


async def test_a_delegated_identifier_gathers_and_verifies_end_to_end(chain, url):
    """The capability the route move exists for.

    The consume half could already verify a chain a caller handed it (`@8zy2zrh3`); what it could
    not do was *fetch* one, because the query route serves `clonePreIter` and omits the delegator.
    """
    evidence = await gather(aid=chain.aid, watchers=[WitnessWatcher(aid="BWit", url=url)])
    verdict = resolve_key_state(aid=chain.aid, evidence=evidence)

    assert verdict.key_state.aid == chain.aid
    assert [state.aid for state in verdict.delegation] == [chain.delegator_aid]


async def test_a_404_from_the_oobi_route_falls_back_to_the_query_route(kel, url, witness):
    """keripy's OOBI end refuses an identifier whose latest event is not yet fully witnessed.

    Measured against real witnesses, not assumed. That is an ordinary, transient, lawful state, so
    making it ungatherable would trade a liveness regression on every identifier for a delegation
    capability — a bad bargain, and the reason the fallback is load-bearing rather than defensive.
    """
    witness.served["withheld"].add(kel.aid)

    segment = await WitnessWatcher(aid="BWit", url=url).key_state(aid=kel.aid)

    assert segment.stream == kel.stream()
    assert [path.split("?")[0] for path in witness.asked] == [f"/oobi/{kel.aid}/witness/BWit",
                                                             "/query"]


async def test_the_fallback_is_one_source_and_one_segment(kel, url, witness):
    """Two attempts to get one answer, never two answers — the source-to-bytes binding is the
    whole point of segmenting (`@4ixjgb`)."""
    witness.served["withheld"].add(kel.aid)

    evidence = await gather(aid=kel.aid, watchers=[WitnessWatcher(aid="BWit", url=url)])

    assert len(evidence.parts) == 1
    assert evidence.parts[0].source.aid == "BWit"


async def test_the_fallback_cannot_establish_a_delegated_identifier_and_says_so(chain, url,
                                                                                witness):
    """What the fallback loses is exactly what the query route never carried.

    Not hidden: the refusal names the delegator, because `@8zy2zrh3` made a missing chain legible.
    Suppressing the fallback for delegated AIDs is not available — whether an AID is delegated is a
    fact in the KEL heti is trying to obtain.
    """
    witness.served["withheld"].add(chain.aid)

    evidence = await gather(aid=chain.aid, watchers=[WitnessWatcher(aid="BWit", url=url)])
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=chain.aid, evidence=evidence)

    assert caught.value.code == errors.MISSING_KEL.code
    assert chain.delegator_aid in caught.value.detail


# --- the size of an answer, bounded while it is read (@43yrwwmz) ---


async def test_an_answer_larger_than_the_bound_is_refused_while_it_is_read(
        kel, url, monkeypatch):
    """A witness is somebody else's server, so what it sends is bounded before heti holds it.

    Read in chunks and stopped, never checked against Content-Length, exactly as the produce half's
    OOBI fetch is — the watcher is a door the first sweep missed (codex, 2026-09-26 health review).
    The mechanism runs against a small bound; the shipped value has a row of its own.
    """
    from heti.anchored.consume import witnesses

    monkeypatch.setattr(witnesses, "ANSWER_CAP", len(kel.stream()) - 1)
    with pytest.raises(Exception) as caught:
        await WitnessWatcher(aid="BWit", url=url).key_state(aid=kel.aid)
    assert caught.value.code == errors.KEL_OVERSIZE.code
    assert "BWit" in caught.value.detail


async def test_an_answer_at_the_bound_is_read_whole(kel, url, monkeypatch):
    from heti.anchored.consume import witnesses

    monkeypatch.setattr(witnesses, "ANSWER_CAP", len(kel.stream()))
    segment = await WitnessWatcher(aid="BWit", url=url).key_state(aid=kel.aid)
    assert segment.stream == kel.stream()


def test_the_shipped_bound_is_the_produce_half_s_fetch_bound():
    """One number for one rule: a key history is the largest thing either door takes."""
    from heti.anchored.consume import witnesses
    from heti.anchored.produce import lockbox

    assert witnesses.ANSWER_CAP == lockbox.FETCH_CAP == 32 * 1024 * 1024


def _compressed_witness(body: bytes):
    """A witness that gzips its answer whatever it is asked for — a bomb's shape, since what is
    held after decoding can be far larger than what crossed the wire."""
    import gzip

    packed = gzip.compress(body)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(packed)))
            self.end_headers()
            self.wfile.write(packed)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


async def test_an_encoded_404_still_falls_back_to_the_query_route(kel):
    """A refusal's body is never read, so its encoding cannot matter. A witness that gzips its 404
    page would otherwise turn a lawful fallback into silence (Copilot, PR #24)."""
    import gzip

    page = gzip.compress(b"<html>not found</html>")
    stream = kel.stream()
    asked = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append(self.path.split("?")[0])
            if self.path.startswith("/oobi/"):
                self.send_response(404)
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(page)))
                self.end_headers()
                self.wfile.write(page)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(stream)))
            self.end_headers()
            self.wfile.write(stream)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        segment = await WitnessWatcher(aid="BWit", url=f"http://127.0.0.1:{server.server_port}"
                                       ).key_state(aid=kel.aid)
        assert segment.stream == stream
        assert asked == [f"/oobi/{kel.aid}/witness/BWit", "/query"], "fell back, not skipped"
    finally:
        server.shutdown()


async def test_an_encoded_answer_is_refused_rather_than_decoded(kel):
    """The bound counts bytes as they arrive; decoding would count bytes heti manufactured. So heti
    asks for identity encoding and refuses anything else, rather than bounding the wrong quantity
    (codex, reviewing the fix above)."""
    server = _compressed_witness(kel.stream())
    try:
        with pytest.raises(Exception) as caught:
            await WitnessWatcher(aid="BWit", url=f"http://127.0.0.1:{server.server_port}"
                                 ).key_state(aid=kel.aid)
        assert "encod" in str(caught.value)
    finally:
        server.shutdown()

