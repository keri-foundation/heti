"""Fetching key state from a witness, over a real HTTP round trip.

The route is keripy's own: `GET /query?typ=kel&pre=<AID>`, served on a bare falcon app with no
authenticator, returning `clonePreIter` bytes as `application/cesr` (`this.i` @pskhoz). Nothing
here holds a keystore, and nothing here touches hio — plain HTTP is asyncio natively.

Tested against a real server rather than a mocked client, because what is being checked is that
heti speaks the convention keripy serves, and a mock would only prove heti agrees with itself.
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
def witness(kel):
    """A stand-in for keripy's witness `QueryEnd`, serving the same route the same way."""
    served = {kel.aid: kel.stream()}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            url = urlparse(self.path)
            params = parse_qs(url.query)
            if url.path != "/query" or params.get("typ") != ["kel"]:
                self.send_error(400, "'typ' query param is required")
                return
            body = served.get(params.get("pre", [""])[0])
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
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_a_witness_watcher_satisfies_the_port(witness):
    assert isinstance(WitnessWatcher(aid="BWit", url=witness), Watcher)


async def test_it_fetches_the_key_history_over_http(kel, witness):
    segment = await WitnessWatcher(aid="BWit", url=witness).key_state(aid=kel.aid)
    assert segment.stream == kel.stream()
    assert segment.source.aid == "BWit"


async def test_what_it_fetched_is_first_hand(kel, witness):
    # heti opened the connection and saw what came back, so attribution is its own observation
    # and needs no endorsement to count (@hba6o7).
    segment = await WitnessWatcher(aid="BWit", url=witness).key_state(aid=kel.aid)
    assert segment.source.first_hand is True


async def test_what_it_fetched_verifies(kel, witness):
    evidence = await gather(aid=kel.aid, watchers=[WitnessWatcher(aid="BWit", url=witness)])
    verdict = resolve_key_state(aid=kel.aid, evidence=evidence)
    assert verdict.key_state.sn == 2
    assert verdict.agreement.agreed == ("BWit",)


async def test_the_posture_is_a_set_of_them_rather_than_one_component(kel, witness):
    """@oiuds2 in code: a watcher is a posture toward evidence, and pooling is what takes it."""
    evidence = await gather(aid=kel.aid, watchers=[
        WitnessWatcher(aid="BOne", url=witness), WitnessWatcher(aid="BTwo", url=witness),
    ])
    assert [part.source.aid for part in evidence.parts] == ["BOne", "BTwo"]


async def test_an_identifier_the_witness_does_not_hold_is_silence_not_a_crash(kel, witness):
    other = Baseline.inception(salt=b"unknown-to-this!")
    with pytest.raises(Exception) as caught:
        await gather(aid=other.aid, watchers=[WitnessWatcher(aid="BWit", url=witness)])
    assert caught.value.code == errors.WATCHER_TIMEOUT.code, (
        "nobody answered, which is the one case with nothing to judge"
    )


async def test_a_witness_that_is_not_there_is_silence_too(kel, witness):
    evidence = await gather(aid=kel.aid, watchers=[
        WitnessWatcher(aid="BGone", url="http://127.0.0.1:1"),
        WitnessWatcher(aid="BWit", url=witness),
    ])
    assert evidence.silent == ("BGone",)
    assert len(evidence.parts) == 1


async def test_a_caller_may_supply_a_client_to_reuse(kel, witness):
    """A session fetching from many witnesses should not open a connection pool per request."""
    import httpx

    async with httpx.AsyncClient() as client:
        watcher = WitnessWatcher(aid="BWit", url=witness, client=client)
        first = await watcher.key_state(aid=kel.aid)
        second = await watcher.key_state(aid=kel.aid)
    assert first.stream == second.stream == kel.stream()
