"""What arrives from outside is bounded before anything looks at it (`this.i` @43yrwwmz).

heti checks what bytes *mean* with real rigour — an OOBI's replies are verified against the
inception event and unverified content is dropped, a schema's SAID must reproduce from its own
bytes, a seal's shape is checked against the four KERI defines — and none of that runs until the
bytes are in memory. So the first question a door has to answer is how many of them there are.

Three doors. ``_fetch`` GETs a URL a stranger chose; ``_read_bytes`` opens a file a person named,
whose contents a counterparty may well have written; and the home lock reads the record another
program left saying who it is (@43f5l56f).

The first two carry the same rule and the same number. The third carries the rule and a different
number on purpose, and the section at the bottom says why.

**The bound is a flood guard, not a protocol opinion.** It sits well above any real payload — the
largest legitimate answer is a witness replaying an identifier's whole history with its receipts,
and an identifier with ten thousand events is still an order of magnitude inside it. What it stops
is the case where the answer is arbitrarily large, which no semantic check downstream can help
with, because none of them have happened yet.

**It stops while reading, rather than checking a length afterwards.** ``Content-Length`` is chosen
by the same party as the body, may lie, and is absent altogether on a chunked response — so a
check against it protects nothing while looking as though it does. The rows below therefore serve
an oversized body *without* a truthful length, which is the case a header check would miss.

The mechanism is exercised against a small bound rather than the shipped one, so a test moves
kilobytes instead of megabytes; the shipped value gets a row of its own.
"""

import pytest

from heti.anchored import produce
from heti.anchored.produce import errors, locking, lockbox as boxing

from .witnesses import CANNED, Pool


@pytest.fixture
async def pool():
    running = await Pool(count=1).start()
    try:
        yield running
    finally:
        await running.stop()


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        yield opened


# --- the shipped bound ---------------------------------------------------------------------


def test_the_bound_is_generous_enough_for_any_real_key_history():
    """Stated as a row because the number is the whole of the decision: too small and heti
    refuses identifiers that are merely long, too large and it is not a guard at all.

    A KERI event runs to hundreds of bytes and its receipts add a little per witness, so an
    identifier with ten thousand events and five witnesses is a few tens of megabytes at the
    outside — and such an identifier does not exist. The bound is above that and far below what
    would trouble the process holding it.
    """
    assert boxing.FETCH_CAP >= 16 * 1024 * 1024
    assert boxing.FETCH_CAP <= 128 * 1024 * 1024


# --- the fetch door ------------------------------------------------------------------------


async def test_an_answer_past_the_bound_is_refused(box, pool, monkeypatch):
    """The case that motivated this: a URL a person pasted, answering with more than heti will
    hold. Nothing has been written when it raises."""
    monkeypatch.setattr(boxing, "FETCH_CAP", 4096)
    aid = pool.aids[0]
    pool.set(aid, CANNED, body=b"x" * 65536)

    with pytest.raises(errors.BakoboError) as caught:
        await box.learn_witness(oobi=pool.oobi(aid))

    assert errors.OVERSIZE.code in str(caught.value)


async def test_the_refusal_says_how_much_heti_will_hold(box, pool, monkeypatch):
    """A bound nobody can see is a bound nobody can work with, and the number is the one fact
    that makes the refusal actionable."""
    monkeypatch.setattr(boxing, "FETCH_CAP", 4096)
    aid = pool.aids[0]
    pool.set(aid, CANNED, body=b"x" * 65536)

    with pytest.raises(errors.BakoboError) as caught:
        await box.learn_witness(oobi=pool.oobi(aid))

    assert "4096" in str(caught.value)


async def test_the_refusal_is_permanent_rather_than_retryable(box, pool, monkeypatch):
    """A server that sent too much will send too much again. Saying "try again" would be false
    comfort, and the retryability line is part of the error standard rather than decoration."""
    monkeypatch.setattr(boxing, "FETCH_CAP", 4096)
    aid = pool.aids[0]
    pool.set(aid, CANNED, body=b"x" * 65536)

    with pytest.raises(errors.BakoboError) as caught:
        await box.learn_witness(oobi=pool.oobi(aid))

    assert caught.value.code.endswith(".f"), "permanent, in the code's own disposition"


async def test_an_answer_inside_the_bound_is_untouched(box, pool):
    """The bound is a guard and not a filter: a witness that answers normally is learned
    exactly as it was before any of this existed."""
    aid = pool.aids[0]

    learned = await box.learn_witness(oobi=pool.oobi(aid))

    assert learned == aid


async def test_a_body_exactly_at_the_bound_is_accepted(box, pool, monkeypatch):
    """Off-by-one, stated: the bound is the most heti will hold rather than the least it will
    refuse. Nothing here parses, so the refusal that follows is about the bytes' meaning and
    proves the size check let them through."""
    monkeypatch.setattr(boxing, "FETCH_CAP", 4096)
    aid = pool.aids[0]
    pool.set(aid, CANNED, body=b"x" * 4096)

    with pytest.raises(errors.BakoboError) as caught:
        await box.learn_witness(oobi=pool.oobi(aid))

    assert errors.OVERSIZE.code not in str(caught.value)


# --- the file door -------------------------------------------------------------------------


def test_a_file_past_the_bound_is_refused(tmp_path):
    """A ceremony artifact a counterparty wrote, or a path somebody mistyped onto something
    enormous. The same rule, because the same thing is true: nothing has looked at it yet."""
    from heti.tui import commands

    path = tmp_path / "grant.cesr"
    path.write_bytes(b"x" * 65536)

    with pytest.raises(errors.BakoboError) as caught:
        commands._read_bytes(str(path), cap=4096)

    assert errors.OVERSIZE.code in str(caught.value)
    assert "4096" in str(caught.value)


def test_a_file_inside_the_bound_is_read_whole(tmp_path):
    from heti.tui import commands

    path = tmp_path / "grant.cesr"
    path.write_bytes(b"x" * 100)

    assert commands._read_bytes(str(path)) == b"x" * 100


def test_the_file_bound_is_the_same_order_as_the_fetch_one(tmp_path):
    """One rule at both doors. A ceremony artifact is smaller than a key history in practice,
    and picking a second number would be inventing a distinction nobody needs."""
    from heti.tui import commands

    assert commands.READ_CAP == boxing.FETCH_CAP


# --- the holder door -------------------------------------------------------------------------


def test_a_holder_record_past_the_bound_tells_the_refusal_nothing(home, passcode, raises_code, recovery):
    """The third door, and the one whose bound is a different KIND of number.

    The other two guard against an answer that is arbitrarily large, so their bound sits far above
    any real payload and is a flood guard. This one reads a record heti itself wrote, in a shape
    heti itself fixed, so its bound is that shape's own size — anything longer is not a long
    holder record, it is not a holder record. Bounded all the same, because anything on the
    machine can write that file and @43yrwwmz admits no door that skips the question.

    The refusal survives the oversized record and loses only the name, which is the fail-closed
    direction: the lock is the mechanism and the record is a courtesy.
    """
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery):
        pass

    from .test_lockbox import held

    with held(home, record=b"4821 " + b"x" * (locking.RECORD_CAP * 2) + b"\n"):
        with raises_code(errors.LOCKBOX_HELD) as caught:
            produce.Lockbox.open(path=home, passcode=passcode)

    assert "another program on this machine" in str(caught.value)
    assert "xxxx" not in str(caught.value), "nothing from an oversized record reaches the screen"


def test_the_holder_bound_is_not_the_other_two(home):
    """Stated as a row so the difference is deliberate rather than an oversight. A door bounding a
    fixed-shape record heti wrote has no business carrying the flood guard's number."""
    assert locking.RECORD_CAP < boxing.FETCH_CAP


# --- the harness's own port race (tick 52jp) ------------------------------------------------


async def test_a_witness_that_loses_the_port_race_tries_again(home, passcode, monkeypatch):
    """The suite runs several processes at once, so two of them can be handed the same free port
    between the check and the bind — and the failure surfaces at fixture setup naming a port,
    which reads like a broken test rather than contention.

    Arranged here rather than raced: the first bind refuses, and the pool is expected to come up
    anyway on a fresh pair of numbers.
    """
    from keri.app import indirecting

    from . import witnesses as harness

    real = indirecting.setupWitness
    refusals = {"left": 1}

    def once_refusing(**given):
        if refusals["left"]:
            refusals["left"] -= 1
            raise RuntimeError(f"cannot create http server on port {given['httpPort']}")
        return real(**given)

    monkeypatch.setattr(indirecting, "setupWitness", once_refusing)

    running = await harness.Pool(count=1).start()
    try:
        assert refusals["left"] == 0, "the refusal really did fire"
        assert running.aids, "and the pool came up regardless"
    finally:
        await running.stop()


async def test_a_witness_that_can_never_bind_gives_up_rather_than_looping(home, passcode,
                                                                          monkeypatch):
    """A box genuinely out of ports is a different thing from contention, and the harness has to
    stop rather than spin."""
    from keri.app import indirecting

    from . import witnesses as harness

    def always_refusing(**given):
        raise RuntimeError("cannot create http server on any port")

    monkeypatch.setattr(indirecting, "setupWitness", always_refusing)

    with pytest.raises(RuntimeError):
        await harness.Pool(count=1).start()


async def test_an_encoded_answer_is_refused_rather_than_decoded():
    """``FETCH_CAP`` counts bytes as they arrive, and decoding a compressed answer counts bytes heti
    manufactured itself, so one small gzip could expand far past the bound. heti asks for identity
    encoding and treats any other as an answer it cannot use."""
    import gzip
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    packed = gzip.compress(b"x" * 65536)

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
    try:
        with pytest.raises(errors.BakoboError) as caught:
            await boxing._fetch(f"http://127.0.0.1:{server.server_port}/oobi", 5.0)
        assert caught.value.code == errors.OOBI_UNANSWERED.code
        assert "DecodingError" in str(caught.value)
    finally:
        server.shutdown()

