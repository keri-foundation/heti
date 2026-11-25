"""The deployment's egress policy: one seam, consulted before heti reaches any address somebody
else chose (`this.i` @7kp370s5, tick 26cy).

Every host heti reaches on these paths comes from a loc-scheme reply signed by whoever controls a
witness AID, so it is the attacker's choice whenever the attacker made the keypair. heti does not
guess which hosts are safe; the deployment says, once, on the lockbox, and every path asks.

What is under guard in each row is that a refused address **never reaches the network**. A return
value cannot show that, so the relay in front of each witness counts connections from outside heti,
which is the same observation `test_courier.py` relies on.
"""

import asyncio
from urllib.parse import urlsplit

import httpx
import pytest

from heti.anchored import produce
from heti.anchored.produce import errors
from heti.anchored.produce.courier import MULTISIG, Courier

from .test_registries import SCHEMA_RAW
from .witnesses import CANNED, Pool, Relay


class Policy:
    """A deployment's policy that refuses chosen ports, and remembers every URL it was asked about."""

    def __init__(self) -> None:
        self.refused: set[int] = set()
        self.seen: list[str] = []

    def __call__(self, url: str) -> bool:
        self.seen.append(url)
        return urlsplit(url).port not in self.refused

    def refuse(self, relay) -> None:
        self.refused.add(relay.port)


@pytest.fixture
async def pool():
    running = await Pool(count=2).start()
    try:
        yield running
    finally:
        await running.stop()


@pytest.fixture
def policy():
    return Policy()


@pytest.fixture
def box(home, passcode, recovery, policy):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery,
                                egress=policy) as opened:
        yield opened


@pytest.fixture
def stranger(tmp_path, passcode, recovery):
    """Somebody else, with no policy of their own — the default, which is today's behaviour."""
    with produce.Lockbox.create(path=str(tmp_path / "stranger"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as opened:
        yield opened


def quiet(pool):
    for relay in pool.relays.values():
        relay.served = 0


async def known(party, pool):
    return tuple([await party.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])


async def introduce(stranger, pool, *, toad):
    """A witnessed facet for the other party, and the OOBI it would hand over."""
    witnesses = await known(stranger, pool)
    facet = await stranger.mint(witnesses=witnesses, toad=toad, alias="them")
    return facet, f"{pool.relays[witnesses[0]].url}oobi/{facet.aid}/witness/{witnesses[0]}"


# --- the policy itself ---

async def test_a_refused_witness_oobi_is_never_fetched(box, pool, policy, raises_code):
    """The URL the policy judges is exactly the one heti was about to GET, and nothing goes out."""
    witness = pool.aids[0]
    policy.refuse(pool.relays[witness])
    quiet(pool)

    with raises_code(errors.EGRESS_REFUSED) as caught:
        await box.learn_witness(oobi=pool.oobi(witness))

    assert pool.relays[witness].served == 0
    assert policy.seen == [pool.oobi(witness)]
    assert pool.oobi(witness) in caught.value.detail
    assert not caught.value.retryable, "the same URL under the same policy is refused again"


async def test_a_permitted_address_is_fetched_as_it_always_was(box, pool, policy):
    assert await box.learn_witness(oobi=pool.oobi(pool.aids[0])) == pool.aids[0]
    assert policy.seen == [pool.oobi(pool.aids[0])]


@pytest.mark.parametrize("answer", [1, "yes", None, False])
async def test_only_true_permits(home, passcode, recovery, pool, answer, raises_code):
    """Fail closed: a policy answering anything but ``True`` has not said yes."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery,
                                egress=lambda url: answer) as box:
        quiet(pool)
        with raises_code(errors.EGRESS_REFUSED):
            await box.learn_witness(oobi=pool.oobi(pool.aids[0]))
    assert pool.relays[pool.aids[0]].served == 0


async def test_a_policy_that_raises_sends_nothing_and_its_own_error_surfaces(
        home, passcode, recovery, pool):
    """A bug in the deployment's code is neither a refusal heti can name nor a permission."""
    def broken(url):
        raise RuntimeError("the deployment's own bug")

    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery,
                                egress=broken) as box:
        quiet(pool)
        with pytest.raises(RuntimeError, match="the deployment's own bug"):
            await box.learn_witness(oobi=pool.oobi(pool.aids[0]))
    assert pool.relays[pool.aids[0]].served == 0


async def test_open_takes_the_policy_too(home, passcode, recovery, pool, raises_code):
    """The policy belongs to the deployment, not to the store, so every open states it again."""
    produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery).close()
    with produce.Lockbox.open(path=home, passcode=passcode,
                              egress=lambda url: False) as box:
        with raises_code(errors.EGRESS_REFUSED):
            await box.learn_witness(oobi=pool.oobi(pool.aids[0]))
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        assert await box.learn_witness(oobi=pool.oobi(pool.aids[0])) == pool.aids[0]


def test_the_policy_is_keyword_only(home, passcode, recovery):
    with pytest.raises(TypeError):
        produce.Lockbox.create(home, passcode, recovery)  # noqa — the point is that it refuses


# --- redirects: the policy sees every hop because there is only one ---

async def test_a_redirect_is_never_followed(box, pool, policy, raises_code):
    """A permitted host answering 3xx must not bounce heti to a host the policy never saw.

    The target here is a real witness that would have answered, so a followed redirect would
    succeed — which is what makes its silence evidence.
    """
    witness = pool.aids[0]
    target = pool.oobi(witness)

    async def bounce(reader, writer):
        await reader.read(65536)
        writer.write(f"HTTP/1.1 302 Found\r\nLocation: {target}\r\nContent-Length: 0\r\n"
                     "Connection: close\r\n\r\n".encode())
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(bounce, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    quiet(pool)
    try:
        with raises_code(errors.OOBI_UNANSWERED):
            await box.learn_witness(oobi=f"http://127.0.0.1:{port}/oobi/{witness}/controller")
    finally:
        server.close()
        await server.wait_closed()
    assert pool.relays[witness].served == 0
    assert policy.seen == [f"http://127.0.0.1:{port}/oobi/{witness}/controller"]


def test_the_http_client_heti_builds_follows_no_redirects():
    """Every path relies on httpx's default; a client built with following on would let any
    permitted host send heti anywhere, so the default is pinned rather than assumed."""
    assert httpx.AsyncClient().follow_redirects is False


# --- a contact: the bootstrap, corroboration, and a refresh ---

async def test_a_contact_whose_only_introducer_is_refused_is_never_fetched(
        box, stranger, pool, policy, raises_code):
    _, oobi = await introduce(stranger, pool, toad=2)
    policy.refuse(pool.relays[pool.aids[0]])
    quiet(pool)

    with raises_code(errors.EGRESS_REFUSED):
        await box.add_other(oobi=oobi)
    assert pool.relays[pool.aids[0]].served == 0


async def test_corroboration_skips_a_witness_the_policy_refuses(box, stranger, pool, policy):
    """A designated witness at a refused address is asked nothing and credited nothing."""
    theirs, oobi = await introduce(stranger, pool, toad=1)
    await known(box, pool)
    policy.refuse(pool.relays[pool.aids[1]])
    quiet(pool)

    contact = await box.add_other(oobi=oobi)

    assert contact.aid == theirs.aid
    assert pool.relays[pool.aids[1]].served == 0
    assert pool.relays[pool.aids[1]].port in [urlsplit(url).port for url in policy.seen], (
        "the refused witness was put to the policy, which is how it came to be skipped")


async def test_a_refresh_passes_a_refused_introducer_and_asks_a_permitted_witness(
        box, stranger, pool, policy):
    """A policy naming the deployment's own witnesses still lets a contact introduced from
    elsewhere refresh through them."""
    theirs, oobi = await introduce(stranger, pool, toad=1)
    await known(box, pool)
    contact = await box.add_other(oobi=oobi)
    policy.refuse(pool.relays[pool.aids[0]])
    quiet(pool)

    refreshed = await contact.refresh()

    assert refreshed.sn == theirs.key_state.sn
    assert pool.relays[pool.aids[0]].served == 0
    assert pool.relays[pool.aids[1]].served > 0


async def test_a_refresh_with_every_candidate_refused_raises_the_refusal(
        box, stranger, pool, policy, raises_code):
    _, oobi = await introduce(stranger, pool, toad=1)
    await known(box, pool)
    contact = await box.add_other(oobi=oobi)
    for relay in pool.relays.values():
        policy.refuse(relay)
    quiet(pool)

    with raises_code(errors.EGRESS_REFUSED):
        await contact.refresh()
    assert all(relay.served == 0 for relay in pool.relays.values())


# --- a schema ---

async def test_a_refused_schema_oobi_is_never_fetched(box, policy, raises_code):
    from .test_schemas import SCHEMA_SAID

    host = await Relay(target=0, mode=CANNED, body=SCHEMA_RAW).start()
    try:
        policy.refuse(host)
        with raises_code(errors.EGRESS_REFUSED):
            await box.resolve_schema(oobi=f"{host.url}oobi/{SCHEMA_SAID}")
        assert host.served == 0
    finally:
        await host.stop()


# --- the courier ---

async def members(box, stranger, pool):
    witnesses = await known(box, pool)
    await known(stranger, pool)
    alice = await box.mint(witnesses=witnesses, toad=2, alias="alice")
    bob = await stranger.mint(witnesses=witnesses, toad=2, alias="bob")
    await box.add_other(oobi=bob.oobis[0], alias="bob")
    await stranger.add_other(oobi=alice.oobis[0], alias="alice")
    return alice, bob, witnesses


async def test_a_send_skips_a_refused_mailbox_and_delivers_to_the_rest(box, stranger, pool, policy):
    alice, bob, witnesses = await members(box, stranger, pool)
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                   witnesses=witnesses, toad=2)
    policy.refuse(pool.relays[witnesses[0]])
    quiet(pool)
    policy.seen.clear()

    took = await Courier(lockbox=box).send(facet=alice, recipient=bob.aid, artifact=proposal)

    assert took == (witnesses[1],)
    assert pool.relays[witnesses[0]].served == 0
    assert [urlsplit(url).port for url in policy.seen] == [
        pool.relays[witnesses[0]].port, pool.relays[witnesses[1]].port]


async def test_a_send_with_every_mailbox_refused_raises_the_refusal(
        box, stranger, pool, policy, raises_code):
    alice, bob, witnesses = await members(box, stranger, pool)
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                   witnesses=witnesses, toad=2)
    for relay in pool.relays.values():
        policy.refuse(relay)
    quiet(pool)

    with raises_code(errors.EGRESS_REFUSED):
        await Courier(lockbox=box).send(facet=alice, recipient=bob.aid, artifact=proposal)
    assert all(relay.served == 0 for relay in pool.relays.values())


async def test_a_fetch_from_a_refused_mailbox_is_never_made(box, stranger, pool, policy,
                                                           raises_code):
    alice, _, witnesses = await members(box, stranger, pool)
    policy.refuse(pool.relays[witnesses[0]])
    quiet(pool)

    with raises_code(errors.EGRESS_REFUSED):
        await Courier(lockbox=box).fetch(facet=alice, topic=MULTISIG, witness=witnesses[0])
    assert pool.relays[witnesses[0]].served == 0


# --- receipting ---

async def test_receipting_never_reaches_a_witness_the_policy_refuses(
        box, pool, policy, raises_code):
    """Raised where an unreachable witness already is, before any request goes out."""
    witnesses = await known(box, pool)
    policy.refuse(pool.relays[witnesses[1]])
    quiet(pool)
    policy.seen.clear()

    with raises_code(errors.EGRESS_REFUSED):
        await box.mint(witnesses=witnesses, toad=1, alias="mine")
    assert all(relay.served == 0 for relay in pool.relays.values())
    assert pool.relays[witnesses[1]].url.rstrip("/") in [url.rstrip("/") for url in policy.seen]


async def test_a_policy_failure_in_a_send_surfaces_rather_than_counting_as_a_refusal(
        box, stranger, pool, policy, raises_code):
    """Only the policy's refusal is passed over; anything else it raises is the deployment's own
    and propagates, even when another mailbox would have answered (hostile pass on #51)."""
    alice, bob, witnesses = await members(box, stranger, pool)
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                   witnesses=witnesses, toad=2)
    broken = pool.relays[witnesses[0]].port

    def failing(url):
        if urlsplit(url).port == broken:
            raise errors.NO_ENDPOINT(aid="the policy's own failure")
        return True

    box._egress = failing
    with raises_code(errors.NO_ENDPOINT):
        await Courier(lockbox=box).send(facet=alice, recipient=bob.aid, artifact=proposal)


# --- a lane's own requests ---

async def test_a_lane_asks_the_policy_about_every_url_it_posts_to(box, pool, policy):
    """The lane was checked once, against its base URL, then posted to paths beneath it and
    retried in the background unchecked, even after the policy changed (hostile pass on #51)."""
    from heti.anchored.produce import witnessing
    from heti.anchored.produce.lanes import _Lane, _Unreachable

    witnesses = await known(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2, alias="mine")
    message = witnessing.submission(box._hab(facet.aid), 0)
    sent = []

    def answer(request):
        sent.append(str(request.url))
        return httpx.Response(200, stream=httpx.ByteStream(b""))

    lane = _Lane(lanes=box._lanes, witness=witnesses[0], url="http://witness.invalid:9/base/")
    async with httpx.AsyncClient(transport=httpx.MockTransport(answer)) as client:
        policy.seen.clear()
        await lane._post(client, message, "/receipts")
        assert policy.seen == sent == ["http://witness.invalid:9/receipts"]

        policy.refused.add(9)  # the policy changes after the lane exists
        sent.clear()
        with pytest.raises(_Unreachable):
            await lane._post(client, message, "/receipts")
        assert sent == []


async def test_a_lane_whose_policy_raises_sends_nothing_and_stays_alive(box, pool):
    """No caller is waiting on a lane's background retry, so a policy that fails there is
    nothing sent and a retry later, never a dead lane."""
    from heti.anchored.produce import witnessing
    from heti.anchored.produce.lanes import _Lane, _Unreachable

    witnesses = await known(box, pool)
    facet = await box.mint(witnesses=witnesses, toad=2, alias="mine")
    message = witnessing.submission(box._hab(facet.aid), 0)
    sent = []

    def answer(request):
        sent.append(request)
        return httpx.Response(204, stream=httpx.ByteStream(b""))

    def failing(url):
        raise RuntimeError("the deployment's policy is down")

    box._egress = failing
    lane = _Lane(lanes=box._lanes, witness=witnesses[0], url="http://witness.invalid/")
    async with httpx.AsyncClient(transport=httpx.MockTransport(answer)) as client:
        with pytest.raises(_Unreachable):
            await lane._post(client, message, "/")
    assert sent == []


# --- a policy that blocks does not stall the event loop ---

BLOCK = 0.8
"""How long the slow policy blocks. A loop that waits on it stalls at least this long, and the
assertions allow half of it, which leaves ordinary loop work on a slow two-core CI runner (0.17 s
was seen while minting) far inside the bound and a blocked loop far outside it."""


def _slow(policy, seconds=BLOCK):
    """A deployment's policy that blocks, as Egress does on a slow name lookup."""
    import time

    def slow(url):
        time.sleep(seconds)
        return policy(url)
    return slow


async def _longest_stall(work):
    """Run ``work`` beside a 10 ms ticker and return the longest the ticker waited for the loop."""
    import time

    stalls, done = [0.0], asyncio.Event()

    async def tick():
        while not done.is_set():
            started = time.monotonic()
            await asyncio.sleep(0.01)
            stalls.append(time.monotonic() - started)

    ticker = asyncio.create_task(tick())
    await asyncio.sleep(0.02)  # the ticker is waiting on the loop before the work begins
    try:
        result = await work
    finally:
        done.set()
        await ticker
    return result, max(stalls)


async def test_a_blocking_policy_is_asked_off_the_event_loop_when_fetching(box, pool, policy):
    """The egress= protocol is synchronous, so heti calls it in a thread: a policy that resolves a
    name on the system resolver must not stall every other task (hostile pass on #55)."""
    box._egress = _slow(policy)
    witness, stall = await _longest_stall(box.learn_witness(oobi=pool.oobi(pool.aids[0])))
    assert witness == pool.aids[0]
    assert stall < BLOCK / 2


async def test_a_blocking_policy_is_asked_off_the_event_loop_when_receipting(box, pool, policy):
    witnesses = await known(box, pool)
    box._egress = _slow(policy)
    _, stall = await _longest_stall(box.mint(witnesses=witnesses, toad=2, alias="mine",
                                             timeout=30.0))
    assert stall < BLOCK / 2


async def test_a_lane_is_pointed_at_the_address_the_policy_was_asked_about(
        box, pool, policy, monkeypatch):
    """Receipting awaits the policy between reading an address and making the lane, so a second
    reading could point the lane somewhere the policy never judged (gemini on #55's fix pass)."""
    from heti.anchored.produce import lanes as laning

    witnesses = await known(box, pool)
    real, reads = laning._address, {}

    def moving(hab, witness):
        reads[witness] = reads.get(witness, 0) + 1
        url = real(hab, witness)
        return url if reads[witness] == 1 else url.replace("127.0.0.1", "localhost")

    monkeypatch.setattr(laning, "_address", moving)
    box._egress = lambda url: "localhost" not in url and policy(url)
    facet = await box.mint(witnesses=witnesses, toad=2, alias="mine", timeout=2.0)
    assert facet.key_state.sn == 0
    assert all("localhost" not in box._lanes._lanes[witness]._url for witness in witnesses)
