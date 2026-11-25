"""A resolution a caller marks as stranger-caused fetches only from the public internet (@2pzupjyw).

imbu's peer surface resolves an OOBI a stranger names, and a resolution then fetches witness
endpoints learned from replies that same stranger signed (imbu @8dktjkhp, tick 4ma2). Without a
guard, heti connects wherever it is told: this host's loopback, a private network, a cloud
metadata address. These tests pin the three things the guard has to be: right about which
addresses are public, unable to be talked past by a name that resolves twice, and present on every
fetch a guarded resolution makes, including the later ones.
"""

import asyncio
import ipaddress
import socket

import httpx
import pytest

from heti.anchored import produce
from heti.anchored.produce import egress as egressing
from heti.anchored.produce import errors
from heti.anchored.produce.egress import Egress



# --- which addresses are public ---

@pytest.mark.parametrize("address", [
    "127.0.0.1", "::1",                          # loopback
    "10.1.2.3", "172.16.0.1", "192.168.1.1",     # RFC 1918
    "169.254.169.254", "fe80::1",                # link-local, cloud metadata among them
    "100.64.0.1",                                # shared CGNAT
    "224.0.0.1", "ff02::1",                      # multicast; Python calls 224.0.0.1 global
    "240.0.0.1", "0.0.0.0", "::",                # reserved, unspecified
    "fc00::1", "fec0::1",                        # unique-local; site-local, which Python calls global
    "2001:db8::1",                               # documentation
    "::ffff:127.0.0.1", "::ffff:10.0.0.1",       # IPv4-mapped
    "2002:7f00:1::1", "2002:a00:1::1",           # 6to4 wrapping loopback and private
    "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe",     # NAT64 wrapping loopback and metadata
    "2001:0:4136:e378:8000:63bf:3fff:fdd2",      # Teredo
    "::1.2.3.4",                                 # IPv4-compatible, deprecated
])
def test_an_address_off_the_public_internet_is_refused(address):
    assert not Egress().permits(address=ipaddress.ip_address(address))


@pytest.mark.parametrize("address", [
    "8.8.8.8", "2606:4700:4700::1111", "::ffff:8.8.8.8",
    # A NAT64 address is judged by the IPv4 inside it, so an IPv6-only host behind DNS64 can still
    # reach a public witness. Python calls the whole prefix reserved, which would refuse it.
    "64:ff9b::808:808",
])
def test_a_public_address_is_permitted(address):
    assert Egress().permits(address=ipaddress.ip_address(address))


def test_a_named_range_passes_whatever_it_is_and_nothing_beside_it():
    guard = Egress(allow=["10.0.0.0/8", "fd00::/8"])
    assert guard.permits(address=ipaddress.ip_address("10.9.8.7"))
    assert guard.permits(address=ipaddress.ip_address("::ffff:10.9.8.7"))
    assert guard.permits(address=ipaddress.ip_address("fd12::1"))
    assert guard.permits(address=ipaddress.ip_address("8.8.8.8"))
    assert not guard.permits(address=ipaddress.ip_address("127.0.0.1"))
    assert not guard.permits(address=ipaddress.ip_address("192.168.0.1"))
    # The range covers the wrapper, not what it wraps: 6to4 around a private address stays refused
    # unless the address inside it is named too.
    assert not guard.permits(address=ipaddress.ip_address("2002:c0a8:1::1"))


def test_an_allowlist_entry_that_is_not_a_range_is_refused_when_the_guard_is_made():
    with pytest.raises(errors.BakoboError) as raised:
        Egress(allow=["10.0.0.1/8"])  # host bits set: almost certainly a typo for something else
    assert raised.value.code == errors.EGRESS_RANGE.code
    assert not raised.value.retryable
    with pytest.raises(errors.BakoboError):
        Egress(allow=["intranet"])


def test_an_allowlist_must_be_strings():
    with pytest.raises(TypeError):
        Egress(allow="10.0.0.0/8")  # one string, which would otherwise iterate as characters
    with pytest.raises(TypeError):
        Egress(allow=[ipaddress.ip_network("10.0.0.0/8")])



# --- the transport: resolve, check every address, connect to the one checked ---

def _transport(answers, seen):
    async def resolve(host, port):
        if isinstance(answers, BaseException):
            raise answers
        return [ipaddress.ip_address(a) for a in answers]

    def handler(request):
        seen.append(request)
        return httpx.Response(200, content=b"ok")

    return egressing._Guarded(Egress(), resolve=resolve, inner=httpx.MockTransport(handler))


async def test_a_name_is_connected_to_at_the_address_that_was_checked():
    seen = []
    async with httpx.AsyncClient(transport=_transport(["8.8.8.8"], seen)) as client:
        answer = await client.get("https://witness.example:5631/oobi/x")
    assert answer.status_code == 200
    (sent,) = seen
    assert sent.url.host == "8.8.8.8"
    assert sent.url.port == 5631
    assert sent.headers["host"] == "witness.example:5631"
    assert sent.extensions["sni_hostname"] == "witness.example"


async def test_plain_http_carries_no_sni():
    seen = []
    async with httpx.AsyncClient(transport=_transport(["2606:4700:4700::1111"], seen)) as client:
        await client.get("http://witness.example/oobi/x")
    assert seen[0].url.host == "2606:4700:4700::1111"
    assert "sni_hostname" not in seen[0].extensions


async def test_one_private_address_among_public_ones_refuses_the_whole_name():
    """A name with a public and a private answer is a rebinding attempt as often as it is not."""
    seen = []
    async with httpx.AsyncClient(transport=_transport(["8.8.8.8", "127.0.0.1"], seen)) as client:
        with pytest.raises(errors.BakoboError) as raised:
            await client.get("http://witness.example/oobi/x")
    assert raised.value.code == errors.EGRESS_ADDRESS.code
    assert not raised.value.retryable
    assert "127.0.0.1" in str(raised.value)
    assert "witness.example" in str(raised.value)
    assert seen == []


async def test_an_address_literal_is_checked_without_resolving():
    async def resolve(host, port):  # pragma: no cover - the point is that it is never called
        raise AssertionError("a literal needs no lookup")

    seen = []
    transport = egressing._Guarded(Egress(), resolve=resolve,
                                   inner=httpx.MockTransport(lambda r: seen.append(r) or
                                                             httpx.Response(200)))
    async with httpx.AsyncClient(transport=transport) as client:
        with pytest.raises(errors.BakoboError):
            await client.get("http://[::ffff:169.254.169.254]/latest/meta-data")
        await client.get("http://8.8.8.8/oobi/x")
    assert [r.url.host for r in seen] == ["8.8.8.8"]


async def test_a_name_that_does_not_resolve_is_unanswered_and_retryable():
    for answers in (socket.gaierror("no such name"), []):
        async with httpx.AsyncClient(transport=_transport(answers, [])) as client:
            with pytest.raises(httpx.ConnectError):
                await client.get("http://nowhere.example/oobi/x")


async def test_a_lookup_that_hangs_is_bounded_by_the_connect_timeout():
    async def resolve(host, port):
        await asyncio.sleep(5)

    transport = egressing._Guarded(Egress(), resolve=resolve, inner=httpx.MockTransport(
        lambda r: httpx.Response(200)))  # pragma: no cover - never reached
    async with httpx.AsyncClient(transport=transport, timeout=0.05) as client:
        with pytest.raises(httpx.ConnectTimeout):
            await client.get("http://slow.example/oobi/x")


async def test_the_real_resolver_refuses_localhost():
    """No injected resolver: the system's own answer for ``localhost`` is loopback."""
    async with httpx.AsyncClient(transport=egressing._Guarded(Egress())) as client:
        with pytest.raises(errors.BakoboError) as raised:
            await client.get("http://localhost:9/oobi/x")
    assert raised.value.code == errors.EGRESS_ADDRESS.code


async def test_the_real_resolver_answers_a_name_with_its_addresses():
    found = await egressing._system_resolve("localhost", 80)
    assert found and all(a.is_loopback for a in found)


async def test_a_guarded_transport_closes_what_it_wraps():
    closed = []

    class Inner(httpx.AsyncBaseTransport):
        async def aclose(self):
            closed.append(True)

    await egressing._Guarded(Egress(), inner=Inner()).aclose()
    assert closed == [True]


# --- the policy, as the lockbox's egress= callable sees it ---

@pytest.mark.parametrize("url", [
    "http://127.0.0.1:5631/oobi/x", "http://[::1]/oobi/x", "http://localhost:9/oobi/x",
    "http://169.254.169.254/latest/meta-data", "https://[::ffff:10.0.0.1]/",
])
def test_the_policy_says_no_to_a_url_whose_host_is_not_public(url):
    assert Egress()(url) is False


def test_the_policy_says_yes_only_with_true_to_a_public_literal():
    assert Egress()("http://8.8.8.8:5631/oobi/x") is True


def test_the_policy_says_no_to_a_name_that_does_not_resolve_or_a_url_with_no_host():
    assert Egress()("http://name.invalid/oobi/x") is False
    assert Egress()("not a url") is False
    assert Egress()("http:///oobi/x") is False


def test_a_named_range_reaches_the_callable_too():
    assert Egress(allow=["127.0.0.0/8", "::1/128"])("http://localhost:9/oobi/x") is True


def test_a_guard_offers_the_lockbox_a_transport_that_checks_again():
    assert isinstance(Egress().transport(), egressing._Guarded)


def test_the_guard_is_part_of_the_produce_surface():
    assert produce.Egress is Egress


def test_the_policy_says_no_to_what_is_not_a_url_at_all():
    assert Egress()("http://\x00/oobi/x") is False
    assert Egress()(None) is False


def test_two_guards_naming_the_same_ranges_are_the_same_policy_and_say_which():
    assert Egress(allow=["10.0.0.0/8"]) == Egress(allow=("10.0.0.0/8",))
    assert Egress() != Egress(allow=["10.0.0.0/8"])
    assert Egress() != "Egress()"
    assert repr(Egress(allow=["10.0.0.0/8"])) == "Egress(allow=['10.0.0.0/8'])"


# --- on the lockbox: an ordinary @7kp370s5 policy that also pins the GET paths ---

from .test_egress import introduce, known, pool, stranger  # noqa: E402,F401  fixtures, helpers
from heti.anchored.produce import lockbox as lockboxing  # noqa: E402

LOOPBACK = ["127.0.0.0/8", "::1/128"]


@pytest.fixture
def guarded(home, passcode, recovery):
    def build(policy):
        return produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0,
                                      recovery=recovery, egress=policy)
    return build


async def test_a_lockbox_guarded_by_egress_refuses_a_stranger_on_loopback(guarded, stranger,
                                                                          pool):
    theirs, oobi = await introduce(stranger, pool, toad=2)
    with guarded(Egress()) as box:
        with pytest.raises(errors.BakoboError) as raised:
            await box.add_other(oobi=oobi)
        assert raised.value.code == errors.EGRESS_REFUSED.code
        assert box._contacts.get(theirs.aid) is None


async def test_a_named_range_resolves_and_corroborates_through_the_pinned_transport(
        guarded, stranger, pool, monkeypatch):
    """The whole resolution goes through the transport, and still works end to end."""
    theirs, oobi = await introduce(stranger, pool, toad=2)
    transports = []
    real = lockboxing._fetch

    async def recording(url, timeout, *, transport=None):
        transports.append(transport)
        return await real(url, timeout, transport=transport)

    monkeypatch.setattr(lockboxing, "_fetch", recording)
    with guarded(Egress(allow=LOOPBACK)) as box:
        contact = await box.add_other(oobi=oobi)
        await contact.refresh()
        assert contact.key_state.sn == theirs.key_state.sn
    assert len(transports) >= 3
    assert all(isinstance(transport, egressing._Guarded) for transport in transports)


async def test_a_name_that_rebinds_between_the_policy_and_the_connect_is_refused(
        guarded, stranger, pool, monkeypatch):
    """The predicate sees a public answer; the connect sees loopback, and nothing is fetched."""
    theirs, oobi = await introduce(stranger, pool, toad=2)
    port = httpx.URL(oobi).port
    rebinding = oobi.replace("127.0.0.1", "witness.example")

    def first_answer(host, port, **_):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", port or 0))]

    async def second_answer(host, port):
        return [ipaddress.ip_address("127.0.0.1")]

    monkeypatch.setattr(egressing.socket, "getaddrinfo", first_answer)
    monkeypatch.setattr(egressing, "_system_resolve", second_answer)
    for relay in pool.relays.values():
        relay.served = 0
    with guarded(Egress()) as box:
        with pytest.raises(errors.BakoboError) as raised:
            await box.add_other(oobi=rebinding)
        assert raised.value.code == errors.EGRESS_ADDRESS.code
        assert box._contacts.get(theirs.aid) is None
    assert port and all(relay.served == 0 for relay in pool.relays.values())


async def test_a_refresh_passes_over_a_candidate_refused_at_connect_time(
        guarded, stranger, pool, monkeypatch):
    """A fan-out treats the child refusal as it treats the parent: skipped like a silent host."""
    theirs, oobi = await introduce(stranger, pool, toad=1)
    refused = pool.relays[pool.aids[0]].port
    with guarded(Egress(allow=LOOPBACK)) as box:
        await known(box, pool)
        contact = await box.add_other(oobi=oobi)
        real = lockboxing._fetch

        async def first_witness_rebinds(url, timeout, *, transport=None):
            if httpx.URL(url).port == refused:
                raise errors.EGRESS_ADDRESS(url=url, address="10.0.0.1")
            return await real(url, timeout, transport=transport)

        monkeypatch.setattr(lockboxing, "_fetch", first_witness_rebinds)
        assert (await contact.refresh()).sn == theirs.key_state.sn


def test_the_pinned_transport_keeps_no_connection_for_a_second_name():
    """The pool is keyed by the rewritten address, so a kept connection would carry one name's
    TLS session to another name on the same address (codex review, 2026-10-14)."""
    assert egressing._Guarded(Egress())._inner._pool._max_keepalive_connections == 0


# --- the courier: a send and a fetch connect where the policy checked, too ---

from heti.anchored.produce.courier import MULTISIG, Courier  # noqa: E402

from .test_egress import members  # noqa: E402


def _counting(monkeypatch):
    through = []
    real = egressing._Guarded.handle_async_request

    async def counted(self, request):
        through.append(str(request.url))
        return await real(self, request)

    monkeypatch.setattr(egressing._Guarded, "handle_async_request", counted)
    return through


async def test_a_courier_send_and_fetch_go_through_the_pinned_transport(guarded, stranger, pool,
                                                                        monkeypatch):
    with guarded(Egress(allow=LOOPBACK)) as box:
        alice, bob, witnesses = await members(box, stranger, pool)
        proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                       witnesses=witnesses, toad=2)
        through = _counting(monkeypatch)
        took = await Courier(lockbox=box).send(facet=alice, recipient=bob.aid, artifact=proposal)
        assert set(took) == set(witnesses)
        assert len(through) == len(witnesses)
        await Courier(lockbox=box).fetch(facet=alice, topic=MULTISIG, bound=0.5)
        assert len(through) == len(witnesses) + 1


async def test_a_courier_send_passes_over_a_mailbox_refused_at_connect_time(
        guarded, stranger, pool, monkeypatch):
    with guarded(Egress(allow=LOOPBACK)) as box:
        alice, bob, witnesses = await members(box, stranger, pool)
        proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                       witnesses=witnesses, toad=2)
        refused = pool.relays[witnesses[0]].port
        real = egressing._Guarded.handle_async_request

        async def first_rebinds(self, request):
            if request.url.port == refused:
                raise errors.EGRESS_ADDRESS(url=str(request.url), address="10.0.0.1")
            return await real(self, request)

        monkeypatch.setattr(egressing._Guarded, "handle_async_request", first_rebinds)
        for relay in pool.relays.values():
            relay.served = 0
        took = await Courier(lockbox=box).send(facet=alice, recipient=bob.aid, artifact=proposal)
        assert took == (witnesses[1],)
        assert pool.relays[witnesses[0]].served == 0

        # Now every mailbox refuses at connect time, so the refusal itself surfaces.
        monkeypatch.setattr(egressing._Guarded, "handle_async_request",
                            lambda self, request: (_ for _ in ()).throw(
                                errors.EGRESS_ADDRESS(url=str(request.url), address="10.0.0.1")))
        with pytest.raises(errors.BakoboError) as raised:
            await Courier(lockbox=box).send(facet=alice, recipient=bob.aid, artifact=proposal)
        assert raised.value.code == errors.EGRESS_ADDRESS.code


async def test_a_name_whose_first_address_does_not_connect_is_tried_at_the_next():
    """Every address was checked, so an unreachable first answer is no reason to give up."""
    tried = []

    def handler(request):
        tried.append(request.url.host)
        if request.url.host == "2606:4700:4700::1111":
            raise httpx.ConnectError("no route", request=request)
        return httpx.Response(200)

    async def resolve(host, port):
        return [ipaddress.ip_address("2606:4700:4700::1111"), ipaddress.ip_address("8.8.8.8")]

    transport = egressing._Guarded(Egress(), resolve=resolve, inner=httpx.MockTransport(handler))
    async with httpx.AsyncClient(transport=transport) as client:
        assert (await client.get("http://witness.example/oobi/x")).status_code == 200
    assert tried == ["2606:4700:4700::1111", "8.8.8.8"]


async def test_a_first_address_that_times_out_is_no_reason_to_give_up_either():
    """A blackholed address times out rather than refusing; the next checked address is still
    tried (hostile pass on #55)."""
    tried = []

    def handler(request):
        tried.append(request.url.host)
        if request.url.host == "2606:4700:4700::1111":
            raise httpx.ConnectTimeout("blackholed", request=request)
        return httpx.Response(200)

    async def resolve(host, port):
        return [ipaddress.ip_address("2606:4700:4700::1111"), ipaddress.ip_address("8.8.8.8")]

    transport = egressing._Guarded(Egress(), resolve=resolve, inner=httpx.MockTransport(handler))
    async with httpx.AsyncClient(transport=transport) as client:
        assert (await client.get("http://witness.example/oobi/x")).status_code == 200
    assert tried == ["2606:4700:4700::1111", "8.8.8.8"]


async def test_a_name_none_of_whose_addresses_connect_is_unanswered():
    def handler(request):
        raise httpx.ConnectError("no route", request=request)

    async def resolve(host, port):
        return [ipaddress.ip_address("8.8.4.4"), ipaddress.ip_address("8.8.8.8")]

    transport = egressing._Guarded(Egress(), resolve=resolve, inner=httpx.MockTransport(handler))
    async with httpx.AsyncClient(transport=transport) as client:
        with pytest.raises(httpx.ConnectError):
            await client.get("http://witness.example/oobi/x")


def test_shared_address_space_is_refused_by_name_not_by_pythons_table(monkeypatch):
    monkeypatch.setattr(ipaddress.IPv4Address, "is_global", property(lambda self: True))
    assert not Egress().permits(address=ipaddress.ip_address("100.100.100.200"))


# --- receipting: a lane connects where the policy checked, too ---

async def test_receipting_goes_through_the_pinned_transport(guarded, pool, monkeypatch):
    """Lanes arrived after the guard and built their own client, so a witness's name was checked
    by the policy and then resolved again, unchecked, at connect time."""
    with guarded(Egress(allow=LOOPBACK)) as box:
        witnesses = await known(box, pool)
        through = _counting(monkeypatch)
        await box.mint(witnesses=witnesses, toad=2, alias="mine")
        ports = {httpx.URL(url).port for url in through}
        assert ports >= {pool.relays[witness].port for witness in witnesses}


async def test_a_lane_refused_at_connect_time_has_not_delivered_and_lives_on(guarded, pool):
    """The pinned transport refuses with a coded error, not an httpx one; a lane reads it as an
    address it cannot reach rather than dying on it."""
    from heti.anchored.produce import witnessing
    from heti.anchored.produce.lanes import _Lane, _Unreachable

    with guarded(Egress(allow=LOOPBACK)) as box:
        witnesses = await known(box, pool)
        facet = await box.mint(witnesses=witnesses, toad=2, alias="mine")
        message = witnessing.submission(box._hab(facet.aid), 0)

        def rebinds(request):
            raise errors.EGRESS_ADDRESS(url=str(request.url), address="10.0.0.1")

        lane = _Lane(lanes=box._lanes, witness=witnesses[0], url="http://127.0.0.1:9/")
        async with httpx.AsyncClient(transport=httpx.MockTransport(rebinds)) as client:
            with pytest.raises(_Unreachable):
                await lane._post(client, message, "/")
