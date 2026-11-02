"""An offline face-to-face presentation (why-acdc G18, tick 6u32; @8wvrnmd3, @4y3slxc2, @0d2clccd).

Three real lockboxes behind real witnesses. While online, the issuer issues to the holder and the
verifier syncs what it will need: the issuer's KEL, the schema, and its own Observer's view of the
registry. Then the network goes off — every socket connect refused except the verifier's loopback
Observer — and the presentation happens: the verifier shows an engagement, the holder answers with
a sealed presentation, and the verifier admits it. These rows are the tick's acceptance: a valid
presentation verifies with networking disabled, a tampered one is refused, and registry state
older than the verifier's bound is reported as stale.
"""

import base64
import contextlib
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import fiki
import httpx
import pytest

from heti import offline
from heti.anchored import consume, produce
from heti.anchored.produce import AskWatcher, Consult, UseHeld, errors

from produce.test_registries import ATTRS, GENUS, SCHEMA_RAW, _acdc_raw
from produce.test_verify_current import _serve, _source, observer  # noqa: F401 — a fixture
from produce.witnesses import Pool
from watcher_double import WatcherDouble

NONE = dict(witnesses=(), toad=0)


@pytest.fixture
async def world(tmp_path, passcode, recovery, observer):  # noqa: F811
    pool = await Pool(count=2).start()
    try:
        with contextlib.ExitStack() as stack:
            def box(name):
                return stack.enter_context(produce.Lockbox.create(
                    path=str(tmp_path / name), passcode=passcode, timeout=8.0, recovery=recovery))

            issuing, holding, verifying = box("issuing"), box("holding"), box("verifying")
            issuer_witnesses = tuple([await issuing.learn_witness(oobi=pool.oobi(aid))
                                      for aid in pool.aids])
            issuer = await issuing.mint(witnesses=issuer_witnesses, toad=2)
            holder_witnesses = tuple([await holding.learn_witness(oobi=pool.oobi(aid))
                                      for aid in pool.aids])
            holder = await holding.mint(witnesses=holder_witnesses, toad=2)
            verifier = await verifying.mint(**NONE)

            def witness_oobi(aid, witness):
                return f"{pool.relays[witness].url}oobi/{aid}/witness/{witness}"

            schema = issuing.learn_schema(raw=SCHEMA_RAW)
            holding.learn_schema(raw=SCHEMA_RAW)
            await holding.add_other(oobi=witness_oobi(issuer.aid, issuer_witnesses[0]))
            # The issuer seals the registry's salt to the holder's current keys in its grant
            # (@0ky6uwqz), so it has to have gathered the holder's KEL first.
            await issuing.add_other(oobi=witness_oobi(holder.aid, holder_witnesses[0]))
            issuance = await issuer.issue(schema=schema, attributes=ATTRS,
                                          issuee=holder.aid, timeout=8.0)
            held = await holder.admit(grant=issuer.grant(issuance=issuance,
                                                         recipient=holder.aid),
                                      recency=60, timeout=8.0)

            # The verifier's provisioning, done while it still had a network (@4y3slxc2): the
            # issuer's KEL, the schema, and its own Observer holding the registry. It has never
            # heard of the holder, which is the face-to-face case.
            verifying.learn_schema(raw=SCHEMA_RAW)
            await verifying.add_other(oobi=witness_oobi(issuer.aid, issuer_witnesses[0]))
            _serve(issuance.regid, issuance.chain)

            yield SimpleNamespace(
                pool=pool, issuing=issuing, holding=holding, verifying=verifying,
                issuer=issuer, holder=holder, verifier=verifier, schema=schema,
                issuance=issuance, held=held,
                source=_source(observer), observer=observer,
            )
    finally:
        await pool.stop()


def _present(world, offer, **overrides):
    return offline.present(world.holder, offer=offer, acdc=overrides.get("acdc", world.held.acdc),
                           tel=overrides.get("tel", world.held.tel))


async def _admit(world, engagement, presentation, *, freshness=30):
    return await offline.admit(world.verifier, presentation=presentation, engagement=engagement,
                               source=world.source, freshness=freshness, recency=600,
                               timeout=2.0)


def _engaged(world):
    engagement = offline.Engagement.create(verifier=world.verifier.aid)
    return engagement, offline.Offer.decode(engagement.encode())


# --- acceptance: valid, tampered, stale ---


async def test_a_valid_presentation_is_admitted_with_networking_disabled(world, go_offline):
    network = go_offline()
    network.allow(world.observer)
    engagement, offer = _engaged(world)

    presentation = _present(world, offer)
    result = await _admit(world, engagement, presentation)

    assert result.verdict.state == "issued"
    assert result.verdict.said == _said(world.issuance)
    assert result.presenter == world.holder.aid
    assert result.presenter_key_state == "presented", "offline, nothing shows it is current"
    assert 0 <= result.registry_age < 30
    assert network.refused == [], "the offline admit tried the network (@58m9nwx0)"


async def test_admit_and_reverify_never_query_issuer_for_credential_state(
        world, go_offline, monkeypatch):
    """Record outbound HTTP before socket refusal can hide an attempted lookup."""
    network = go_offline()
    network.allow(world.observer)
    requests = []
    send = httpx.AsyncClient.send

    async def record_request(client, request, *args, **kwargs):
        requests.append((request.method, str(request.url)))
        return await send(client, request, *args, **kwargs)

    monkeypatch.setattr(httpx.AsyncClient, "send", record_request)
    engagement, offer = _engaged(world)
    result = await _admit(world, engagement, _present(world, offer))
    assert result.verdict.state == "issued"
    reverdict = await world.verifying.verify_current_acdc(
        acdc=result.acdc, source=world.source, freshness=30, recency=600, timeout=2.0,
        blinders=world.issuance.blinder)
    assert reverdict.state == "issued"

    observer_read = f"{world.observer}/v1/observer/registry/{world.issuance.regid}"
    # Under the default key-state plan the online re-verify gathers the issuer's KEL, as it did
    # before @58m9nwx0; the offline admit plans what is held alone and asks nobody. A deployment
    # that must not tell the issuer's witnesses chooses a plan with no witness step (next row).
    # A held issuer is asked through each witness's KEL query from heti's cursor (@6nwugfvw),
    # which names the issuer and nothing else, exactly as its OOBI does.
    witness_oobis = {
        f"{world.pool.relays[aid].url}oobi/{world.issuer.aid}/witness/{aid}"
        for aid in world.pool.aids
    }

    def witness_read(url):
        base, _, query = url.partition("?")
        return url in witness_oobis or (
            base in {f"{world.pool.relays[aid].url}query" for aid in world.pool.aids}
            and parse_qs(query).keys() == {"typ", "pre", "fn"}
            and parse_qs(query)["pre"] == [world.issuer.aid])

    assert sum(url.split("?", 1)[0] == observer_read for _, url in requests) == 2
    assert any(witness_read(url) for _, url in requests), requests
    assert all(_said(world.issuance) not in url for _, url in requests), requests
    assert all(world.issuance.regid not in url for _, url in requests
               if url.split("?", 1)[0] != observer_read), requests
    assert all(method == "GET" and (url.split("?", 1)[0] == observer_read or
                                     witness_read(url))
               for method, url in requests), requests
    witness_addresses = {(urlsplit(world.pool.relays[aid].url).hostname,
                          urlsplit(world.pool.relays[aid].url).port)
                         for aid in world.pool.aids}
    assert set(network.refused) <= witness_addresses, network.refused
    # Every refused connect must be one of the recorded witness OOBI GETs. Content is checked only
    # for httpx requests, so a non-httpx query to a witness (a TEL query over TCP, as KERIA's
    # Admitter sends) would otherwise pass as an innocent refused address.
    attempts = sorted((urlsplit(url).hostname, urlsplit(url).port) for _, url in requests
                      if witness_read(url))
    assert sorted(network.refused) == attempts, (network.refused, attempts)


async def test_no_issuer_witness_hears_of_an_admit_or_a_reverify_through_a_watcher(
        world, go_offline, tmp_path, passcode):
    """The G8 closing row (@58m9nwx0, tick 5dja), observed at the witnesses themselves.

    The verifier reopens under sedi's G8 plan, its enterprise watcher then what it holds, its
    network refusing everything but its Observer and its watcher. The re-verify asks the watcher
    and nobody else; the offline admit asks not even the watcher.

    Each witness's relay counts every connection it accepts, so a request heti made by any route,
    httpx or not, would show up there rather than in heti's own account of itself.
    """
    client = fiki.Key.generate()
    watcher = WatcherDouble(clients=(client.aid,)).start()
    try:
        watcher.enrol(world.issuer.aid, [(aid, world.pool.relays[aid].url)
                                         for aid in world.pool.aids])
        assert await watcher.poll(world.issuer.aid)
        world.verifying.close()
        remote = consume.RemoteWatcher(url=watcher.url, aid=watcher.aid, key=client)
        with produce.Lockbox.open(path=str(tmp_path / "verifying"), passcode=passcode,
                                  key_state=Consult(AskWatcher(remote), UseHeld())) as verifying:
            verifier = verifying.facet(aid=world.verifier.aid)
            for relay in world.pool.relays.values():
                relay.served = 0
            watcher.asked.clear()

            network = go_offline()
            network.allow(world.observer)
            network.allow(watcher.url)
            # A reopened process has observed nothing (@5j6lwe52), so it verifies once online
            # first, which is what its watcher is for, and is then handed a presentation offline.
            reverdict = await verifying.verify_current_acdc(
                acdc=world.held.acdc, source=world.source, freshness=30, recency=600,
                timeout=2.0, blinders=world.issuance.blinder)
            assert reverdict.state == "issued"
            assert watcher.asked == [world.issuer.aid], "the re-verify asks the watcher"

            engagement = offline.Engagement.create(verifier=verifier.aid)
            offer = offline.Offer.decode(engagement.encode())
            result = await offline.admit(verifier, presentation=_present(world, offer),
                                         engagement=engagement, source=world.source,
                                         freshness=30, recency=600, timeout=2.0)
            assert result.verdict.state == "issued"
            assert watcher.asked == [world.issuer.aid], "offline, not even the watcher is asked"
            assert network.refused == [], "something reached past the Observer and the watcher"
        assert sum(relay.served for relay in world.pool.relays.values()) == 0, (
            "an issuer witness heard of the admit or the re-verify")
    finally:
        watcher.stop()


@pytest.mark.parametrize("where", ["ciphertext", "credential", "kel"])
async def test_a_tampered_presentation_is_refused(world, go_offline, raises_code, where):
    go_offline().allow(world.observer)
    engagement, offer = _engaged(world)
    if where == "ciphertext":
        sealed = bytearray(_present(world, offer))
        sealed[len(sealed) // 2] ^= 0x01
        with raises_code(offline_errors().PRESENTATION_UNSEALED):
            await _admit(world, engagement, bytes(sealed))
        return
    grant = world.holder.grant(acdc=world.held.acdc, tel=world.held.tel,
                               recipient=offer.verifier, challenge=offer.challenge)
    kel = world.holder.kel()
    if where == "credential":
        # One character changed inside the nested credential, length kept: it no longer matches
        # the SAID the grant signed.
        body = _nested(grant, world.held.acdc[len(GENUS):])
        start = grant.index(body) + len(body) // 2
        grant = grant[:start] + bytes([grant[start] ^ 0x01]) + grant[start + 1:]
        expected = errors.MALFORMED_GRANT
    else:
        # The holder's inception with one signature character changed.
        index = kel.index(b"-K") + 10
        kel = kel[:index] + bytes([kel[index] ^ 0x01]) + kel[index + 1:]
        expected = errors.PRESENTER_KEL_UNVERIFIED
    sealed = offline.seal(offline.pack(grant=grant, kel=kel), key=offer.key)
    with raises_code(expected):
        await _admit(world, engagement, sealed)


async def test_registry_state_older_than_the_bound_is_reported_stale(world, go_offline,
                                                                    raises_code):
    go_offline().allow(world.observer)
    _serve(world.issuance.regid, world.issuance.chain, arrived=time.time() - 3600)
    engagement, offer = _engaged(world)
    with raises_code(errors.OBSERVER_STALE) as caught:
        await _admit(world, engagement, _present(world, offer), freshness=600)
    assert "600" in caught.value.detail
    assert caught.value.retryable, "the next batch, once online, refreshes it"


async def test_a_presentation_crosses_an_animated_qr_with_frames_missed(world, go_offline):
    """M3: the engagement and the answer both cross as QR, the answer as fountain-coded parts of
    which a third are never seen and the rest arrive out of order (@0d2clccd).

    The camera misses every third frame and keeps watching until it has the message, as a reader
    does. A fixed sample of frames would make this a coin toss: the presentation is fresh each
    run, so which mixed parts the fountain picks differs too, and a fixed two thirds of 3n parts
    failed to decode about one run in 150."""
    import random

    from heti.offline import qr

    go_offline().allow(world.observer)
    engagement = offline.Engagement.create(verifier=world.verifier.aid)
    offer = offline.Offer.decode(engagement.encode())
    encoder = qr.Encoder(_present(world, offer))
    assert not encoder.single, "a real presentation needs an animated QR"
    decoder = qr.Decoder()
    received, shown = None, 0
    while received is None and shown < 10 * encoder.parts_needed:
        frames = [encoder.next_part() for _ in range(3)]
        shown += 3
        seen = frames[:2]
        random.Random(shown).shuffle(seen)
        for part in seen:
            received = decoder.receive(part) or received
    assert received is not None, "ten times the parts needed, a third missed, is enough"
    result = await _admit(world, engagement, received)
    assert result.verdict.state == "issued"


async def test_a_presentation_crosses_ble_and_the_receipt_comes_back(world, go_offline):
    """M4: the holder writes the sealed presentation to the verifier's GATT service and gets the
    signed admit back (@0d2clccd). The radio is the in-memory GATT pair from test_ble.py, since no
    CI machine has one; the real-radio run is manual (Daniel, 2026-10-12)."""
    from heti.offline import ble

    from .test_ble import FakeClient, FakeScanner, FakeServer

    go_offline().allow(world.observer)
    engagement = offline.Engagement.create(verifier=world.verifier.aid, channels=("qr", "ble"))
    offer = offline.Offer.decode(engagement.encode())
    server = FakeServer()
    peripheral = ble.VerifierPeripheral(
        offer=offer, server_factory=lambda: server,
        judge=ble.judge_with(world.verifier, engagement=engagement, source=world.source,
                             freshness=30, recency=600, timeout=2.0))
    await peripheral.start()
    try:
        reply = await ble.present_over_ble(
            world.holder, offer=offer, acdc=world.held.acdc, tel=world.held.tel, timeout=10.0,
            client_factory=lambda device: FakeClient(device, server, mtu=185),
            scanner=FakeScanner(service=offer.service))
    finally:
        await peripheral.stop()
    assert reply.admitted, reply.code
    assert reply.receipt.startswith(GENUS), "the signed admit receipt, genus-pinned"


# --- what the design promises beyond the tick's three ---


async def test_a_presentation_replayed_to_another_engagement_is_refused(world, go_offline,
                                                                       raises_code):
    go_offline().allow(world.observer)
    first, offer = _engaged(world)
    recorded = _present(world, offer)
    second, _ = _engaged(world)
    with raises_code(offline_errors().PRESENTATION_UNSEALED):
        await _admit(world, second, recorded)


async def test_the_same_presentation_is_admitted_once_and_then_refused(world, go_offline,
                                                                       raises_code):
    go_offline().allow(world.observer)
    engagement, offer = _engaged(world)
    sealed = _present(world, offer)
    with raises_code(offline_errors().PRESENTATION_MALFORMED):  # a bystander's junk
        await _admit(world, engagement, offline.seal(b"bad", key=offer.key))
    assert (await _admit(world, engagement, sealed)).verdict.state == "issued"
    with raises_code(offline_errors().ENGAGEMENT_SPENT):
        await _admit(world, engagement, sealed)


async def test_a_grant_signed_over_another_challenge_is_refused(world, go_offline, raises_code):
    go_offline().allow(world.observer)
    engagement, offer = _engaged(world)
    _, other = _engaged(world)
    grant = world.holder.grant(acdc=world.held.acdc, tel=world.held.tel,
                               recipient=offer.verifier, challenge=other.challenge)
    sealed = offline.seal(offline.pack(grant=grant, kel=world.holder.kel()), key=offer.key)
    with raises_code(errors.GRANT_CHALLENGE_MISMATCH):
        await _admit(world, engagement, sealed)


async def test_a_revocation_the_holder_withholds_is_refused_offline(world, go_offline,
                                                                   raises_code):
    """The registry's state is blinded, so withholding a revocation now has two halves: the
    holder presents the issuance-era chain, and its grant discloses only the update that chain
    ends at. The verifier's Observer holds the revocation as the head, which none of the
    disclosures reproduce, so the state cannot be established and the credential is refused —
    never accepted on the older head. A holder that does disclose the head, from the salt it
    opened on admit, is refused as revoked."""
    revoked = await world.issuer.revoke(said=_said(world.issuance), timeout=8.0)
    # The verifier's last sync before going offline: its Observer took the revocation, and it
    # re-gathered the issuer's KEL, which now anchors it.
    _serve(world.issuance.regid, revoked.chain)
    await world.verifying.facet(aid=world.issuer.aid).refresh(timeout=8.0)
    go_offline().allow(world.observer)
    engagement, offer = _engaged(world)
    with raises_code(errors.UNVERIFIED_BLIND):
        await _admit(world, engagement, _present(world, offer))  # issuance-era TEL

    engagement, offer = _engaged(world)
    with raises_code(errors.ACDC_REVOKED):
        await _admit(world, engagement, _present(world, offer, tel=revoked.chain))


async def test_an_observer_ahead_of_the_verifiers_issuer_kel_refuses_rather_than_accepts(
        world, go_offline, raises_code):
    """The Observer holds a revocation whose anchor the verifier's last KEL gather predates.
    Offline nothing can close that gap, so it is a retryable refusal, never an acceptance on the
    older state the KEL still supports."""
    revoked = await world.issuer.revoke(said=_said(world.issuance), timeout=8.0)
    _serve(world.issuance.regid, revoked.chain)
    go_offline().allow(world.observer)
    engagement, offer = _engaged(world)
    with raises_code(errors.UNANCHORED) as caught:
        await _admit(world, engagement, _present(world, offer))
    assert caught.value.retryable


async def test_an_issuer_the_verifier_never_synced_is_refused(world, go_offline, raises_code,
                                                             tmp_path, passcode, recovery):
    with produce.Lockbox.create(path=str(tmp_path / "unprovisioned"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as bare:
        bare.learn_schema(raw=SCHEMA_RAW)
        verifier = await bare.mint(**NONE)
        go_offline().allow(world.observer)
        engagement = offline.Engagement.create(verifier=verifier.aid)
        offer = offline.Offer.decode(engagement.encode())
        with raises_code(errors.MISSING_KEL):
            await offline.admit(verifier, presentation=_present(world, offer),
                                engagement=engagement, source=world.source, freshness=30,
                                recency=600, timeout=2.0)


def _said(issuance) -> str:
    from keri.core import serdering

    return serdering.SerderACDC(raw=_acdc_raw(issuance)).said


def offline_errors():
    from heti.offline import errors as offline_codes

    return offline_codes


def _nested(grant: bytes, raw: bytes) -> bytes:
    """The credential as it rides in the grant: base64 of its bytes behind 0-2 lead bytes."""
    for lead in range(3):
        encoded = base64.urlsafe_b64encode(b"\x00" * lead + raw).rstrip(b"=")
        if encoded in grant:
            return encoded
    raise AssertionError("the credential does not ride in the grant")
