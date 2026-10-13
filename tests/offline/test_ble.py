"""The BLE wire contract and both radio adapters, exercised without a radio (@0d2clccd)."""

import asyncio
import importlib
from dataclasses import FrozenInstanceError
from types import SimpleNamespace

import pytest

from heti.offline import engagement, errors
from heti.offline import ble


SERVICE = "12345678-1234-1234-1234-123456789abc"
OFFER = engagement.Offer("verifier", "challenge", "key", ("ble",), SERVICE)


@pytest.mark.parametrize("length", [0, 1, 9, 10, 100])
def test_chunks_round_trip(length):
    message = bytes(range(length))
    parts = ble.chunks(message, size=10)
    receiver = ble.Reassembler(100)

    assert parts
    assert all(1 <= len(part) <= 10 for part in parts)
    assert all(part[0] == 1 for part in parts[:-1])
    assert parts[-1][0] == 0
    assert [receiver.feed(part) for part in parts] == [None] * (len(parts) - 1) + [message]


def test_chunk_size_must_leave_room_for_a_payload_byte():
    with pytest.raises(ValueError):
        ble.chunks(b"x", size=1)


def test_reassembler_limit_cannot_be_negative():
    with pytest.raises(ValueError):
        ble.Reassembler(-1)


@pytest.mark.parametrize("part", [b"", b"\x02x"])
def test_reassembler_refuses_malformed_chunk(part, raises_code):
    with raises_code(errors.BLE_CHUNK_MALFORMED):
        ble.Reassembler(10).feed(part)


def test_reassembler_refuses_an_extra_chunk_and_can_reset(raises_code):
    receiver = ble.Reassembler(10)
    assert receiver.feed(b"\x00one") == b"one"
    with raises_code(errors.BLE_CHUNK_MALFORMED):
        receiver.feed(b"\x00two")
    receiver.reset()
    assert receiver.feed(b"\x00two") == b"two"


def test_reassembler_checks_the_bound_before_appending(raises_code):
    receiver = ble.Reassembler(2)
    assert receiver.feed(b"\x01ab") is None
    with raises_code(errors.BLE_MESSAGE_OVERSIZE):
        receiver.feed(b"\x00c")
    assert receiver._data == bytearray(b"ab")


def test_reassembler_checks_size_before_flag_shape(raises_code):
    with raises_code(errors.BLE_MESSAGE_OVERSIZE):
        ble.Reassembler(2).feed(b"\xffabc")


def test_reply_encodings_and_frozen_fields():
    admitted = ble.Reply.decode(ble.admitted(b"signed receipt"))
    refused = ble.Reply.decode(ble.refused("e.state.pending.freshness.r"))

    assert admitted == ble.Reply(True, b"signed receipt", None)
    assert refused == ble.Reply(False, None, "e.state.pending.freshness.r")
    with pytest.raises(FrozenInstanceError):
        admitted.admitted = False


@pytest.mark.parametrize("code", ["", "UPPER", "bad_code", "a" * 129, "café"])
def test_refused_requires_a_bounded_ascii_code(code, raises_code):
    with raises_code(errors.BLE_REPLY_MALFORMED):
        ble.refused(code)


@pytest.mark.parametrize("raw", [
    b"", b"\x02x", b"\x01", b"\x01UPPER", b"\x01bad_code", b"\x01bad\xff",
    b"\x01bad\n", b"\x01" + b"a" * 129, b"\x00" + b"x" * ble.REPLY_LIMIT,
])
def test_malformed_replies_are_refused(raw, raises_code):
    with raises_code(errors.BLE_REPLY_MALFORMED):
        ble.Reply.decode(raw)


class FakeServer:
    def __init__(self):
        self.service = None
        self.characters = {}
        self.client = None
        self.started = False
        self.updates = []

    async def add_new_service(self, uuid):
        self.service = uuid

    async def add_new_characteristic(self, service_uuid, uuid, properties, value, permissions):
        assert service_uuid == self.service
        self.characters[uuid] = SimpleNamespace(uuid=uuid, value=value, properties=properties,
                                                 permissions=permissions)

    def get_characteristic(self, uuid):
        return self.characters[uuid]

    def update_value(self, service_uuid, uuid):
        assert service_uuid == self.service
        value = bytes(self.characters[uuid].value)
        self.updates.append(value)
        if self.client and self.client.handler:
            self.client.handler(self.characters[uuid], bytearray(value))
        return True

    async def start(self):
        self.started = True

    async def stop(self):
        self.started = False


class FakeScanner:
    def __init__(self, service=SERVICE):
        self.service = service

    async def find_device_by_filter(self, predicate, timeout):
        advertisement = SimpleNamespace(service_uuids=[self.service])
        device = object()
        return device if predicate(device, advertisement) else None


class FakeClient:
    def __init__(self, device, server, mtu=23):
        self.server = server
        self.mtu_size = mtu
        self.handler = None
        self.writes = []
        self.closed = False

    async def __aenter__(self):
        self.server.client = self
        return self

    async def __aexit__(self, *exc):
        self.closed = True
        self.server.client = None

    async def start_notify(self, uuid, handler):
        assert uuid == ble.SERVER_TO_CLIENT
        self.handler = handler

    async def write_gatt_char(self, uuid, value, *, response):
        assert response is True
        self.writes.append((uuid, bytes(value)))
        self.server.write_request_func(self.server.get_characteristic(uuid), bytes(value))


async def pair(judge, *, mtu=23, scanner=None):
    server = FakeServer()
    peripheral = ble.VerifierPeripheral(offer=OFFER, judge=judge, server_factory=lambda: server,
                                       mtu=mtu)
    await peripheral.start()
    clients = []

    def make_client(device):
        client = FakeClient(device, server, mtu)
        clients.append(client)
        return client

    central = ble.HolderCentral(offer=OFFER, client_factory=make_client,
                                scanner=scanner or FakeScanner())
    return peripheral, central, server, clients


@pytest.mark.parametrize("answer", [ble.admitted(b"receipt"), ble.refused("e.state.pending.freshness.r")])
async def test_full_exchange(answer):
    seen = []

    async def judge(message):
        seen.append(message)
        return answer

    peripheral, central, server, clients = await pair(judge)
    try:
        reply = await central.send(bytes(range(100)), timeout=0.5)
        assert reply == ble.Reply.decode(answer)
        assert seen == [bytes(range(100))]
        assert await peripheral.wait(0.1) == answer
        assert server.service == SERVICE
        assert set(server.characters) == {ble.STATE, ble.CLIENT_TO_SERVER, ble.SERVER_TO_CLIENT}
        from bless import GATTAttributePermissions as Permission
        from bless import GATTCharacteristicProperties as Property

        assert server.characters[ble.STATE].properties == Property.write
        assert server.characters[ble.CLIENT_TO_SERVER].permissions == Permission.writeable
        assert server.characters[ble.SERVER_TO_CLIENT].properties == Property.notify
        assert server.characters[ble.SERVER_TO_CLIENT].permissions == Permission.readable
        assert clients[0].closed
        assert clients[0].writes[0] == (ble.STATE, b"\x01")
        assert clients[0].writes[-1] == (ble.STATE, b"\x02")
        assert all(len(value) <= clients[0].mtu_size - 3 for uuid, value in clients[0].writes
                   if uuid == ble.CLIENT_TO_SERVER)
        assert all(len(value) <= 20 for value in server.updates)
    finally:
        await peripheral.stop()
    assert not server.started


async def test_no_matching_verifier(raises_code):
    async def judge(message):
        return ble.admitted(message)

    peripheral, central, _, clients = await pair(judge, scanner=FakeScanner("other"))
    try:
        with raises_code(errors.BLE_VERIFIER_NOT_FOUND):
            await central.send(b"x", timeout=0.2)
        assert clients == []
        assert await peripheral.wait(0.01) is None
    finally:
        await peripheral.stop()


async def test_no_reply_times_out(raises_code):
    never = asyncio.Event()

    async def judge(message):
        await never.wait()
        return ble.admitted(message)

    peripheral, central, _, clients = await pair(judge)
    try:
        with raises_code(errors.BLE_REPLY_TIMEOUT):
            await central.send(b"x", timeout=0.2)
        assert clients[0].closed
    finally:
        await peripheral.stop()


async def test_oversize_presentation_gets_only_a_code(monkeypatch):
    monkeypatch.setattr(engagement, "PRESENTATION_LIMIT", 2)

    async def judge(message):
        pytest.fail("oversized bytes reached the judge")

    peripheral, central, server, _ = await pair(judge)
    try:
        reply = await central.send(b"too large", timeout=0.5)
        assert reply == ble.Reply(False, None, errors.BLE_MESSAGE_OVERSIZE.code)
        assert b"".join(part[1:] for part in server.updates) == (
            b"\x01" + errors.BLE_MESSAGE_OVERSIZE.code.encode())
    finally:
        await peripheral.stop()


async def test_start_resets_transfer_and_writes_before_start_are_ignored():
    seen = []

    async def judge(message):
        seen.append(message)
        return ble.admitted(b"ok")

    peripheral, _, server, _ = await pair(judge)
    try:
        def write(uuid, value):
            server.write_request_func(server.get_characteristic(uuid), value)

        write(ble.CLIENT_TO_SERVER, b"\x00ignored")
        write(ble.SERVER_TO_CLIENT, b"ignored")
        write(ble.STATE, b"\xff")
        write(ble.STATE, b"\x01")
        write(ble.CLIENT_TO_SERVER, b"\x01old")
        write(ble.STATE, b"\x01")
        write(ble.CLIENT_TO_SERVER, b"\x00new")
        assert await peripheral.wait(0.2) == ble.admitted(b"ok")
        assert seen == [b"new"]
        write(ble.STATE, b"\x02")
        write(ble.CLIENT_TO_SERVER, b"\x00ignored-again")
        assert await peripheral.wait(0.01) is None
    finally:
        await peripheral.stop()


@pytest.mark.parametrize("outcome", ["accept", "refuse", "unexpected"])
async def test_judge_with_maps_only_named_refusals(monkeypatch, outcome):
    from heti import offline

    class Facet:
        pass

    async def fake_admit(facet, **kwargs):
        assert isinstance(facet, Facet)
        assert kwargs == dict(presentation=b"sealed", engagement="engagement", source="observer",
                              freshness=5, recency=10, timeout=2)
        if outcome == "refuse":
            raise errors.PRESENTATION_UNSEALED()
        if outcome == "unexpected":
            raise RuntimeError("bug")
        return SimpleNamespace(admit=b"receipt")

    monkeypatch.setattr(offline, "admit", fake_admit)
    judge = ble.judge_with(Facet(), engagement="engagement", source="observer", freshness=5,
                           recency=10, timeout=2)
    if outcome == "unexpected":
        with pytest.raises(RuntimeError, match="bug"):
            await judge(b"sealed")
    else:
        expected = (ble.refused(errors.PRESENTATION_UNSEALED.code) if outcome == "refuse"
                    else ble.admitted(b"receipt"))
        assert await judge(b"sealed") == expected


async def test_present_over_ble_seals_then_sends(monkeypatch):
    from heti import offline

    monkeypatch.setattr(offline, "present", lambda *args, **kwargs: b"sealed")
    sent = []

    class Central:
        def __init__(self, **kwargs):
            assert kwargs == dict(offer=OFFER, scanner="scanner")

        async def send(self, message, *, timeout):
            sent.append((message, timeout))
            return ble.Reply(True, b"ok", None)

    monkeypatch.setattr(ble, "HolderCentral", Central)
    reply = await ble.present_over_ble(object(), offer=OFFER, acdc=b"acdc", tel=None,
                                       timeout=2, scanner="scanner")
    assert reply.receipt == b"ok"
    assert sent == [(b"sealed", 2)]


async def test_default_factories_use_the_installed_ble_api(monkeypatch):
    bless = importlib.import_module("bless")
    bleak = importlib.import_module("bleak")
    server = FakeServer()
    names = []

    def make_server(*, name):
        names.append(name)
        return server

    monkeypatch.setattr(bless, "BlessServer", make_server)
    monkeypatch.setattr(bleak, "BleakScanner", FakeScanner())
    monkeypatch.setattr(bleak, "BleakClient", lambda device: FakeClient(device, server))

    async def judge(message):
        return ble.admitted(message)

    peripheral = ble.VerifierPeripheral(offer=OFFER, judge=judge, mtu=23)
    await peripheral.start()
    try:
        assert await ble.HolderCentral(offer=OFFER).send(b"ok", timeout=0.5) == (
            ble.Reply(True, b"ok", None))
        assert names == ["heti-verifier"]
    finally:
        await peripheral.stop()
    await peripheral.stop()


async def test_discovery_timeout_has_the_not_found_code(raises_code):
    class Scanner:
        async def find_device_by_filter(self, predicate, timeout):
            await asyncio.sleep(timeout * 2)

    central = ble.HolderCentral(offer=OFFER, scanner=Scanner())
    with raises_code(errors.BLE_VERIFIER_NOT_FOUND):
        await central.send(b"x", timeout=0.02)


async def test_a_malformed_notification_is_not_a_reply(raises_code):
    async def judge(message):
        return ble.admitted(message)

    peripheral, central, server, _ = await pair(judge)
    original_update = server.update_value

    def corrupt(service, uuid):
        server.get_characteristic(uuid).value = bytearray()
        original_update(service, uuid)
        original_update(service, uuid)

    server.update_value = corrupt
    try:
        with raises_code(errors.BLE_CHUNK_MALFORMED):
            await central.send(b"x", timeout=0.5)
    finally:
        await peripheral.stop()


async def test_unexpected_judge_failure_reaches_verifier_wait():
    async def judge(message):
        raise RuntimeError("judge bug")

    peripheral, _, server, _ = await pair(judge)
    try:
        with pytest.raises(RuntimeError, match="judge bug"):
            server.write_request_func(server.get_characteristic(ble.STATE), b"\x01")
            server.write_request_func(server.get_characteristic(ble.CLIENT_TO_SERVER), b"\x00x")
            await peripheral.wait(0.2)
    finally:
        await peripheral.stop()


async def test_start_cancels_a_judge_from_the_previous_transfer():
    started = asyncio.Event()
    cancelled = asyncio.Event()

    async def judge(message):
        if message == b"first":
            started.set()
            try:
                await asyncio.Event().wait()
            finally:
                cancelled.set()
        return ble.admitted(message)

    peripheral, _, server, _ = await pair(judge)
    try:
        write = lambda uuid, data: server.write_request_func(server.get_characteristic(uuid), data)
        write(ble.STATE, b"\x01")
        write(ble.CLIENT_TO_SERVER, b"\x00first")
        await asyncio.wait_for(started.wait(), 0.2)
        write(ble.STATE, b"\x01")
        write(ble.CLIENT_TO_SERVER, b"\x00second")
        assert await peripheral.wait(0.2) == ble.admitted(b"second")
        assert cancelled.is_set()
    finally:
        await peripheral.stop()
