"""BLE carriage for the sealed offline presentation (@0d2clccd).

Only the GATT adapters touch bleak or bless. The framing stays usable without the optional BLE
extra, so callers can test and inspect a reply on a machine with no radio.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass

from heti.errors import BakoboError

from . import engagement, errors
from .engagement import Offer

STATE = "bf6ba102-f81f-47b1-b38e-4d5521a539d6"
CLIENT_TO_SERVER = "e3831582-c884-48a5-a928-fb024dcff8fe"
SERVER_TO_CLIENT = "32c3a52e-87d4-47ad-afde-889dffa875b5"
REPLY_LIMIT = 64 * 1024
_CODE = re.compile(rb"[a-z0-9.-]+\Z")


def chunks(message: bytes, *, size: int) -> list[bytes]:
    """Split one message into ATT-sized chunks, keeping an explicit last chunk for empty input."""
    if size < 2:
        raise ValueError("A BLE chunk size must be at least two bytes.")
    width = size - 1
    if not message:
        return [b"\x00"]
    parts = [message[at:at + width] for at in range(0, len(message), width)]
    return [bytes((1 if at < len(parts) - 1 else 0,)) + part
            for at, part in enumerate(parts)]


class Reassembler:
    """Hold at most ``limit`` payload bytes and require exactly one final chunk."""

    def __init__(self, limit: int):
        if limit < 0:
            raise ValueError("A BLE message limit cannot be negative.")
        self.limit = limit
        self.reset()

    def reset(self) -> None:
        self._data = bytearray()
        self._finished = False

    def feed(self, chunk: bytes) -> bytes | None:
        if len(chunk) > self.limit - len(self._data) + 1:
            raise errors.BLE_MESSAGE_OVERSIZE()
        if self._finished:
            raise errors.BLE_CHUNK_MALFORMED(cause="it arrived after the last chunk")
        if not chunk:
            raise errors.BLE_CHUNK_MALFORMED(cause="it is empty")
        if chunk[0] not in (0, 1):
            raise errors.BLE_CHUNK_MALFORMED(cause="its continuation flag is unknown")
        self._data.extend(chunk[1:])
        if chunk[0] == 1:
            return None
        self._finished = True
        return bytes(self._data)


def admitted(receipt: bytes) -> bytes:
    """Tag the signed receipt without interpreting its content."""
    return b"\x00" + receipt


def refused(code: str) -> bytes:
    """Send only the public error identity across the unauthenticated radio link."""
    try:
        encoded = code.encode("ascii")
    except UnicodeEncodeError:
        raise errors.BLE_REPLY_MALFORMED(cause="its refusal code is not ASCII") from None
    if len(encoded) > 128 or not _CODE.fullmatch(encoded):
        raise errors.BLE_REPLY_MALFORMED(cause="its refusal code is invalid")
    return b"\x01" + encoded


@dataclass(frozen=True)
class Reply:
    """What the peer the holder reached says happened, and nothing more.

    Unauthenticated: the engagement is unsigned, so any device advertising its service UUID can
    send ``admitted`` with any bytes as the receipt. The verifier's own admit is the decision; this
    is the holder's courtesy copy, and gates nothing (~5czd).
    """

    admitted: bool
    receipt: bytes | None
    code: str | None

    @classmethod
    def decode(cls, raw: bytes) -> Reply:
        """Bound a reply before reading its kind and the public refusal code."""
        if len(raw) > REPLY_LIMIT:
            raise errors.BLE_REPLY_MALFORMED(cause="it exceeds the reply size limit")
        if not raw:
            raise errors.BLE_REPLY_MALFORMED(cause="it is empty")
        if raw[0] == 0:
            return cls(True, raw[1:], None)
        if raw[0] != 1:
            raise errors.BLE_REPLY_MALFORMED(cause="its kind is unknown")
        code = raw[1:]
        if len(code) > 128 or not _CODE.fullmatch(code):
            raise errors.BLE_REPLY_MALFORMED(cause="its refusal code is invalid")
        return cls(False, None, code.decode("ascii"))


class VerifierPeripheral:
    """One verifier GATT service; each start state begins a fresh bounded presentation."""

    def __init__(self, *, offer: Offer, judge, server_factory=None, mtu: int = 185):
        self.offer = offer
        self.judge = judge
        self.server_factory = server_factory
        self.mtu = mtu
        self.server = None
        self._receiver = Reassembler(engagement.PRESENTATION_LIMIT)
        self._active = False
        self._task = None
        self._completed = asyncio.Queue()

    async def start(self) -> None:
        """Publish exactly the service in the engagement before accepting writes."""
        from bless import GATTAttributePermissions as Permission
        from bless import GATTCharacteristicProperties as Property

        if self.server_factory is None:
            from bless import BlessServer

            self.server = BlessServer(name="heti-verifier")
        else:
            self.server = self.server_factory()
        await self.server.add_new_service(self.offer.service)
        await self.server.add_new_characteristic(self.offer.service, STATE, Property.write,
                                                 None, Permission.writeable)
        await self.server.add_new_characteristic(self.offer.service, CLIENT_TO_SERVER,
                                                 Property.write, None, Permission.writeable)
        await self.server.add_new_characteristic(self.offer.service, SERVER_TO_CLIENT,
                                                 Property.notify, bytearray(), Permission.readable)
        self.server.write_request_func = self._on_write
        await self.server.start()

    async def stop(self) -> None:
        """Stop advertising and cancel any judge still waiting on local work."""
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None
        if self.server is not None:
            await self.server.stop()
            self.server = None

    async def wait(self, timeout: float) -> bytes | None:
        """Return the reply sent for one finished exchange, or None when no exchange finishes."""
        try:
            result = await asyncio.wait_for(self._completed.get(), timeout)
        except TimeoutError:
            return None
        if isinstance(result, Exception):
            raise result
        return result

    def _on_write(self, characteristic, value) -> None:
        if characteristic.uuid == STATE:
            if value == b"\x01":
                if self._task is not None:
                    self._task.cancel()
                self._receiver.reset()
                self._active = True
            elif value == b"\x02":
                self._active = False
            return
        if characteristic.uuid != CLIENT_TO_SERVER or not self._active:
            return
        try:
            message = self._receiver.feed(bytes(value))
        except BakoboError as exc:
            self._active = False
            self._task = asyncio.create_task(self._notify(refused(exc.code)))
            return
        if message is not None:
            self._active = False
            self._task = asyncio.create_task(self._judge_and_notify(message))

    async def _judge_and_notify(self, message: bytes) -> None:
        try:
            reply = await self.judge(message)
            await self._notify(reply)
        except Exception as exc:
            self._completed.put_nowait(exc)

    async def _notify(self, reply: bytes) -> None:
        for part in chunks(reply, size=self.mtu - 3):
            self.server.get_characteristic(SERVER_TO_CLIENT).value = bytearray(part)
            self.server.update_value(self.offer.service, SERVER_TO_CLIENT)
            await asyncio.sleep(0)
        self._completed.put_nowait(reply)


class HolderCentral:
    """Find the offered service, write one presentation, and await a bounded reply."""

    def __init__(self, *, offer: Offer, client_factory=None, scanner=None):
        self.offer = offer
        self.client_factory = client_factory
        self.scanner = scanner

    async def send(self, presentation: bytes, *, timeout: float) -> Reply:
        """Keep discovery, transfer, and reply inside the caller's one deadline."""
        phase = "scan"
        try:
            async with asyncio.timeout(timeout):
                scanner = self.scanner
                if scanner is None:
                    from bleak import BleakScanner

                    scanner = BleakScanner
                device = await scanner.find_device_by_filter(
                    lambda _device, advertisement: self.offer.service.lower() in
                    (service.lower() for service in advertisement.service_uuids), timeout=timeout)
                if device is None:
                    raise errors.BLE_VERIFIER_NOT_FOUND()
                phase = "reply"
                factory = self.client_factory
                if factory is None:
                    from bleak import BleakClient

                    factory = BleakClient
                loop = asyncio.get_running_loop()
                done = loop.create_future()
                receiver = Reassembler(REPLY_LIMIT)

                def on_reply(_characteristic, part):
                    if done.done():
                        return
                    try:
                        raw = receiver.feed(bytes(part))
                    except BakoboError as exc:
                        done.set_exception(exc)
                        return
                    if raw is not None:
                        done.set_result(raw)

                async with factory(device) as client:
                    await client.start_notify(SERVER_TO_CLIENT, on_reply)
                    await client.write_gatt_char(STATE, b"\x01", response=True)
                    for part in chunks(presentation, size=client.mtu_size - 3):
                        await client.write_gatt_char(CLIENT_TO_SERVER, part, response=True)
                    reply = Reply.decode(await done)
                    await client.write_gatt_char(STATE, b"\x02", response=True)
                    return reply
        except TimeoutError:
            if phase == "scan":
                raise errors.BLE_VERIFIER_NOT_FOUND() from None
            raise errors.BLE_REPLY_TIMEOUT() from None


async def present_over_ble(facet, *, offer, acdc, tel, timeout, far=None, blinders=None,
                           message="", **central_kwargs) -> Reply:
    """Seal via the offline presentation door, then carry those bytes over BLE."""
    from heti import offline

    presentation = offline.present(facet, offer=offer, acdc=acdc, tel=tel, far=far,
                                   blinders=blinders, message=message)
    return await HolderCentral(offer=offer, **central_kwargs).send(presentation, timeout=timeout)


def judge_with(facet, *, engagement, source, freshness, recency, timeout=None):
    """Map only named admission refusals into public BLE codes; preserve unexpected failures."""
    from heti import offline

    async def judge(presentation: bytes) -> bytes:
        try:
            result = await offline.admit(facet, presentation=presentation, engagement=engagement,
                                         source=source, freshness=freshness, recency=recency,
                                         timeout=timeout)
        except BakoboError as exc:
            return refused(exc.code)
        return admitted(result.admit)

    return judge
