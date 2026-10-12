"""The engagement a verifier shows, and the sealed envelope a holder answers it with (@0d2clccd).

The engagement is one short text, small enough for one QR: ``heti-offline:`` and a compact JSON
object. Its fields are the version ``v``, the verifier's AID ``i``, a 128-bit challenge ``n``, a
one-time X25519 public key ``k``, the return channels ``c`` the verifier offers, and, when BLE is
among them, the GATT service UUID ``u``. It is unsigned: the holder does not authenticate the
verifier, which is the stated limit @0d2clccd records.

The answer is a libsodium sealed box to ``k`` over a length-prefixed envelope holding the holder's
KEL and the grant (@8wvrnmd3). The key is one-time and held only by the :class:`Engagement` that
made it, so a presentation recorded off the screen or the radio opens for nobody else, ever.
"""

from __future__ import annotations

import json
import secrets
import struct
import uuid
from dataclasses import dataclass, field

import pysodium
from keri.core import Matter, MtrDex, Prefixer
from keri.core.signing import Salter

from . import errors

SCHEME = "heti-offline:"
VERSION = 1
CHANNELS = ("qr", "ble")

ENGAGEMENT_LIMIT = 1024
"""The longest engagement text read. Every field is bounded and the whole is a few hundred."""

PART_LIMIT = 16 * 1024 * 1024
"""The largest grant or KEL an envelope carries: the bound heti's own fetch doors put on either."""

PRESENTATION_LIMIT = 2 * PART_LIMIT + 64
"""The largest sealed presentation opened: two full parts, the envelope header, the box's
overhead. Bounded before decryption, because decryption reads all of it."""

_MAGIC = b"HOP1"
_HEADER = struct.Struct(">4sII")


@dataclass(frozen=True)
class Offer:
    """The public half of an engagement: what the holder reads off the verifier's QR."""

    verifier: str
    challenge: str
    key: str
    channels: tuple[str, ...] = ("qr",)
    service: str | None = None

    def encode(self) -> str:
        document = {"v": VERSION, "i": self.verifier, "n": self.challenge, "k": self.key,
                    "c": list(self.channels)}
        if self.service is not None:
            document["u"] = self.service
        return SCHEME + json.dumps(document, separators=(",", ":"))

    @classmethod
    def decode(cls, text) -> Offer:
        """Read an engagement, size then shape then meaning, refusing anything else by name."""
        if not isinstance(text, str):
            raise errors.ENGAGEMENT_MALFORMED(cause=f"it is a {type(text).__name__}, not text")
        if len(text) > ENGAGEMENT_LIMIT:
            raise errors.ENGAGEMENT_MALFORMED(
                cause=f"it is {len(text)} characters, over the {ENGAGEMENT_LIMIT} bound")
        if not text.startswith(SCHEME):
            raise errors.ENGAGEMENT_MALFORMED(cause=f"it does not begin {SCHEME!r}")
        try:
            document = json.loads(text[len(SCHEME):])
        except ValueError:
            raise errors.ENGAGEMENT_MALFORMED(cause="its body is not JSON") from None
        if not isinstance(document, dict):
            raise errors.ENGAGEMENT_MALFORMED(cause="its body is not a JSON object")
        if document.get("v") != VERSION or isinstance(document.get("v"), bool):
            raise errors.ENGAGEMENT_MALFORMED(cause=f"its version is not {VERSION}")
        channels = document.get("c")
        if not isinstance(channels, list) or not channels or \
                not all(channel in CHANNELS for channel in channels) or \
                len(set(channels)) != len(channels):
            raise errors.ENGAGEMENT_MALFORMED(
                cause=f"its channels are not a non-empty list drawn from {CHANNELS}")
        expected = {"v", "i", "n", "k", "c"} | ({"u"} if "ble" in channels else set())
        if set(document) != expected:
            raise errors.ENGAGEMENT_MALFORMED(
                cause=f"it has fields {sorted(document)}, not {sorted(expected)}")
        return cls(verifier=_aid(document["i"]), challenge=_challenge(document["n"]),
                   key=_key(document["k"]), channels=tuple(channels),
                   service=_service(document["u"]) if "u" in document else None)


@dataclass(frozen=True)
class Engagement:
    """The verifier's side of one engagement: the offer it shows, and the key that opens answers.

    Made fresh for every presentation and discarded after it, which is what makes its key
    one-time. Never serialized: only :attr:`offer` leaves the verifier.
    """

    offer: Offer
    _secret: bytes = field(repr=False)

    @classmethod
    def create(cls, *, verifier: str, channels=("qr",), service: str | None = None) -> Engagement:
        public, secret = pysodium.crypto_box_keypair()
        if "ble" in channels and service is None:
            service = str(uuid.uuid4())
        offer = Offer(verifier=verifier,
                      challenge=Salter(raw=secrets.token_bytes(16)).qb64,
                      key=Matter(raw=public, code=MtrDex.X25519).qb64,
                      channels=tuple(channels), service=service)
        return cls(offer=Offer.decode(offer.encode()), _secret=secret)

    @property
    def challenge(self) -> str:
        return self.offer.challenge

    def encode(self) -> str:
        """The text to show as a QR."""
        return self.offer.encode()

    def open(self, presentation) -> tuple[bytes, bytes]:
        """The grant and KEL inside a sealed presentation, or the refusal that says why not."""
        if not isinstance(presentation, (bytes, bytearray)):
            raise TypeError("a presentation is bytes, the way it arrived.")
        if len(presentation) > PRESENTATION_LIMIT:
            raise errors.PRESENTATION_MALFORMED(
                cause=f"it is {len(presentation)} bytes, over the {PRESENTATION_LIMIT} bound")
        public = Matter(qb64=self.offer.key).raw
        try:
            plain = pysodium.crypto_box_seal_open(bytes(presentation), public, self._secret)
        except ValueError:
            raise errors.PRESENTATION_UNSEALED() from None
        return unpack(plain)


def seal(plain: bytes, *, key: str) -> bytes:
    """``plain`` sealed to an engagement's one-time key, which only that engagement opens."""
    return pysodium.crypto_box_seal(bytes(plain), Matter(qb64=key).raw)


def pack(*, grant: bytes, kel: bytes) -> bytes:
    """The envelope: magic, the two lengths, the holder's KEL, then the grant (@8wvrnmd3)."""
    for name, part in (("grant", grant), ("kel", kel)):
        if not isinstance(part, (bytes, bytearray)):
            raise TypeError(f"{name} is bytes, not {type(part).__name__}")
        if len(part) > PART_LIMIT:
            raise ValueError(f"the {name} is {len(part)} bytes, over the {PART_LIMIT} bound")
    return _HEADER.pack(_MAGIC, len(kel), len(grant)) + bytes(kel) + bytes(grant)


def unpack(plain: bytes) -> tuple[bytes, bytes]:
    """``(grant, kel)`` out of an envelope whose lengths account for every byte."""
    if len(plain) < _HEADER.size:
        raise errors.PRESENTATION_MALFORMED(cause="it is shorter than the envelope's header")
    magic, kel_size, grant_size = _HEADER.unpack_from(plain)
    if magic != _MAGIC:
        raise errors.PRESENTATION_MALFORMED(cause="it is not a version 1 envelope")
    if kel_size > PART_LIMIT or grant_size > PART_LIMIT or \
            _HEADER.size + kel_size + grant_size != len(plain):
        raise errors.PRESENTATION_MALFORMED(
            cause="its lengths do not account for exactly the bytes it carries")
    kel = plain[_HEADER.size:_HEADER.size + kel_size]
    return bytes(plain[_HEADER.size + kel_size:]), bytes(kel)


def _aid(value) -> str:
    try:
        return Prefixer(qb64=value).qb64
    except Exception:
        raise errors.ENGAGEMENT_MALFORMED(cause="its verifier is not an AID") from None


def _challenge(value) -> str:
    try:
        salter = Salter(qb64=value)
    except Exception:
        raise errors.ENGAGEMENT_MALFORMED(cause="its challenge is not a 128-bit nonce") from None
    return salter.qb64


def _key(value) -> str:
    try:
        matter = Matter(qb64=value)
    except Exception:
        matter = None
    if matter is None or matter.code != MtrDex.X25519:
        raise errors.ENGAGEMENT_MALFORMED(cause="its key is not an X25519 public key")
    return matter.qb64


def _service(value) -> str:
    try:
        return str(uuid.UUID(value))
    except (TypeError, ValueError, AttributeError):
        raise errors.ENGAGEMENT_MALFORMED(cause="its BLE service is not a UUID") from None
