"""BC-UR QR framing for the sealed offline answer (@0d2clccd).

Fountain parts survive missed video frames and can be read in any order. The CBOR byte string,
Bytewords checksum, and deterministic fragment selection follow Blockchain Commons' C++ reference
so a wallet using that implementation can exchange the same frames.
"""

from __future__ import annotations

import hashlib
import re
import zlib
from dataclasses import dataclass

from . import errors

UR_TYPE = "bytes"
MAX_FRAGMENT = 400
MESSAGE_LIMIT = 1 * 1024 * 1024
PART_LIMIT = 4096
SEQUENCE_LIMIT = 4096
"""The most fragments a Decoder accepts a message split into. Every mixed part costs a shuffle over
that many fragments, so a part declaring a megabyte in one-byte fragments would make one frame cost
about a million list operations; an honest encoder at MAX_FRAGMENT needs 2622 for MESSAGE_LIMIT."""
MIXED_PART_LIMIT = 4096
"""At most 4096 unresolved mixed equations (at most 1.6 MiB of fragment data)."""

_WORDS = (
    "ableacidalsoapexaquaarchatomauntawayaxisbackbaldbarnbeltbetabias"
    "bluebodybragbrewbulbbuzzcalmcashcatschefcityclawcodecolacookcost"
    "cruxcurlcuspcyandarkdatadaysdelidicedietdoordowndrawdropdrumdull"
    "dutyeacheasyechoedgeepicevenexamexiteyesfactfairfernfigsfilmfish"
    "fizzflapflewfluxfoxyfreefrogfuelfundgalagamegeargemsgiftgirlglow"
    "goodgraygrimgurugushgyrohalfhanghardhawkheathelphighhillholyhope"
    "hornhutsicedideaidleinchinkyintoirisironitemjadejazzjoinjoltjowl"
    "judojugsjumpjunkjurykeepkenokeptkeyskickkilnkingkitekiwiknob"
    "lamblavalazyleaflegsliarlimplionlistlogoloudloveluaulucklung"
    "mainmanymathmazememomenumeowmildmintmissmonknailnavyneednews"
    "nextnoonnotenumbobeyoboeomitonyxopenovalowlspaidpartpeckplay"
    "pluspoempoolposepuffpumapurrquadquizraceramprealredorichroad"
    "rockroofrubyruinrunsrustsafesagascarsetssilkskewslotsoapsolo"
    "songstubsurfswantacotasktaxitenttiedtimetinytoiltombtoystrip"
    "tunatwinuglyundouniturgeuservastveryvetovialvibeviewvisavoid"
    "vowswallwandwarmwaspwavewaxywebswhatwhenwhizwolfworkyankyawn"
    "yellyogayurtzapszerozestzinczonezoom"
)
_MINIMAL = tuple(_WORDS[i] + _WORDS[i + 3] for i in range(0, len(_WORDS), 4))
_BYTE_BY_WORD = {word: i for i, word in enumerate(_MINIMAL)}
_MASK = (1 << 64) - 1
_SEQUENCE = re.compile(r"[1-9][0-9]*-[1-9][0-9]*\Z")


def _crc(data: bytes) -> int:
    return zlib.crc32(data) & 0xffffffff


def _bytewords_encode(data: bytes) -> str:
    return "".join(_MINIMAL[b] for b in data + _crc(data).to_bytes(4, "big"))


def _bytewords_decode(text: str) -> bytes:
    text = text.lower()
    if len(text) < 10 or len(text) % 2:
        raise errors.QR_PART_MALFORMED(cause="its Bytewords body has the wrong length")
    try:
        data = bytes(_BYTE_BY_WORD[text[i:i + 2]] for i in range(0, len(text), 2))
    except KeyError:
        raise errors.QR_PART_MALFORMED(cause="its Bytewords body contains an unknown word") from None
    if _crc(data[:-4]) != int.from_bytes(data[-4:], "big"):
        raise errors.QR_PART_MALFORMED(cause="its Bytewords checksum does not match")
    return data[:-4]


def _head(major: int, value: int) -> bytes:
    if value < 24:
        return bytes([(major << 5) | value])
    if value <= 0xff:
        return bytes([(major << 5) | 24, value])
    if value <= 0xffff:
        return bytes([(major << 5) | 25]) + value.to_bytes(2, "big")
    if value <= 0xffffffff:
        return bytes([(major << 5) | 26]) + value.to_bytes(4, "big")
    return bytes([(major << 5) | 27]) + value.to_bytes(8, "big")


def _cbor_bytes(data: bytes) -> bytes:
    return _head(2, len(data)) + data


def _read(data: bytes, at: int, major: int) -> tuple[int, int]:
    if at >= len(data) or data[at] >> 5 != major:
        raise ValueError("unexpected CBOR type")
    info = data[at] & 31
    at += 1
    widths = {24: 1, 25: 2, 26: 4, 27: 8}
    if info < 24:
        return info, at
    width = widths.get(info)
    if width is None or at + width > len(data):
        raise ValueError("invalid CBOR length")
    value = int.from_bytes(data[at:at + width], "big")
    if value < (24 if width == 1 else 1 << (8 * (width // 2))):
        raise ValueError("non-minimal CBOR integer")
    return value, at + width


def _decode_cbor_bytes(data: bytes) -> bytes:
    size, at = _read(data, 0, 2)
    if at + size != len(data):
        raise ValueError("CBOR byte string length does not match")
    return data[at:]


@dataclass(frozen=True)
class _Part:
    seq_num: int
    seq_len: int
    message_len: int
    checksum: int
    data: bytes


def _cbor_part(part: _Part) -> bytes:
    return (b"\x85" + _head(0, part.seq_num) + _head(0, part.seq_len)
            + _head(0, part.message_len) + _head(0, part.checksum) + _cbor_bytes(part.data))


def _parse_cbor_part(data: bytes) -> _Part:
    if not data or data[0] != 0x85:
        raise ValueError("CBOR fountain part is not a five-item array")
    at = 1
    values = []
    for _ in range(4):
        value, at = _read(data, at, 0)
        values.append(value)
    size, at = _read(data, at, 2)
    if at + size != len(data):
        raise ValueError("CBOR fragment length does not match")
    return _Part(*values, data[at:])


def _rotl(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (64 - shift))) & _MASK


class _Xoshiro256:
    """Reference xoshiro256** stream, SHA-256 seeded and read as big-endian words."""

    def __init__(self, seed: str | int | bytes):
        if isinstance(seed, str):
            seed = seed.encode()
        elif isinstance(seed, int):
            seed = seed.to_bytes(4, "big")
        digest = hashlib.sha256(seed).digest()
        self.state = [int.from_bytes(digest[i:i + 8], "big") for i in range(0, 32, 8)]

    def next(self) -> int:
        s = self.state
        result = (_rotl((s[1] * 5) & _MASK, 7) * 9) & _MASK
        t = (s[1] << 17) & _MASK
        s[2] ^= s[0]
        s[3] ^= s[1]
        s[1] ^= s[2]
        s[0] ^= s[3]
        s[2] ^= t
        s[3] = _rotl(s[3], 45)
        return result

    def next_double(self) -> float:
        return self.next() / 18446744073709551616.0

    def next_int(self, low: int, high: int) -> int:
        return int(self.next_double() * (high - low + 1)) + low

    def next_data(self, count: int) -> bytes:
        return bytes(self.next_int(0, 255) for _ in range(count))


class _RandomSampler:
    """The reference alias sampler; its reverse scan fixes the deterministic table order."""

    def __init__(self, weights):
        n = len(weights)
        total = sum(weights)
        scaled = [weight * n / total for weight in weights]
        small, large = [], []
        for i in range(n - 1, -1, -1):
            (small if scaled[i] < 1 else large).append(i)
        self.probs = [0.0] * n
        self.aliases = [0] * n
        while small and large:
            a, g = small.pop(), large.pop()
            self.probs[a] = scaled[a]
            self.aliases[a] = g
            scaled[g] += scaled[a] - 1
            (small if scaled[g] < 1 else large).append(g)
        for group in (large, small):
            for i in group:
                self.probs[i] = 1.0

    def next(self, rng) -> int:
        i = int(len(self.probs) * rng())
        return i if rng() < self.probs[i] else self.aliases[i]


def _find_fragment_length(message_len: int, min_fragment: int, max_fragment: int) -> int:
    # The first count whose ceiling division fits is the reference's chosen count.
    count = (message_len + max_fragment - 1) // max_fragment
    return (message_len + count - 1) // count


def _partition(message: bytes, length: int) -> list[bytes]:
    return [message[i:i + length].ljust(length, b"\0") for i in range(0, len(message), length)]


def _shuffle(values: list[int], rng: _Xoshiro256) -> list[int]:
    remaining = list(values)
    result = []
    while remaining:
        result.append(remaining.pop(rng.next_int(0, len(remaining) - 1)))
    return result


def _choose_degree(seq_len: int, rng: _Xoshiro256) -> int:
    return _RandomSampler([1.0 / i for i in range(1, seq_len + 1)]).next(rng.next_double) + 1


def _choose_fragments(seq_num: int, seq_len: int, checksum: int) -> frozenset[int]:
    if seq_num <= seq_len:
        return frozenset((seq_num - 1,))
    rng = _Xoshiro256(seq_num.to_bytes(4, "big") + checksum.to_bytes(4, "big"))
    degree = _choose_degree(seq_len, rng)
    return frozenset(_shuffle(list(range(seq_len)), rng)[:degree])


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


class _FountainEncoder:
    def __init__(self, message: bytes, max_fragment: int, first_seq_num: int = 0):
        length = _find_fragment_length(len(message), min(10, len(message), max_fragment), max_fragment)
        self.fragments = _partition(message, length)
        self.message_len = len(message)
        self.checksum = _crc(message)
        self.seq_num = first_seq_num

    @property
    def seq_len(self) -> int:
        return len(self.fragments)

    def next_part(self) -> _Part:
        self.seq_num = (self.seq_num + 1) & 0xffffffff
        indexes = _choose_fragments(self.seq_num, self.seq_len, self.checksum)
        data = bytes(len(self.fragments[0]))
        for index in indexes:
            data = _xor(data, self.fragments[index])
        return _Part(self.seq_num, self.seq_len, self.message_len, self.checksum, data)


class _FountainDecoder:
    """Peeling decoder with a fixed bound on unresolved equations."""

    def __init__(self):
        self.expected: tuple[int, int, int, int] | None = None
        self.simple: dict[int, bytes] = {}
        self.mixed: dict[frozenset[int], bytes] = {}
        self.result: bytes | None = None

    @property
    def progress(self) -> float:
        return 1.0 if self.result is not None else len(self.simple) / self.expected[0] if self.expected else 0.0

    @staticmethod
    def _reduce(indexes: frozenset[int], data: bytes, known: frozenset[int], other: bytes):
        if known < indexes:
            return indexes - known, _xor(data, other)
        return indexes, data

    def receive(self, part: _Part) -> bytes | None:
        if self.result is not None:
            return self.result
        identity = (part.seq_len, part.message_len, part.checksum, len(part.data))
        if self.expected is None:
            self.expected = identity
        elif identity != self.expected:
            raise errors.QR_PART_INCONSISTENT()
        queue = [(_choose_fragments(part.seq_num, part.seq_len, part.checksum), part.data)]
        while queue:
            indexes, data = queue.pop()
            if len(indexes) == 1:
                index = next(iter(indexes))
                if index in self.simple:
                    continue
                self.simple[index] = data
                if len(self.simple) == part.seq_len:
                    message = b"".join(self.simple[i] for i in range(part.seq_len))[:part.message_len]
                    if _crc(message) != part.checksum:
                        raise errors.QR_MESSAGE_CORRUPT()
                    self.result = message
                    return message
                known = frozenset((index,))
                remaining = {}
                for old_indexes, old_data in self.mixed.items():
                    new_indexes, new_data = self._reduce(old_indexes, old_data, known, data)
                    if len(new_indexes) == 1:
                        queue.append((new_indexes, new_data))
                    else:
                        remaining[new_indexes] = new_data
                self.mixed = remaining
            else:
                if indexes in self.mixed:
                    continue
                for index, other in self.simple.items():
                    indexes, data = self._reduce(indexes, data, frozenset((index,)), other)
                for old_indexes, other in list(self.mixed.items()):
                    indexes, data = self._reduce(indexes, data, old_indexes, other)
                if len(indexes) == 1:
                    queue.append((indexes, data))
                    continue
                remaining = {}
                for old_indexes, old_data in self.mixed.items():
                    new_indexes, new_data = self._reduce(old_indexes, old_data, indexes, data)
                    if len(new_indexes) == 1:
                        queue.append((new_indexes, new_data))
                    else:
                        remaining[new_indexes] = new_data
                self.mixed = remaining
                if len(self.mixed) >= MIXED_PART_LIMIT:
                    raise errors.QR_PART_MALFORMED(cause="too many unresolved mixed parts")
                self.mixed[indexes] = data
        return None


class Encoder:
    """Emit uppercase alphanumeric UR frames for one sealed presentation."""

    def __init__(self, message: bytes, *, fragment: int = MAX_FRAGMENT):
        if not isinstance(message, bytes):
            raise TypeError("A QR message must be bytes.")
        if not 1 <= fragment <= MAX_FRAGMENT:
            raise ValueError(f"A QR fragment must be between 1 and {MAX_FRAGMENT} bytes.")
        self._cbor = _cbor_bytes(message)
        # Refuse here what this module's own Decoder would refuse, so nothing is ever shown that
        # cannot be received (hostile pass on #40).
        if len(self._cbor) > MESSAGE_LIMIT:
            raise errors.QR_MESSAGE_OVERSIZE()
        self._fountain = _FountainEncoder(self._cbor, fragment)
        if self._fountain.seq_len > SEQUENCE_LIMIT:
            raise ValueError(f"{len(message)} bytes in fragments of {fragment} would need "
                             f"{self._fountain.seq_len} parts; a Decoder takes {SEQUENCE_LIMIT}.")

    @property
    def parts_needed(self) -> int:
        return self._fountain.seq_len

    @property
    def single(self) -> bool:
        return self.parts_needed == 1

    def next_part(self) -> str:
        part = self._fountain.next_part()
        if self.single:
            return f"UR:BYTES/{_bytewords_encode(self._cbor).upper()}"
        body = _bytewords_encode(_cbor_part(part)).upper()
        return f"UR:BYTES/{part.seq_num}-{part.seq_len}/{body}"


class Decoder:
    """Accept bounded UR frames in any order and return their original byte string."""

    def __init__(self):
        self._fountain = _FountainDecoder()
        self._result: bytes | None = None

    @property
    def progress(self) -> float:
        return 1.0 if self._result is not None else self._fountain.progress

    def receive(self, part: str) -> bytes | None:
        if self._result is not None:
            return self._result
        if not isinstance(part, str):
            raise errors.QR_PART_MALFORMED(cause="it is not text")
        if len(part) > PART_LIMIT:
            raise errors.QR_PART_MALFORMED(cause="it exceeds the part size limit")
        pieces = part.lower().split("/")
        if len(pieces) not in (2, 3) or pieces[0] != "ur:bytes":
            raise errors.QR_PART_MALFORMED(cause="it is not a ur:bytes part")
        if len(pieces) == 2:
            if self._fountain.expected is not None:
                raise errors.QR_PART_INCONSISTENT()
            body = _bytewords_decode(pieces[1])
            try:
                message = _decode_cbor_bytes(body)
            except ValueError as exc:
                raise errors.QR_PART_MALFORMED(cause=str(exc)) from None
            if len(message) > MESSAGE_LIMIT:
                raise errors.QR_MESSAGE_OVERSIZE()
            self._result = message
            return message
        if not _SEQUENCE.fullmatch(pieces[1]):
            raise errors.QR_PART_MALFORMED(cause="its sequence number is malformed")
        seq_num, seq_len = map(int, pieces[1].split("-"))
        if seq_num > 0xffffffff or seq_len > SEQUENCE_LIMIT:
            raise errors.QR_PART_MALFORMED(cause="its sequence number is out of range")
        body = _bytewords_decode(pieces[2])
        try:
            decoded = _parse_cbor_part(body)
        except ValueError as exc:
            raise errors.QR_PART_MALFORMED(cause=str(exc)) from None
        if decoded.message_len > MESSAGE_LIMIT:
            raise errors.QR_MESSAGE_OVERSIZE()
        if (decoded.seq_num != seq_num or decoded.seq_len != seq_len or
                decoded.seq_num == 0 or decoded.message_len == 0 or
                decoded.checksum > 0xffffffff or not 1 <= len(decoded.data) <= MAX_FRAGMENT or
                decoded.seq_len != (decoded.message_len + len(decoded.data) - 1) // len(decoded.data)):
            raise errors.QR_PART_MALFORMED(cause="its fountain fields or fragment length are invalid")
        message = self._fountain.receive(decoded)
        if message is not None:
            try:
                self._result = _decode_cbor_bytes(message)
            except ValueError as exc:
                raise errors.QR_PART_MALFORMED(cause=str(exc)) from None
        return self._result


def render(part: str, *, error: str = "l"):
    """Render an uppercase UR in QR alphanumeric mode so each frame stays scan-friendly."""
    import segno

    return segno.make(part, error=error, mode="alphanumeric")
