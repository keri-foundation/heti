"""BC-UR vectors and bounded offline presentation framing (@0d2clccd).

The vectors below are ported from the Blockchain Commons C++ reference test.cpp so
wire compatibility is tested independently of this package's round trips.
"""

from __future__ import annotations

import random
import zlib

import pytest

from heti.offline import qr
from heti.offline.errors import (
    QR_MESSAGE_CORRUPT,
    QR_MESSAGE_OVERSIZE,
    QR_PART_INCONSISTENT,
    QR_PART_MALFORMED,
)


def make_message(length: int, seed: str = "Wolf") -> bytes:
    """Match the reference test helper's seeded xoshiro byte stream."""
    return qr._Xoshiro256(seed).next_data(length)


def _part(seq_num, seq_len, message_len, checksum, data):
    return qr._Part(seq_num, seq_len, message_len, checksum, data)


def _ur_part(part):
    return f"UR:BYTES/{part.seq_num}-{part.seq_len}/{qr._bytewords_encode(qr._cbor_part(part)).upper()}"


def test_crc32_reference_vectors():
    assert zlib.crc32(b"Hello, world!").to_bytes(4, "big").hex() == "ebe6c6e6"
    assert zlib.crc32(b"Wolf").to_bytes(4, "big").hex() == "598c84dc"


def test_bytewords_reference_vectors(raises_code):
    source = bytes([0, 1, 2, 128, 255])
    assert qr._bytewords_encode(source) == "aeadaolazmjendeoti"
    assert qr._bytewords_decode("aeadaolazmjendeoti") == source
    assert qr._bytewords_decode("AEADAOLAZMJENDEOTI") == source
    with raises_code(QR_PART_MALFORMED):
        qr._bytewords_decode("aeadaolazojendeowf")
    with raises_code(QR_PART_MALFORMED):
        qr._bytewords_decode("")


def test_bytewords_long_reference_vector():
    source = bytes([245, 215, 20, 198, 241, 235, 69, 59, 209, 205, 165, 18, 150, 158, 116, 135, 229, 212, 19, 159, 17, 37, 239, 240, 253, 11, 109, 191, 37, 242, 38, 120, 223, 41, 156, 189, 242, 254, 147, 204, 66, 163, 216, 175, 191, 72, 169, 54, 32, 60, 144, 230, 210, 137, 184, 197, 33, 113, 88, 14, 157, 31, 177, 46, 1, 115, 205, 69, 225, 150, 65, 235, 58, 144, 65, 240, 133, 69, 113, 247, 63, 53, 242, 165, 160, 144, 26, 13, 79, 237, 133, 71, 82, 69, 254, 165, 138, 41, 85, 24])
    encoded = 'yktsbbswwnwmfefrttsnonbgmtnnjyltvwtybwnebydawswtzcbdjnrsdawzdsksurdtnsrywzzemusffwottppersfdptencxfnmhvatdldroskcljshdbantctpadmadjksnfevymtfpwmftmhfpwtlpfejsylfhecwzonnbmhcybtgwwelpflgmfezeonledtgocsfzhycypf'
    assert qr._bytewords_encode(source) == encoded
    assert qr._bytewords_decode(encoded) == source


def test_rng_reference_vectors():
    rng = qr._Xoshiro256("Wolf")
    assert [rng.next() % 100 for _ in range(100)] == RNG_1
    rng = qr._Xoshiro256(zlib.crc32(b"Wolf"))
    assert [rng.next() % 100 for _ in range(100)] == RNG_2
    rng = qr._Xoshiro256("Wolf")
    assert [rng.next_int(1, 10) for _ in range(100)] == RNG_3


def test_find_fragment_length_reference_vectors():
    assert qr._find_fragment_length(12345, 1005, 1955) == 1764
    assert qr._find_fragment_length(12345, 1005, 30000) == 12345


def test_random_sampler_reference_vector():
    rng = qr._Xoshiro256("Wolf")
    sampler = qr._RandomSampler([1, 2, 4, 8])
    assert [sampler.next(rng.next_double) for _ in range(500)] == RANDOM_SAMPLES


def test_shuffle_reference_vector():
    rng = qr._Xoshiro256("Wolf")
    values = list(range(1, 11))
    assert [qr._shuffle(values, rng) for _ in range(10)] == SHUFFLES
    assert values == list(range(1, 11))


def test_partition_and_join_reference_vector():
    message = make_message(1024)
    size = qr._find_fragment_length(len(message), 10, 100)
    fragments = qr._partition(message, size)
    assert [fragment.hex() for fragment in fragments] == FRAGMENTS_HEX
    assert b"".join(fragments)[:len(message)] == message


def test_choose_degree_reference_vector():
    assert [qr._choose_degree(11, qr._Xoshiro256(f"Wolf-{nonce}")) for nonce in range(1, 201)] == DEGREES


def test_choose_fragments_reference_vector():
    message = make_message(1024)
    checksum = zlib.crc32(message)
    assert [sorted(qr._choose_fragments(n, 11, checksum)) for n in range(1, 31)] == CHOSEN_FRAGMENTS


def test_xor_reference_vector():
    rng = qr._Xoshiro256("Wolf")
    left, right = rng.next_data(10), rng.next_data(10)
    assert left.hex() == "916ec65cf77cadf55cd7"
    assert right.hex() == "f9cda1a1030026ddd42e"
    assert qr._xor(left, right).hex() == "68a367fdf47c8b2888f9"
    assert qr._xor(qr._xor(left, right), left) == right


def test_fountain_encoder_reference_vectors():
    encoder = qr._FountainEncoder(make_message(256), 30)
    parts = [encoder.next_part() for _ in range(20)]
    assert [f"seqNum:{p.seq_num}, seqLen:{p.seq_len}, messageLen:{p.message_len}, checksum:{p.checksum}, data:{p.data.hex()}" for p in parts] == FOUNTAIN_DESCRIPTIONS
    assert [qr._cbor_part(p).hex() for p in parts] == FOUNTAIN_CBOR
    assert [qr._parse_cbor_part(qr._cbor_part(p)) for p in parts] == parts
    assert encoder.seq_len == 9


def test_fountain_decoder_recovers_mixed_reference_stream():
    message = make_message(32767)
    encoder = qr._FountainEncoder(message, 1000, first_seq_num=100)
    decoder = qr._FountainDecoder()
    for _ in range(500):
        result = decoder.receive(encoder.next_part())
        if result is not None:
            assert result == message
            break
    else:
        pytest.fail("Reference mixed fountain stream did not complete")


def test_fountain_decoder_result_and_duplicate_mixed_part():
    decoder = qr._FountainDecoder()
    assert decoder.progress == 0.0
    seq_num = next(n for n in range(3, 100) if len(qr._choose_fragments(n, 2, 0)) > 1)
    mixed = _part(seq_num, 2, 20, 0, bytes(10))
    assert decoder.receive(mixed) is None
    assert decoder.receive(mixed) is None
    assert len(decoder.mixed) == 1

    message = b"hello"
    completed = qr._FountainDecoder()
    part = _part(1, 1, len(message), zlib.crc32(message), message)
    assert completed.receive(part) == message
    assert completed.progress == 1.0
    assert completed.receive(part) == message


def test_single_part_ur_reference_vector():
    encoder = qr.Encoder(make_message(50), fragment=400)
    assert encoder.single
    assert encoder.parts_needed == 1
    assert encoder.next_part() == SINGLE_PART_UR.upper()
    assert qr.Decoder().receive(SINGLE_PART_UR) == make_message(50)


def test_ur_encoder_reference_vectors():
    encoder = qr.Encoder(make_message(256), fragment=30)
    assert encoder.parts_needed == 9
    assert [encoder.next_part() for _ in range(20)] == [p.upper() for p in UR_PARTS]


def test_multipart_ur_reference_stream():
    message = make_message(32767)
    encoder = qr.Encoder(message, fragment=400)
    decoder = qr.Decoder()
    for _ in range(500):
        result = decoder.receive(encoder.next_part())
        if result is not None:
            assert result == message
            break
    else:
        pytest.fail("Reference multipart UR stream did not complete")


def test_round_trip_after_loss_and_reordering():
    rng = random.Random(9327)
    for size in (0, 1, 30, 401, 2048, 6144):
        message = rng.randbytes(size)
        encoder = qr.Encoder(message, fragment=80)
        parts = [encoder.next_part() for _ in range(max(1, encoder.parts_needed * 5))]
        surviving = [part for part in parts if rng.random() >= 0.3]
        rng.shuffle(surviving)
        decoder = qr.Decoder()
        result = None
        for part in surviving:
            result = decoder.receive(part)
            if result is not None:
                break
        assert result == message
        assert decoder.progress == 1.0
        assert decoder.receive(parts[0]) == message


def test_lowercase_part_is_accepted():
    message = b"abc"
    assert qr.Decoder().receive(qr.Encoder(message).next_part().lower()) == message


def test_part_from_different_presentation_is_inconsistent(raises_code):
    first = qr.Encoder(b"A" * 800, fragment=80)
    other = qr.Encoder(b"B" * 800, fragment=80)
    decoder = qr.Decoder()
    assert decoder.receive(first.next_part()) is None
    with raises_code(QR_PART_INCONSISTENT):
        decoder.receive(other.next_part())


@pytest.mark.parametrize("part", [
    "", "http://example.invalid", "UR:TEXT/AE", "UR:BYTES/", "UR:BYTES/1-0/AE",
    "UR:BYTES/0-1/AE", "UR:BYTES/1-X/AE", "UR:BYTES/1-2/AE",
    "UR:BYTES/ABCD", "UR:BYTES/1-2/ABCD", "UR:BYTES/1-2/AEADAOLAZMJENDEOTI",
])
def test_malformed_part_is_refused(part, raises_code):
    with raises_code(QR_PART_MALFORMED):
        qr.Decoder().receive(part)


def test_part_length_is_bounded_before_parsing(raises_code):
    with raises_code(QR_PART_MALFORMED):
        qr.Decoder().receive("x" * (qr.PART_LIMIT + 1))


def test_fragment_length_is_bounded(raises_code):
    part = _part(1, 1, qr.MAX_FRAGMENT + 1, 0, b"x" * (qr.MAX_FRAGMENT + 1))
    with raises_code(QR_PART_MALFORMED):
        qr.Decoder().receive(_ur_part(part))


def test_declared_message_oversize_is_refused_before_allocation(monkeypatch, raises_code):
    monkeypatch.setattr(qr, "MESSAGE_LIMIT", 32)
    part = _part(1, 2, 33, 0, b"x" * 17)
    with raises_code(QR_MESSAGE_OVERSIZE):
        qr.Decoder().receive(_ur_part(part))


def test_corrupt_assembled_message_is_refused(raises_code):
    payload = qr._cbor_bytes(b"hello")
    part = _part(1, 1, len(payload), zlib.crc32(payload) ^ 1, payload)
    with raises_code(QR_MESSAGE_CORRUPT):
        qr.Decoder().receive(_ur_part(part))


def test_mixed_part_storage_is_bounded(monkeypatch, raises_code):
    monkeypatch.setattr(qr, "MIXED_PART_LIMIT", 1)
    candidates = [(n, qr._choose_fragments(n, 6, 0)) for n in range(7, 100)]
    first, second = next(
        (a, b) for a in candidates for b in candidates
        if a[0] < b[0] and len(a[1]) > 1 and len(b[1]) > 1
        and not a[1] <= b[1] and not b[1] <= a[1]
    )
    decoder = qr.Decoder()
    assert decoder.receive(_ur_part(_part(first[0], 6, 60, 0, bytes(10)))) is None
    with raises_code(QR_PART_MALFORMED):
        decoder.receive(_ur_part(_part(second[0], 6, 60, 0, bytes(10))))


def test_cbor_header_widths_and_rejected_shapes():
    assert qr._head(0, 23) == b"\x17"
    assert qr._head(0, 24) == b"\x18\x18"
    assert qr._head(0, 256) == b"\x19\x01\x00"
    assert qr._head(0, 65536) == b"\x1a\x00\x01\x00\x00"
    assert qr._head(0, 1 << 32) == b"\x1b\x00\x00\x00\x01\x00\x00\x00\x00"
    for payload in (b"", b"\x01", b"\x5f", b"\x58", b"\x58\x01x", b"\x41", b"\x42x"):
        with pytest.raises(ValueError):
            qr._decode_cbor_bytes(payload)
    for payload in (b"", b"\x84", b"\x85\x01", b"\x85\x18\x01\x01\x01\x01\x40",
                    b"\x85\x01\x01\x01\x01\x41"):
        with pytest.raises(ValueError):
            qr._parse_cbor_part(payload)


def test_cbor_structure_failures_are_malformed_parts(raises_code):
    for payload in (b"\x01", b"\x41", b"\x42x"):
        with raises_code(QR_PART_MALFORMED):
            qr.Decoder().receive("UR:BYTES/" + qr._bytewords_encode(payload).upper())
    for payload in (b"\x01", b"\x85\x01", b"\x85\x01\x01\x01\x01\x41"):
        with raises_code(QR_PART_MALFORMED):
            qr.Decoder().receive("UR:BYTES/1-1/" + qr._bytewords_encode(payload).upper())


def test_unknown_byteword_and_nontext_are_malformed(raises_code):
    with raises_code(QR_PART_MALFORMED):
        qr._bytewords_decode("zzzzzzzzzz")
    with raises_code(QR_PART_MALFORMED):
        qr.Decoder().receive(None)


def test_single_part_after_multipart_is_inconsistent(raises_code):
    decoder = qr.Decoder()
    assert decoder.receive(qr.Encoder(b"A" * 800, fragment=80).next_part()) is None
    with raises_code(QR_PART_INCONSISTENT):
        decoder.receive(qr.Encoder(b"abc").next_part())


def test_single_part_message_oversize(monkeypatch, raises_code):
    part = qr.Encoder(b"abcd").next_part()
    monkeypatch.setattr(qr, "MESSAGE_LIMIT", 3)
    with raises_code(QR_MESSAGE_OVERSIZE):
        qr.Decoder().receive(part)


def test_sequence_number_out_of_range(raises_code):
    part = qr.Encoder(b"A" * 800, fragment=80).next_part()
    body = part.rsplit("/", 1)[1]
    with raises_code(QR_PART_MALFORMED):
        qr.Decoder().receive("UR:BYTES/4294967296-11/" + body)


def test_fields_must_match_uri_and_fountain_shape(raises_code):
    cases = (
        (_part(1, 2, 100, 0, bytes(50)), "2-2"),
        (_part(1, 2, 100, 0, bytes(50)), "1-3"),
        (_part(0, 2, 100, 0, bytes(50)), "0-2"),
        (_part(1, 2, 0, 0, bytes(50)), "1-2"),
        (_part(1, 2, 100, 1 << 32, bytes(50)), "1-2"),
        (_part(1, 2, 100, 0, b""), "1-2"),
        (_part(1, 3, 100, 0, bytes(50)), "1-3"),
    )
    for part, path in cases:
        with raises_code(QR_PART_MALFORMED):
            qr.Decoder().receive("UR:BYTES/" + path + "/" + qr._bytewords_encode(qr._cbor_part(part)).upper())


def test_checksum_valid_fountain_can_hold_invalid_message_cbor(raises_code):
    payload = b"\x01"
    part = _part(1, 1, 1, zlib.crc32(payload), payload)
    with raises_code(QR_PART_MALFORMED):
        qr.Decoder().receive(_ur_part(part))


def test_encoder_argument_bounds():
    with pytest.raises(TypeError):
        qr.Encoder("text")
    for fragment in (0, qr.MAX_FRAGMENT + 1):
        with pytest.raises(ValueError):
            qr.Encoder(b"bytes", fragment=fragment)


def test_rendered_parts_survive_camera_decoding():
    import numpy as np
    import zxingcpp

    message = random.Random(1812).randbytes(6144)
    encoder = qr.Encoder(message)
    decoder = qr.Decoder()
    for _ in range(encoder.parts_needed):
        part = encoder.next_part()
        symbol = qr.render(part)
        matrix = np.asarray(list(symbol.matrix), dtype=np.uint8)
        quiet = np.pad(matrix, 4, constant_values=0)
        image = np.repeat(np.repeat((1 - quiet) * 255, 4, axis=0), 4, axis=1).astype(np.uint8)
        decoded = zxingcpp.read_barcodes(image)
        assert len(decoded) == 1
        assert decoded[0].text == part
        result = decoder.receive(decoded[0].text)
    assert result == message

RNG_1 = [42, 81, 85, 8, 82, 84, 76, 73, 70, 88, 2, 74, 40, 48, 77, 54, 88, 7, 5, 88, 37, 25, 82, 13, 69, 59, 30, 39, 11, 82, 19, 99, 45, 87, 30, 15, 32, 22, 89, 44, 92, 77, 29, 78, 4, 92, 44, 68, 92, 69, 1, 42, 89, 50, 37, 84, 63, 34, 32, 3, 17, 62, 40, 98, 82, 89, 24, 43, 85, 39, 15, 3, 99, 29, 20, 42, 27, 10, 85, 66, 50, 35, 69, 70, 70, 74, 30, 13, 72, 54, 11, 5, 70, 55, 91, 52, 10, 43, 43, 52]
RNG_2 = [88, 44, 94, 74, 0, 99, 7, 77, 68, 35, 47, 78, 19, 21, 50, 15, 42, 36, 91, 11, 85, 39, 64, 22, 57, 11, 25, 12, 1, 91, 17, 75, 29, 47, 88, 11, 68, 58, 27, 65, 21, 54, 47, 54, 73, 83, 23, 58, 75, 27, 26, 15, 60, 36, 30, 21, 55, 57, 77, 76, 75, 47, 53, 76, 9, 91, 14, 69, 3, 95, 11, 73, 20, 99, 68, 61, 3, 98, 36, 98, 56, 65, 14, 80, 74, 57, 63, 68, 51, 56, 24, 39, 53, 80, 57, 51, 81, 3, 1, 30]
RNG_3 = [6, 5, 8, 4, 10, 5, 7, 10, 4, 9, 10, 9, 7, 7, 1, 1, 2, 9, 9, 2, 6, 4, 5, 7, 8, 5, 4, 2, 3, 8, 7, 4, 5, 1, 10, 9, 3, 10, 2, 6, 8, 5, 7, 9, 3, 1, 5, 2, 7, 1, 4, 4, 4, 4, 9, 4, 5, 5, 6, 9, 5, 1, 2, 8, 3, 3, 2, 8, 4, 3, 2, 1, 10, 8, 9, 3, 10, 8, 5, 5, 6, 7, 10, 5, 8, 9, 4, 6, 4, 2, 10, 2, 1, 7, 9, 6, 7, 4, 2, 5]
RANDOM_SAMPLES = [3, 3, 3, 3, 3, 3, 3, 0, 2, 3, 3, 3, 3, 1, 2, 2, 1, 3, 3, 2, 3, 3, 1, 1, 2, 1, 1, 3, 1, 3, 1, 2, 0, 2, 1, 0, 3, 3, 3, 1, 3, 3, 3, 3, 1, 3, 2, 3, 2, 2, 3, 3, 3, 3, 2, 3, 3, 0, 3, 3, 3, 3, 1, 2, 3, 3, 2, 2, 2, 1, 2, 2, 1, 2, 3, 1, 3, 0, 3, 2, 3, 3, 3, 3, 3, 3, 3, 3, 2, 3, 1, 3, 3, 2, 0, 2, 2, 3, 1, 1, 2, 3, 2, 3, 3, 3, 3, 2, 3, 3, 3, 3, 3, 2, 3, 1, 2, 1, 1, 3, 1, 3, 2, 2, 3, 3, 3, 1, 3, 3, 3, 3, 3, 3, 3, 3, 2, 3, 2, 3, 3, 1, 2, 3, 3, 1, 3, 2, 3, 3, 3, 2, 3, 1, 3, 0, 3, 2, 1, 1, 3, 1, 3, 2, 3, 3, 3, 3, 2, 0, 3, 3, 1, 3, 0, 2, 1, 3, 3, 1, 1, 3, 1, 2, 3, 3, 3, 0, 2, 3, 2, 0, 1, 3, 3, 3, 2, 2, 2, 3, 3, 3, 3, 3, 2, 3, 3, 3, 3, 2, 3, 3, 2, 0, 2, 3, 3, 3, 3, 2, 1, 1, 1, 2, 1, 3, 3, 3, 2, 2, 3, 3, 1, 2, 3, 0, 3, 2, 3, 3, 3, 3, 0, 2, 2, 3, 2, 2, 3, 3, 3, 3, 1, 3, 2, 3, 3, 3, 3, 3, 2, 2, 3, 1, 3, 0, 2, 1, 3, 3, 3, 3, 3, 3, 3, 3, 1, 3, 3, 3, 3, 2, 2, 2, 3, 1, 1, 3, 2, 2, 0, 3, 2, 1, 2, 1, 0, 3, 3, 3, 2, 2, 3, 2, 1, 2, 0, 0, 3, 3, 2, 3, 3, 2, 3, 3, 3, 3, 3, 2, 2, 2, 3, 3, 3, 3, 3, 1, 1, 3, 2, 2, 3, 1, 1, 0, 1, 3, 2, 3, 3, 2, 3, 3, 2, 3, 3, 2, 2, 2, 2, 3, 2, 2, 2, 2, 2, 1, 2, 3, 3, 2, 2, 2, 2, 3, 3, 2, 0, 2, 1, 3, 3, 3, 3, 0, 3, 3, 3, 3, 2, 2, 3, 1, 3, 3, 3, 2, 3, 3, 3, 2, 3, 3, 3, 3, 2, 3, 2, 1, 3, 3, 3, 3, 2, 2, 0, 1, 2, 3, 2, 0, 3, 3, 3, 3, 3, 3, 1, 3, 3, 2, 3, 2, 2, 3, 3, 3, 3, 3, 2, 2, 3, 3, 2, 2, 2, 1, 3, 3, 3, 3, 1, 2, 3, 2, 3, 3, 2, 3, 2, 3, 3, 3, 2, 3, 1, 2, 3, 2, 1, 1, 3, 3, 2, 3, 3, 2, 3, 3, 0, 0, 1, 3, 3, 2, 3, 3, 3, 3, 1, 3, 3, 0, 3, 2, 3, 3, 1, 3, 3, 3, 3, 3, 3, 3, 0, 3, 3, 2]
SHUFFLES = [[6, 4, 9, 3, 10, 5, 7, 8, 1, 2], [10, 8, 6, 5, 1, 2, 3, 9, 7, 4], [6, 4, 5, 8, 9, 3, 2, 1, 7, 10], [7, 3, 5, 1, 10, 9, 4, 8, 2, 6], [8, 5, 7, 10, 2, 1, 4, 3, 9, 6], [4, 3, 5, 6, 10, 2, 7, 8, 9, 1], [5, 1, 3, 9, 4, 6, 2, 10, 7, 8], [2, 1, 10, 8, 9, 4, 7, 6, 3, 5], [6, 7, 10, 4, 8, 9, 2, 3, 1, 5], [10, 2, 1, 7, 9, 5, 6, 3, 4, 8]]
FRAGMENTS_HEX = ['916ec65cf77cadf55cd7f9cda1a1030026ddd42e905b77adc36e4f2d3ccba44f7f04f2de44f42d84c374a0e149136f25b01852545961d55f7f7a8cde6d0e2ec43f3b2dcb644a2209e8c9e34af5c4747984a5e873c9cf5f965e25ee29039f', 'df8ca74f1c769fc07eb7ebaec46e0695aea6cbd60b3ec4bbff1b9ffe8a9e7240129377b9d3711ed38d412fbb4442256f1e6f595e0fc57fed451fb0a0101fb76b1fb1e1b88cfdfdaa946294a47de8fff173f021c0e6f65b05c0a494e50791', '270a0050a73ae69b6725505a2ec8a5791457c9876dd34aadd192a53aa0dc66b556c0c215c7ceb8248b717c22951e65305b56a3706e3e86eb01c803bbf915d80edcd64d4d41977fa6f78dc07eecd072aae5bc8a852397e06034dba6a0b570', '797c3a89b16673c94838d884923b8186ee2db5c98407cab15e13678d072b43e406ad49477c2e45e85e52ca82a94f6df7bbbe7afbed3a3a830029f29090f25217e48d1f42993a640a67916aa7480177354cc7440215ae41e4d02eae9a1912', '33a6d4922a792c1b7244aa879fefdb4628dc8b0923568869a983b8c661ffab9b2ed2c149e38d41fba090b94155adbed32f8b18142ff0d7de4eeef2b04adf26f2456b46775c6c20b37602df7da179e2332feba8329bbb8d727a138b4ba7a5', '03215eda2ef1e953d89383a382c11d3f2cad37a4ee59a91236a3e56dcf89f6ac81dd4159989c317bd649d9cbc617f73fe10033bd288c60977481a09b343d3f676070e67da757b86de27bfca74392bac2996f7822a7d8f71a489ec6180390', '089ea80a8fcd6526413ec6c9a339115f111d78ef21d456660aa85f790910ffa2dc58d6a5b93705caef1091474938bd312427021ad1eeafbd19e0d916ddb111fabd8dcab5ad6a6ec3a9c6973809580cb2c164e26686b5b98cfb017a337968', 'c7daaa14ae5152a067277b1b3902677d979f8e39cc2aafb3bc06fcf69160a853e6869dcc09a11b5009f91e6b89e5b927ab1527a735660faa6012b420dd926d940d742be6a64fb01cdc0cff9faa323f02ba41436871a0eab851e7f5782d10', 'fbefde2a7e9ae9dc1e5c2c48f74f6c824ce9ef3c89f68800d44587bedc4ab417cfb3e7447d90e1e417e6e05d30e87239d3a5d1d45993d4461e60a0192831640aa32dedde185a371ded2ae15f8a93dba8809482ce49225daadfbb0fec629e', '23880789bdf9ed73be57fa84d555134630e8d0f7df48349f29869a477c13ccca9cd555ac42ad7f568416c3d61959d0ed568b2b81c7771e9088ad7fd55fd4386bafbf5a528c30f107139249357368ffa980de2c76ddd9ce4191376be0e6b5', '170010067e2e75ebe2d2904aeb1f89d5dc98cd4a6f2faaa8be6d03354c990fd895a97feb54668473e9d942bb99e196d897e8f1b01625cf48a7b78d249bb4985c065aa8cd1402ed2ba1b6f908f63dcd84b66425df00000000000000000000']
DEGREES = [11, 3, 6, 5, 2, 1, 2, 11, 1, 3, 9, 10, 10, 4, 2, 1, 1, 2, 1, 1, 5, 2, 4, 10, 3, 2, 1, 1, 3, 11, 2, 6, 2, 9, 9, 2, 6, 7, 2, 5, 2, 4, 3, 1, 6, 11, 2, 11, 3, 1, 6, 3, 1, 4, 5, 3, 6, 1, 1, 3, 1, 2, 2, 1, 4, 5, 1, 1, 9, 1, 1, 6, 4, 1, 5, 1, 2, 2, 3, 1, 1, 5, 2, 6, 1, 7, 11, 1, 8, 1, 5, 1, 1, 2, 2, 6, 4, 10, 1, 2, 5, 5, 5, 1, 1, 4, 1, 1, 1, 3, 5, 5, 5, 1, 4, 3, 3, 5, 1, 11, 3, 2, 8, 1, 2, 1, 1, 4, 5, 2, 1, 1, 1, 5, 6, 11, 10, 7, 4, 7, 1, 5, 3, 1, 1, 9, 1, 2, 5, 5, 2, 2, 3, 10, 1, 3, 2, 3, 3, 1, 1, 2, 1, 3, 2, 2, 1, 3, 8, 4, 1, 11, 6, 3, 1, 1, 1, 1, 1, 3, 1, 2, 1, 10, 1, 1, 8, 2, 7, 1, 2, 1, 9, 2, 10, 2, 1, 3, 4, 10]
CHOSEN_FRAGMENTS = [[0], [1], [2], [3], [4], [5], [6], [7], [8], [9], [10], [9], [2, 5, 6, 8, 9, 10], [8], [1, 5], [1], [0, 2, 4, 5, 8, 10], [5], [2], [2], [0, 1, 3, 4, 5, 7, 9, 10], [0, 1, 2, 3, 5, 6, 8, 9, 10], [0, 2, 4, 5, 7, 8, 9, 10], [3, 5], [4], [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10], [0, 1, 3, 4, 5, 6, 7, 9, 10], [6], [5, 6], [7]]
FOUNTAIN_DESCRIPTIONS = ['seqNum:1, seqLen:9, messageLen:256, checksum:23570951, data:916ec65cf77cadf55cd7f9cda1a1030026ddd42e905b77adc36e4f2d3c', 'seqNum:2, seqLen:9, messageLen:256, checksum:23570951, data:cba44f7f04f2de44f42d84c374a0e149136f25b01852545961d55f7f7a', 'seqNum:3, seqLen:9, messageLen:256, checksum:23570951, data:8cde6d0e2ec43f3b2dcb644a2209e8c9e34af5c4747984a5e873c9cf5f', 'seqNum:4, seqLen:9, messageLen:256, checksum:23570951, data:965e25ee29039fdf8ca74f1c769fc07eb7ebaec46e0695aea6cbd60b3e', 'seqNum:5, seqLen:9, messageLen:256, checksum:23570951, data:c4bbff1b9ffe8a9e7240129377b9d3711ed38d412fbb4442256f1e6f59', 'seqNum:6, seqLen:9, messageLen:256, checksum:23570951, data:5e0fc57fed451fb0a0101fb76b1fb1e1b88cfdfdaa946294a47de8fff1', 'seqNum:7, seqLen:9, messageLen:256, checksum:23570951, data:73f021c0e6f65b05c0a494e50791270a0050a73ae69b6725505a2ec8a5', 'seqNum:8, seqLen:9, messageLen:256, checksum:23570951, data:791457c9876dd34aadd192a53aa0dc66b556c0c215c7ceb8248b717c22', 'seqNum:9, seqLen:9, messageLen:256, checksum:23570951, data:951e65305b56a3706e3e86eb01c803bbf915d80edcd64d4d0000000000', 'seqNum:10, seqLen:9, messageLen:256, checksum:23570951, data:330f0f33a05eead4f331df229871bee733b50de71afd2e5a79f196de09', 'seqNum:11, seqLen:9, messageLen:256, checksum:23570951, data:3b205ce5e52d8c24a52cffa34c564fa1af3fdffcd349dc4258ee4ee828', 'seqNum:12, seqLen:9, messageLen:256, checksum:23570951, data:dd7bf725ea6c16d531b5f03254783803048ca08b87148daacd1cd7a006', 'seqNum:13, seqLen:9, messageLen:256, checksum:23570951, data:760be7ad1c6187902bbc04f539b9ee5eb8ea6833222edea36031306c01', 'seqNum:14, seqLen:9, messageLen:256, checksum:23570951, data:5bf4031217d2c3254b088fa7553778b5003632f46e21db129416f65b55', 'seqNum:15, seqLen:9, messageLen:256, checksum:23570951, data:73f021c0e6f65b05c0a494e50791270a0050a73ae69b6725505a2ec8a5', 'seqNum:16, seqLen:9, messageLen:256, checksum:23570951, data:b8546ebfe2048541348910267331c643133f828afec9337c318f71b7df', 'seqNum:17, seqLen:9, messageLen:256, checksum:23570951, data:23dedeea74e3a0fb052befabefa13e2f80e4315c9dceed4c8630612e64', 'seqNum:18, seqLen:9, messageLen:256, checksum:23570951, data:d01a8daee769ce34b6b35d3ca0005302724abddae405bdb419c0a6b208', 'seqNum:19, seqLen:9, messageLen:256, checksum:23570951, data:3171c5dc365766eff25ae47c6f10e7de48cfb8474e050e5fe997a6dc24', 'seqNum:20, seqLen:9, messageLen:256, checksum:23570951, data:e055c2433562184fa71b4be94f262e200f01c6f74c284b0dc6fae6673f']
FOUNTAIN_CBOR = ['8501091901001a0167aa07581d916ec65cf77cadf55cd7f9cda1a1030026ddd42e905b77adc36e4f2d3c', '8502091901001a0167aa07581dcba44f7f04f2de44f42d84c374a0e149136f25b01852545961d55f7f7a', '8503091901001a0167aa07581d8cde6d0e2ec43f3b2dcb644a2209e8c9e34af5c4747984a5e873c9cf5f', '8504091901001a0167aa07581d965e25ee29039fdf8ca74f1c769fc07eb7ebaec46e0695aea6cbd60b3e', '8505091901001a0167aa07581dc4bbff1b9ffe8a9e7240129377b9d3711ed38d412fbb4442256f1e6f59', '8506091901001a0167aa07581d5e0fc57fed451fb0a0101fb76b1fb1e1b88cfdfdaa946294a47de8fff1', '8507091901001a0167aa07581d73f021c0e6f65b05c0a494e50791270a0050a73ae69b6725505a2ec8a5', '8508091901001a0167aa07581d791457c9876dd34aadd192a53aa0dc66b556c0c215c7ceb8248b717c22', '8509091901001a0167aa07581d951e65305b56a3706e3e86eb01c803bbf915d80edcd64d4d0000000000', '850a091901001a0167aa07581d330f0f33a05eead4f331df229871bee733b50de71afd2e5a79f196de09', '850b091901001a0167aa07581d3b205ce5e52d8c24a52cffa34c564fa1af3fdffcd349dc4258ee4ee828', '850c091901001a0167aa07581ddd7bf725ea6c16d531b5f03254783803048ca08b87148daacd1cd7a006', '850d091901001a0167aa07581d760be7ad1c6187902bbc04f539b9ee5eb8ea6833222edea36031306c01', '850e091901001a0167aa07581d5bf4031217d2c3254b088fa7553778b5003632f46e21db129416f65b55', '850f091901001a0167aa07581d73f021c0e6f65b05c0a494e50791270a0050a73ae69b6725505a2ec8a5', '8510091901001a0167aa07581db8546ebfe2048541348910267331c643133f828afec9337c318f71b7df', '8511091901001a0167aa07581d23dedeea74e3a0fb052befabefa13e2f80e4315c9dceed4c8630612e64', '8512091901001a0167aa07581dd01a8daee769ce34b6b35d3ca0005302724abddae405bdb419c0a6b208', '8513091901001a0167aa07581d3171c5dc365766eff25ae47c6f10e7de48cfb8474e050e5fe997a6dc24', '8514091901001a0167aa07581de055c2433562184fa71b4be94f262e200f01c6f74c284b0dc6fae6673f']
UR_PARTS = ['ur:bytes/1-9/lpadascfadaxcywenbpljkhdcahkadaemejtswhhylkepmykhhtsytsnoyoyaxaedsuttydmmhhpktpmsrjtdkgslpgh', 'ur:bytes/2-9/lpaoascfadaxcywenbpljkhdcagwdpfnsboxgwlbaawzuefywkdplrsrjynbvygabwjldapfcsgmghhkhstlrdcxaefz', 'ur:bytes/3-9/lpaxascfadaxcywenbpljkhdcahelbknlkuejnbadmssfhfrdpsbiegecpasvssovlgeykssjykklronvsjksopdzmol', 'ur:bytes/4-9/lpaaascfadaxcywenbpljkhdcasotkhemthydawydtaxneurlkosgwcekonertkbrlwmplssjtammdplolsbrdzcrtas', 'ur:bytes/5-9/lpahascfadaxcywenbpljkhdcatbbdfmssrkzmcwnezelennjpfzbgmuktrhtejscktelgfpdlrkfyfwdajldejokbwf', 'ur:bytes/6-9/lpamascfadaxcywenbpljkhdcackjlhkhybssklbwefectpfnbbectrljectpavyrolkzczcpkmwidmwoxkilghdsowp', 'ur:bytes/7-9/lpatascfadaxcywenbpljkhdcavszmwnjkwtclrtvaynhpahrtoxmwvwatmedibkaegdosftvandiodagdhthtrlnnhy', 'ur:bytes/8-9/lpayascfadaxcywenbpljkhdcadmsponkkbbhgsoltjntegepmttmoonftnbuoiyrehfrtsabzsttorodklubbuyaetk', 'ur:bytes/9-9/lpasascfadaxcywenbpljkhdcajskecpmdckihdyhphfotjojtfmlnwmadspaxrkytbztpbauotbgtgtaeaevtgavtny', 'ur:bytes/10-9/lpbkascfadaxcywenbpljkhdcahkadaemejtswhhylkepmykhhtsytsnoyoyaxaedsuttydmmhhpktpmsrjtwdkiplzs', 'ur:bytes/11-9/lpbdascfadaxcywenbpljkhdcahelbknlkuejnbadmssfhfrdpsbiegecpasvssovlgeykssjykklronvsjkvetiiapk', 'ur:bytes/12-9/lpbnascfadaxcywenbpljkhdcarllaluzmdmgstospeyiefmwejlwtpedamktksrvlcygmzemovovllarodtmtbnptrs', 'ur:bytes/13-9/lpbtascfadaxcywenbpljkhdcamtkgtpknghchchyketwsvwgwfdhpgmgtylctotzopdrpayoschcmhplffziachrfgd', 'ur:bytes/14-9/lpbaascfadaxcywenbpljkhdcapazewnvonnvdnsbyleynwtnsjkjndeoldydkbkdslgjkbbkortbelomueekgvstegt', 'ur:bytes/15-9/lpbsascfadaxcywenbpljkhdcaynmhpddpzmversbdqdfyrehnqzlugmjzmnmtwmrouohtstgsbsahpawkditkckynwt', 'ur:bytes/16-9/lpbeascfadaxcywenbpljkhdcawygekobamwtlihsnpalnsghenskkiynthdzotsimtojetprsttmukirlrsbtamjtpd', 'ur:bytes/17-9/lpbyascfadaxcywenbpljkhdcamklgftaxykpewyrtqzhydntpnytyisincxmhtbceaykolduortotiaiaiafhiaoyce', 'ur:bytes/18-9/lpbgascfadaxcywenbpljkhdcahkadaemejtswhhylkepmykhhtsytsnoyoyaxaedsuttydmmhhpktpmsrjtntwkbkwy', 'ur:bytes/19-9/lpbwascfadaxcywenbpljkhdcadekicpaajootjzpsdrbalpeywllbdsnbinaerkurspbncxgslgftvtsrjtksplcpeo', 'ur:bytes/20-9/lpbbascfadaxcywenbpljkhdcayapmrleeleaxpasfrtrdkncffwjyjzgyetdmlewtkpktgllepfrltataztksmhkbot']
SINGLE_PART_UR = 'ur:bytes/hdeymejtswhhylkepmykhhtsytsnoyoyaxaedsuttydmmhhpktpmsrjtgwdpfnsboxgwlbaawzuefywkdplrsrjynbvygabwjldapfcsdwkbrkch'


def test_a_part_declaring_more_fragments_than_the_bound_is_refused_before_any_shuffle(
        raises_code, monkeypatch):
    """A megabyte in one-byte fragments would make every mixed part a million-step shuffle."""
    def shuffle(values, rng):
        raise AssertionError("a hostile part reached the shuffle")

    monkeypatch.setattr(qr, "_shuffle", shuffle)
    count = qr.SEQUENCE_LIMIT + 1
    hostile = _part(count + 1, count, count, 0, b"\x00")
    with raises_code(qr.errors.QR_PART_MALFORMED):
        qr.Decoder().receive(_ur_part(hostile))


def test_the_encoder_refuses_what_the_decoder_would_refuse(raises_code, monkeypatch):
    """Nothing is shown that this module cannot receive (hostile pass, #40)."""
    monkeypatch.setattr(qr, "MESSAGE_LIMIT", 64)
    with raises_code(qr.errors.QR_MESSAGE_OVERSIZE):
        qr.Encoder(bytes(64))
    monkeypatch.setattr(qr, "MESSAGE_LIMIT", 1 << 20)
    monkeypatch.setattr(qr, "SEQUENCE_LIMIT", 4)
    with pytest.raises(ValueError, match="parts"):
        qr.Encoder(bytes(100), fragment=10)
