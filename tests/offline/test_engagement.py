"""Unit tests for the offline engagement and envelope contract (@0d2clccd)."""

import asyncio
import json
import struct
import uuid
from dataclasses import replace

import pytest
from keri.core import Matter, MtrDex

from heti.errors import BakoboError
from heti.offline import engagement, errors


AID = "EKYLUMmNPZeEs77Zvclf0bSN5IN-mLfLpx2ySb-HDlk4"
SERVICE = "12345678-1234-1234-1234-123456789abc"


@pytest.mark.parametrize("channels", [("qr",), ("qr", "ble")], ids=["qr", "ble"])
def test_an_engagement_round_trips_with_its_offered_channels(channels):
    created = engagement.Engagement.create(verifier=AID, channels=channels)
    text = created.encode()
    decoded = engagement.Offer.decode(text)

    assert decoded == created.offer
    assert decoded.verifier == AID
    assert decoded.channels == channels
    assert created.challenge == decoded.challenge
    assert len(created.challenge) == 24
    assert created.challenge.startswith("0A")
    assert Matter(qb64=decoded.key).code == MtrDex.X25519 == "C"
    assert ("u" in json.loads(text[len(engagement.SCHEME):])) == ("ble" in channels)
    if "ble" in channels:
        assert decoded.service == str(uuid.UUID(decoded.service))
    else:
        assert decoded.service is None


def test_an_engagement_preserves_an_explicit_ble_service():
    created = engagement.Engagement.create(verifier=AID, channels=("ble",), service=SERVICE)

    assert engagement.Offer.decode(created.encode()).service == SERVICE


def test_an_offer_encodes_a_service_only_when_one_is_set():
    offer = engagement.Engagement.create(verifier=AID).offer
    without_service = json.loads(offer.encode()[len(engagement.SCHEME):])
    with_service = json.loads(replace(offer, service=SERVICE).encode()[len(engagement.SCHEME):])

    assert "u" not in without_service
    assert with_service["u"] == SERVICE


@pytest.mark.parametrize(
    "invalid_text",
    [
        pytest.param(lambda text: None, id="not-a-string"),
        pytest.param(lambda text: "x" * (engagement.ENGAGEMENT_LIMIT + 1), id="over-limit"),
        pytest.param(lambda text: text.removeprefix(engagement.SCHEME), id="wrong-scheme"),
        pytest.param(lambda text: engagement.SCHEME + "{", id="body-not-json"),
        pytest.param(lambda text: engagement.SCHEME + "[]", id="body-is-a-list"),
    ],
)
def test_an_engagement_with_invalid_text_is_refused(invalid_text, raises_code):
    valid_text = engagement.Engagement.create(verifier=AID).encode()

    with raises_code(errors.ENGAGEMENT_MALFORMED):
        engagement.Offer.decode(invalid_text(valid_text))


@pytest.mark.parametrize(
    ("changes", "removed", "channels"),
    [
        pytest.param({"v": 2}, (), ("qr",), id="version-two"),
        pytest.param({"v": True}, (), ("qr",), id="boolean-version"),
        pytest.param({}, ("c",), ("qr",), id="channels-missing"),
        pytest.param({"c": []}, (), ("qr",), id="channels-empty"),
        pytest.param({"c": ["nfc"]}, (), ("qr",), id="channel-unknown"),
        pytest.param({"c": ["qr", "qr"]}, (), ("qr",), id="channels-duplicated"),
        pytest.param({"c": "qr"}, (), ("qr",), id="channels-not-a-list"),
        pytest.param({"extra": 1}, (), ("qr",), id="extra-field"),
        pytest.param({}, ("i",), ("qr",), id="missing-field"),
        pytest.param({"u": SERVICE}, (), ("qr",), id="service-without-ble"),
        pytest.param({}, ("u",), ("ble",), id="ble-without-service"),
        pytest.param({"i": "not-an-AID"}, (), ("qr",), id="verifier-not-an-aid"),
        pytest.param(
            {"n": Matter(raw=bytes(32), code=MtrDex.Salt_256).qb64}, (), ("qr",),
            id="challenge-is-a-256-bit-salt",
        ),
        pytest.param({"n": "garbage"}, (), ("qr",), id="challenge-is-garbage"),
        pytest.param({"k": "garbage"}, (), ("qr",), id="key-is-garbage"),
        pytest.param(
            {"k": Matter(raw=bytes(32), code=MtrDex.Ed25519).qb64}, (), ("qr",),
            id="key-is-an-ed25519-verkey",
        ),
        pytest.param({"u": "not-a-uuid"}, (), ("ble",), id="service-not-a-uuid"),
        pytest.param({"u": 42}, (), ("ble",), id="service-not-text"),
    ],
)
def test_an_engagement_with_a_malformed_field_is_refused(changes, removed, channels, raises_code):
    valid_text = engagement.Engagement.create(verifier=AID, channels=channels).encode()
    document = json.loads(valid_text[len(engagement.SCHEME):])
    document.update(changes)
    for field in removed:
        del document[field]
    invalid_text = engagement.SCHEME + json.dumps(document, separators=(",", ":"))

    with raises_code(errors.ENGAGEMENT_MALFORMED):
        engagement.Offer.decode(invalid_text)


@pytest.mark.parametrize("presentation_type", [bytes, bytearray], ids=["bytes", "bytearray"])
def test_a_sealed_presentation_opens_to_its_grant_and_kel(presentation_type):
    created = engagement.Engagement.create(verifier=AID)
    sealed = engagement.seal(engagement.pack(grant=b"grant", kel=b"kel"), key=created.offer.key)

    assert created.open(presentation_type(sealed)) == (b"grant", b"kel")


def test_a_presentation_sealed_for_another_engagement_is_refused(raises_code):
    recipient = engagement.Engagement.create(verifier=AID)
    other = engagement.Engagement.create(verifier=AID)
    sealed = engagement.seal(engagement.pack(grant=b"grant", kel=b"kel"), key=other.offer.key)

    with raises_code(errors.PRESENTATION_UNSEALED):
        recipient.open(sealed)


def test_a_damaged_sealed_presentation_is_refused(raises_code):
    created = engagement.Engagement.create(verifier=AID)
    sealed = engagement.seal(engagement.pack(grant=b"grant", kel=b"kel"), key=created.offer.key)
    damaged = sealed[:-1] + bytes([sealed[-1] ^ 1])

    with raises_code(errors.PRESENTATION_UNSEALED):
        created.open(damaged)


def test_a_non_byte_presentation_is_refused():
    created = engagement.Engagement.create(verifier=AID)

    with pytest.raises(TypeError, match="a presentation is bytes"):
        created.open("not bytes")


def test_an_oversized_presentation_is_refused_before_opening(monkeypatch, raises_code):
    created = engagement.Engagement.create(verifier=AID)
    monkeypatch.setattr(engagement, "PRESENTATION_LIMIT", 2)

    with raises_code(errors.PRESENTATION_MALFORMED):
        created.open(b"abc")


def test_a_sealed_presentation_with_a_bad_envelope_is_refused(raises_code):
    created = engagement.Engagement.create(verifier=AID)
    sealed = engagement.seal(b"bad envelope", key=created.offer.key)

    with raises_code(errors.PRESENTATION_MALFORMED):
        created.open(sealed)


def test_an_envelope_round_trips_its_grant_and_kel():
    plain = engagement.pack(grant=bytearray(b"grant"), kel=bytearray(b"kel"))

    assert plain == struct.pack(">4sII", b"HOP1", 3, 5) + b"kelgrant"
    assert engagement.unpack(plain) == (b"grant", b"kel")


@pytest.mark.parametrize("part", ["grant", "kel"])
def test_a_non_byte_envelope_part_is_refused(part):
    values = {"grant": b"grant", "kel": b"kel"}
    values[part] = "not bytes"

    with pytest.raises(TypeError, match=f"{part} is bytes"):
        engagement.pack(**values)


@pytest.mark.parametrize("part", ["grant", "kel"])
def test_an_oversized_envelope_part_is_refused(part, monkeypatch):
    monkeypatch.setattr(engagement, "PART_LIMIT", 2)
    values = {"grant": b"ok", "kel": b"ok"}
    values[part] = b"big"

    with pytest.raises(ValueError, match=f"the {part} is 3 bytes"):
        engagement.pack(**values)


def test_an_envelope_shorter_than_its_header_is_refused(raises_code):
    with raises_code(errors.PRESENTATION_MALFORMED):
        engagement.unpack(b"HOP1")


def test_an_envelope_with_the_wrong_magic_is_refused(raises_code):
    with raises_code(errors.PRESENTATION_MALFORMED):
        engagement.unpack(struct.pack(">4sII", b"BAD!", 0, 0))


@pytest.mark.parametrize(
    ("kel_size", "grant_size", "body"),
    [
        pytest.param(2, 1, b"kg", id="one-byte-short"),
        pytest.param(1, 1, b"kgg", id="one-byte-extra"),
    ],
)
def test_an_envelope_whose_lengths_do_not_match_its_body_is_refused(
    kel_size, grant_size, body, raises_code,
):
    plain = struct.pack(">4sII", b"HOP1", kel_size, grant_size) + body

    with raises_code(errors.PRESENTATION_MALFORMED):
        engagement.unpack(plain)


@pytest.mark.parametrize(
    ("kel_size", "grant_size"),
    [(3, 0), (0, 3)],
    ids=["kel-over-limit", "grant-over-limit"],
)
def test_an_envelope_declaring_an_oversized_part_is_refused(
    kel_size, grant_size, monkeypatch, raises_code,
):
    monkeypatch.setattr(engagement, "PART_LIMIT", 2)
    plain = struct.pack(">4sII", b"HOP1", kel_size, grant_size)

    with raises_code(errors.PRESENTATION_MALFORMED):
        engagement.unpack(plain)


def test_an_engagement_is_spent_only_by_a_successful_answer(raises_code):
    """One-time, but not spendable by a bystander: anyone can seal to the public key, so neither
    opening nor a failed admit uses it up (hostile pass and its fix pass on #40)."""
    created = engagement.Engagement.create(verifier=AID)
    junk = engagement.seal(b"bad", key=created.offer.key)
    with raises_code(errors.PRESENTATION_MALFORMED):
        with created.answering():
            created.open(junk)
    sealed = engagement.seal(engagement.pack(grant=b"g", kel=b"k"), key=created.offer.key)
    assert created.open(sealed) == (b"g", b"k")
    assert created.open(sealed) == (b"g", b"k"), "opening alone spends nothing"
    with created.answering():
        with raises_code(errors.ENGAGEMENT_SPENT):  # a second admit while one is in flight
            with created.answering():
                pass
    with raises_code(errors.ENGAGEMENT_SPENT):
        with created.answering():
            pass


def _text(**fields):
    created = engagement.Engagement.create(verifier=AID)
    document = {"v": 1, "i": AID, "n": created.challenge, "k": created.offer.key, "c": ["qr"]}
    document.update(fields)
    return engagement.SCHEME + json.dumps(document, separators=(",", ":"))


@pytest.mark.parametrize("text", [
    _text(v=1.0),
    _text().replace('{"v":1,', '{"v":1,"v":1,'),
    _text(i=AID + "AAAA"),
    _text(n=engagement.Engagement.create(verifier=AID).challenge + "AAAA"),
    _text(k=Matter(raw=bytes(32), code=MtrDex.X25519).qb64),
    _text(k=engagement.Engagement.create(verifier=AID).offer.key + "AAAA"),
    _text().replace('"v":1', '"v":NaN'),
], ids=["float-version", "repeated-field", "aid-trailing", "challenge-trailing",
        "low-order-key", "key-trailing", "nan-constant"])
def test_an_engagement_that_only_normalizes_to_a_valid_one_is_refused(text, raises_code):
    """Every wire text decodes to at most one offer, and every offer the holder can seal to."""
    with raises_code(errors.ENGAGEMENT_MALFORMED):
        engagement.Offer.decode(text)


@pytest.mark.parametrize("failure", [RuntimeError("down"), asyncio.CancelledError()])
async def test_an_admit_that_fails_after_opening_leaves_the_engagement_answerable(failure):
    """A failed or cancelled admit returned nothing, so nothing was admitted: the holder may
    answer again, and only the call that returns a result spends the engagement."""
    from heti import offline

    class Facet:
        def __init__(self):
            self.outcomes = [failure, "admitted"]

        async def admit_offline(self, **kwargs):
            outcome = self.outcomes.pop(0)
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome

    created = engagement.Engagement.create(verifier=AID)
    sealed = engagement.seal(engagement.pack(grant=b"g", kel=b"k"), key=created.offer.key)
    facet = Facet()
    arguments = dict(presentation=sealed, engagement=created, source=None, freshness=1,
                     recency=1)
    with pytest.raises(type(failure)):
        await offline.admit(facet, **arguments)
    assert await offline.admit(facet, **arguments) == "admitted"
    with pytest.raises(BakoboError):
        await offline.admit(facet, **arguments)


def test_a_failing_answer_never_reopens_an_engagement_another_answer_spent(raises_code):
    """The fix pass on #40: a junk attempt that started first and failed last must not clear the
    spend a valid admit recorded in between. Interleaved by hand, as two threads could."""
    created = engagement.Engagement.create(verifier=AID)
    junk = created.answering()
    junk.__enter__()
    created._state.clear()  # as if a second thread had passed the check before the first claimed
    with created.answering():
        pass  # the valid admit succeeds and spends it
    failure = RuntimeError("junk")
    assert junk.__exit__(RuntimeError, failure, None) is False, "the failure propagates"
    with raises_code(errors.ENGAGEMENT_SPENT):
        with created.answering():
            pass


def test_racing_threads_answer_an_engagement_exactly_once():
    """Real threads released together, with the interpreter switching as often as it can: one
    answer gets in and every other is refused (kimi on the fix diff for #40)."""
    import sys
    import threading

    interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        for _ in range(20):
            created = engagement.Engagement.create(verifier=AID)
            start, results = threading.Barrier(16), []

            def attempt():
                start.wait()
                try:
                    with created.answering():
                        results.append("admitted")
                except BakoboError:
                    results.append("refused")

            threads = [threading.Thread(target=attempt) for _ in range(16)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            assert results.count("admitted") == 1 and len(results) == 16
    finally:
        sys.setswitchinterval(interval)
