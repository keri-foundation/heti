"""The reference external signers (`this.i` @5t0f8uuy, @9pd5q4u5, @5dmsz9h5).

``SoftwareSigner`` is what the tests and the KERI-006 bench run against, so its contract has to be
exactly the one an HSM would keep: a next key is committed to by digest and only revealed by the
rotation that promotes it. ``ThrottledSigner`` is what the bench sweeps, so its schedule is checked
in virtual time rather than trusted.
"""

import asyncio
import heapq

import pytest
from keri.core import Verfer

from heti.anchored.produce import signers
from heti.anchored.produce.signers import SignerKeys, SoftwareSigner, ThrottledSigner


def _verifies(verkey: str, signature: bytes, data: bytes) -> bool:
    return Verfer(qb64=verkey).verify(sig=signature, ser=data)


# --- SoftwareSigner ---

async def test_a_new_signer_has_no_keys_until_it_incepts():
    signer = SoftwareSigner()
    assert await signer.keys() is None
    assert signer.index is None

    made = await signer.incept()

    assert isinstance(made, SignerKeys)
    assert await signer.keys() == made
    assert signer.index == 0


async def test_incept_commits_to_the_next_key_by_digest_and_rotation_reveals_it():
    signer = SoftwareSigner()
    first = await signer.incept()

    second = await signer.rotate()

    assert signers.digest_of(second.verkey) == first.next_digest
    assert second.verkey != first.verkey
    assert second.next_digest is not None and second.next_digest != first.next_digest


async def test_a_last_rotation_commits_to_nothing_and_no_rotation_follows_it():
    signer = SoftwareSigner()
    await signer.incept()

    final = await signer.rotate(last=True)

    assert final.next_digest is None
    assert signer.last
    with pytest.raises(RuntimeError, match="last key"):
        await signer.rotate()


async def test_a_rotation_naming_a_key_no_longer_current_promotes_nothing():
    """The compare-and-swap that keeps two promotions from the same state down to one."""
    signer = SoftwareSigner()
    first = await signer.incept()
    second = await signer.rotate(current=first.verkey)

    with pytest.raises(RuntimeError, match="no longer"):
        await signer.rotate(current=first.verkey)

    assert signer.index == 1 and await signer.keys() == second


async def test_a_signer_incepts_once():
    signer = SoftwareSigner()
    await signer.incept()
    with pytest.raises(RuntimeError, match="already made"):
        await signer.incept()


async def test_nothing_rotates_or_signs_before_inception():
    signer = SoftwareSigner()
    with pytest.raises(RuntimeError, match="no keys to rotate"):
        await signer.rotate()
    with pytest.raises(RuntimeError, match="no key to sign"):
        await signer.sign(data=b"data")


async def test_a_signature_is_raw_and_verifies_against_the_current_key():
    signer = SoftwareSigner()
    keys = await signer.incept()

    signature = await signer.sign(data=b"some bytes")

    assert isinstance(signature, bytes) and len(signature) == 64
    assert _verifies(keys.verkey, signature, b"some bytes")


async def test_the_same_salt_and_index_give_back_the_same_keys():
    original = SoftwareSigner()
    await original.incept()
    await original.rotate()

    again = SoftwareSigner(salt=original.salt, index=original.index)

    assert await again.keys() == await original.keys()


async def test_an_abandoned_signer_is_reconstructed_with_its_last_flag():
    original = SoftwareSigner()
    await original.incept()
    await original.rotate(last=True)

    again = SoftwareSigner(salt=original.salt, index=original.index, last=True)

    assert await again.keys() == await original.keys()


async def test_a_p256_signer_makes_p256_keys_and_signatures():
    signer = SoftwareSigner(algorithm="p256")
    keys = await signer.incept()

    assert Verfer(qb64=keys.verkey).code == "1AAJ"  # ECDSA_256r1, transferable
    assert _verifies(keys.verkey, await signer.sign(data=b"x"), b"x")


@pytest.mark.parametrize("index", [-1, 1.5, True, "0"])
def test_a_key_index_must_be_a_non_negative_int(index):
    with pytest.raises(ValueError, match="index"):
        SoftwareSigner(index=index)


def test_a_signer_without_keys_cannot_claim_its_last_one():
    with pytest.raises(ValueError, match="no keys yet"):
        SoftwareSigner(last=True)


def test_the_reference_signers_meet_the_protocol():
    assert isinstance(SoftwareSigner(), signers.ExternalSigner)
    assert isinstance(ThrottledSigner(SoftwareSigner()), signers.ExternalSigner)


# --- ThrottledSigner, in virtual time ---

class _Recorder:
    """A signer that records the virtual time each operation reached it."""

    def __init__(self, time) -> None:
        self.time = time
        self.inner = SoftwareSigner()
        self.reached: list[float] = []

    async def incept(self):
        self.reached.append(self.time())
        return await self.inner.incept()

    async def rotate(self, *, current=None, last=False):
        self.reached.append(self.time())
        return await self.inner.rotate(current=current, last=last)

    async def keys(self):
        return await self.inner.keys()

    async def sign(self, *, data):
        self.reached.append(self.time())
        return await self.inner.sign(data=data)


class _Loop:
    """Virtual time: sleepers park on futures, and ``run`` wakes the earliest once all are parked."""

    def __init__(self) -> None:
        self.now = 0.0
        self._waiting: list = []
        self._order = 0

    def clock(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        woken = asyncio.get_running_loop().create_future()
        self._order += 1
        heapq.heappush(self._waiting, (self.now + seconds, self._order, woken))
        await woken

    async def run(self, awaitable):
        task = asyncio.ensure_future(awaitable)
        while not task.done():
            for _ in range(20):  # everything here is in memory, so this lets every task park
                await asyncio.sleep(0)
            if self._waiting:
                at, _, woken = heapq.heappop(self._waiting)
                if not woken.done():  # a sleeper cancelled while it slept wakes nobody
                    self.now = at
                    woken.set_result(None)
        return task.result()


async def test_every_operation_that_reaches_the_hsm_waits_out_the_latency():
    loop = _Loop()
    recorder = _Recorder(loop.clock)
    throttled = ThrottledSigner(recorder, latency=0.25, clock=loop.clock, sleep=loop.sleep)

    await loop.run(throttled.incept())
    await loop.run(throttled.sign(data=b"a"))
    await loop.run(throttled.rotate())

    assert recorder.reached == pytest.approx([0.25, 0.5, 0.75], abs=1e-9)


async def test_keys_is_a_state_read_and_is_not_throttled():
    loop = _Loop()
    recorder = _Recorder(loop.clock)
    throttled = ThrottledSigner(recorder, latency=5.0, rate=0.1, clock=loop.clock,
                                sleep=loop.sleep)
    await recorder.inner.incept()

    assert await throttled.keys() == await recorder.inner.keys()
    assert loop.now == 0.0


async def test_concurrent_signatures_start_no_closer_than_the_rate_allows():
    loop = _Loop()
    recorder = _Recorder(loop.clock)
    await recorder.inner.incept()
    throttled = ThrottledSigner(recorder, rate=4.0, clock=loop.clock, sleep=loop.sleep)

    await loop.run(asyncio.gather(*(throttled.sign(data=b"%d" % n) for n in range(5))))

    assert recorder.reached == pytest.approx([0.0, 0.25, 0.5, 0.75, 1.0], abs=1e-9)


async def test_concurrent_signatures_overlap_their_latency_under_the_cap():
    """Four signatures at 1 s each and 10 per second finish in about 1.3 s, not 4."""
    loop = _Loop()
    recorder = _Recorder(loop.clock)
    await recorder.inner.incept()
    throttled = ThrottledSigner(recorder, latency=1.0, rate=10.0, clock=loop.clock,
                                sleep=loop.sleep)

    await loop.run(asyncio.gather(*(throttled.sign(data=b"%d" % n) for n in range(4))))

    assert recorder.reached == pytest.approx([1.0, 1.1, 1.2, 1.3], abs=1e-9)


async def test_a_throttled_signer_passes_the_wrapped_answers_through():
    inner = SoftwareSigner()
    throttled = ThrottledSigner(inner)

    keys = await throttled.incept()
    signature = await throttled.sign(data=b"data")
    final = await throttled.rotate(last=True)

    assert _verifies(keys.verkey, signature, b"data")
    assert final.next_digest is None and inner.last


async def test_signers_sharing_one_hsm_share_its_cap():
    """Two identifiers on one device: their signatures interleave under one schedule."""
    loop = _Loop()
    first, second = _Recorder(loop.clock), _Recorder(loop.clock)
    await first.inner.incept()
    await second.inner.incept()
    device = signers.HsmProfile(rate=2.0, clock=loop.clock, sleep=loop.sleep)
    one = ThrottledSigner(first, profile=device)
    two = ThrottledSigner(second, profile=device)

    await loop.run(asyncio.gather(one.sign(data=b"a"), two.sign(data=b"b"),
                                  one.sign(data=b"c"), two.sign(data=b"d")))

    assert sorted(first.reached + second.reached) == pytest.approx([0.0, 0.5, 1.0, 1.5],
                                                                   abs=1e-9)


async def test_operations_cancelled_while_they_wait_delay_nobody_after_them():
    """A thousand callers giving up on a one-per-second HSM leave the next start one second out."""
    loop = _Loop()
    recorder = _Recorder(loop.clock)
    await recorder.inner.incept()
    throttled = ThrottledSigner(recorder, rate=1.0, clock=loop.clock, sleep=loop.sleep)
    await loop.run(throttled.sign(data=b"first"))
    abandoned = [asyncio.ensure_future(throttled.sign(data=b"%d" % n)) for n in range(1000)]
    await asyncio.sleep(0)
    for task in abandoned:
        task.cancel()
    await asyncio.gather(*abandoned, return_exceptions=True)

    await loop.run(throttled.sign(data=b"next"))

    assert recorder.reached == pytest.approx([0.0, 1.0], abs=1e-9)


def test_a_shared_profile_and_a_device_of_its_own_are_a_mistake():
    with pytest.raises(TypeError, match="not both"):
        ThrottledSigner(SoftwareSigner(), profile=signers.HsmProfile(), latency=1.0)


@pytest.mark.parametrize("latency", [-0.1, "1", True, float("nan"), float("inf")])
def test_latency_must_be_a_non_negative_number(latency):
    with pytest.raises(ValueError, match="latency"):
        ThrottledSigner(SoftwareSigner(), latency=latency)


@pytest.mark.parametrize("rate", [0, -1.0, "5", True, float("nan"), float("inf")])
def test_rate_must_be_positive_or_absent(rate):
    with pytest.raises(ValueError, match="rate"):
        ThrottledSigner(SoftwareSigner(), rate=rate)
