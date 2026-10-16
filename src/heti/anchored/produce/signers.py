"""External signers: what holds an identifier's keys when the lockbox does not (`this.i` @0kzj6lfu).

An external signer is four awaited operations on plain values (@5t0f8uuy). It makes a current key
and commits to a next one, promotes the next one on rotation, reports where it stands, and signs
bytes. heti builds every event itself, awaits the signer holding no lock, and submits the signed
event under the identifier's lock, so a signer may take a millisecond (an on-box HSM), seconds (an
off-box one) or minutes (a person) without stopping anything else in the home.

Two implementations ship here, and neither is the default for anything: an identifier minted
without a signer keeps its keys in the lockbox exactly as before (@9pd5q4u5).

- :class:`SoftwareSigner` holds its keys in memory, derived from a salt and a key index with
  keripy's own ``Salter``. It is the reference implementation the tests and the KERI-006 bench
  run against, and it is deterministic, so a process that remembers the salt and the index can
  pick the same keys up again after a restart.
- :class:`ThrottledSigner` wraps any signer and makes it behave like an HSM with a given latency
  per operation and a given cap on operations per second (@5dmsz9h5). It is what the bench sweeps
  to draw its sensitivity curves.
"""

from __future__ import annotations

import asyncio
import math
import time
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from keri.core import Diger, MtrDex
from keri.core.signing import Salter

from . import algorithms

NEXT_DIGEST_CODE = MtrDex.Blake3_256
"""How a next key is committed to: the code keripy's own keystore uses for the same digest."""


@dataclass(frozen=True)
class SignerKeys:
    """Where a signer stands: its current public key, and the digest of its next one.

    ``next_digest`` is ``None`` once the signer has promoted its last key, which is what an
    abandoned identifier commits to. A signer never hands heti a next public key, because the
    whole point of pre-rotation is that nobody sees it until the rotation that reveals it.
    """

    verkey: str
    next_digest: str | None


@runtime_checkable
class ExternalSigner(Protocol):
    """The four operations heti awaits on an external signer (@5t0f8uuy).

    Each may take as long as it takes; heti holds no lock while it waits. Each may raise: a
    :class:`~heti.errors.BakoboError` is passed through with its own code, and anything else is
    reported as the signer being unavailable, which a caller may retry.
    """

    async def incept(self) -> SignerKeys:
        """Make a current key and a next key, and return the one and the other's digest."""

    async def rotate(self, *, current: str, last: bool = False) -> SignerKeys:
        """Promote the next key to current, and make a new next key unless ``last``.

        Only while the current key is still ``current``: a signer whose current key is anything
        else refuses by raising and promotes nothing. That compare-and-swap is what lets two
        rotations that read the same state, or a retry racing a rotation a timeout hid, promote
        one key between them and never two (@5t0f8uuy).
        """

    async def keys(self) -> SignerKeys | None:
        """Where this signer stands now, or ``None`` before it has incepted."""

    async def sign(self, *, data: bytes) -> bytes:
        """The raw signature over ``data`` by the current key."""


def digest_of(verkey: str) -> str:
    """The commitment to a public key, as a next-key digest carries it."""
    return Diger(ser=verkey.encode(), code=NEXT_DIGEST_CODE).qb64


class SoftwareSigner:
    """A signer whose keys live in this process's memory, derived from a salt (@9pd5q4u5).

    Key ``i`` is ``Salter(salt).signer(path=str(i))``, so the current key is the one at ``index``
    and the next is the one after it. That makes the signer's whole state two values, ``salt`` and
    ``index`` (and ``last``, once an abandon has promoted the final key), which a test or a bench
    can keep and hand back after a restart. A key held this way
    is exactly as exposed as the salt is, which is why this is a reference implementation and not
    a keystore.
    """

    def __init__(self, *, salt: str | None = None, index: int | None = None,
                 last: bool = False, algorithm=None) -> None:
        if index is not None and (not isinstance(index, int) or isinstance(index, bool)
                                  or index < 0):
            raise ValueError(f"index must be a non-negative int or None, not {index!r}")
        self._salter = Salter() if salt is None else Salter(qb64=salt)
        self._algorithm = (algorithms.Algorithm.ED25519 if algorithm is None
                           else algorithms.named(algorithm))
        if last and index is None:
            raise ValueError("a signer with no keys yet cannot have promoted its last one")
        self._index = index
        self._last = bool(last)

    @property
    def salt(self) -> str:
        """The secret every key here derives from."""
        return self._salter.qb64

    @property
    def index(self) -> int | None:
        """The current key's index, or ``None`` before the signer has incepted."""
        return self._index

    @property
    def last(self) -> bool:
        """Whether the current key is the last, so nothing is committed to after it."""
        return self._last

    def _signer(self, index: int):
        return self._salter.signer(path=str(index), code=self._algorithm.seed_code,
                                   transferable=True, temp=True)

    def _state(self) -> SignerKeys:
        verkey = self._signer(self._index).verfer.qb64
        upcoming = None if self._last else digest_of(self._signer(self._index + 1).verfer.qb64)
        return SignerKeys(verkey=verkey, next_digest=upcoming)

    async def incept(self) -> SignerKeys:
        if self._index is not None:
            raise RuntimeError("this signer has already made its keys")
        self._index = 0
        return self._state()

    async def rotate(self, *, current: str | None = None, last: bool = False) -> SignerKeys:
        """As :meth:`ExternalSigner.rotate`; ``current=None`` promotes unconditionally, which heti
        never asks for and a test may, to stand in for a call that died after promoting."""
        if self._index is None:
            raise RuntimeError("this signer has no keys to rotate yet")
        if self._last:
            raise RuntimeError("this signer has promoted its last key")
        if current is not None and current != self._signer(self._index).verfer.qb64:
            raise RuntimeError("the current key is no longer the one this rotation would replace")
        self._index += 1
        self._last = bool(last)
        return self._state()

    async def keys(self) -> SignerKeys | None:
        return None if self._index is None else self._state()

    async def sign(self, *, data: bytes) -> bytes:
        if self._index is None:
            raise RuntimeError("this signer has no key to sign with yet")
        return bytes(self._signer(self._index).sign(bytes(data)).raw)


class HsmProfile:
    """One HSM's latency per operation and its cap on operations per second (@5dmsz9h5).

    The cap belongs to the device, not to a key, so several :class:`ThrottledSigner` sharing one
    profile share one schedule: a home whose issuer identifiers all sign on one HSM is capped in
    total, as it would be. Starts are spaced at least ``1/rate`` seconds apart: an operation waits
    until the next start is allowed, claims it, and then waits ``latency`` more. Claiming is
    synchronous and nothing is held across an await, so concurrent operations overlap their latency
    the way requests to a networked HSM do, while their starts never exceed the cap.

    A start is claimed when the operation starts, not when it begins waiting, so an operation
    cancelled while it waits (a caller's deadline) has claimed nothing and delays nobody after it.
    Waiters woken at the same instant take the next start in no promised order.

    ``clock`` and ``sleep`` are injected so a test can run the schedule in virtual time.
    """

    def __init__(self, *, latency: float = 0.0, rate: float | None = None,
                 clock=time.monotonic, sleep=asyncio.sleep) -> None:
        if (not isinstance(latency, (int, float)) or isinstance(latency, bool)
                or not math.isfinite(latency) or latency < 0):
            raise ValueError(f"latency must be a non-negative number of seconds, not {latency!r}")
        if rate is not None and (not isinstance(rate, (int, float)) or isinstance(rate, bool)
                                 or not math.isfinite(rate) or rate <= 0):
            raise ValueError(f"rate must be a positive number per second or None, not {rate!r}")
        self._latency = float(latency)
        self._spacing = 0.0 if rate is None else 1.0 / rate
        self._clock = clock
        self._sleep = sleep
        self._free = float("-inf")

    async def wait_turn(self) -> None:
        """Wait until this HSM would start one more operation, and then for it to finish."""
        while (now := self._clock()) < self._free:
            await self._sleep(self._free - now)
        self._free = now + self._spacing
        if self._latency:
            await self._sleep(self._latency)


class ThrottledSigner:
    """Any signer, slowed to an HSM's latency and capped at its rate (@5dmsz9h5).

    Every operation that would reach an HSM (``incept``, ``rotate`` and ``sign``) waits its turn in
    the :class:`HsmProfile` first. Pass ``profile`` to share one device's cap with other signers,
    or ``latency`` and ``rate`` (and ``clock`` and ``sleep``) for a device of its own. ``keys`` is a
    read of state the signer already reported and is not throttled.
    """

    def __init__(self, inner: ExternalSigner, *, profile: HsmProfile | None = None,
                 **device) -> None:
        if profile is not None and device:
            raise TypeError("pass a shared profile or a device of its own, not both")
        self._inner = inner
        self._profile = profile if profile is not None else HsmProfile(**device)

    async def incept(self) -> SignerKeys:
        await self._profile.wait_turn()
        return await self._inner.incept()

    async def rotate(self, *, current: str | None = None, last: bool = False) -> SignerKeys:
        await self._profile.wait_turn()
        return await self._inner.rotate(current=current, last=last)

    async def keys(self) -> SignerKeys | None:
        return await self._inner.keys()

    async def sign(self, *, data: bytes) -> bytes:
        await self._profile.wait_turn()
        return await self._inner.sign(data=data)
