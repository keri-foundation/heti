"""Ephemeral keys.

An :class:`EphemeralKey` is a bare Ed25519 keypair rendered as a **non-transferable** AID
(keripy ``Ed25519N``, a ``B…`` prefix). Because it is non-transferable, its verifying key is
recoverable from the AID string alone (``Verfer(qb64=aid)``) with no key-event log — which is
exactly what makes this evidence *ephemeral* (``this.i`` @z5n3rp, @p3w5kq). Anything needing a KEL
(rotation, anchoring, transferable identifiers) is the anchored bundle, not here.

Thin wrapper over keripy's ``keri.core.signing.Signer`` (``this.i`` @h4s6tz).
"""

from __future__ import annotations

from keri.core.signing import Signer


class EphemeralKey:
    """A bare Ed25519 key whose public half *is* a non-transferable AID."""

    def __init__(self, signer: Signer):
        self._signer = signer

    @classmethod
    def generate(cls) -> EphemeralKey:
        """Create a fresh key from a random seed."""
        return cls(Signer(transferable=False))

    @classmethod
    def from_seed(cls, seed: bytes) -> EphemeralKey:
        """Recreate a key deterministically from its 32-byte Ed25519 seed."""
        return cls(Signer(raw=seed, transferable=False))

    @property
    def aid(self) -> str:
        """The non-transferable AID (qb64) — also the recoverable verifying key."""
        return self._signer.verfer.qb64

    def sign(self, ser: bytes) -> bytes:
        """Sign bytes, returning the CESR-qualified signature as qb64 ``bytes`` (``0B…``).

        keripy's ``Cigar`` stays internal so no keripy type crosses heti's public boundary
        (``this.i`` @nh3txp) — the surface trades only plain data.
        """
        return self._signer.sign(ser).qb64b
