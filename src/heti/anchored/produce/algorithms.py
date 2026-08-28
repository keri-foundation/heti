"""The signing algorithms a facet can be minted with (`this.i` @xln7d5dw).

Small on purpose. heti is not trying to expose keripy's whole code table — it is naming the
algorithms a caller has a reason to ask for, in terms a caller can hold, and mapping them to the
CESR codes keripy wants. Everything else keripy supports stays reachable only through keripy.

The pairing matters more than the list. A CESR *seed* code says how a private key is made; a CESR
*public key* code says how the resulting key is encoded, and they are different alphabets. Minting
needs the first and reading a facet's algorithm back needs the second, so an entry carries both and
they cannot drift apart.
"""

from __future__ import annotations

from enum import Enum

from keri.core import MtrDex

from . import errors


class Algorithm(Enum):
    """A signing algorithm, as a caller names it.

    The value is the name a caller writes; ``seed_code`` and ``key_codes`` are the CESR sides.

    ``ED25519`` is heti's default and the KERI ecosystem's: fast, deterministic, and what every
    KERI implementation speaks. ``P256`` exists because the EU digital identity ecosystem forbids
    the other one — ARF v3.0.0 ``OIA_03`` binds wallets, providers and relying parties to the ECCG
    Agreed Cryptographic Mechanisms v2.0, which agrees EC-DSA and omits EdDSA entirely. A facet
    whose signatures an EU verifier will touch has to be P-256, and that is a fact about the
    outside world rather than a preference heti holds.
    """

    ED25519 = "ed25519"
    P256 = "p256"

    @property
    def seed_code(self) -> str:
        """The CESR code for a private key seed of this algorithm — what minting needs."""
        return _SEED_CODES[self]

    @property
    def key_codes(self) -> tuple[str, ...]:
        """The CESR codes a public key of this algorithm can carry — what reading back needs.

        Two of them, because transferability is encoded in the public key code: an identifier that
        may rotate carries one code and a non-transferable one carries another, and both are still
        this algorithm. A facet is always transferable, so only the first arises today; the second
        is here because the mapping is about the algorithm and would be wrong without it.
        """
        return _KEY_CODES[self]


_SEED_CODES = {
    Algorithm.ED25519: MtrDex.Ed25519_Seed,
    Algorithm.P256: MtrDex.ECDSA_256r1_Seed,
}

_KEY_CODES = {
    Algorithm.ED25519: (MtrDex.Ed25519, MtrDex.Ed25519N),
    Algorithm.P256: (MtrDex.ECDSA_256r1, MtrDex.ECDSA_256r1N),
}


def named(algorithm) -> Algorithm:
    """Resolve what a caller passed to an ``Algorithm``, refusing anything else by name.

    An unknown algorithm is refused rather than defaulted. The hazard @xln7d5dw names is an
    algorithm being chosen quietly, so falling back to Ed25519 here would reintroduce exactly the
    failure the node exists to remove — and it would do it at the one moment a caller had gone to
    the trouble of asking for something else.
    """
    if isinstance(algorithm, Algorithm):
        return algorithm
    if not isinstance(algorithm, str):
        raise TypeError(
            f"algorithm must be an Algorithm or its name, not {type(algorithm).__name__}"
        )
    try:
        return Algorithm(algorithm)
    except ValueError:
        raise errors.UNKNOWN_ALGORITHM(
            algorithm=algorithm,
            known=", ".join(member.value for member in Algorithm),
        ) from None


def of_key(key: str) -> Algorithm | None:
    """Name the algorithm a qb64 public key was made with, or ``None`` if heti has no name for it.

    ``None`` rather than a refusal: this reads a key that already exists and is already working, so
    heti not having a name for it is a gap in this module rather than a fault in the identifier.
    """
    for algorithm in Algorithm:
        if any(key.startswith(code) for code in algorithm.key_codes):
            return algorithm
    return None
