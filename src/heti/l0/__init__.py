"""heti L0 — ephemeral signatures.

The "easy floor": apply a bare Ed25519 key (rendered as a non-transferable AID) to a raw
sign/verify usage, answering only "does this verify right now?" — no KEL, no temporal reasoning.
v1 embodiment is the KERI flavor of RFC 9421 over HTTP, thin-wrapping keripy's ``keri.end.ending``
(see ``this.i`` @t6h3vz, @h4s6tz). Everything anchored (KEL/TEL) lives above L0, at L1.
"""

from . import errors
from .dialect import (
    DEFAULT_FIELDS,
    KeriRfc9421Dialect,
    VerifyResult,
    sign_request,
    verify_request,
)
from .keys import EphemeralKey

__all__ = [
    "DEFAULT_FIELDS",
    "EphemeralKey",
    "KeriRfc9421Dialect",
    "VerifyResult",
    "errors",
    "sign_request",
    "verify_request",
]
