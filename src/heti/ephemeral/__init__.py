"""heti's ephemeral-evidence bundle.

The "easy" surface: apply a bare Ed25519 key (rendered as a non-transferable AID) to a raw
sign/verify usage, answering only "does this verify right now?" — no KEL, no temporal reasoning.
v1 embodiment is the KERI flavor of RFC 9421 over HTTP, thin-wrapping keripy's ``keri.end.ending``
(see ``this.i`` @t6h3vz, @h4s6tz). Everything anchored (KEL/TEL) is ``heti.anchored``, a sibling
bundle and not a layer above this one (``this.i`` @vyv56d).
"""

from . import errors
from .dialect import (
    DEFAULT_FIELDS,
    Dialect,
    EphemeralVerdict,
    KeriRfc9421Dialect,
    REQUIRED_FIELDS,
    sign_request,
    verify_request,
)
from .keys import EphemeralKey
from .vanilla import VanillaRfc9421Dialect

__all__ = [
    "DEFAULT_FIELDS",
    "Dialect",
    "EphemeralKey",
    "EphemeralVerdict",
    "KeriRfc9421Dialect",
    "REQUIRED_FIELDS",
    "VanillaRfc9421Dialect",
    "errors",
    "sign_request",
    "verify_request",
]
