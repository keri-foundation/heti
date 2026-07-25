"""L0 error taxonomy.

Every L0 failure is a typed :class:`HetiL0Error` carrying a stable symbolic code and, because L0
is pure and deterministic (no network, filesystem, or external service), every one is
**permanent** — no L0 failure is ever fixed by retrying. See ``this.i`` @x2r7mv and the Bakobo
error-handling standard. Messages are complete, plain sentences in the house voice, constructed at
the raise site with the specific context.
"""

from __future__ import annotations


class HetiL0Error(Exception):
    """Base for every L0 failure. All L0 failures are permanent."""

    code = "HETI_L0_ERROR"
    permanent = True


class MissingSignature(HetiL0Error):
    """No Signature header, so there is nothing to verify."""

    code = "HETI_L0_MISSING_SIGNATURE"


class MissingSignatureInput(HetiL0Error):
    """No Signature-Input header (or no ``signify`` entry), so the covered set is unknown."""

    code = "HETI_L0_MISSING_SIGNATURE_INPUT"


class MissingResource(HetiL0Error):
    """No Signify-Resource header, so the signer's AID is unknown."""

    code = "HETI_L0_MISSING_RESOURCE"


class MalformedSignature(HetiL0Error):
    """The Signature or Signature-Input header can't be parsed."""

    code = "HETI_L0_MALFORMED_SIGNATURE"


class MalformedResource(HetiL0Error):
    """The Signify-Resource isn't a valid AID."""

    code = "HETI_L0_MALFORMED_RESOURCE"


class UnsupportedComponent(HetiL0Error):
    """A covered component L0 can't sign or reconstruct (only @method/@path among derived)."""

    code = "HETI_L0_UNSUPPORTED_COMPONENT"


class TransferableAid(HetiL0Error):
    """The Signify-Resource is a transferable AID — that is anchored L1, not ephemeral L0."""

    code = "HETI_L0_TRANSFERABLE_AID"


class SignatureMismatch(HetiL0Error):
    """The signature doesn't verify against the request under the signer's key."""

    code = "HETI_L0_SIGNATURE_MISMATCH"


class MissingKey(HetiL0Error):
    """No verifying key is available — neither inline in keyid nor supplied by the caller."""

    code = "HETI_L0_MISSING_KEY"


class MalformedKey(HetiL0Error):
    """The inline keyid isn't a decodable Ed25519 public key."""

    code = "HETI_L0_MALFORMED_KEY"


class UnsupportedAlgorithm(HetiL0Error):
    """The signature's alg isn't one L0 supports (v1 verifies ed25519 only)."""

    code = "HETI_L0_UNSUPPORTED_ALGORITHM"
