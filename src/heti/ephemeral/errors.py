"""The ephemeral-bundle error registry.

Every code here is ``e.<descriptor>[.<sub>...].f``: an error whose disposition is **final**, because
this bundle is pure and deterministic — no network, filesystem, or external service — so no failure
here is ever fixed by retrying, and a retryable disposition would be a lie (``this.i`` @x2r7mv,
@cohnne). A caller that only wants "the request was unusable" matches ``e.input.``; one that wants
"the signature was forged" matches ``e.proof.``; the leaves are there for whoever is diagnosing.

Codes classify by meaning, never by origin, so both dialects raise the same code for the same
obstacle and the titles are dialect-neutral. Entries are module-scope literals with a static title
and a static detail template, per ``dev/standards/error-codes.md``.
"""

from __future__ import annotations

from heti.errors import BakoboError, ErrorCode

__all__ = ["BakoboError"]  # re-exported: what a consumer catches

MISSING_SIG = ErrorCode(
    "e.input.missing.sig.f",
    "The request has no Signature header, so there is nothing to verify.",
    hint="Sign the request and send the signature in a Signature header.",
)

MISSING_SIG_INPUT = ErrorCode(
    "e.input.missing.sig.input.f",
    "The request has no Signature-Input header, so I don't know which components were signed.",
)

MISSING_SIG_LABEL = ErrorCode(
    "e.input.missing.sig.label.f",
    "The signature headers carry no entry for the label I need.",
    detail='The signature headers carry no "{label}" entry, so there is no signature for me '
           "to verify.",
    args=("label",),
)

MISSING_RESOURCE = ErrorCode(
    "e.input.missing.resource.f",
    "The request has no Signify-Resource header, so I don't know whose signature to check.",
)

MISSING_KEY = ErrorCode(
    "e.input.missing.key.f",
    "The signature carries no keyid and you supplied no key, so I have nothing to verify against.",
    hint="Pass the signer's public key as expected_key, or have the signer carry it inline in keyid.",
)

MISSING_COVERED_COMP = ErrorCode(
    "e.input.missing.covered-comp.f",
    "The request is missing something the signature covers, so I can't rebuild what was signed.",
    detail='The signature covers "{component}", but the request carries no value for it, so I '
           "can't rebuild what was signed.",
    args=("component",),
)

MALFORMED_SIG = ErrorCode(
    "e.input.format.sig.f",
    "I couldn't parse the Signature header.",
    detail="I couldn't parse the Signature header; I expected {expected}.",
    args=("expected",),
)

MALFORMED_SIG_INPUT = ErrorCode(
    "e.input.format.sig.input.f",
    "I couldn't parse the Signature-Input header.",
    detail="I couldn't parse the Signature-Input header; I expected {expected}.",
    args=("expected",),
)

MALFORMED_SIG_LABEL = ErrorCode(
    "e.input.format.sig.label.f",
    "The Signature-Input and Signature headers must carry exactly one matching signature label.",
)

MALFORMED_SIG_VALUE = ErrorCode(
    "e.input.format.sig.value.f",
    "The Signature header's value isn't a byte sequence, so there is no signature to check.",
    hint="RFC 9421 carries the signature as an RFC-8941 byte sequence, wrapped in colons.",
)

MALFORMED_RESOURCE = ErrorCode(
    "e.input.format.resource.f",
    "The Signify-Resource isn't a valid AID.",
    detail='The Signify-Resource "{resource}" isn\'t a valid AID, so I can\'t recover a key to '
           "verify against.",
    args=("resource",),
)

MALFORMED_KEY = ErrorCode(
    "e.input.format.key.f",
    "The signature names a key I can't read.",
    detail='The keyid "{keyid}" isn\'t a base64url-encoded 32-byte Ed25519 public key.',
    args=("keyid",),
)

UNSUPPORTED_COMP = ErrorCode(
    "e.feature.unsupported.comp.f",
    "The signature covers a derived component I can't handle.",
    detail='I can\'t sign or verify "{component}"; among derived components I handle only '
           "{supported}.",
    args=("component", "supported"),
)

UNSUPPORTED_ALG = ErrorCode(
    "e.feature.unsupported.alg.f",
    "The signature uses an algorithm I don't verify.",
    detail='This request is signed with "{alg}", but I verify only ed25519 signatures.',
    args=("alg",),
)

TRANSFERABLE_AID = ErrorCode(
    "e.feature.unsupported.aid.trans.f",
    "The signer is a transferable AID, which I can't verify from ephemeral evidence alone.",
    detail='The Signify-Resource "{resource}" is a transferable AID, so verifying it needs its key '
           "history, which ephemeral verification doesn't replay.",
    args=("resource",),
    hint="Verify a transferable AID through heti's anchored path, which replays its KEL.",
)

SIG_MISMATCH = ErrorCode(
    "e.proof.request.sig.f",
    "The signature doesn't match the request under the signer's key, so I can't treat the request "
    "as authentic.",
)

MALFORMED_DIGEST = ErrorCode(
    "e.input.format.digest.f",
    "I couldn't read the Content-Digest header.",
    hint="RFC 9530 carries it as an RFC-8941 dictionary of byte sequences, and heti computes "
         "sha-256 and sha-512.",
)

UNCOVERED_BODY = ErrorCode(
    "e.input.missing.digest.f",
    "The request carries a body, but the signature doesn't cover a digest of it, so signing "
    "would leave the body unprotected.",
    hint="Add content-digest to the covered components.",
)

DIGEST_MISMATCH = ErrorCode(
    "e.proof.request.digest.f",
    "The request body doesn't match its Content-Digest, so I can't treat the body as the one "
    "that was signed.",
)

# Neither of these is a forgery and neither is malformed input: the request is well formed, the
# signature verifies, and a stated freshness policy refuses it anyway. `e.rule.` is the branch for
# that, so a caller matching `e.proof.` for "the signature was forged" does not catch a signature
# that was merely late (fiki @67shl6c5).

SIG_EXPIRED = ErrorCode(
    "e.rule.expired.f",
    "The signature is past the expiry its own signer declared, so I won't accept it.",
    detail="This signature expired at {expires} and it is now {now}, so the signer has already "
           "said it shouldn't be accepted.",
    args=("expires", "now"),
)

SIG_STALE = ErrorCode(
    "e.rule.stale.f",
    "The signature is outside the age limit this verifier accepts.",
    detail="This signature was created at {created}, which is outside the {max_age}-second "
           "limit as of {now}.",
    args=("created", "now", "max_age"),
)

# The five fiki 0.8.0 refusals (`this.i` @8cknk6eg). DUPLICATE_COVERED_COMP and, since fiki 0.10
# applies a covered-set floor by default, INSUFFICIENT_COVERAGE can reach a caller of the vanilla
# dialect (@5gs7jyj9). The other three need a resolver, an expected keyid or a response, and heti
# passes fiki none of them. They are coded anyway, because @4n9m4xfz's mapping is total and the day
# heti passes one is not the day to start naming codes.

DUPLICATE_COVERED_COMP = ErrorCode(
    "e.input.format.covered-comp.dup.f",
    "The signature covers one component twice, so I can't rebuild what was signed.",
    detail="The signature covers {component} twice, so the signature base would not be what "
           "either copy says it is.",
    args=("component",),
)

# A verifier's stated minimum refuses a signature that may well verify, which is a rule rather
# than a forgery — the same reason SIG_EXPIRED and SIG_STALE sit under `e.rule.`.
INSUFFICIENT_COVERAGE = ErrorCode(
    "e.rule.coverage.f",
    "The signature covers less than this verifier requires, so I won't accept it.",
    detail="The signature doesn't cover {component}, which this verifier requires. A signature "
           "over too little leaves an intermediary free to change the rest.",
    args=("component",),
)

# The KERI dialect's own floor, at signing (@6he8xqk8): heti refuses to emit a request that its
# own verifier, or keria's convention, would not bind to its method, path, signer and time.
INSUFFICIENT_SIGN_COVERAGE = ErrorCode(
    "e.rule.coverage.sign.f",
    "Those covered components leave out one the signature must cover, so I won't sign with them.",
    detail="The covered components leave out {component}, which every KERI-dialect signature "
           "must cover, so a verifier would refuse the request.",
    args=("component",),
    hint="Cover signify-resource, @method, @path and signify-timestamp, plus anything else.",
)

UNKNOWN_SIGNER = ErrorCode(
    "e.id.invalid.signer.f",
    "The request is signed by a key I don't accept for this request.",
    detail='The request is signed by "{keyid}", which isn\'t a signer I know or the one I expected.',
    args=("keyid",),
)

MULTISIG_SIGNER = ErrorCode(
    "e.feature.unsupported.aid.multisig.f",
    "The signer has no single key that can sign alone, and this signature carries only one.",
    detail='The key state of "{keyid}" needs more than one signature to satisfy its threshold, '
           "and RFC 9421 carries one, so I can't verify a request signed for it.",
    args=("keyid",),
)

UNAUTHENTICATED_REQUEST = ErrorCode(
    "e.id.invalid.request.f",
    "The server refused the request as unauthenticated, and its refusal is unsigned, so I can't "
    "trust anything else it says.",
)

# Not a fiki class: fiki raises ValueError for this, because to fiki it is its caller's mistake.
# To heti it is the request's, since a server copying header lines into a dict gets both
# spellings off the wire (@8cknk6eg, @cohnne).
DUPLICATE_HEADER = ErrorCode(
    "e.input.format.header.dup.f",
    "The request names one header twice in different cases, so I can't tell which value was "
    "signed.",
    detail='The request names the header "{name}" more than once, in different cases, and a '
           "header has one value.",
    args=("name",),
    hint="Combine the repeated header lines into one before verifying.",
)
