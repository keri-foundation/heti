"""The vanilla RFC-9421 dialect: a translation layer over ``bakobo/fiki`` (``this.i`` @4n9m4xfz).

This dialect used to own an RFC-9421 implementation. It no longer does. @3qewrm0p carved that
implementation out into `fiki <https://github.com/bakobo/fiki>`_ — a library with no KERI
dependencies, so a party that only needs to prove who it is can install it without keripy's
twenty-four — and what remains here is the translation: hand fiki the request, return an
:class:`~heti.ephemeral.dialect.EphemeralVerdict`, and map fiki's exceptions onto the codes
@x2r7mv already publishes.

**The KERI lens (@c3m5wp) is unchanged and now lives in fiki.** A signer's verifying key is
recovered from an authoritative ``expected_key`` the caller supplies, or from the raw Ed25519 key
carried inline in ``keyid``; either way it is rendered as a non-transferable AID, so a non-KERI
party is returned through the same lens as everything else. fiki emits exactly that ``keyid`` form
(fiki @7xrx5evg) precisely so this dialect keeps working.

**What delegating gained.** Before it, heti could not verify a fiki-signed request at all: fiki
covers ``@query`` by default and this dialect's derived-component list did not, so it refused with
``e.feature.unsupported.comp.f`` before checking a signature, and it never recomputed a
``Content-Digest``. A Bakobo service verifying with heti would have rejected its own fiki clients.

**What did not move.** :class:`~heti.ephemeral.dialect.KeriRfc9421Dialect` still thin-wraps
keripy's ``ending`` (@h4s6tz) and still covers only ``@method`` and ``@path``. The gap that leaves
is WebOfTrust/keripy#1669, not something heti closes locally.
"""

from __future__ import annotations

from fiki import errors as fiki_errors
from fiki import to_aid, verify_request as fiki_verify

from .dialect import EphemeralVerdict
from .errors import (
    DIGEST_MISMATCH,
    DUPLICATE_COVERED_COMP,
    DUPLICATE_HEADER,
    INSUFFICIENT_COVERAGE,
    MALFORMED_DIGEST,
    MALFORMED_KEY,
    MALFORMED_SIG,
    MALFORMED_SIG_INPUT,
    MALFORMED_SIG_LABEL,
    MALFORMED_SIG_VALUE,
    MISSING_COVERED_COMP,
    MISSING_KEY,
    MISSING_SIG,
    MISSING_SIG_INPUT,
    MISSING_SIG_LABEL,
    MULTISIG_SIGNER,
    SIG_EXPIRED,
    SIG_MISMATCH,
    SIG_STALE,
    UNAUTHENTICATED_REQUEST,
    UNCOVERED_BODY,
    UNKNOWN_SIGNER,
    UNSUPPORTED_ALG,
    UNSUPPORTED_COMP,
)

# Every fiki exception class, mapped to the heti code that already names the same obstacle.
#
# The mapping is TOTAL, and `tests/ephemeral/test_vanilla.py` proves it by walking
# `FikiError.__subclasses__()` rather than by anybody remembering to update this dict. A class
# added in fiki therefore fails heti's suite instead of reaching a caller as an unclassified
# exception from a library heti's caller never imported (fiki @8zw78n0v).
#
# Four entries are here for totality rather than because this dialect can raise them.
# UncoveredBody is a signing-side refusal and this dialect is verify-only; UnknownKey and
# UnsupportedSigner need a resolver or an expected keyid, and Unauthenticated a response, and this
# dialect hands fiki none of those (@8cknk6eg). They still need codes, because the day heti passes
# one is not the day to start inventing them. MalformedDigest and InsufficientCoverage are
# reachable: fiki 0.10 reads a received Content-Digest and applies a covered-set floor (@5gs7jyj9),
# and fiki's vectors refuse requests with both.
_CODES = {
    fiki_errors.MissingSignature: MISSING_SIG,
    fiki_errors.MissingSignatureInput: MISSING_SIG_INPUT,
    fiki_errors.MissingSignatureLabel: MISSING_SIG_LABEL,
    fiki_errors.MissingKey: MISSING_KEY,
    fiki_errors.MissingComponent: MISSING_COVERED_COMP,
    fiki_errors.MalformedSignature: MALFORMED_SIG,
    fiki_errors.MalformedSignatureInput: MALFORMED_SIG_INPUT,
    fiki_errors.MalformedSignatureLabel: MALFORMED_SIG_LABEL,
    fiki_errors.MalformedSignatureValue: MALFORMED_SIG_VALUE,
    fiki_errors.MalformedKey: MALFORMED_KEY,
    fiki_errors.MalformedDigest: MALFORMED_DIGEST,
    fiki_errors.UnsupportedComponent: UNSUPPORTED_COMP,
    fiki_errors.UnsupportedAlgorithm: UNSUPPORTED_ALG,
    fiki_errors.UncoveredBody: UNCOVERED_BODY,
    fiki_errors.DigestMismatch: DIGEST_MISMATCH,
    fiki_errors.SignatureMismatch: SIG_MISMATCH,
    fiki_errors.SignatureExpired: SIG_EXPIRED,
    fiki_errors.SignatureTooOld: SIG_STALE,
    fiki_errors.DuplicateComponent: DUPLICATE_COVERED_COMP,
    fiki_errors.InsufficientCoverage: INSUFFICIENT_COVERAGE,
    fiki_errors.UnknownKey: UNKNOWN_SIGNER,
    fiki_errors.UnsupportedSigner: MULTISIG_SIGNER,
    fiki_errors.Unauthenticated: UNAUTHENTICATED_REQUEST,
}

# The arguments each code's detail template needs, pulled from the exception rather than
# reconstructed, so heti never has to re-derive what fiki already knows.
# fiki carries these as attributes rather than in its message text, precisely so that a reworded
# fiki message is not a breaking change here (fiki's `_Detailed`).
_ARGS = {
    MISSING_COVERED_COMP: lambda ex: {"component": ex.component},
    MISSING_SIG_LABEL: lambda ex: {"label": ex.label},
    MALFORMED_SIG: lambda ex: {"expected": "an RFC-8941 dictionary"},
    MALFORMED_SIG_INPUT: lambda ex: {"expected": "an RFC-8941 dictionary"},
    MALFORMED_KEY: lambda ex: {"keyid": ex.keyid},
    UNSUPPORTED_COMP: lambda ex: {"component": ex.component, "supported": ex.supported},
    UNSUPPORTED_ALG: lambda ex: {"alg": ex.alg},
    SIG_EXPIRED: lambda ex: {"expires": ex.expires, "now": ex.now},
    SIG_STALE: lambda ex: {"created": ex.created, "now": ex.now, "max_age": ex.max_age},
    DUPLICATE_COVERED_COMP: lambda ex: {"component": ex.component},
    INSUFFICIENT_COVERAGE: lambda ex: {"component": ex.component},
    UNKNOWN_SIGNER: lambda ex: {"keyid": ex.keyid},
    MULTISIG_SIGNER: lambda ex: {"keyid": ex.keyid},
}


# Field names fold ASCII only, as fiki folds them (fiki base.py `_ASCII_UPPER`). str.lower() folds
# U+212A KELVIN SIGN to "k", which would call "\u212aey-Id" a duplicate of "Key-Id" and refuse a
# request fiki accepts (vector kelvin-field-beside-the-real-one, @5gs7jyj9).
_ASCII_UPPER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")

_FIKI_DEFAULT = object()
"""``minimum`` as the caller left it: absent, so fiki applies its own default."""


class VanillaRfc9421Dialect:
    """Standard RFC 9421 (plain Ed25519), verify-only, with the KERI-lens bridge."""

    def verify(self, *, method, path, headers, max_age, authorities, body=None, expected_key=None,
               now=None, minimum=_FIKI_DEFAULT):
        """Verify a standard RFC-9421 request; return a :class:`EphemeralVerdict` or raise.

        ``path`` may now carry a query string, and it should: fiki splits it per RFC 9421 into
        ``@path`` and ``@query``, and a signature that covers ``@query`` is the whole reason to
        prefer this dialect. ``body`` is optional; supply it whenever the request has one. A signature
        that covers ``Content-Digest`` is refused without the body it digests, so leaving it off
        fails closed — but a signature that does not cover the digest says nothing about the body
        at all, and ``verdict.covered`` is where a caller sees that.

        ``path`` is the request-target as received, handed to fiki unchanged. In origin-form
        (``/things?limit=1``) the authority comes from the ``Host`` header, which is what RFC 9421
        section 2.2.3 says it is in HTTP/1.1. In absolute-form (``https://host/things``) it comes
        from the target. Nothing here synthesizes an absolute URL, because doing so would mean
        guessing a scheme, and the default-port rule turns on exactly that. A caller that knows the
        scheme it served on states it by passing the absolute-form target (@5gs7jyj9).

        ``max_age`` and ``authorities`` have no default, because a default would decide for the
        caller (fiki @67shl6c5, @524c8qgv). ``max_age`` is the replay window in seconds, or None to
        decline it; a signer's own ``expires`` is enforced either way. ``authorities`` is the
        collection of ``@authority`` values this verifier serves, or None to decline the check.
        ``now`` pins the clock, and ``minimum`` replaces fiki's default covered-set floor (None is
        fiki's explicit opt-out). All four go to fiki unchanged (@p3w5kq, @5gs7jyj9).
        """
        expected_aid = None
        if expected_key is not None:
            if not isinstance(expected_key, (bytes, bytearray)) or len(expected_key) != 32:
                # Not a wire failure: the caller violated heti's contract before any request
                # material was read, so it carries no code (@cohnne).
                raise ValueError(
                    "The expected_key argument must be a 32-byte Ed25519 public key, given as bytes."
                )
            expected_aid = to_aid(bytes(expected_key))

        # fiki refuses this as a ValueError, its caller's mistake. Here it is the request's, so it
        # is coded before fiki is asked, rather than by catching fiki's ValueError, which would
        # also swallow genuine misuse of fiki's API (@8cknk6eg).
        # Walked in fiki's own order (fiki/base.py `canonical`), so whichever problem fiki would
        # reach first is the one reported: a duplicate reached first is coded as the request's, and
        # a name or value fiki would refuse as a TypeError stops the walk and is left for fiki, the
        # caller's mistake. A value fiki accepts is exactly a str, or exactly a list or tuple of
        # exact strs, which fiki reads as the field's lines (fiki @4un2vx4l).
        seen = set()
        for name, value in headers.items():
            if type(name) is not str or not _is_field_value(value):
                break
            folded = name.translate(_ASCII_UPPER)
            if folded in seen:
                raise DUPLICATE_HEADER(name=folded)
            seen.add(folded)

        # Left out when the caller left it out, so fiki's own default floor applies rather than a
        # copy of it that could age here.
        policy = {} if minimum is _FIKI_DEFAULT else {"minimum": minimum}
        try:
            verdict = fiki_verify(
                method=method, url=path, headers=headers, body=body, expected_aid=expected_aid,
                max_age=max_age, authorities=authorities, now=now, **policy,
            )
        except fiki_errors.FikiError as ex:
            raise _translate(ex) from ex
        return EphemeralVerdict(aid=verdict.aid, covered=verdict.covered)


def _is_field_value(value) -> bool:
    """A header value as fiki accepts one: a str, or a list or tuple of strs, all exactly."""
    if type(value) in (list, tuple):
        return all(type(line) is str for line in value)
    return type(value) is str


def _translate(ex: fiki_errors.FikiError):
    """Turn a fiki exception into the heti error carrying the code for the same obstacle."""
    code = _CODES[type(ex)]
    return code(**_ARGS[code](ex)) if code in _ARGS else code()
