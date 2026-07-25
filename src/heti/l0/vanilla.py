"""The vanilla RFC-9421 dialect + the KERI-lens bridge (verify-only).

This is L0's *second* dialect (``this.i`` @s4v6kd): standard RFC 9421 with plain Ed25519, as a
non-KERI party would produce it. Unlike the KERI dialect it can't wrap keripy's ``ending`` (that
encodes the KERI/CESR flavor), so it **owns** its signature-base builder and header codec, using
``http_sfv`` (a keripy dependency) for RFC-8941 structured fields and keripy's ``Verfer`` for the
Ed25519 check.

**The KERI lens (@c3m5wp):** the signer's verifying key is recovered two pure ways — an
authoritative ``expected_key`` supplied by the caller (preregistration), or, failing that, the raw
Ed25519 public key carried **inline** in ``keyid`` (base64url, the JWK ``x`` form). Either way the
key is rendered as a non-transferable AID (``Verfer(raw=…, code=Ed25519N)``), so a non-KERI party is
returned through the same KERI lens as everything else — pseudonymously, which is L0's remit. The
JWKS-directory model (``keyid`` = a thumbprint fetched from a well-known endpoint) is network I/O and
so lives *above* L0, not here.
"""

from __future__ import annotations

import base64

import http_sfv
from keri.core.coring import MtrDex, Verfer

from .dialect import VerifyResult
from .errors import (
    MalformedKey,
    MalformedSignature,
    MissingKey,
    MissingSignature,
    MissingSignatureInput,
    SignatureMismatch,
    UnsupportedAlgorithm,
    UnsupportedComponent,
)

_DERIVED = ("@method", "@path", "@authority")  # derived components this dialect reconstructs


class VanillaRfc9421Dialect:
    """Standard RFC 9421 (plain Ed25519), verify-only, with the KERI-lens bridge."""

    def verify(self, *, method, path, headers, expected_key=None):
        """Verify a standard RFC-9421 request; return a :class:`VerifyResult` or raise."""
        found = {name.lower(): value for name, value in headers.items()}

        raw_input = found.get("signature-input")
        if not raw_input:
            raise MissingSignatureInput(
                "The request has no Signature-Input header, so I don't know which "
                "components were signed."
            )
        raw_sig = found.get("signature")
        if not raw_sig:
            raise MissingSignature(
                "The request has no Signature header, so there is nothing to verify."
            )

        try:
            inputs = http_sfv.Dictionary()
            inputs.parse(raw_input.encode("utf-8"))
            sigs = http_sfv.Dictionary()
            sigs.parse(raw_sig.encode("utf-8"))
        except Exception as ex:
            raise MalformedSignature(
                "I couldn't parse the Signature-Input or Signature header; they aren't "
                "well-formed RFC-8941 structured fields."
            ) from ex

        labels = list(inputs.keys())
        if len(labels) != 1 or list(sigs.keys()) != labels:
            raise MalformedSignature(
                "The Signature-Input and Signature headers must carry exactly one "
                "matching signature label."
            )
        label = labels[0]
        inner = inputs[label]
        params = inner.params

        alg = params.get("alg")
        if alg is not None and alg != "ed25519":
            raise UnsupportedAlgorithm(
                f'This request is signed with "{alg}", but L0 verifies only ed25519 '
                "signatures."
            )

        verfer = _resolve_key(expected_key, params.get("keyid"))
        base = _rebuild_base(method, path, found, inner)

        signature = sigs[label].value
        if not isinstance(signature, (bytes, bytearray)):
            raise MalformedSignature(
                "The Signature header's value isn't a byte sequence, so there is no "
                "signature to check."
            )
        if not verfer.verify(bytes(signature), base):
            raise SignatureMismatch(
                "The signature doesn't match the request under the signer's key, so I "
                "can't treat the request as authentic."
            )

        created = params.get("created")
        return VerifyResult(
            aid=verfer.qb64,
            covered=tuple(item.value for item in inner),
            timestamp=None if created is None else str(created),
        )


def _resolve_key(expected_key, keyid):
    """Recover the verifying key: an authoritative caller key, else the inline keyid (@c3m5wp)."""
    if expected_key is not None:
        if not isinstance(expected_key, (bytes, bytearray)) or len(expected_key) != 32:
            raise MalformedKey(
                "The caller-supplied key isn't a 32-byte Ed25519 public key."
            )
        return Verfer(raw=bytes(expected_key), code=MtrDex.Ed25519N)
    if not keyid:
        raise MissingKey(
            "The signature carries no keyid and the caller supplied no key, so I have "
            "nothing to verify against."
        )
    try:
        raw = base64.urlsafe_b64decode(keyid + "=" * (-len(keyid) % 4))
        if len(raw) != 32:
            raise ValueError(f"{len(raw)} bytes")
    except Exception as ex:
        raise MalformedKey(
            f'The keyid "{keyid}" isn\'t a base64url-encoded 32-byte Ed25519 public key.'
        ) from ex
    return Verfer(raw=raw, code=MtrDex.Ed25519N)


def _rebuild_base(method, path, headers, inner):
    """Reconstruct the standard RFC-9421 signature base from the received component order."""
    lines = []
    for item in inner:
        component = item.value
        if component == "@method":
            lines.append(f'"@method": {method}')
        elif component == "@path":
            lines.append(f'"@path": {path}')
        elif component == "@authority":
            host = headers.get("host")
            if host is None:
                raise SignatureMismatch(
                    'The signature covers "@authority", but the request has no Host '
                    "header, so it can't be reconstructed or trusted."
                )
            lines.append(f'"@authority": {host.strip()}')
        elif component.startswith("@"):
            raise UnsupportedComponent(
                f'The signature covers "{component}", which L0\'s vanilla dialect can\'t '
                f'reconstruct; only {", ".join(_DERIVED)} are supported.'
            )
        else:
            value = headers.get(component)
            if value is None:
                raise SignatureMismatch(
                    f'The signature covers "{component}", but the request has no such '
                    "header, so it can't be reconstructed or trusted."
                )
            lines.append(f'"{component}": {value.strip()}')
    lines.append(f'"@signature-params": {inner}')
    return "\n".join(lines).encode("utf-8")
