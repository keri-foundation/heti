"""The vanilla RFC-9421 dialect + the KERI-lens bridge (verify-only).

This is the bundle's *second* dialect (``this.i`` @s4v6kd): standard RFC 9421 with plain Ed25519, as a
non-KERI party would produce it. Unlike the KERI dialect it can't wrap keripy's ``ending`` (that
encodes the KERI/CESR flavor), so it **owns** its signature-base builder and header codec, using
``http_sfv`` (a keripy dependency) for RFC-8941 structured fields and keripy's ``Verfer`` for the
Ed25519 check.

**The KERI lens (@c3m5wp):** the signer's verifying key is recovered two pure ways — an
authoritative ``expected_key`` supplied by the caller (preregistration), or, failing that, the raw
Ed25519 public key carried **inline** in ``keyid`` (base64url, the JWK ``x`` form). Either way the
key is rendered as a non-transferable AID (``Verfer(raw=…, code=Ed25519N)``), so a non-KERI party is
returned through the same KERI lens as everything else — pseudonymously, which is this bundle's
remit. The JWKS-directory model (``keyid`` = a thumbprint fetched from a well-known endpoint) is
network I/O and so lives *outside* the ephemeral bundle, not here.
"""

from __future__ import annotations

import base64

import http_sfv
from keri.core.coring import MtrDex, Verfer

from .dialect import EphemeralVerdict
from .errors import (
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
    SIG_MISMATCH,
    UNSUPPORTED_ALG,
    UNSUPPORTED_COMP,
)

_DERIVED = ("@method", "@path", "@authority")  # derived components this dialect reconstructs


class VanillaRfc9421Dialect:
    """Standard RFC 9421 (plain Ed25519), verify-only, with the KERI-lens bridge.

    This is what moves to ``bakobo/fiki`` (@3qewrm0p) — ~52bt to build it there, ~36af to make
    this a pass-through over it. The signing half fiki needs does not exist here at all.
    """

    def verify(self, *, method, path, headers, expected_key=None):
        """Verify a standard RFC-9421 request; return a :class:`EphemeralVerdict` or raise."""
        found = {name.lower(): value for name, value in headers.items()}

        raw_input = found.get("signature-input")
        if not raw_input:
            raise MISSING_SIG_INPUT()
        raw_sig = found.get("signature")
        if not raw_sig:
            raise MISSING_SIG()

        try:
            inputs = http_sfv.Dictionary()
            inputs.parse(raw_input.encode("utf-8"))
        except Exception as ex:
            raise MALFORMED_SIG_INPUT(expected="an RFC-8941 dictionary") from ex
        try:
            sigs = http_sfv.Dictionary()
            sigs.parse(raw_sig.encode("utf-8"))
        except Exception as ex:
            raise MALFORMED_SIG(expected="an RFC-8941 dictionary") from ex

        labels = list(inputs.keys())
        if len(labels) != 1:
            raise MALFORMED_SIG_LABEL()
        if list(sigs.keys()) != labels:
            raise MISSING_SIG_LABEL(label=labels[0])
        label = labels[0]
        inner = inputs[label]
        params = inner.params

        alg = params.get("alg")
        if alg is not None and alg != "ed25519":
            raise UNSUPPORTED_ALG(alg=alg)

        verfer = _resolve_key(expected_key, params.get("keyid"))
        base = _rebuild_base(method, path, found, inner)

        signature = sigs[label].value
        if not isinstance(signature, (bytes, bytearray)):
            raise MALFORMED_SIG_VALUE()
        if not verfer.verify(bytes(signature), base):
            raise SIG_MISMATCH()

        return EphemeralVerdict(
            aid=verfer.qb64,
            covered=tuple(item.value for item in inner),
        )


def _resolve_key(expected_key, keyid):
    """Recover the verifying key: an authoritative caller key, else the inline keyid (@c3m5wp).

    A caller-supplied key of the wrong shape is the one failure here that isn't attributable to the
    request: it is a contract violation by the calling programmer, caught before any request
    material is read, so it raises ``ValueError`` rather than carrying a wire-facing code (@cohnne).
    """
    if expected_key is not None:
        if not isinstance(expected_key, (bytes, bytearray)) or len(expected_key) != 32:
            raise ValueError(
                "The expected_key argument must be a 32-byte Ed25519 public key, given as bytes."
            )
        return Verfer(raw=bytes(expected_key), code=MtrDex.Ed25519N)
    if not keyid:
        raise MISSING_KEY()
    try:
        raw = base64.urlsafe_b64decode(keyid + "=" * (-len(keyid) % 4))
        if len(raw) != 32:
            raise ValueError(f"{len(raw)} bytes")
    except Exception as ex:
        raise MALFORMED_KEY(keyid=keyid) from ex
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
                raise MISSING_COVERED_COMP(component="@authority")
            lines.append(f'"@authority": {host.strip()}')
        elif component.startswith("@"):
            raise UNSUPPORTED_COMP(component=component, supported=", ".join(_DERIVED))
        else:
            value = headers.get(component)
            if value is None:
                raise MISSING_COVERED_COMP(component=component)
            lines.append(f'"{component}": {value.strip()}')
    lines.append(f'"@signature-params": {inner}')
    return "\n".join(lines).encode("utf-8")
