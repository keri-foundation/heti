"""The L0 sign/verify surface.

v1 ships one dialect — the KERI flavor of RFC 9421 as keria and signify-ts run it — over one
context, HTTP. It thin-wraps keripy's ``keri.end.ending`` (``this.i`` @h4s6tz): **signing**
delegates the whole signature base and signing to ``ending.siginput``; **verifying** parses the
headers with ``ending.desiginput``/``designature`` and then rebuilds the signature base by
mirroring ``siginput``'s assembly, because ``ending`` exposes no verify-side base builder (exactly
as keria's own ``Authenticater.verify`` does).

Only **non-transferable** resource AIDs verify here: their key is recoverable from the AID alone,
which is the ephemeral floor (@z5n3rp, @p3w5kq). A transferable AID needs its KEL — that is L1.
The signed ``Signify-Timestamp`` is self-asserted and is **not** freshness-checked at L0.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from keri.core.coring import Prefixer, Verfer
from keri.end import ending
from keri.help import helping

from .errors import (
    MalformedResource,
    MalformedSignature,
    MissingResource,
    MissingSignature,
    MissingSignatureInput,
    SignatureMismatch,
    TransferableAid,
    UnsupportedComponent,
)

_LABEL = "signify"
_ALG = "ed25519"
DEFAULT_FIELDS = ("Signify-Resource", "@method", "@path", "Signify-Timestamp")
_DERIVED = ("@method", "@path")  # the only derived components keripy's siginput handles


@dataclass(frozen=True)
class VerifyResult:
    """The outcome of a successful L0 verification (a raise means it did not verify)."""

    aid: str                        # the non-transferable AID that signed
    covered: tuple[str, ...]        # the components the signature actually covers, in wire order
    timestamp: str | None           # the self-asserted Signify-Timestamp (not freshness-checked)


@runtime_checkable
class Dialect(Protocol):
    """The shared L0 verify capability (@s4v6kd).

    A dialect maps an HTTP request plus its signature headers to a :class:`VerifyResult`, or raises
    a typed :class:`~heti.l0.errors.HetiL0Error`. Signing is a dialect-specific extension — only the
    KERI dialect signs today — so it is not part of this shared protocol.
    """

    def verify(self, *, method: str, path: str, headers) -> VerifyResult: ...


class KeriRfc9421Dialect:
    """The KERI flavor of RFC 9421 as keria and signify-ts run it, over keripy ``ending``."""

    def sign(self, *, key, method, path, headers=None, fields=None, timestamp=None):
        """Sign an HTTP request, returning the Signify/Signature headers to send."""
        fields = list(DEFAULT_FIELDS if fields is None else fields)
        _reject_unsupported(fields)
        ts = helping.nowIso8601() if timestamp is None else timestamp
        hdrs = {name.lower(): value for name, value in (headers or {}).items()}
        hdrs["signify-resource"] = key.aid
        hdrs["signify-timestamp"] = ts
        siginput_header, cigar = ending.siginput(
            _LABEL, method, path, hdrs, fields=fields,
            signers=[key._signer], alg=_ALG, keyid=key.aid,
        )
        signage = ending.Signage(
            markers={_LABEL: cigar}, indexed=False,
            signer=None, ordinal=None, digest=None, kind=None,
        )
        return {
            "Signify-Resource": key.aid,
            "Signify-Timestamp": ts,
            **siginput_header,
            **ending.signature([signage]),
        }

    def verify(self, *, method, path, headers):
        """Verify an HTTP request; return a :class:`VerifyResult` or raise a typed error."""
        found = {name.lower(): value for name, value in headers.items()}

        siginput = found.get("signature-input")
        if not siginput:
            raise MissingSignatureInput(
                "The request has no Signature-Input header, so I don't know which "
                "components were signed."
            )
        signature = found.get("signature")
        if not signature:
            raise MissingSignature(
                "The request has no Signature header, so there is nothing to verify."
            )
        resource = found.get("signify-resource")
        if not resource:
            raise MissingResource(
                "The request has no Signify-Resource header, so I don't know whose "
                "signature to check."
            )
        verfer = _nontransferable_verfer(resource)

        try:
            inputs = ending.desiginput(siginput.encode("utf-8"))
        except Exception as ex:
            raise MalformedSignature(
                "I couldn't parse the Signature-Input header; it isn't a well-formed "
                "RFC-8941 dictionary."
            ) from ex
        inputs = [item for item in inputs if item.name == _LABEL]
        if not inputs:
            raise MissingSignatureInput(
                f'The Signature-Input header has no "{_LABEL}" entry, so there is no '
                "L0 signature to verify."
            )
        inputage = inputs[0]

        ser = _rebuild_base(method, path, found, inputage)

        try:
            signages = ending.designature(signature)
            cigar = signages[0].markers[inputage.name]
        except Exception as ex:
            raise MalformedSignature(
                "I couldn't parse the Signature header; it isn't a well-formed CESR signage."
            ) from ex

        if not verfer.verify(cigar.raw, ser):
            raise SignatureMismatch(
                "The signature doesn't match the request under the signer's key, so I "
                "can't treat the request as authentic."
            )
        return VerifyResult(
            aid=resource,
            covered=tuple(inputage.fields),
            timestamp=found.get("signify-timestamp"),
        )


def _reject_unsupported(fields):
    for field in fields:
        if field.startswith("@") and field not in _DERIVED:
            raise UnsupportedComponent(
                f'L0 covers only {" and ".join(_DERIVED)} among derived components; '
                f'I can\'t sign or verify "{field}" yet.'
            )


def _nontransferable_verfer(resource):
    try:
        prefixer = Prefixer(qb64=resource)
    except Exception as ex:
        raise MalformedResource(
            f'The Signify-Resource "{resource}" isn\'t a valid AID, so I can\'t recover '
            "a key to verify against."
        ) from ex
    if prefixer.transferable:
        raise TransferableAid(
            "The Signify-Resource is a transferable AID, so I can't verify it at this "
            "layer — verifying it needs its key history, which is heti's anchored (L1) "
            "verify path."
        )
    return Verfer(qb64=resource)


def _rebuild_base(method, path, headers, inputage):
    """Reconstruct the RFC-9421 signature base from the *received* field order (@h4s6tz)."""
    items = []
    for field in inputage.fields:
        if field == "@method":
            items.append(f'"@method": {method}')
        elif field == "@path":
            items.append(f'"@path": {path}')
        elif field.startswith("@"):
            raise UnsupportedComponent(
                f'The Signature-Input covers "{field}", which L0 can\'t reconstruct; '
                f'only {" and ".join(_DERIVED)} are supported.'
            )
        else:
            value = headers.get(field)
            if value is None:
                raise SignatureMismatch(
                    f'The Signature-Input covers "{field}", but the request has no such '
                    "header, so the signature can't be reconstructed or trusted."
                )
            items.append(f'"{field}": {ending.normalize(value)}')
    params = [f"({' '.join(inputage.fields)})"]
    for name in ("created", "expires", "nonce", "keyid", "context", "alg"):
        value = getattr(inputage, name)
        if value is not None:
            params.append(f"{name}={value}")
    items.append(f'"@signature-params: {";".join(params)}"')
    return "\n".join(items).encode("utf-8")


_DEFAULT_DIALECT = KeriRfc9421Dialect()


def sign_request(*, key, method, path, headers=None, fields=None, timestamp=None):
    """Sign an HTTP request with the default KERI RFC-9421 dialect."""
    return _DEFAULT_DIALECT.sign(
        key=key, method=method, path=path, headers=headers, fields=fields, timestamp=timestamp,
    )


def verify_request(*, method, path, headers):
    """Verify an HTTP request with the default KERI RFC-9421 dialect."""
    return _DEFAULT_DIALECT.verify(method=method, path=path, headers=headers)
