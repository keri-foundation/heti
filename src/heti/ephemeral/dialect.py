"""The ephemeral sign/verify surface.

v1 ships one dialect — the KERI flavor of RFC 9421 as keria and signify-ts run it — over one
context, HTTP. It thin-wraps keripy's ``keri.end.ending`` (``this.i`` @h4s6tz): **signing**
delegates the whole signature base and signing to ``ending.siginput``; **verifying** parses the
headers with ``ending.desiginput``/``designature`` and then rebuilds the signature base by
mirroring ``siginput``'s assembly, because ``ending`` exposes no verify-side base builder (exactly
as keria's own ``Authenticater.verify`` does).

Only **non-transferable** resource AIDs verify here: their key is recoverable from the AID alone,
which is what makes this evidence ephemeral (@z5n3rp, @p3w5kq). A transferable AID needs its KEL —
that is the anchored bundle. The signed ``Signify-Timestamp`` is self-asserted and is **not**
freshness-checked here. Both directions refuse a covered set without :data:`REQUIRED_FIELDS`
(@6he8xqk8), so a signature always binds the method, path, signer and timestamp of its request.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from keri.core.coring import MtrDex, Prefixer, Verfer
from keri.end import ending
from keri.help import helping

from .errors import (
    INSUFFICIENT_COVERAGE,
    INSUFFICIENT_SIGN_COVERAGE,
    MALFORMED_RESOURCE,
    MALFORMED_SIG,
    MALFORMED_SIG_INPUT,
    MISSING_COVERED_COMP,
    MISSING_RESOURCE,
    MISSING_SIG,
    MISSING_SIG_INPUT,
    MISSING_SIG_LABEL,
    SIG_MISMATCH,
    TRANSFERABLE_AID,
    UNSUPPORTED_ALG,
    UNSUPPORTED_COMP,
)

_LABEL = "signify"
_ALG = "ed25519"
# Covers neither the body, the query string, nor the host, and structurally cannot: keripy's
# siginput handles only @method and @path (@h4s6tz's standing tradeoff). fiki escapes it; this
# does not, without upstreaming to keripy — ~6ge4.
DEFAULT_FIELDS = ("Signify-Resource", "@method", "@path", "Signify-Timestamp")
_DERIVED = ("@method", "@path")  # the only derived components keripy's siginput handles
# What every signature must cover, whatever else it covers (@6he8xqk8): the whole binding this
# dialect can reach. Without it a signature over trivial components verified and replayed to any
# method and path. Wire spelling, so lowercase header names.
REQUIRED_FIELDS = ("signify-resource", "@method", "@path", "signify-timestamp")


@dataclass(frozen=True)
class EphemeralVerdict:
    """The outcome of a successful ephemeral verification (a raise means it did not verify).

    Named beside ``AnchoredVerdict`` on the vocabulary @lg5q7y settled. It carries no timestamp:
    the caller supplied the headers it came from and heti deliberately does not check freshness
    (@p3w5kq), so returning it added nothing but an implication of endorsement heti had declined
    to earn (@nh3txp).
    """

    aid: str                        # the non-transferable AID that signed
    covered: tuple[str, ...]        # the components the signature actually covers, in wire order


@runtime_checkable
class Dialect(Protocol):
    """The shared ephemeral verify capability (@s4v6kd).

    A dialect maps an HTTP request plus its signature headers to a :class:`EphemeralVerdict`, or raises
    a :class:`~heti.errors.BakoboError` carrying an ephemeral code. Signing is a dialect-specific extension — only the
    KERI dialect signs today — so it is not part of this shared protocol.

    A passkey is NOT a dialect: WebAuthn signs its own byte string and never the HTTP message, so
    there is nowhere here for a challenge, an origin or a credential id, and the stateful half it
    needs cannot enter a pure bundle (~2xdi).
    """

    def verify(self, *, method: str, path: str, headers) -> EphemeralVerdict: ...


class KeriRfc9421Dialect:
    """The KERI flavor of RFC 9421 as keria and signify-ts run it, over keripy ``ending``."""

    def sign(self, *, key, method, path, headers=None, fields=None, timestamp=None):
        """Sign an HTTP request, returning the Signify/Signature headers to send."""
        fields = list(DEFAULT_FIELDS if fields is None else fields)
        _reject_unsupported(fields)
        _require_floor(_wire_names(fields), INSUFFICIENT_SIGN_COVERAGE)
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
        """Verify an HTTP request; return a :class:`EphemeralVerdict` or raise a typed error."""
        found, siginput, signature, resource = read_signed_request(headers)
        verfer = _nontransferable_verfer(resource)
        ser, raw, covered = rebuild_signed_request(method, path, found, siginput, signature)

        if not verfer.verify(raw, ser):
            raise SIG_MISMATCH()
        return EphemeralVerdict(aid=resource, covered=covered)


def read_signed_request(headers):
    """Pull the signature headers out of a request, or raise saying which one is missing.

    Split out of :meth:`KeriRfc9421Dialect.verify` so the anchored bundle can reuse it: the two
    surfaces must read as one handoff, and they would drift the moment each parsed the wire itself
    (``this.i`` @wklziv). The one-way boundary permits the reuse (@vyv56d).
    """
    found = {name.lower(): value for name, value in headers.items()}
    siginput = found.get("signature-input")
    if not siginput:
        raise MISSING_SIG_INPUT()
    signature = found.get("signature")
    if not signature:
        raise MISSING_SIG()
    resource = found.get("signify-resource")
    if not resource:
        raise MISSING_RESOURCE()
    return found, siginput, signature, resource


def rebuild_signed_request(method, path, found, siginput, signature):
    """Rebuild what was signed and extract the signature over it.

    Returns the signature base, the raw signature bytes, and the components it covers — everything
    a verifier needs once it has decided *whose* key to check against, which is the one thing the
    two bundles disagree about.
    """
    try:
        inputs = ending.desiginput(siginput.encode("utf-8"))
    except Exception as ex:
        raise MALFORMED_SIG_INPUT(expected="an RFC-8941 dictionary") from ex
    inputs = [item for item in inputs if item.name == _LABEL]
    if not inputs:
        raise MISSING_SIG_LABEL(label=_LABEL)
    inputage = inputs[0]
    # RFC 8941 lets an inner list hold integers, booleans and byte sequences, and a component name
    # is only ever a string, so anything else is a malformed header rather than a coverage gap.
    if not all(isinstance(field, str) for field in inputage.fields):
        raise MALFORMED_SIG_INPUT(expected="covered components that are all strings")
    _require_floor(inputage.fields, INSUFFICIENT_COVERAGE)

    ser = _rebuild_base(method, path, found, inputage)
    try:
        signages = ending.designature(signature)
        cigar = signages[0].markers[inputage.name]
    except Exception as ex:
        raise MALFORMED_SIG(expected="a CESR signage") from ex
    return ser, cigar.raw, tuple(inputage.fields)


def _reject_unsupported(fields):
    for field in fields:
        if field.startswith("@") and field not in _DERIVED:
            raise UNSUPPORTED_COMP(component=field, supported=" and ".join(_DERIVED))


def _wire_names(fields):
    """Fields as they go on the wire: keripy's siginput lowercases header names, never a derived one."""
    return [field if field.startswith("@") else field.lower() for field in fields]


def _require_floor(fields, code):
    """Refuse a covered set that leaves out any of :data:`REQUIRED_FIELDS` (@6he8xqk8)."""
    for required in REQUIRED_FIELDS:
        if required not in fields:
            raise code(component=required)


def _nontransferable_verfer(resource):
    """The key an Ed25519N resource AID encodes, and nothing looser (@p3w5kq).

    keripy's ``Prefixer`` reads one primitive off the front and ignores what trails it, so the
    header must BE the AID it parses to: otherwise one key signs under as many identity strings as
    it likes, and the verdict returns whichever it was handed. And the floor is Ed25519N exactly —
    another non-transferable code verifies genuinely, but it is not the algorithm this path claims.
    """
    try:
        prefixer = Prefixer(qb64=resource)
    except Exception as ex:
        raise MALFORMED_RESOURCE(resource=resource) from ex
    if prefixer.qb64 != resource:
        raise MALFORMED_RESOURCE(resource=resource)
    if prefixer.transferable:
        raise TRANSFERABLE_AID(resource=resource)
    if prefixer.code != MtrDex.Ed25519N:
        raise UNSUPPORTED_ALG(alg=prefixer.name)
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
            raise UNSUPPORTED_COMP(component=field, supported=" and ".join(_DERIVED))
        else:
            value = headers.get(field)
            if value is None:
                raise MISSING_COVERED_COMP(component=field)
            items.append(f'"{field}": {ending.normalize(value)}')
    params = [f"({' '.join(inputage.fields)})"]
    # A signer's `expires` is folded into the base here and never compared to a clock (~5e4s).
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
