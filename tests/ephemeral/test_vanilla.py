"""The vanilla RFC-9421 dialect + KERI-lens bridge (``this.i`` @s4v6kd, @c3m5wp).

The conformance test pins heti's verify to **RFC 9421's own Appendix B.2.6 Ed25519 vector** (an
external oracle, cross-checked against two reference implementations). The rest exercise the bridge
(a raw Ed25519 key rendered as a non-transferable AID) and every fail-closed unhappy path.
"""

import base64

import http_sfv
import pytest
from keri.core.signing import Signer

from heti.ephemeral import (
    Dialect,
    KeriRfc9421Dialect,
    VanillaRfc9421Dialect,
    EphemeralVerdict,
)
from heti.ephemeral import errors

# --- RFC 9421 Appendix B.1.4 key / B.2.6 request+signature (verbatim from reference impls) ---
_RFC_PUB = base64.b64decode("JrQLj5P/89iXES9+vFgrIy29clF9CC/oPPsw3c5D0bs=")
_RFC_AID = "BCa0C4-T__PYlxEvfrxYKyMtvXJRfQgv6Dz7MN3OQ9G7"
_RFC_HEADERS = {
    "Host": "example.com",
    "Date": "Tue, 20 Apr 2021 02:07:55 GMT",
    "Content-Type": "application/json",
    "Content-Digest": "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:",
    "Content-Length": "18",
    "Signature-Input": 'sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"',
    "Signature": "sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:",
}


def _signer(seed=bytes(range(1, 33))):
    return Signer(raw=seed, transferable=False)


def _inline_keyid(signer):
    return base64.urlsafe_b64encode(signer.verfer.raw).decode().rstrip("=")


def _sign_vanilla(signer, *, method, path, headers, components, keyid, created=1700000000, alg=None):
    """Stand in for an external non-KERI party: emit a standard RFC-9421 signed request."""
    inner_str = "(" + " ".join(f'"{c}"' for c in components) + f');created={created};keyid="{keyid}"'
    if alg is not None:
        inner_str += f';alg="{alg}"'
    parsed = http_sfv.Dictionary()
    parsed.parse(f"sig={inner_str}".encode())
    inner = parsed["sig"]
    low = {k.lower(): v for k, v in headers.items()}
    lines = []
    for c in components:
        if c == "@method":
            lines.append(f'"@method": {method}')
        elif c == "@path":
            lines.append(f'"@path": {path}')
        elif c == "@authority":
            lines.append(f'"@authority": {low["host"].strip()}')
        else:
            lines.append(f'"{c}": {low[c].strip()}')
    lines.append(f'"@signature-params": {inner}')
    cigar = signer.sign("\n".join(lines).encode("utf-8"))
    return {
        **headers,
        "Signature-Input": f"sig={inner}",
        "Signature": "sig=:" + base64.b64encode(cigar.raw).decode() + ":",
    }


# --- conformance & protocol ---

def test_conformance_rfc9421_appendix_b_2_6_ed25519():
    result = VanillaRfc9421Dialect().verify(
        method="POST", path="/foo", headers=_RFC_HEADERS, expected_key=_RFC_PUB
    )
    assert result.aid == _RFC_AID
    assert result.covered == ("date", "@method", "@path", "@authority", "content-type", "content-length")
    assert not hasattr(result, "timestamp")


def test_both_dialects_satisfy_the_dialect_protocol():
    assert isinstance(KeriRfc9421Dialect(), Dialect)
    assert isinstance(VanillaRfc9421Dialect(), Dialect)


# --- the KERI-lens bridge ---

def test_inline_keyid_renders_the_signer_as_a_nontransferable_aid():
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="POST", path="/x",
        headers={"Host": "svc.example", "Date": "today"},
        components=["@method", "@path", "@authority", "date"],
        keyid=_inline_keyid(signer),
    )
    result = VanillaRfc9421Dialect().verify(method="POST", path="/x", headers=headers)
    assert isinstance(result, EphemeralVerdict)
    assert result.aid == signer.verfer.qb64
    assert result.aid.startswith("B")


def test_caller_supplied_key_is_authoritative_over_an_opaque_keyid():
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method", "@path", "@authority"], keyid="some-opaque-label",
    )
    result = VanillaRfc9421Dialect().verify(
        method="GET", path="/a", headers=headers, expected_key=signer.verfer.raw
    )
    assert result.aid == signer.verfer.qb64


def test_alg_ed25519_is_accepted_when_present():
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method", "@path", "@authority"], keyid=_inline_keyid(signer), alg="ed25519",
    )
    assert VanillaRfc9421Dialect().verify(method="GET", path="/a", headers=headers).aid == signer.verfer.qb64


# --- fail-closed unhappy paths ---

def test_rejects_a_wrong_caller_key(raises_code):
    signer, other = _signer(), _signer(bytes(range(2, 34)))
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method", "@path", "@authority"], keyid="label",
    )
    with raises_code(errors.SIG_MISMATCH):
        VanillaRfc9421Dialect().verify(
            method="GET", path="/a", headers=headers, expected_key=other.verfer.raw
        )


def test_rejects_a_tampered_method(raises_code):
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="POST", path="/a", headers={"Host": "h"},
        components=["@method", "@path", "@authority"], keyid=_inline_keyid(signer),
    )
    with raises_code(errors.SIG_MISMATCH):
        VanillaRfc9421Dialect().verify(method="GET", path="/a", headers=headers)


def test_requires_a_signature_input_header(raises_code):
    with raises_code(errors.MISSING_SIG_INPUT):
        VanillaRfc9421Dialect().verify(method="GET", path="/a", headers={"Signature": "sig=:AA==:"})


def test_requires_a_signature_header(raises_code):
    with raises_code(errors.MISSING_SIG):
        VanillaRfc9421Dialect().verify(
            method="GET", path="/a", headers={"Signature-Input": 'sig=("@method");created=1'}
        )


def test_rejects_an_unparseable_signature_input(raises_code):
    with raises_code(errors.MALFORMED_SIG_INPUT):
        VanillaRfc9421Dialect().verify(
            method="GET", path="/a",
            headers={"Signature-Input": "((( not sfv", "Signature": "sig=:AA==:"},
        )


def test_rejects_an_unparseable_signature(raises_code):
    # Which of the two headers didn't parse is its own code, so a sender can be told which one
    # to fix rather than being handed the pair.
    with raises_code(errors.MALFORMED_SIG):
        VanillaRfc9421Dialect().verify(
            method="GET", path="/a",
            headers={"Signature-Input": 'sig=("@method");created=1', "Signature": "((( not sfv"},
        )


def test_rejects_more_than_one_signature_label(raises_code):
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid=_inline_keyid(signer),
    )
    headers["Signature-Input"] += ', sig2=("@method");created=1'
    with raises_code(errors.MALFORMED_SIG_LABEL):
        VanillaRfc9421Dialect().verify(method="GET", path="/a", headers=headers)


def test_rejects_a_signature_label_that_does_not_match_the_input(raises_code):
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid=_inline_keyid(signer),
    )
    headers["Signature"] = headers["Signature"].replace("sig=", "other=", 1)
    with raises_code(errors.MISSING_SIG_LABEL):
        VanillaRfc9421Dialect().verify(method="GET", path="/a", headers=headers)


def test_rejects_a_non_bytes_signature_value(raises_code):
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid=_inline_keyid(signer),
    )
    headers["Signature"] = 'sig="not-a-byte-sequence"'
    with raises_code(errors.MALFORMED_SIG_VALUE):
        VanillaRfc9421Dialect().verify(method="GET", path="/a", headers=headers)


def test_rejects_an_unsupported_algorithm(raises_code):
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid=_inline_keyid(signer), alg="rsa-pss-sha512",
    )
    with raises_code(errors.UNSUPPORTED_ALG):
        VanillaRfc9421Dialect().verify(method="GET", path="/a", headers=headers)


def test_requires_a_key(raises_code):
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid="",
    )
    # keyid="" serializes to an empty string param; no caller key either.
    with raises_code(errors.MISSING_KEY):
        VanillaRfc9421Dialect().verify(method="GET", path="/a", headers=headers)


def test_rejects_a_malformed_inline_key(raises_code):
    signer = _signer()
    short = base64.urlsafe_b64encode(b"tooshort").decode().rstrip("=")  # 8 bytes, not 32
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid=short,
    )
    with raises_code(errors.MALFORMED_KEY):
        VanillaRfc9421Dialect().verify(method="GET", path="/a", headers=headers)


def test_a_malformed_caller_key_is_a_programming_error():
    # Not a wire failure: the caller violated heti's own contract, before any request material is
    # read, so it carries no error code (@cohnne).
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid="label",
    )
    with pytest.raises(ValueError, match="expected_key"):
        VanillaRfc9421Dialect().verify(
            method="GET", path="/a", headers=headers, expected_key=b"too-short"
        )


def test_rejects_an_unsupported_derived_component(raises_code):
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a?q=1", headers={"Host": "h"},
        components=["@method"], keyid=_inline_keyid(signer),
    )
    # A sender covering @query (which heti can't reconstruct) must be refused, not under-covered.
    headers["Signature-Input"] = headers["Signature-Input"].replace(
        '("@method")', '("@method" "@query")', 1
    )
    with raises_code(errors.UNSUPPORTED_COMP):
        VanillaRfc9421Dialect().verify(method="GET", path="/a?q=1", headers=headers)


def test_rejects_a_missing_authority_when_covered(raises_code):
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method", "@authority"], keyid=_inline_keyid(signer),
    )
    del headers["Host"]
    with raises_code(errors.MISSING_COVERED_COMP):
        VanillaRfc9421Dialect().verify(method="GET", path="/a", headers=headers)


def test_rejects_a_missing_covered_header(raises_code):
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h", "Date": "today"},
        components=["@method", "date"], keyid=_inline_keyid(signer),
    )
    del headers["Date"]
    with raises_code(errors.MISSING_COVERED_COMP):
        VanillaRfc9421Dialect().verify(method="GET", path="/a", headers=headers)
