"""The vanilla RFC-9421 dialect + KERI-lens bridge (``this.i`` @s4v6kd, @c3m5wp).

The conformance test pins heti's verify to **RFC 9421's own Appendix B.2.6 Ed25519 vector** (an
external oracle, cross-checked against two reference implementations). The rest exercise the bridge
(a raw Ed25519 key rendered as a non-transferable AID) and every fail-closed unhappy path.
"""

import base64

import http_sfv
import pytest
from keri.core.coring import Verfer
from keri.core.signing import Signer

from heti.ephemeral import (
    Dialect,
    KeriRfc9421Dialect,
    VanillaRfc9421Dialect,
    EphemeralVerdict,
)
from heti.ephemeral import errors
from heti.ephemeral import vanilla as vanilla_module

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


def _sign_vanilla(signer, *, method, path, headers, components, keyid, created=1700000000, alg=None,
                  query="", expires=None):
    """Stand in for an external non-KERI party: emit a standard RFC-9421 signed request."""
    inner_str = "(" + " ".join(f'"{c}"' for c in components) + f');created={created};keyid="{keyid}"'
    if expires is not None:
        inner_str += f";expires={expires}"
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
        elif c == "@query":
            lines.append(f'"@query": {query or "?"}')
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
    result = VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, 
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
    result = VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="POST", path="/x", headers=headers)
    assert isinstance(result, EphemeralVerdict)
    assert result.aid == signer.verfer.qb64
    assert result.aid.startswith("B")


def test_caller_supplied_key_is_authoritative_over_an_opaque_keyid():
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method", "@path", "@authority"], keyid="some-opaque-label",
    )
    result = VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, 
        method="GET", path="/a", headers=headers, expected_key=signer.verfer.raw
    )
    assert result.aid == signer.verfer.qb64


def test_alg_ed25519_is_accepted_when_present():
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method", "@path", "@authority"], keyid=_inline_keyid(signer), alg="ed25519",
    )
    assert VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers=headers).aid == signer.verfer.qb64


def test_a_signature_whose_own_expiry_is_still_ahead_verifies():
    """The acceptance half of the signer's ``expires``, which fiki honours whatever heti declines.

    fiki's before-its-expiry vector is excluded (it poses a clock heti cannot pose, tick 67ic), and
    every other ``expires`` row asserts refusal — so without this, a verify that refused every
    request carrying ``expires`` would pass the whole suite (tick 62px). Judged against real time,
    as heti's verify always is, with an hour of margin either side.
    """
    import time

    signer = _signer()
    now = int(time.time())
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method", "@path", "@authority"], keyid=_inline_keyid(signer),
        created=now, expires=now + 3600,
    )
    result = VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers=headers)
    assert result.aid == signer.verfer.qb64


def test_a_signature_past_its_own_expiry_is_refused(raises_code):
    import time

    signer = _signer()
    now = int(time.time())
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method", "@path", "@authority"], keyid=_inline_keyid(signer),
        created=now - 7200, expires=now - 3600,
    )
    with raises_code(errors.SIG_EXPIRED):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers=headers)


# --- fail-closed unhappy paths ---

def test_rejects_a_wrong_caller_key(raises_code):
    signer, other = _signer(), _signer(bytes(range(2, 34)))
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method", "@path", "@authority"], keyid="label",
    )
    with raises_code(errors.SIG_MISMATCH):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, 
            method="GET", path="/a", headers=headers, expected_key=other.verfer.raw
        )


def test_rejects_a_tampered_method(raises_code):
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="POST", path="/a", headers={"Host": "h"},
        components=["@method", "@path", "@authority"], keyid=_inline_keyid(signer),
    )
    with raises_code(errors.SIG_MISMATCH):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers=headers)


def test_requires_a_signature_input_header(raises_code):
    with raises_code(errors.MISSING_SIG_INPUT):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers={"Signature": "sig=:AA==:"})


def test_requires_a_signature_header(raises_code):
    with raises_code(errors.MISSING_SIG):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, 
            method="GET", path="/a", headers={"Signature-Input": 'sig=("@method");created=1'}
        )


def test_rejects_an_unparseable_signature_input(raises_code):
    with raises_code(errors.MALFORMED_SIG_INPUT):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, 
            method="GET", path="/a",
            headers={"Signature-Input": "((( not sfv", "Signature": "sig=:AA==:"},
        )


def test_rejects_an_unparseable_signature(raises_code):
    # Which of the two headers didn't parse is its own code, so a sender can be told which one
    # to fix rather than being handed the pair.
    with raises_code(errors.MALFORMED_SIG):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, 
            method="GET", path="/a",
            headers={"Signature-Input": 'sig=("@method");created=1', "Signature": "((( not sfv"},
        )


def test_rejects_more_than_one_signature_label(raises_code):
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid=_inline_keyid(signer),
    )
    # sig2 carries a keyid because fiki 0.8.0 requires one while it reads Signature-Input, before
    # it counts labels; without it this would test the missing keyid instead.
    headers["Signature-Input"] += f', sig2=("@method");created=1;keyid="{_inline_keyid(signer)}"'
    with raises_code(errors.MALFORMED_SIG_LABEL):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers=headers)


def test_rejects_a_signature_label_that_does_not_match_the_input(raises_code):
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid=_inline_keyid(signer),
    )
    headers["Signature"] = headers["Signature"].replace("sig=", "other=", 1)
    with raises_code(errors.MISSING_SIG_LABEL):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers=headers)


def test_rejects_a_non_bytes_signature_value(raises_code):
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid=_inline_keyid(signer),
    )
    headers["Signature"] = 'sig="not-a-byte-sequence"'
    # A member that is not a byte sequence at all is the Signature header's shape, so fiki calls it
    # MalformedSignature (fiki @0zq820dl); the value class is for a byte sequence of the wrong length.
    with raises_code(errors.MALFORMED_SIG):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers=headers)


def test_rejects_a_signature_byte_sequence_of_the_wrong_length(raises_code):
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid=_inline_keyid(signer),
    )
    headers["Signature"] = "sig=:AAAA:"
    with raises_code(errors.MALFORMED_SIG_VALUE):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers=headers)


def test_rejects_an_unsupported_algorithm(raises_code):
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid=_inline_keyid(signer), alg="rsa-pss-sha512",
    )
    with raises_code(errors.UNSUPPORTED_ALG):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers=headers)


def test_requires_a_key(raises_code):
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid="",
    )
    # keyid="" serializes to an empty string param; no caller key either.
    with raises_code(errors.MISSING_KEY):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers=headers)


def test_rejects_a_malformed_inline_key(raises_code):
    signer = _signer()
    short = base64.urlsafe_b64encode(b"tooshort").decode().rstrip("=")  # 8 bytes, not 32
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid=short,
    )
    with raises_code(errors.MALFORMED_KEY):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers=headers)


def test_a_malformed_caller_key_is_a_programming_error():
    # Not a wire failure: the caller violated heti's own contract, before any request material is
    # read, so it carries no error code (@cohnne).
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid="label",
    )
    with pytest.raises(ValueError, match="expected_key"):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, 
            method="GET", path="/a", headers=headers, expected_key=b"too-short"
        )


def test_query_is_now_covered_rather_than_refused():
    """This test used to assert the opposite, and the reversal is the point of @4n9m4xfz.

    heti could not reconstruct @query, so a sender who covered it was refused. fiki does, and a
    signature over the query string is the whole reason a Bakobo service would prefer this dialect
    — without it, /things?limit=1 and ?limit=1000000 are the same signed request.
    """
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method", "@path", "@query"], keyid=_inline_keyid(signer),
        query="?q=1",
    )
    result = VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a?q=1", headers=headers)
    assert result.aid == signer.verfer.qb64
    assert "@query" in result.covered


def test_a_tampered_query_is_refused(raises_code):
    """The protection the coverage buys, asserted rather than implied."""
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method", "@path", "@query"], keyid=_inline_keyid(signer),
        query="?limit=1",
    )
    with raises_code(errors.SIG_MISMATCH):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a?limit=1000000", headers=headers)


def test_rejects_an_unsupported_derived_component(raises_code):
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid=_inline_keyid(signer),
    )
    # @target-uri binds the scheme, which a client behind a TLS-terminating proxy cannot
    # reproduce, so neither heti nor fiki builds it. A sender covering it is refused rather than
    # having it silently dropped from the base.
    headers["Signature-Input"] = headers["Signature-Input"].replace(
        '("@method")', '("@method" "@target-uri")', 1
    )
    with raises_code(errors.UNSUPPORTED_COMP):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers=headers)


@pytest.mark.parametrize("first,second", [("Host", "host"), ("Signature", "signature")])
def test_rejects_one_header_named_twice_in_different_cases(raises_code, first, second):
    # fiki 0.8.0 refuses this as a ValueError, its caller's mistake (fiki @235933km). For heti it
    # is the request's: a server that copies a request's header lines into a dict gets both
    # spellings straight off the wire, so it has to be coded rather than escape uncoded
    # (@cohnne, @8cknk6eg).
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid=_inline_keyid(signer),
    )
    headers[second] = headers[first]
    with raises_code(errors.DUPLICATE_HEADER) as caught:
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers=headers)
    assert f'"{second.lower()}"' in caught.value.detail


def test_a_header_name_that_is_not_a_string_is_still_fikis_type_error():
    # The duplicate check must not turn a malformed call into a coded refusal: a name that is not
    # a string is the calling programmer's mistake, and fiki says so (@cohnne).
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid=_inline_keyid(signer),
    )
    headers[1] = "x"
    with pytest.raises(TypeError):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers=headers)


def test_a_duplicate_before_a_malformed_header_is_still_coded(raises_code):
    # fiki reads headers in order and refuses the first problem it reaches, so heti does too: a
    # duplicate reached before a malformed entry is the request's fault, whatever follows it.
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid=_inline_keyid(signer),
    )
    headers["host"] = "h"
    headers["X"] = 123
    with raises_code(errors.DUPLICATE_HEADER):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers=headers)


@pytest.mark.parametrize("lines", [["a", "b"], ("a", "b")])
def test_a_duplicate_after_a_header_given_as_field_lines_is_still_coded(raises_code, lines):
    # fiki 0.10 reads a value given as a list or tuple of strings as that field's lines (fiki
    # @4un2vx4l) and walks on, so it reaches the duplicate and raises its uncoded ValueError. heti
    # must walk past the lines too, or that ValueError escapes as a crash (@5gs7jyj9).
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid=_inline_keyid(signer),
    )
    headers["X-Lines"] = lines
    headers["host"] = "h"
    with raises_code(errors.DUPLICATE_HEADER):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers=headers)


def test_a_header_given_as_field_lines_twice_is_coded(raises_code):
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid=_inline_keyid(signer),
    )
    headers["X-Lines"] = ["a"]
    headers["x-lines"] = ["b"]
    with raises_code(errors.DUPLICATE_HEADER):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers=headers)


@pytest.mark.parametrize("value", [["a", 1], type("Lines", (list,), {})(["a"])])
def test_field_lines_fiki_would_refuse_stop_the_walk_and_stay_fikis_type_error(value):
    # A list holding a non-string, or a list subclass, is the calling programmer's mistake to fiki,
    # so heti leaves it to fiki's TypeError even with a duplicate after it, as for any other value.
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid=_inline_keyid(signer),
    )
    headers["X-Lines"] = value
    headers["host"] = "h"
    with pytest.raises(TypeError):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers=headers)


def test_header_names_fold_ascii_only_as_fiki_folds_them():
    # U+212A KELVIN SIGN lowercases to "k" under str.lower(), so "Key" would be taken for a
    # second "Key". fiki folds ASCII only and reads it as another field (vector
    # kelvin-field-beside-the-real-one); heti must not refuse what fiki accepts.
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h", "Key": "real"},
        components=["@method", "key"], keyid=_inline_keyid(signer),
    )
    headers["Key"] = "decoy"
    verdict = VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers=headers)
    assert verdict.covered == ("@method", "key")


def test_a_header_value_that_is_not_a_string_is_still_fikis_type_error():
    # Even beside a second spelling of its name: the malformed call outranks the duplicate, since
    # a caller handling coded refusals must not be told the request was at fault (hostile #37).
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid=_inline_keyid(signer),
    )
    headers["host"] = 123
    with pytest.raises(TypeError):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers=headers)


def test_rejects_a_component_covered_twice(raises_code):
    # The one 0.8.0 refusal this dialect can actually receive (@8cknk6eg): two copies of one
    # component would make the signature base something neither copy says it is.
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method"], keyid=_inline_keyid(signer),
    )
    headers["Signature-Input"] = headers["Signature-Input"].replace(
        '("@method")', '("@method" "@method")', 1
    )
    with raises_code(errors.DUPLICATE_COVERED_COMP) as caught:
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers=headers)
    assert "@method" in caught.value.detail


def test_rejects_a_missing_authority_when_covered(raises_code):
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h"},
        components=["@method", "@authority"], keyid=_inline_keyid(signer),
    )
    del headers["Host"]
    with raises_code(errors.MISSING_COVERED_COMP):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers=headers)


def test_rejects_a_missing_covered_header(raises_code):
    signer = _signer()
    headers = _sign_vanilla(
        signer, method="GET", path="/a", headers={"Host": "h", "Date": "today"},
        components=["@method", "date"], keyid=_inline_keyid(signer),
    )
    del headers["Date"]
    with raises_code(errors.MISSING_COVERED_COMP):
        VanillaRfc9421Dialect().verify(max_age=None, authorities=None, minimum=None, method="GET", path="/a", headers=headers)


# --- the fiki boundary (``this.i`` @4n9m4xfz, fiki @8zw78n0v, @0pn495tv) ---

def test_every_fiki_error_maps_to_a_heti_code():
    """Totality by construction, not by anyone remembering to update the dict.

    fiki is a separate repo on its own release cadence. A class added there and unmapped here
    would escape as an exception from a library heti's caller never imported, carrying no code —
    which is the one thing @x2r7mv's taxonomy exists to prevent. So the subject of this assertion
    is fiki's class tree rather than heti's dict.
    """
    from fiki.errors import FikiError

    from heti.ephemeral.vanilla import _CODES

    def descendants(cls):
        for sub in cls.__subclasses__():
            if not sub.__name__.startswith("_"):
                yield sub
            yield from descendants(sub)

    unmapped = {cls.__name__ for cls in descendants(FikiError)} - {
        cls.__name__ for cls in _CODES
    }
    assert not unmapped, f"fiki classes with no heti code: {sorted(unmapped)}"


@pytest.mark.parametrize("cls,code", list(vanilla_module._CODES.items()), ids=lambda v: getattr(v, "__name__", ""))
def test_each_mapped_code_can_actually_be_built_from_its_fiki_exception(cls, code):
    """A mapping entry that raises a KeyError when used is not a mapping (cc ledger #22).

    Each code's detail template declares the args it needs; this builds one from a real exception
    of the mapped class, so a code whose args the exception cannot supply fails here rather than
    at the moment a caller hits that error path in production.
    """
    fields = {name: "x" for name in getattr(cls, "_fields", ())}
    error = vanilla_module._translate(cls("a message", **fields))
    assert error.code == code.code


def test_fikis_aid_lens_agrees_with_keripy_byte_for_byte():
    """The cross-check fiki @0pn495tv puts here rather than in fiki itself.

    fiki must never depend on keripy — that is the whole reason it exists — so the two
    implementations of the Ed25519N encoding can only be compared somewhere that already has
    both. heti is that place. Byte equality here is what keeps a fiki key and an EphemeralKey
    interchangeable over one seed.
    """
    from fiki import Key as FikiKey
    from fiki import to_aid, verifying_key

    for i in range(16):
        seed = bytes((i * 7 + j) % 256 for j in range(32))
        keripy_aid = Signer(raw=seed, transferable=False).verfer.qb64
        assert FikiKey.from_seed(seed).aid == keripy_aid
        assert to_aid(Verfer(qb64=keripy_aid).raw) == keripy_aid
        assert verifying_key(keripy_aid).public_bytes_raw() == Verfer(qb64=keripy_aid).raw
