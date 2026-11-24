"""Ephemeral sign/verify — the KERI flavor of RFC 9421 over HTTP, thin-wrapping keripy's
``keri.end.ending`` (``this.i`` @h4s6tz). The conformance test pins heti's output to the exact
bytes the keria/signify convention produces; the rest exercise the round trip and every
fail-closed unhappy path (@p3w5kq, @x2r7mv)."""

import pytest

from heti.ephemeral import (
    EphemeralKey,
    EphemeralVerdict,
    sign_request,
    verify_request,
)
from heti.ephemeral import errors

# Known-answer vector: seed bytes(range(32)) → non-transferable AID, frozen created/timestamp.
_SEED = bytes(range(32))
_AID = "BAOhB7_zzhC-HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4"
_TS = "2021-01-01T00:00:00.000000+00:00"
_FROZEN_CREATED = 1609459200

_GOLDEN_INPUT = (
    'signify=("signify-resource" "@method" "@path" "signify-timestamp");'
    f'created={_FROZEN_CREATED};keyid="{_AID}";alg="ed25519"'
)
_GOLDEN_SIGNATURE = (
    'indexed="?0";signify="0BD70qJzr62jgSxuU9Jmyq-jZ5Z8q65j8h5k15KyUfHir59C2AEHBJwdFdP5FKtSxVCK520VeSHJwz37npAFwT4K"'
)


@pytest.fixture()
def frozen_time(monkeypatch):
    """Freeze keripy's clock so siginput's `created` is deterministic."""
    from datetime import datetime, timezone

    monkeypatch.setattr(
        "keri.help.helping.nowUTC", lambda: datetime(2021, 1, 1, tzinfo=timezone.utc)
    )


def _sign_golden():
    key = EphemeralKey.from_seed(_SEED)
    return sign_request(key=key, method="POST", path="/boot", timestamp=_TS)


def test_sign_matches_the_keria_signify_convention_byte_for_byte(frozen_time):
    headers = _sign_golden()
    assert headers["Signify-Resource"] == _AID
    assert headers["Signify-Timestamp"] == _TS
    assert headers["Signature-Input"] == _GOLDEN_INPUT
    assert headers["Signature"] == _GOLDEN_SIGNATURE


def test_sign_then_verify_round_trips():
    key = EphemeralKey.generate()
    headers = sign_request(key=key, method="POST", path="/boot")
    result = verify_request(method="POST", path="/boot", headers=headers)
    assert isinstance(result, EphemeralVerdict)
    assert result.aid == key.aid
    assert result.covered == ("signify-resource", "@method", "@path", "signify-timestamp")


def test_the_verdict_does_not_carry_the_self_asserted_timestamp():
    # @nh3txp: the caller supplied the headers it came from and heti deliberately does not check
    # it, so returning it only implied an endorsement heti had declined to earn (@p3w5kq).
    key = EphemeralKey.generate()
    headers = sign_request(key=key, method="POST", path="/boot")
    result = verify_request(method="POST", path="/boot", headers=headers)
    assert not hasattr(result, "timestamp")


def test_verify_reads_field_order_from_the_header_not_a_hardcoded_default():
    # A signer that orders fields differently must still verify — verify trusts the wire order.
    key = EphemeralKey.generate()
    fields = ["@method", "@path", "Signify-Resource", "Signify-Timestamp"]
    headers = sign_request(key=key, method="GET", path="/x", fields=fields)
    result = verify_request(method="GET", path="/x", headers=headers)
    assert result.covered == ("@method", "@path", "signify-resource", "signify-timestamp")


def test_verify_is_case_insensitive_about_header_names():
    key = EphemeralKey.generate()
    headers = sign_request(key=key, method="POST", path="/boot")
    lowered = {k.lower(): v for k, v in headers.items()}
    assert verify_request(method="POST", path="/boot", headers=lowered).aid == key.aid


def test_verify_rejects_a_tampered_method(raises_code):
    key = EphemeralKey.generate()
    headers = sign_request(key=key, method="POST", path="/boot")
    with raises_code(errors.SIG_MISMATCH):
        verify_request(method="GET", path="/boot", headers=headers)


def test_verify_rejects_a_tampered_covered_header(raises_code):
    key = EphemeralKey.generate()
    headers = sign_request(key=key, method="POST", path="/boot")
    headers["Signify-Timestamp"] = "2099-01-01T00:00:00.000000+00:00"
    with raises_code(errors.SIG_MISMATCH):
        verify_request(method="POST", path="/boot", headers=headers)


def test_verify_requires_a_signature_input_header(raises_code):
    key = EphemeralKey.generate()
    headers = sign_request(key=key, method="POST", path="/boot")
    del headers["Signature-Input"]
    with raises_code(errors.MISSING_SIG_INPUT):
        verify_request(method="POST", path="/boot", headers=headers)


def test_verify_requires_a_signature_header(raises_code):
    key = EphemeralKey.generate()
    headers = sign_request(key=key, method="POST", path="/boot")
    del headers["Signature"]
    with raises_code(errors.MISSING_SIG):
        verify_request(method="POST", path="/boot", headers=headers)


def test_verify_requires_a_resource_header(raises_code):
    key = EphemeralKey.generate()
    headers = sign_request(key=key, method="POST", path="/boot")
    del headers["Signify-Resource"]
    with raises_code(errors.MISSING_RESOURCE):
        verify_request(method="POST", path="/boot", headers=headers)


def test_verify_requires_a_signify_labelled_input(raises_code):
    key = EphemeralKey.generate()
    headers = sign_request(key=key, method="POST", path="/boot")
    headers["Signature-Input"] = headers["Signature-Input"].replace("signify=", "other=", 1)
    with raises_code(errors.MISSING_SIG_LABEL):
        verify_request(method="POST", path="/boot", headers=headers)


def test_verify_rejects_a_transferable_resource_aid(raises_code):
    # A transferable (D…) AID needs its KEL — that is the anchored bundle, not this one.
    key = EphemeralKey.generate()
    headers = sign_request(key=key, method="POST", path="/boot")
    headers["Signify-Resource"] = "D" + key.aid[1:]
    with raises_code(errors.TRANSFERABLE_AID):
        verify_request(method="POST", path="/boot", headers=headers)


def test_verify_rejects_a_malformed_resource_aid(raises_code):
    key = EphemeralKey.generate()
    headers = sign_request(key=key, method="POST", path="/boot")
    headers["Signify-Resource"] = "not-a-valid-aid"
    with raises_code(errors.MALFORMED_RESOURCE):
        verify_request(method="POST", path="/boot", headers=headers)


def test_verify_rejects_a_resource_aid_with_anything_after_it(raises_code):
    """keripy's Prefixer reads a qb64 prefix off the front and ignores what trails it, so the
    header has to be the AID exactly — or one key could sign under many identity strings and the
    verdict would return whichever one it was handed (codex, 2026-09-26 health review)."""
    key = EphemeralKey.generate()

    class Padded(EphemeralKey):
        @property
        def aid(self):
            return key.aid + "GARBAGE"

    padded = Padded(key._signer)
    headers = sign_request(key=padded, method="POST", path="/boot")
    with raises_code(errors.MALFORMED_RESOURCE):
        verify_request(method="POST", path="/boot", headers=headers)


def test_verify_accepts_only_an_ed25519_resource_aid(raises_code):
    """@p3w5kq's floor is Ed25519N ("B..."). A non-transferable P-256 AID signs genuinely, but it
    is not what this path verifies, and the signature it sends still claims ed25519."""
    from keri.core.coring import MtrDex
    from keri.core.signing import Signer

    key = EphemeralKey(Signer(code=MtrDex.ECDSA_256r1_Seed, transferable=False))
    assert not key.aid.startswith("B")
    headers = sign_request(key=key, method="POST", path="/boot")
    with raises_code(errors.UNSUPPORTED_ALG):
        verify_request(method="POST", path="/boot", headers=headers)


def test_verify_rejects_an_unparseable_signature_input(raises_code):
    key = EphemeralKey.generate()
    headers = sign_request(key=key, method="POST", path="/boot")
    headers["Signature-Input"] = "signify=(@@ this is not RFC-8941 @@"
    with raises_code(errors.MALFORMED_SIG_INPUT):
        verify_request(method="POST", path="/boot", headers=headers)


@pytest.mark.parametrize("item", ["0", "?1", ":YQ==:"])
def test_verify_refuses_a_covered_component_that_is_not_a_string(raises_code, item):
    """A covered list holding the floor plus an integer, boolean or byte sequence passed the
    coverage check and then crashed rebuilding the base, uncoded (hostile pass on #50)."""
    key = EphemeralKey.generate()
    headers = sign_request(key=key, method="POST", path="/boot")
    siginput = headers["Signature-Input"]
    headers["Signature-Input"] = siginput.replace(")", f" {item})", 1)
    with raises_code(errors.MALFORMED_SIG_INPUT):
        verify_request(method="POST", path="/boot", headers=headers)


def test_verify_rejects_an_unparseable_signature(raises_code):
    key = EphemeralKey.generate()
    headers = sign_request(key=key, method="POST", path="/boot")
    headers["Signature"] = "this is not a signage"
    with raises_code(errors.MALFORMED_SIG):
        verify_request(method="POST", path="/boot", headers=headers)


def test_verify_rejects_an_unsupported_covered_component(raises_code):
    # keripy's siginput handles only @method/@path; a Signature-Input covering @authority
    # must be refused rather than silently under-covered.
    key = EphemeralKey.generate()
    headers = sign_request(key=key, method="POST", path="/boot")
    headers["Signature-Input"] = headers["Signature-Input"].replace(
        '"@method"', '"@method" "@authority"', 1
    )
    with raises_code(errors.UNSUPPORTED_COMP):
        verify_request(method="POST", path="/boot", headers=headers)


def test_verify_rejects_a_missing_covered_header(raises_code):
    key = EphemeralKey.generate()
    headers = sign_request(key=key, method="POST", path="/boot")
    del headers["Signify-Timestamp"]
    with raises_code(errors.MISSING_COVERED_COMP):
        verify_request(method="POST", path="/boot", headers=headers)


def test_sign_rejects_an_unsupported_covered_component(raises_code):
    key = EphemeralKey.generate()
    with raises_code(errors.UNSUPPORTED_COMP):
        sign_request(
            key=key,
            method="POST",
            path="/boot",
            fields=["@method", "@authority", "@path"],
        )


def test_a_forged_signature_and_an_incomplete_request_are_different_failures(raises_code):
    # The conflation @cohnne split: both used to raise SignatureMismatch, so a caller couldn't
    # tell "this signature doesn't verify" from "you signed a header you didn't send."
    key = EphemeralKey.generate()
    forged = sign_request(key=key, method="POST", path="/boot")
    forged["Signify-Timestamp"] = "2099-01-01T00:00:00.000000+00:00"
    with raises_code(errors.SIG_MISMATCH) as caught:
        verify_request(method="POST", path="/boot", headers=forged)
    assert caught.value.is_a("e.proof")

    incomplete = sign_request(key=key, method="POST", path="/boot")
    del incomplete["Signify-Timestamp"]
    with raises_code(errors.MISSING_COVERED_COMP) as caught:
        verify_request(method="POST", path="/boot", headers=incomplete)
    assert caught.value.is_a("e.input")


# --- the covered-set floor (@6he8xqk8, panel SEC-F2) ---------------------------------

_FLOOR = ("signify-resource", "@method", "@path", "signify-timestamp")


def _sign_covering(key, fields, *, method="POST", path="/boot"):
    """A genuine signature over exactly ``fields``, made through keripy's own ``siginput``.

    heti's ``sign_request`` refuses to make one below the floor, so the attack is built the way an
    attacker would build it: with the reference library, which signs whatever it is asked to.
    """
    from keri.end import ending

    hdrs = {"signify-resource": key.aid, "signify-timestamp": _TS}
    siginput, cigar = ending.siginput(
        "signify", method, path, hdrs, fields=list(fields), signers=[key._signer],
        alg="ed25519", keyid=key.aid,
    )
    signage = ending.Signage(markers={"signify": cigar}, indexed=False,
                             signer=None, ordinal=None, digest=None, kind=None)
    return {"Signify-Resource": key.aid, "Signify-Timestamp": _TS, **siginput,
            **ending.signature([signage])}


@pytest.mark.parametrize("missing", _FLOOR)
def test_verify_refuses_a_genuine_signature_that_leaves_out_a_floor_component(
        raises_code, missing):
    """Before the floor, a signature over signify-resource alone verified for ANY method and
    path, so one captured request authorized every route the signer could reach."""
    key = EphemeralKey.generate()
    headers = _sign_covering(key, [field for field in _FLOOR if field != missing])
    with raises_code(errors.INSUFFICIENT_COVERAGE) as caught:
        verify_request(method="POST", path="/boot", headers=headers)
    assert caught.value.is_a("e.rule")
    assert missing in str(caught.value)


def test_verify_refuses_a_signature_over_nothing_but_the_resource(raises_code):
    key = EphemeralKey.generate()
    headers = _sign_covering(key, ["signify-resource"], method="GET", path="/harmless")
    with raises_code(errors.INSUFFICIENT_COVERAGE):
        verify_request(method="DELETE", path="/everything", headers=headers)


def test_verify_refuses_the_empty_covered_list(raises_code):
    key = EphemeralKey.generate()
    headers = _sign_covering(key, [])
    with raises_code(errors.INSUFFICIENT_COVERAGE):
        verify_request(method="POST", path="/boot", headers=headers)


def test_verify_accepts_a_signature_covering_more_than_the_floor():
    key = EphemeralKey.generate()
    headers = sign_request(key=key, method="POST", path="/boot",
                           headers={"Content-Type": "application/json"},
                           fields=[*_FLOOR, "content-type"])
    headers["Content-Type"] = "application/json"
    result = verify_request(method="POST", path="/boot", headers=headers)
    assert result.covered == (*_FLOOR, "content-type")


@pytest.mark.parametrize("missing", _FLOOR)
def test_sign_refuses_fields_below_the_floor(raises_code, missing):
    """heti never emits a request its own verifier would refuse."""
    key = EphemeralKey.generate()
    with raises_code(errors.INSUFFICIENT_SIGN_COVERAGE) as caught:
        sign_request(key=key, method="POST", path="/boot",
                     fields=[field for field in _FLOOR if field != missing])
    assert missing in str(caught.value)


def test_sign_reads_header_names_in_the_floor_case_insensitively():
    key = EphemeralKey.generate()
    headers = sign_request(key=key, method="POST", path="/boot",
                           fields=["SIGNIFY-RESOURCE", "@method", "@path", "Signify-Timestamp"])
    assert verify_request(method="POST", path="/boot", headers=headers).aid == key.aid
