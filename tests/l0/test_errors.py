"""L0 error taxonomy — every failure is a typed HetiL0Error with a stable code, and every
one is permanent (L0 is pure and deterministic, so nothing here is fixed by retrying). See
``this.i`` @x2r7mv."""

import pytest

from heti.l0 import errors

_ALL = [
    (errors.MissingSignature, "HETI_L0_MISSING_SIGNATURE"),
    (errors.MissingSignatureInput, "HETI_L0_MISSING_SIGNATURE_INPUT"),
    (errors.MissingResource, "HETI_L0_MISSING_RESOURCE"),
    (errors.MalformedSignature, "HETI_L0_MALFORMED_SIGNATURE"),
    (errors.MalformedResource, "HETI_L0_MALFORMED_RESOURCE"),
    (errors.UnsupportedComponent, "HETI_L0_UNSUPPORTED_COMPONENT"),
    (errors.TransferableAid, "HETI_L0_TRANSFERABLE_AID"),
    (errors.SignatureMismatch, "HETI_L0_SIGNATURE_MISMATCH"),
    (errors.MissingKey, "HETI_L0_MISSING_KEY"),
    (errors.MalformedKey, "HETI_L0_MALFORMED_KEY"),
    (errors.UnsupportedAlgorithm, "HETI_L0_UNSUPPORTED_ALGORITHM"),
]


@pytest.mark.parametrize("cls,code", _ALL)
def test_each_error_is_a_permanent_hetil0error_with_a_stable_code(cls, code):
    assert issubclass(cls, errors.HetiL0Error)
    assert cls.code == code
    err = cls("A complete sentence describing the failure.")
    assert err.permanent is True
    assert isinstance(err, Exception)


def test_codes_are_unique():
    codes = [code for _, code in _ALL]
    assert len(set(codes)) == len(codes)
