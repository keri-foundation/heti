"""The error-code machinery: code matching, registry entries, and the exception that carries them.

Grades against ``dev/standards/error-codes.md`` (``this.i`` @cohnne): the three matching modes, a
static title and detail template per code, positional args on the wire, and a length cap so an
untrusted value can never be echoed unbounded into a message.

Fixture codes here sit on a ``fixture`` leaf, which no repo will ever mint. A first descriptor is a
category and never a code, so the bare ``e.env.r`` and ``e.proof.f`` these tests used are illegal —
and the shared package refuses an illegal code at construction, so the first would fail at import.

Since @k53atn these no longer test an implementation this repo owns — the machinery is
``bakobo.errors`` and is tested there. What they guard now is the seam: that ``heti.errors``
still re-exports what heti's raise sites import, and that ``BakoboError`` still names something
``except`` can catch.
"""

import pytest

from heti.errors import BakoboError, ErrorCode, is_a

_NO_ARGS = ErrorCode(
    "e.input.missing.sig.f",
    "The request carries no signature to check.",
)
_WITH_ARGS = ErrorCode(
    "e.input.format.key.f",
    "The signature names a key I can't read.",
    detail='The keyid "{keyid}" isn\'t a base64url-encoded {size}-byte Ed25519 public key.',
    args=("keyid", "size"),
    hint="Send the raw public key, base64url-encoded, as the JWK x value.",
)
_RETRYABLE = ErrorCode("e.env.fixture.r", "I couldn't reach a service I depend on.")


def test_raising_a_code_with_no_args_uses_the_title_as_the_detail():
    err = _NO_ARGS()
    assert isinstance(err, BakoboError)
    assert err.code == "e.input.missing.sig.f"
    assert err.title == "The request carries no signature to check."
    assert err.detail == err.title
    assert err.code_args == ()
    assert err.hint is None


def test_raising_a_code_with_args_interpolates_the_detail_and_keeps_args_positional():
    err = _WITH_ARGS(keyid="AAAA", size=32)
    assert err.title == "The signature names a key I can't read."
    assert err.detail == 'The keyid "AAAA" isn\'t a base64url-encoded 32-byte Ed25519 public key.'
    assert err.code_args == ("AAAA", 32)  # declaration order, not call order
    assert err.hint == "Send the raw public key, base64url-encoded, as the JWK x value."


def test_the_exception_message_carries_the_sentence_and_the_code():
    err = _WITH_ARGS(size=32, keyid="AAAA")
    assert str(err) == (
        'The keyid "AAAA" isn\'t a base64url-encoded 32-byte Ed25519 public key. '
        "[e.input.format.key.f]"
    )


@pytest.mark.parametrize(
    "values",
    [
        {"keyid": "AAAA"},                              # missing one
        {"keyid": "AAAA", "size": 32, "extra": "no"},   # one too many
        {},                                             # none at all
    ],
)
def test_raising_a_code_with_the_wrong_args_is_a_programming_error(values):
    with pytest.raises(ValueError, match="e.input.format.key.f"):
        _WITH_ARGS(**values)


def test_a_long_string_arg_is_capped_before_it_reaches_the_message():
    err = _WITH_ARGS(keyid="A" * 500, size=32)
    assert len(err.code_args[0]) == 80
    assert err.code_args[0].endswith("…")
    assert err.code_args[0] in err.detail


def test_a_short_string_arg_and_a_non_string_arg_survive_untouched():
    err = _WITH_ARGS(keyid="AAAA", size=32)
    assert err.code_args == ("AAAA", 32)


def test_retryability_is_read_off_the_disposition_token():
    assert _RETRYABLE().retryable is True
    assert _NO_ARGS().retryable is False



def test_the_seam_still_re_exports_what_the_raise_sites_import():
    """The machinery is bakobo.errors' and is tested there; what this guards is the import site."""
    assert is_a("e.input.missing.sig.f", "e.input")
    assert _NO_ARGS().is_a("e.input.missing")
