"""heti runs fiki's committed vectors, every case, and agrees with each one (``this.i`` @5gs7jyj9).

heti already checked fiki's *API* — the error mapping walks ``FikiError.__subclasses__()`` and the
AID lens is compared against keripy — but the vectors are the oracle fiki @5gf6r08f exists to be. A
consumer that wraps a provider in-process looks conformant right up until the provider's wire moves,
because nothing was comparing them.

**The vectors come from fiki-vectors, installed at the same commit as fiki** (fiki @58dr3z98), so
the files run here are the ones the pinned fiki satisfies. Nothing is vendored and nothing can drift:
moving the pin moves both.

**The format guard is the point.** fiki @4fhrre0m makes ``vectors_format`` a monotonic integer and
requires every port to assert the file agrees with the constant it exports, "so a port running
vectors from a newer format fails loudly rather than passing a subset and reporting conformance it
does not have". heti is a consumer rather than a port, and the argument applies unchanged.

**There is no exclusion list.** heti never disagrees with fiki: a case that fails is a heti bug, to
be fixed here, or a fiki bug, to be fixed in fiki first.
"""

import fiki
import fiki_vectors
import pytest
from bakobo.errors import BakoboError

import fiki.errors as fiki_errors
from heti.ephemeral.vanilla import _CODES, VanillaRfc9421Dialect

FILES = ("accepts.json", "refusals.json")


def _cases(name):
    return [pytest.param(case, id=case["id"]) for case in fiki_vectors.load(name)["cases"]]


def _expected_key(aid):
    """A case's ``expected_aid`` as heti's ``expected_key``: the raw key that AID names.

    heti takes the key rather than the AID. An empty AID names no key, and heti's spelling of that is
    an empty key, which is the one translation that does not go through fiki.
    """
    if aid is None:
        return None
    if aid == "":
        return b""
    return fiki.verifying_key(aid).public_bytes_raw()


def _as_heti_args(case):
    """A fiki case in the shape heti's vanilla verify takes, translated as little as possible.

    The case's ``url`` is its request-target, origin-form or absolute-form, and heti's ``path`` has
    always gone to fiki as exactly that, so it passes through unchanged (@5gs7jyj9). Splitting an
    absolute URL into a path and a Host header, as this file once did, threw the scheme away and
    produced limitations no caller has.
    """
    body = case["body"].encode() if isinstance(case["body"], str) else case["body"]
    args = {
        "method": case["method"], "path": case["url"], "headers": dict(case["headers"]),
        "body": body, "max_age": case["max_age"], "authorities": case["authorities"],
        "now": case["now"], "expected_key": _expected_key(case["expected_aid"]),
    }
    if case["minimum"] != "default":
        args["minimum"] = case["minimum"]
    return args


# -- the artifact -------------------------------------------------------------

@pytest.mark.parametrize("name", FILES)
def test_heti_satisfies_the_vectors_format_it_is_running(name):
    """fiki @4fhrre0m's guard, applied to a consumer rather than a port."""
    assert fiki_vectors.load(name)["vectors_format"] == fiki.VECTORS_FORMAT


def test_fiki_vectors_is_the_same_commit_as_fiki():
    """The two halves of the pin name one format, so they were installed from one commit."""
    assert fiki_vectors.VECTORS_FORMAT == fiki.VECTORS_FORMAT


@pytest.mark.parametrize("name", FILES)
def test_every_case_states_the_policy_heti_hands_on(name):
    """The translation below reads these keys; a format that drops one fails here, by name."""
    for case in fiki_vectors.load(name)["cases"]:
        assert {"max_age", "now", "minimum", "authorities", "expected_aid"} <= case.keys(), case["id"]


# -- accepts -----------------------------------------------------------------

@pytest.mark.parametrize("case", _cases("accepts.json"))
def test_heti_accepts_what_fiki_accepts(case):
    verdict = VanillaRfc9421Dialect().verify(**_as_heti_args(case))
    assert verdict.aid == case["aid"]
    assert sorted(verdict.covered) == sorted(case["covered"])


# -- refusals ----------------------------------------------------------------

@pytest.mark.parametrize("case", _cases("refusals.json"))
def test_heti_refuses_what_fiki_refuses_with_the_code_it_maps_to(case):
    args = _as_heti_args(case)
    if args["expected_key"] == b"":
        # fiki refuses an empty expected_aid as MalformedKey. heti takes a key, not an AID, and an
        # empty key is its caller's mistake, refused before the request is read (@cohnne,
        # @5gs7jyj9). Still a refusal, and asserted, never skipped.
        with pytest.raises(ValueError, match="expected_key"):
            VanillaRfc9421Dialect().verify(**args)
        return
    expected = _CODES[getattr(fiki_errors, case["error"])]
    with pytest.raises(BakoboError) as caught:
        VanillaRfc9421Dialect().verify(**args)
    assert caught.value.code == expected.code, case["note"] if "note" in case else case["id"]


def test_the_empty_expected_aid_case_is_still_in_the_vectors():
    """The branch above exists for one case; if fiki drops it, the branch is dead and should go."""
    ids = [c["id"] for c in fiki_vectors.load("refusals.json")["cases"] if c["expected_aid"] == ""]
    assert ids == ["expected-aid-is-empty"]


def test_every_refusal_case_names_an_error_heti_has_a_code_for():
    """The vectors are also a census of fiki's error surface, so they check the mapping's totality
    from the other direction than test_every_fiki_error_maps_to_a_heti_code does."""
    for case in fiki_vectors.load("refusals.json")["cases"]:
        assert getattr(fiki_errors, case["error"]) in _CODES, case["error"]
