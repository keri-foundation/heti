"""heti runs fiki's committed vectors, and pins where it deliberately does not.

heti already checked fiki's *API* — the error mapping walks ``FikiError.__subclasses__()`` and the
AID lens is compared against keripy — but it never ran fiki's ``vectors/`` files, which are the
oracle fiki @5gf6r08f exists to be. A consumer that wraps a provider in-process looks conformant
right up until the provider's wire moves, because nothing was comparing them.

**The format guard is the point.** fiki @4fhrre0m makes ``vectors_format`` a monotonic integer and
requires every port to assert the file agrees with the constant it exports, "so a port running
vectors from a newer format fails loudly rather than passing a subset and reporting conformance it
does not have". heti is a consumer rather than a port, and the argument applies unchanged.

**The vectors are vendored, digest-pinned, with a drift alarm that skips.** fiki keeps them at its
repository root deliberately, so they are not in the installed Python package and heti cannot read
them from the dependency. Reading them from a sibling checkout would make this suite non-hermetic —
the first thing to be disabled — so the copy lives here and the digests below turn "fiki moved" into
a failure rather than a divergence nobody sees (``dev/standards/contracts.md``, tier 1 and tier 2).

**Three cases are excluded, and each exclusion is asserted rather than skipped**, so a deliberate
divergence cannot quietly become a bug. See :data:`ACCEPTS_HETI_REFUSES` and
:data:`REFUSALS_HETI_ACCEPTS`.
"""

import hashlib
import json
import pathlib
import urllib.parse

import pytest
from fiki import VECTORS_FORMAT

from heti.ephemeral.vanilla import VanillaRfc9421Dialect
from heti.ephemeral.errors import SIG_EXPIRED
from heti.ephemeral.vanilla import _CODES

import fiki.errors as fiki_errors

VECTORS = pathlib.Path(__file__).parent.parent / "vectors" / "fiki"

DIGESTS = {
    "accepts.json": "04ced12cf8abd4e2b1e6d2a1614f72ff49241fe616987d6d82f6a9293be023eb",
    "refusals.json": "92d57527993588f8dc1001c334580f5e89b55248705cfc247e1ade7d3e1d5b31",
}
"""sha256 of each vendored vector file, so a stale copy fails here.

When fiki's vectors move, these move in the same change as whatever heti does about it.
"""

ACCEPTS_HETI_REFUSES = {
    "before-its-expiry": (
        "The signer set `expires`, and the case poses `now` BEFORE it. heti's vanilla verify takes "
        "no clock — no `now`, no `max_age` — so fiki is asked against real time, and the vectors' "
        "created=1700000000 is permanently in the past. This is a LIMITATION rather than a "
        "divergence: heti cannot express 'verify as at this instant' on this surface at all, which "
        "@p3w5kq's no-freshness position did not intend to decide. Tracked as a tick."
    ),
}
"""Accepts cases heti refuses. A limitation, named."""

REFUSALS_HETI_ACCEPTS = {
    "older-than-max-age": "needs a max_age heti declines to pass (@p3w5kq)",
    "created-in-the-future-beyond-skew": "needs a max_age heti declines to pass (@p3w5kq)",
}
"""Refusal cases heti accepts, deliberately.

heti passes ``max_age=None`` because "a best-effort freshness check would be an ephemeral
verification wearing anchored clothes" (@p3w5kq), and fiki skips the whole check when both
``max_age`` and the signer's ``expires`` are absent (``fiki/messages.py``: ``if expires is None and
max_age is None: return``). So heti is deliberately MORE PERMISSIVE here, and these two cases prove
it stays deliberate. If heti ever gains a freshness policy, these tests fail and say so.
"""


def _load(name):
    return json.loads((VECTORS / name).read_text(encoding="utf-8"))


def _cases(name):
    return [pytest.param(case, id=case["id"]) for case in _load(name)["cases"]]


def _as_heti_args(case):
    """A fiki case in the shape heti's vanilla verify takes.

    fiki takes a ``url``; heti takes a ``path`` that may carry a query, plus the authority from the
    ``Host`` header, because it will not synthesize an absolute URL (that would mean guessing a
    scheme, and the default-port rule turns on exactly that). Doing that translation here is not
    incidental — it is what every heti caller must do, so a vector that breaks it is worth knowing.
    """
    parts = urllib.parse.urlsplit(case["url"])
    path = parts.path + (f"?{parts.query}" if parts.query else "")
    headers = dict(case["headers"])
    if parts.netloc and not any(name.lower() == "host" for name in headers):
        headers["Host"] = parts.netloc
    body = case["body"].encode() if isinstance(case["body"], str) else case["body"]
    return {"method": case["method"], "path": path, "headers": headers, "body": body}


# -- the artifact -------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(DIGESTS))
def test_the_vendored_vectors_are_the_bytes_heti_was_built_against(name):
    assert hashlib.sha256((VECTORS / name).read_bytes()).hexdigest() == DIGESTS[name]


@pytest.mark.parametrize("name", sorted(DIGESTS))
def test_heti_satisfies_the_vectors_format_it_is_running(name):
    """fiki @4fhrre0m's guard, applied to a consumer rather than a port."""
    assert _load(name)["vectors_format"] == VECTORS_FORMAT


@pytest.mark.parametrize("name", sorted(DIGESTS))
def test_the_vendored_vectors_match_fikis_when_fiki_is_checked_out(name):
    """Skipped in CI, which has no sibling. Locally it is the drift alarm."""
    theirs = pathlib.Path("../fiki/vectors") / name
    if not theirs.exists():
        pytest.skip("bakobo/fiki not checked out beside heti")
    assert theirs.read_bytes() == (VECTORS / name).read_bytes()


# -- accepts -----------------------------------------------------------------

@pytest.mark.parametrize("case", _cases("accepts.json"))
def test_heti_accepts_what_fiki_accepts(case):
    args = _as_heti_args(case)
    if case["id"] in ACCEPTS_HETI_REFUSES:
        pytest.skip(f"asserted separately: {ACCEPTS_HETI_REFUSES[case['id']]}")
    verdict = VanillaRfc9421Dialect().verify(**args)
    assert verdict.aid == case["aid"]
    assert sorted(verdict.covered) == sorted(case["covered"])


@pytest.mark.parametrize("case_id", sorted(ACCEPTS_HETI_REFUSES))
def test_the_accepts_case_heti_cannot_verify_fails_for_the_reason_recorded(case_id):
    """Asserted rather than skipped, so the limitation cannot quietly become something else."""
    from bakobo.errors import BakoboError

    case = next(c for c in _load("accepts.json")["cases"] if c["id"] == case_id)
    with pytest.raises(BakoboError) as caught:
        VanillaRfc9421Dialect().verify(**_as_heti_args(case))
    assert caught.value.code == SIG_EXPIRED.code


# -- refusals ----------------------------------------------------------------

@pytest.mark.parametrize("case", _cases("refusals.json"))
def test_heti_refuses_what_fiki_refuses_with_the_code_it_maps_to(case):
    from bakobo.errors import BakoboError

    if case["id"] in REFUSALS_HETI_ACCEPTS:
        pytest.skip(f"asserted separately: {REFUSALS_HETI_ACCEPTS[case['id']]}")
    expected = _CODES[getattr(fiki_errors, case["error"])]
    with pytest.raises(BakoboError) as caught:
        VanillaRfc9421Dialect().verify(**_as_heti_args(case))
    assert caught.value.code == expected.code, case["note"]


@pytest.mark.parametrize("case_id", sorted(REFUSALS_HETI_ACCEPTS))
def test_the_freshness_refusals_heti_declines_are_still_accepted_deliberately(case_id):
    """@p3w5kq in one assertion. If heti gains a freshness policy, this fails and says to move it."""
    case = next(c for c in _load("refusals.json")["cases"] if c["id"] == case_id)
    verdict = VanillaRfc9421Dialect().verify(**_as_heti_args(case))
    assert verdict.aid, "heti accepts it, which is the recorded position rather than a bug"


def test_every_refusal_case_names_an_error_heti_has_a_code_for():
    """The vectors are also a census of fiki's error surface, so they check the mapping's totality
    from the other direction than test_every_fiki_error_maps_to_a_heti_code does."""
    for case in _load("refusals.json")["cases"]:
        assert getattr(fiki_errors, case["error"]) in _CODES, case["error"]
