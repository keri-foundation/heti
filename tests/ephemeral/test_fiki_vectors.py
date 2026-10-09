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

**Six cases are excluded, and each exclusion is asserted rather than skipped**, so a deliberate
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
from heti.ephemeral.errors import SIG_EXPIRED, SIG_MISMATCH
from heti.ephemeral.vanilla import _CODES

import fiki.errors as fiki_errors

VECTORS = pathlib.Path(__file__).parent.parent / "vectors" / "fiki"

DIGESTS = {
    "accepts.json": "4de6b0e1131ede2330ad6b670f3ec6f602a0fc8f950c69b3dddb4302d51b04cc",
    "refusals.json": "a905a1a7e0e0ab0fbe83192e97c5da681ef22fff1dacac81459f8faeb882886d",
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
    "port-with-leading-zeros": (  # ~36tj
        "The signer reduced :000443 to 443, the https default, and left it out of @authority. heti "
        "takes no scheme, so fiki is handed Host 'api.example.com:000443' with nothing saying 443 "
        "is the default, and the base differs. A LIMITATION of the same kind: heti will not guess "
        "a scheme (@4n9m4xfz). Tick 36tj."
    ),
    "port-of-thousands-of-leading-zeros": "the same default-port limitation as above (tick 36tj)",
}
"""Accepts cases heti refuses. Limitations, named."""

ACCEPTS_HETI_REFUSES_WITH = {
    "before-its-expiry": SIG_EXPIRED,
    "port-with-leading-zeros": SIG_MISMATCH,
    "port-of-thousands-of-leading-zeros": SIG_MISMATCH,
}
"""The code each of those is refused with, so a limitation cannot turn into a different failure."""

REFUSALS_HETI_ACCEPTS = {
    "older-than-max-age": "needs a max_age heti declines to pass (@p3w5kq)",
    "created-in-the-future-beyond-skew": "needs a max_age heti declines to pass (@p3w5kq)",
    "ip-literal-that-is-not-an-address": (  # ~5ekg
        "a FIKI gap, not a heti position: fiki-py checks an IP-literal's contents only in an "
        "absolute URL, and heti supplies the authority through Host (fiki tick 465p)"
    ),
}
"""Refusal cases heti accepts, deliberately.

heti passes ``max_age=None`` because "a best-effort freshness check would be an ephemeral
verification wearing anchored clothes" (@p3w5kq), and fiki skips the whole check when both
``max_age`` and the signer's ``expires`` are absent (``fiki/messages.py``: ``if expires is None and
max_age is None: return``). So heti is deliberately MORE PERMISSIVE here, and these two cases prove
it stays deliberate. If heti ever gains a freshness policy, these tests fail and say so.

``ip-literal-that-is-not-an-address`` is here for a different reason, and is the one entry heti
does not endorse. It is asserted so that fiki's fix arrives as a failure here, which is the cue to
delete it.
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

    The authority is cut out by hand rather than by ``urlsplit``, which validates an IP-literal and
    raises on ``[not-an-ip]`` before fiki is asked. A server never splits a URL to get its Host: it
    receives the header as sent, so the hostile authority has to reach fiki that way too.
    """
    rest = case["url"].split("://", 1)[1] if "://" in case["url"] else case["url"]
    cut = min((rest.find(c) for c in "/?#" if c in rest), default=len(rest))
    netloc, target = (rest[:cut], rest[cut:]) if "://" in case["url"] else ("", rest)
    parts = urllib.parse.urlsplit(target)
    path = parts.path + (f"?{parts.query}" if parts.query else "")
    headers = dict(case["headers"])
    if netloc and not any(name.lower() == "host" for name in headers):
        headers["Host"] = netloc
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
    assert caught.value.code == ACCEPTS_HETI_REFUSES_WITH[case_id].code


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
def test_the_refusals_heti_does_not_reproduce_are_still_accepted(case_id):
    """@p3w5kq, plus one fiki gap. If heti gains a freshness policy, or fiki closes tick 465p,
    this fails and says to move the entry."""
    case = next(c for c in _load("refusals.json")["cases"] if c["id"] == case_id)
    verdict = VanillaRfc9421Dialect().verify(**_as_heti_args(case))
    assert verdict.aid, f"heti accepts it, as recorded: {REFUSALS_HETI_ACCEPTS[case_id]}"


def test_every_refusal_case_names_an_error_heti_has_a_code_for():
    """The vectors are also a census of fiki's error surface, so they check the mapping's totality
    from the other direction than test_every_fiki_error_maps_to_a_heti_code does."""
    for case in _load("refusals.json")["cases"]:
        assert getattr(fiki_errors, case["error"]) in _CODES, case["error"]
