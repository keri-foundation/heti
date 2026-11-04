"""The anchored registry, graded against the code grammar in ``dev/standards/error-codes.md``.

Same grading as the ephemeral one, minus its single-disposition rule: this bundle has real
retryable conditions, because gathering more evidence is a remedy that exists here and does not
exist there. What is graded instead is that the disposition is *earned* — an `.r` code names an
obstacle more evidence could clear, and an `.f` code names one it could not.
"""

import re
import string

import pytest

from heti.anchored import errors
from heti.errors import ErrorCode

_TAXONOMY = {
    "input": {"missing", "format", "range", "multi"},
    "id": {"missing", "invalid", "expired"},
    "grant": {"missing", "scope", "quota"},
    "feature": {"unsupported", "unlicensed", "deprecated"},
    "proof": set(),
    "party": set(),
    "state": {"conflict", "missing", "pending"},
    "env": set(),
    "self": {"resource", "config", "corrupt", "unknown"},  # dev error-codes.md § The taxonomy
    "rule": set(),
}
_GRAMMAR = re.compile(r"^[ew](\.[a-z0-9]+(-[a-z0-9]+)*)+\.[fr]$")

_REGISTRY = sorted(
    ((name, entry) for name, entry in vars(errors).items() if isinstance(entry, ErrorCode)),
    key=lambda pair: pair[0],
)
_IDS = [name for name, _ in _REGISTRY]


def _placeholders(template):
    return {field for _, field, _, _ in string.Formatter().parse(template) if field is not None}


def test_the_registry_was_discovered():
    assert len(_REGISTRY) == 25  # 22, plus the three store codes of @023sxlw5


@pytest.mark.parametrize("name,entry", _REGISTRY, ids=_IDS)
def test_each_code_obeys_the_grammar(name, entry):
    assert _GRAMMAR.match(entry.code), f"{name}: {entry.code} isn't a well-formed code"


@pytest.mark.parametrize("name,entry", _REGISTRY, ids=_IDS)
def test_each_code_sits_under_the_closed_taxonomy(name, entry):
    tokens = entry.code.split(".")
    descriptor = tokens[1]
    assert descriptor in _TAXONOMY, f"{name}: {descriptor} isn't a first descriptor"
    assert len(tokens) > 3, f"{name}: {entry.code} is a bare descriptor"
    standard_subs = _TAXONOMY[descriptor]
    if standard_subs:
        assert tokens[2] in standard_subs, (
            f"{name}: {tokens[2]} isn't one of {descriptor}'s standard sub-descriptors"
        )


@pytest.mark.parametrize("name,entry", _REGISTRY, ids=_IDS)
def test_the_disposition_token_is_reserved(name, entry):
    tokens = entry.code.split(".")
    assert tokens[-1] in ("f", "r")
    assert "f" not in tokens[1:-1] and "r" not in tokens[1:-1], (
        f"{name}: f and r are reserved for the disposition"
    )


@pytest.mark.parametrize("name,entry", _REGISTRY, ids=_IDS)
def test_each_title_is_a_complete_sentence(name, entry):
    assert entry.title[0].isupper(), f"{name}: a title starts as a sentence does"
    assert entry.title.endswith("."), f"{name}: a title ends as a sentence does"
    assert _placeholders(entry.title) == set(), f"{name}: a title never varies with the occurrence"


@pytest.mark.parametrize("name,entry", _REGISTRY, ids=_IDS)
def test_the_detail_template_and_the_declared_args_agree(name, entry):
    if entry.detail is None:
        assert entry.args == ()
        return
    assert _placeholders(entry.detail) == set(entry.args)
    assert entry.detail.endswith(".")


@pytest.mark.parametrize("name,entry", _REGISTRY, ids=_IDS)
def test_each_entry_can_actually_be_raised(name, entry):
    err = entry(**{arg: "x" for arg in entry.args})
    assert err.code == entry.code
    assert err.retryable is (entry.code.endswith(".r"))


def test_codes_are_unique():
    codes = [entry.code for _, entry in _REGISTRY]
    assert len(set(codes)) == len(codes)


# --- dispositions the panel argued about, pinned as tests ---

def test_more_evidence_is_the_remedy_for_everything_retryable():
    """`.r` here always means the same thing: go and gather more (@wrhnq3)."""
    retryable = {entry.code for _, entry in _REGISTRY if entry.code.endswith(".r")}
    assert retryable == {
        "e.state.missing.kel.r",
        "e.state.pending.escrow.r",
        "e.state.pending.witness.r",
        "e.state.pending.agreement.r",
        "e.env.watcher.timeout.r",
        "e.env.watcher.unavailable.r",
        "e.state.pending.poll.r",
    }


def test_a_short_segment_is_retryable_but_a_desynced_one_is_not():
    # CESR is self-framing, so a stream cut mid-primitive is indistinguishable from one whose
    # remainder has not arrived; keripy splits ShortageError from ColdStartError for exactly this
    # reason, and collapsing them dressed a liveness loss as a soundness verdict (@wrhnq3).
    assert errors.MISSING_KEL(aid="E…").retryable is True
    assert errors.MALFORMED_EVIDENCE(expected="x").retryable is False


def test_duplicity_is_final_because_more_evidence_cannot_unfork_a_log():
    assert errors.DUPLICITY(aid="E", sn=3).retryable is False


def test_the_request_signature_code_is_the_one_the_ephemeral_bundle_already_raises():
    """Codes classify by meaning, never by origin (@cohnne), so the same obstacle is one code."""
    from heti.ephemeral import errors as ephemeral_errors

    assert errors.SIG_MISMATCH is ephemeral_errors.SIG_MISMATCH
    assert errors.SIG_MISMATCH.code == "e.proof.request.sig.f"
