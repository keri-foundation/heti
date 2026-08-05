"""The ephemeral registry, graded against the code grammar in ``dev/standards/error-codes.md``.

This is the check the errors MCP server will eventually do centrally (``this.i`` @cohnne): every
entry is well-formed, sits under a descriptor from the closed set, keeps `f`/`r` for the
disposition alone, and carries a static title and a detail template whose placeholders match its
declared args. Every code here is additionally `.f`, because the bundle is pure — nothing here is
fixed by retrying (@x2r7mv).
"""

import re
import string

import pytest

from heti.errors import ErrorCode
from heti.ephemeral import errors

# The closed first-descriptor set and the standard sub-descriptors, from the taxonomy table in
# dev/standards/error-codes.md. A repo may mint deeper leaves; it may not add a first descriptor.
_TAXONOMY = {
    "input": {"missing", "format", "range", "multi"},
    "id": {"missing", "invalid", "expired"},
    "grant": {"missing", "scope", "quota"},
    "feature": {"unsupported", "unlicensed", "deprecated"},
    "proof": set(),
    "party": set(),
    "state": {"conflict", "missing", "pending"},
    "env": set(),
    "self": {"resource", "config", "corrupt"},
    "rule": set(),
}
_GRAMMAR = re.compile(r"^[ew](\.[a-z0-9]+(-[a-z0-9]+)*)+\.[fr]$")

_REGISTRY = sorted(
    ((name, entry) for name, entry in vars(errors).items() if isinstance(entry, ErrorCode)),
    key=lambda pair: pair[0],
)
_IDS = [name for name, _ in _REGISTRY]


def _placeholders(template):
    return {
        field for _, field, _, _ in string.Formatter().parse(template) if field is not None
    }


def test_the_registry_was_discovered():
    assert len(_REGISTRY) == 16


@pytest.mark.parametrize("name,entry", _REGISTRY, ids=_IDS)
def test_each_code_obeys_the_grammar(name, entry):
    assert _GRAMMAR.match(entry.code), f"{name}: {entry.code} isn't a well-formed code"


@pytest.mark.parametrize("name,entry", _REGISTRY, ids=_IDS)
def test_each_code_sits_under_the_closed_taxonomy(name, entry):
    tokens = entry.code.split(".")
    descriptor = tokens[1]
    assert descriptor in _TAXONOMY, f"{name}: {descriptor} isn't a first descriptor"
    assert len(tokens) > 3, (
        f"{name}: {entry.code} is a bare descriptor. A first descriptor names a category of "
        "obstacle, which is never specific enough to be one condition's identity."
    )
    standard_subs = _TAXONOMY[descriptor]
    if standard_subs and len(tokens) > 3:
        assert tokens[2] in standard_subs, (
            f"{name}: {tokens[2]} isn't one of {descriptor}'s standard sub-descriptors"
        )


@pytest.mark.parametrize("name,entry", _REGISTRY, ids=_IDS)
def test_the_disposition_is_reserved_and_final(name, entry):
    tokens = entry.code.split(".")
    assert tokens[-1] == "f", f"{name}: every ephemeral code is final, so it ends in .f"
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
        assert entry.args == (), f"{name}: args with no template to interpolate them into"
        return
    assert _placeholders(entry.detail) == set(entry.args), (
        f"{name}: the detail template and args disagree"
    )
    assert entry.detail.endswith("."), f"{name}: a detail ends as a sentence does"


@pytest.mark.parametrize("name,entry", _REGISTRY, ids=_IDS)
def test_each_entry_can_actually_be_raised(name, entry):
    err = entry(**{arg: "x" for arg in entry.args})
    assert err.code == entry.code
    assert err.retryable is False
    assert str(err).endswith(f"[{entry.code}]")


def test_codes_are_unique():
    codes = [entry.code for _, entry in _REGISTRY]
    assert len(set(codes)) == len(codes)


def test_a_handler_can_take_a_whole_branch_by_prefix():
    """The point of the grammar: coarse handling without enumerating leaves."""
    raised = [entry(**{arg: "x" for arg in entry.args}) for _, entry in _REGISTRY]
    unusable = [err.code for err in raised if err.matches("e.input.")]
    assert len(unusable) == 12
    assert errors.SIG_MISMATCH.code not in unusable
    assert errors.SIG_MISMATCH().matches("e.proof.")
