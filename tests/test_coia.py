"""COIA v2, checked against the specification's normative golden vectors.

The vectors are vendored beside this file as ``coia-vectors-v2.json``, copied byte for
byte from the published specification on 2026-08-26 (dhh1128/coia at ``1e55e3d``, where
the file has not moved since 2.0 was promoted to the root). Their own header says they
were "authored from
README.md prose, NOT from implementation output", which is what makes them an oracle
rather than a mirror: they encode what the spec says, and would catch a reference
implementation that had drifted from it. §3 of the spec makes them normative — where
prose and vectors disagree, that is a defect in the specification.

Vendored rather than transcribed into literals. The v1 edition of this file wrote every
expectation as a constant, on the argument that a test recomputing the answer with the
code under test travels as decoration. That argument is about *recomputation*, and it is
untouched here — the values still come from the spec and never from ``heti.coia``. What
transcription would add is a hundred-odd hand-copied Unicode strings, and the reference
implementation's own docstring warns against exactly that ("Download rather than copy/paste
from a browser"). A checksum pins the file so an edit to it cannot pass unnoticed.

Every language runs without a fixture. Appendix A is normative for the Generator class in
2.0, and what it requires collapsed to one template plus a table of twelve pronouns, so
heti carries all twelve and the vectors reach non-Latin scripts, both RTL scripts and the
three languages whose reviewers wanted a different field order straight through the
shipped code. The v2 draft edition of this file registered five languages from the test
module because the shipped module had templates for none of them; there is nothing left
for such a fixture to register.

The last section is the alias quarantine: an alias is display-only, so nothing under
``heti.anchored`` or ``heti.ephemeral`` — the evidence-producing and evidence-consuming
code — may import ``heti.coia``. The same AST inspection that catches a lazy import in
utina's ``tests/test_purity.py`` catches one here.
"""

from __future__ import annotations

import ast
import hashlib
import json
import pathlib
import re

import pytest

from heti.coia import (
    ALIAS_REGEX,
    ASSIGNED_FLAGS,
    COIA_VERSION,
    FLAG_COMPROMISED,
    FLAG_DO_NOT_USE,
    FLAG_MEANINGS,
    FLAG_PAIRWISE,
    FLAG_RETIRED,
    FLAG_SECOND_HAND,
    FLAG_TEST,
    FLAG_UNFIT,
    FLAG_UNVERIFIED,
    HYPHEN_ALTERNATIVES,
    ME,
    PERMISSIVE_ALIAS_REGEX,
    PRONOUNS,
    RESERVED_FLAGS,
    UNICODE_VERSION,
    create_alias,
    matches,
    matches_alias,
    normalize,
    normalize_query,
    parse_alias,
    pronoun_for,
    search,
)

SRC = pathlib.Path(__file__).resolve().parent.parent / "src" / "heti"
MODULE = SRC / "coia.py"

VECTORS_FILE = pathlib.Path(__file__).resolve().parent / "coia-vectors-v2.json"

#: The vendored file as it was copied. A test asserts this, so an edit to the vectors is
#: a deliberate act with a diff on both files rather than a quiet loosening of the oracle.
VECTORS_SHA256 = "a285d296c8990ee7c5f682df1402b3398c11463e82f2f6484badb3a691247532"

VECTORS = json.loads(VECTORS_FILE.read_text(encoding="utf-8"))


def rows(section: str) -> list:
    """One section of the golden file, with the citation carried as the pytest id."""
    return [pytest.param(*row[1:], id=row[0]) for row in VECTORS[section]]


def test_the_vendored_vectors_are_the_ones_that_were_copied() -> None:
    """The oracle cannot be edited to fit the code without the diff saying so."""
    digest = hashlib.sha256(VECTORS_FILE.read_bytes()).hexdigest()
    assert digest == VECTORS_SHA256, (
        "tests/coia-vectors-v2.json has changed. If that was a deliberate re-sync with "
        "the specification, update VECTORS_SHA256 in the same commit and say which "
        "vectors moved."
    )
    assert VECTORS["_comment"].startswith("Authored from README.md prose")


def test_every_vector_section_is_exercised() -> None:
    """A section added to the golden file must not sit unrun."""
    exercised = {"normalize", "generate", "reject", "parse", "match", "search"}
    assert set(VECTORS) - {"_comment"} == exercised
    assert sum(len(VECTORS[name]) for name in exercised) == 136


# --------------------------------------------------------------------------------------
# §5 normalization.
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(("raw", "expected"), rows("normalize"))
def test_normalization_follows_the_normative_step_order(raw: str, expected: str) -> None:
    assert normalize(raw) == expected


@pytest.mark.parametrize(("raw", "expected"), rows("normalize"))
def test_normalization_is_idempotent(raw: str, expected: str) -> None:
    """§4.4 states it as a post-condition on generated aliases; v2 makes it true of every
    string, and v1's step order did not — which is why a stored alias pasted into a search
    box could fail to find itself."""
    assert normalize(expected) == expected


# --------------------------------------------------------------------------------------
# §4 and §6.1 generation.
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(("given", "expected"), rows("generate"))
def test_a_normative_generation_vector_is_reproduced_exactly(given: list, expected: str) -> None:
    lang, who, role, scope, flags, private = given
    assert create_alias(lang, ME if who is None else who, role, scope, flags, private) == expected


@pytest.mark.parametrize(("given", "expected"), rows("generate"))
def test_a_generated_alias_satisfies_the_post_conditions(given: list, expected: str) -> None:
    """§4.4: normalization is idempotent on the body, and no leading, trailing or doubled
    hyphen survives."""
    body, _, _ = parse_alias(expected)
    assert normalize(body) == body
    assert not body.startswith("-") and not body.endswith("-")
    assert "--" not in body
    assert matches_alias(body)


@pytest.mark.parametrize("given", rows("reject"))
def test_a_normative_rejection_vector_is_refused(given: list) -> None:
    lang, who, role, scope, flags, private = given
    with pytest.raises(ValueError):
        create_alias(lang, ME if who is None else who, role, scope, flags, private)


def test_the_reflexive_sentinel_is_not_the_empty_string() -> None:
    """§4.1 forbids the empty string as the sentinel, and says why: a caller who omitted
    ``who`` by accident would otherwise mint a reflexive alias for a third party's
    identifier. v1's ``heti.coia`` used exactly that sentinel."""
    assert ME is not None and ME != ""
    assert create_alias("en", ME, "CEO", "Acme") == "me-ceo-acme"
    with pytest.raises(ValueError, match="who"):
        create_alias("en", "", "CEO", "Acme")
    with pytest.raises(ValueError, match="who"):
        create_alias("en", "   ", "CEO", "Acme")


def test_a_reflexive_alias_may_not_carry_the_unverified_flag() -> None:
    """§6.3, and the reason the sentinel is worth having: reflexivity is a fact the caller
    states, never one this module infers by looking at the string."""
    with pytest.raises(ValueError, match="reflexive"):
        create_alias("en", ME, "CEO", "Acme", FLAG_UNVERIFIED)
    assert create_alias("en", ME, "CEO", "Acme", FLAG_TEST) == "me-ceo-acme,6"
    assert create_alias("en", "me", "CEO", "Acme", FLAG_UNVERIFIED) == "me-ceo-acme,0"


def test_a_reserved_digit_is_never_emitted() -> None:
    """§6.3. v1 left 1 and 3-8 undefined and every implementation accepted them."""
    assert RESERVED_FLAGS == frozenset({"2", "3"})
    for digit in sorted(RESERVED_FLAGS):
        with pytest.raises(ValueError, match="reserved"):
            create_alias("en", "Bob", "ceo", "", digit)


def test_the_private_group_takes_any_digit_including_the_reserved_ones() -> None:
    """§6.3 reserves the registry to the specification and leaves group 2 to the person.
    A reader must not interpret it, which is the other half of the same rule."""
    assert create_alias("en", "Bob", "ceo", "", "", "23") == "bob-ceo,,32"


def test_an_unknown_language_is_rejected_rather_than_falling_back() -> None:
    """§4.2. Falling back to English would be worse than failing: an alias in a language
    its creator did not choose reads as though they had."""
    with pytest.raises(ValueError, match="kl"):
        pronoun_for("kl")
    with pytest.raises(ValueError, match="kl"):
        create_alias("kl", "Bob", "ceo")


# --------------------------------------------------------------------------------------
# §6.1 and §6.2 flag syntax.
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(("raw", "expected"), rows("parse"))
def test_a_normative_parse_vector_is_split_the_way_the_spec_says(raw: str, expected: list) -> None:
    assert list(parse_alias(raw)) == expected


def test_flag_groups_are_split_before_the_body_is_normalized() -> None:
    """§6.2, and the hazard it names for heti in particular: v1's ``heti.coia`` mapped
    U+002C to a space in ``PUNCTUATION_TO_SPACE``, so a v2 alias normalized first would
    lose its delimiter and read as one long body with a digit stuck on the end."""
    assert parse_alias("bob-as-ceo,9") == ("bob-as-ceo", "9", "")
    assert normalize("bob-as-ceo,9") == "bob-as-ceo-9"


def test_more_than_two_groups_is_refused() -> None:
    """§6.1: a generator emits at most two, and a third is not a private convention this
    reader may pass over — it is a string nobody has a rule for."""
    with pytest.raises(ValueError, match="two"):
        parse_alias("bob-as-ceo,9,7,5")


def test_a_flag_group_holding_something_other_than_digits_is_refused() -> None:
    with pytest.raises(ValueError, match="digit"):
        parse_alias("bob-as-ceo,9a")


def test_a_flag_group_can_be_canonicalized_on_its_own() -> None:
    """The half of ``parse_alias`` a caller wants when it is holding digits rather than a whole
    alias. Public because two readers of one group have to agree on its spelling, and the rule is
    not guessable: ``69`` and ``96`` are the same set of warnings and only one is the alias."""
    from heti.coia import canonical_flags

    assert canonical_flags("69") == "96"
    assert canonical_flags("000") == "0"
    assert canonical_flags("") == ""
    assert canonical_flags("٩") == "9"
    with pytest.raises(ValueError, match="digit"):
        canonical_flags("9a")


def test_the_registry_is_the_v2_vocabulary() -> None:
    """v2 renumbered: 9 was test and is now compromised, 2 was pairwise and is now
    reserved. Nothing else in heti may hardcode a digit."""
    assert (FLAG_UNVERIFIED, FLAG_PAIRWISE, FLAG_UNFIT) == ("0", "1", "4")
    assert (FLAG_SECOND_HAND, FLAG_TEST, FLAG_DO_NOT_USE) == ("5", "6", "7")
    assert (FLAG_RETIRED, FLAG_COMPROMISED) == ("8", "9")
    assert set(FLAG_MEANINGS) == set("01456789")
    assert ASSIGNED_FLAGS == frozenset(FLAG_MEANINGS)
    assert not ASSIGNED_FLAGS & RESERVED_FLAGS
    assert ASSIGNED_FLAGS | RESERVED_FLAGS == set("0123456789")
    assert "unverified" in FLAG_MEANINGS[FLAG_UNVERIFIED].lower()
    assert "compromised" in FLAG_MEANINGS[FLAG_COMPROMISED].lower()


def test_the_spec_and_unicode_versions_are_recorded() -> None:
    """§10 requires an implementation to record the COIA version and the Unicode version
    it produced an alias under, because a MAJOR change may stop a stored alias matching a
    freshly normalized query."""
    import unicodedata

    assert COIA_VERSION == "2.0"
    assert UNICODE_VERSION == unicodedata.unidata_version


# --------------------------------------------------------------------------------------
# §7 matching.
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(("alias", "query", "expected"), rows("match"))
def test_a_normative_match_vector_answers_the_way_the_spec_says(
    alias: str, query: str, expected: bool
) -> None:
    assert matches(query, alias) is expected


@pytest.mark.parametrize(("aliases", "query", "expected"), rows("search"))
def test_a_normative_search_vector_comes_back_in_the_normative_order(
    aliases: list, query: str, expected: list
) -> None:
    assert search(query, aliases) == expected


def test_a_query_that_normalizes_to_nothing_finds_nothing() -> None:
    """§7's predicate needs at least one term, so a query of punctuation alone matches
    nothing rather than everything. The distinction matters in an incremental search box,
    where the query is empty for as long as it takes to type the first character."""
    corpus = ["bob-as-ceo", "cecilia-as-ceo-at-acme"]
    assert search("", corpus) == []
    assert search("...", corpus) == []
    assert not matches("...", "bob-as-ceo")


def test_the_search_order_is_total_so_two_runs_agree() -> None:
    """§7's fourth key is the alias in codepoint order, which leaves no ties — the
    property that makes the order testable at all."""
    corpus = ["bob-as-ceo", "bob-as-cfo", "bob-as-cto"]
    assert search("bob", corpus) == search("bob", list(reversed(corpus)))


def test_a_query_is_normalized_before_it_is_compared() -> None:
    """The rule ``normalize_query`` exists to name: a person looking an alias up is
    remembering a name and a role, not a token, so they type capitals and spaces."""
    alias = create_alias("en", "Marta", "Founder", "Acme", FLAG_TEST)
    assert alias == "marta-founder-acme,6"
    assert normalize_query("Marta Founder Acme") == "marta-founder-acme"
    assert matches("Marta Founder Acme", alias)
    assert matches("  MARTA  ", alias)


# --------------------------------------------------------------------------------------
# §8 grammar.
# --------------------------------------------------------------------------------------


def test_the_grammar_is_published_verbatim() -> None:
    """The constants are the spec's own text, which Python's ``re`` cannot compile —
    ``\\p{...}`` is standard in most engines and absent from the standard library, which is
    the whole reason this module tests the categories with ``unicodedata`` instead."""
    assert ALIAS_REGEX == r"^[\p{L}\p{N}\p{M}]+(-[\p{L}\p{N}\p{M}]+)*$"
    assert PERMISSIVE_ALIAS_REGEX == (
        r"^[\p{L}\p{N}\p{M}]+([-‐‑‒–−]"
        r"[\p{L}\p{N}\p{M}]+)*$"
    )
    with pytest.raises(re.error):
        re.compile(ALIAS_REGEX)


@pytest.mark.parametrize(
    "text",
    [
        "me-as-ceo-at-acme",
        "bob-as-payee-at-bitcoin",
        "café",
        "中文-测试",
        "ചിറ്റ",  # Malayalam, whose marks v1 deleted
        "ẹ́-as-vehicle",  # Yoruba tone, likewise
        "a",
        "9",
    ],
)
def test_a_canonical_body_matches_the_strict_pattern(text: str) -> None:
    assert matches_alias(text)
    assert matches_alias(text, permissive=True)


@pytest.mark.parametrize(
    "text",
    ["", "-", "-leading", "trailing-", "double--hyphen", "has space", "has_underscore",
     "has.dot", "a‐b", "bob-as-ceo,9"],
)
def test_a_non_canonical_string_fails_the_strict_pattern(text: str) -> None:
    assert not matches_alias(text)


def test_the_pattern_is_the_body_alone_and_a_caller_parses_first() -> None:
    """§8's grammar covers the body; the flag groups are §6.1's and are split off before
    anything is compared. A flagged alias handed to the predicate whole is a caller who
    skipped the split, and answering "yes" to it would hide the mistake."""
    assert not matches_alias("bob-as-ceo,9")
    body, flags, _ = parse_alias("bob-as-ceo,9")
    assert matches_alias(body) and flags == "9"


def test_combining_marks_are_part_of_a_body_now() -> None:
    """v1's normalization deleted every mark, which destroyed Yoruba and Igbo tone marking
    and every Indic and Southeast Asian script; the grammar deleted them from the pattern
    to match. Both were corrected in v2, and this is the pattern half."""
    assert matches_alias("สำนักงาน")  # Thai
    assert normalize("สำนักงาน") == (
        "สํานักงาน"
    )


@pytest.mark.parametrize("hyphen", ["‐", "‑", "‒", "–", "−"])
def test_the_permissive_pattern_tolerates_the_hyphen_a_keyboard_produced(hyphen: str) -> None:
    assert matches_alias(f"marta{hyphen}as{hyphen}founder", permissive=True)
    assert not matches_alias(f"marta{hyphen}as{hyphen}founder")
    assert hyphen in HYPHEN_ALTERNATIVES


@pytest.mark.parametrize("text", ["", "‐", "a‐‐b", "a‐ b", "—"])
def test_the_permissive_pattern_is_no_looser_than_that(text: str) -> None:
    assert not matches_alias(text, permissive=True)


# --------------------------------------------------------------------------------------
# Appendix A: the one template, and the twelve pronouns that are all it localizes.
# --------------------------------------------------------------------------------------

#: A.1's table, transcribed from the appendix rather than read back from the module — the
#: same discipline as the vendored vectors, and for the same reason: a test that asks the
#: code what it thinks would agree with a typo. The two RTL entries are escaped so the
#: line a reader sees is the line that runs.
APPENDIX_A_1 = {
    "en": "me", "es": "yo", "de": "ich", "fr": "moi",
    "pt": "eu", "it": "io", "ru": "я", "ja": "私",
    "zh": "我", "ko": "나",
    "ar": "أنا",  # ana
    "he": "אני",  # ani
}


def test_all_twelve_appendix_a_pronouns_ship() -> None:
    """Appendix A is normative for the Generator class in 2.0, so a missing language is a
    conformance gap rather than a missing convenience. Twelve is the whole table."""
    assert PRONOUNS == APPENDIX_A_1
    for code, pronoun in APPENDIX_A_1.items():
        assert pronoun_for(code) == pronoun


@pytest.mark.parametrize("lang", sorted(APPENDIX_A_1))
def test_the_language_selects_nothing_when_the_subject_is_named(lang: str) -> None:
    """A.1: two calls differing only in language MUST produce identical output unless the
    caller passed the reflexive sentinel. This is the property the connectors used to
    break, and the one that makes twelve languages cost a table instead of twelve tests."""
    assert create_alias(lang, "Cecilia", "CEO", "Acme") == "cecilia-ceo-acme"


def test_a_role_that_survives_normalization_alone_survives_it_in_company() -> None:
    """§4.3's third precondition, which 2.0 turned into a consequence of the first two.

    ``create_alias`` no longer checks that the complete alias is non-empty once
    normalized, on the argument that A.0's fixed template makes it entailed: normalization
    decides a character on what precedes it and never on what follows, so a field cannot
    lose characters by being placed in a longer string. That argument is load-bearing and
    invisible, so it gets an oracle rather than a comment alone — every normalization
    vector in the golden file is offered as a role, and the entailment must hold on all of
    them.
    """
    for _label, source, expected in VECTORS["normalize"]:
        if expected:
            alias = create_alias("en", "Bob", source)
            assert alias, f"{source!r} normalizes to {expected!r} but produced no alias"
            assert alias == f"bob-{expected}"
        else:
            with pytest.raises(ValueError, match="role"):
                create_alias("en", "Bob", source)


def test_substitution_is_one_pass_and_never_a_replacement_pattern() -> None:
    """§4.2. v1 said only "substitute the values into string", and the implementations
    disagreed: a value substituted early was rescanned, and ``coia.js`` interpreted ``$&``
    as a replacement pattern — on the page the spec's own demo runs."""
    assert create_alias("en", "{role}", "CEO", "Acme") == "role-ceo-acme"
    assert create_alias("en", "A$&B", "CEO", "Acme") == "a-b-ceo-acme"


def test_an_uninteresting_scope_is_simply_left_out() -> None:
    assert create_alias("en", "Beta Corp", "domain owner") == "beta-corp-domain-owner"
    assert create_alias("en", "Beta Corp", "domain owner", "   ") == "beta-corp-domain-owner"


def imported_roots(tree: ast.AST) -> set[str]:
    """Top-level package name of every absolute import in a parsed module.

    ``import heti.errors`` and ``from heti.errors import x`` both yield ``heti``. A
    relative import yields nothing here, which is why the caller checks for those
    separately: inside ``src/heti`` a relative import reaches heti by definition.
    """
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.partition(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module is not None:
            roots.add(node.module.partition(".")[0])
    return roots


def relative_imports(tree: ast.AST) -> list[str]:
    """Every ``from . import x`` in a parsed module, rendered for an error message."""
    return [
        "." * node.level + (node.module or "")
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.level > 0
    ]


def test_coia_imports_nothing_from_heti() -> None:
    """The module's transferability, enforced rather than intended.

    ``coia.py`` implements a public convention that has nothing to do with KERI, and
    it moved here from utina precisely because it is portable — it may yet move to a
    repo of its own. So the one thing that must not happen is for it to acquire a heti
    import in the meantime — including a lazy one inside a function body, which is why
    this reads the AST rather than the runtime import graph. Modelled on utina's
    ``tests/test_purity.py``, which guards quarantines the same way.
    """
    tree = ast.parse(MODULE.read_text(encoding="utf-8"), filename=str(MODULE))
    offenders = {root for root in imported_roots(tree) if root == "heti"}
    assert not offenders, (
        "src/heti/coia.py imports heti. COIA is a standalone convention that may "
        "move to a repo of its own, so it takes who, role and scope as arguments "
        "and reaches into nothing. Pass the value in from the composition root "
        "instead."
    )
    assert not relative_imports(tree), (
        f"src/heti/coia.py uses relative imports {relative_imports(tree)}, which "
        "reach into heti by definition."
    )


def test_the_guard_catches_a_heti_import_planted_in_coia() -> None:
    """The guard's own teeth, since a guard that cannot fail guards nothing."""
    planted = (
        "def create_alias():\n    from heti.errors import BakoboError\n"
        "    return BakoboError\n"
    )
    assert imported_roots(ast.parse(planted)) == {"heti"}
    assert imported_roots(ast.parse("import heti.ephemeral.keys\n")) == {"heti"}
    assert relative_imports(ast.parse("from . import errors\nfrom .errors import x\n")) == [
        ".",
        ".errors",
    ]
    assert relative_imports(ast.parse("import unicodedata\n")) == []


def test_the_module_really_does_import_only_the_standard_library() -> None:
    """A vacuous purity test would pass forever after the module was gutted."""
    tree = ast.parse(MODULE.read_text(encoding="utf-8"), filename=str(MODULE))
    assert "unicodedata" in imported_roots(tree), "the Unicode work has gone missing"
    assert "regex" not in imported_roots(tree), "the third-party regex package is not a dep"


# --- the alias quarantine --------------------------------------------------------------
#
# A COIA alias is display-only. The spec is emphatic that an alias is creator-local
# and carries no security claim, and that parsing someone else's alias for strong
# meaning is a dangerous antipattern. heti's evidence-producing and evidence-consuming
# code — everything under heti.anchored and heti.ephemeral — must therefore never see
# one: an alias that reached a signing or verifying path would be a nickname standing
# where committed evidence belongs. The upcoming TUI is the display plane, and it is
# the place that is supposed to import this. Technique from utina's
# ``tests/test_purity.py``, which guards utina's fold the same way.

#: The display-only module the evidence planes may not reach for.
DISPLAY_ONLY = "heti.coia"

#: The planes an alias may not reach.
ALIAS_QUARANTINED = ("anchored", "ephemeral")


def alias_quarantined_modules() -> list[pathlib.Path]:
    """Every source file the alias quarantine covers, so new ones need no edit here."""
    return [path for plane in ALIAS_QUARANTINED for path in sorted((SRC / plane).rglob("*.py"))]


def package_of(path: pathlib.Path) -> str:
    """The dotted package a source file lives in, so relative imports resolve.

    ``heti/ephemeral/keys.py`` and ``heti/ephemeral/__init__.py`` both answer
    ``heti.ephemeral``: dropping the last path component drops the module's own name in
    the first case and ``__init__`` in the second, which is the same answer for the
    same reason.
    """
    parts = list(path.relative_to(SRC.parent).with_suffix("").parts)
    parts.pop()
    return ".".join(parts)


def imported_modules(tree: ast.AST, package: str) -> set[str]:
    """Every module a parsed source file names, with relative imports resolved.

    Absolute dotted names rather than roots, because the forbidden name here is
    inside ``heti`` rather than outside it, so a root would say ``heti`` for every
    import in the package and catch nothing. Each ``from X import y`` contributes
    both ``X`` and ``X.y``, because ``from heti import coia`` names the module in
    the second position and is the shortest way to evade a check that reads only the
    first.
    """
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            base = package
            if node.level == 0:
                base = ""
            elif node.level > 1:
                # level 1 is the module's own package; each level above it climbs one.
                bits = package.split(".")
                base = ".".join(bits[: len(bits) - (node.level - 1)])
            full = f"{base}.{node.module}" if base and node.module else (node.module or base)
            names.add(full)
            for alias in node.names:
                names.add(f"{full}.{alias.name}")
    return names


def alias_offenders_in(source: str, filename: str, package: str) -> set[str]:
    """The display-only modules ``source`` imports."""
    named = imported_modules(ast.parse(source, filename=filename), package)
    within = DISPLAY_ONLY + "."
    return {name for name in named if name == DISPLAY_ONLY or name.startswith(within)}


def test_every_alias_quarantined_plane_has_modules() -> None:
    """A vacuous quarantine would pass forever after a bad refactor."""
    found = {path.relative_to(SRC).parts[0] for path in alias_quarantined_modules()}
    assert set(ALIAS_QUARANTINED) <= found


@pytest.mark.parametrize(
    "path",
    [path for plane in ALIAS_QUARANTINED for path in sorted((SRC / plane).rglob("*.py"))],
    ids=lambda p: str(p.relative_to(SRC)),
)
def test_an_evidence_plane_imports_no_alias_machinery(path: pathlib.Path) -> None:
    offenders = alias_offenders_in(
        path.read_text(encoding="utf-8"), str(path), package_of(path)
    )
    assert not offenders, (
        f"{path.relative_to(SRC.parent)} imports {sorted(offenders)}. A COIA alias is "
        "display-only: it is creator-local, carries no security claim, and the spec "
        "names parsing someone else's alias for strong meaning as a dangerous "
        "antipattern. So it may never enter committed bytes or affect what heti "
        "produces or verifies. Render it in the display plane instead."
    )


def test_the_alias_guard_catches_every_shape_of_the_import_it_forbids() -> None:
    """The guard's own teeth, since a guard that cannot fail guards nothing."""
    for source in (
        "import heti.coia\n",
        "from heti.coia import create_alias\n",
        "from heti import coia\n",
        "def render():\n    from heti.coia import create_alias\n    return create_alias\n",
        "from ..coia import create_alias\n",
        "from .. import coia\n",
    ):
        assert alias_offenders_in(source, "ephemeral/keys.py", "heti.ephemeral"), source
    # And does not fire on the imports these planes legitimately make.
    for innocent in (
        "from heti.errors import BakoboError\n",
        "from . import sibling\n",
        "from .keys import KeyState\n",
        "import unicodedata\n",
    ):
        assert not alias_offenders_in(innocent, "ephemeral/keys.py", "heti.ephemeral"), innocent


def test_a_deep_relative_import_resolves_to_the_forbidden_module() -> None:
    """Three dots from ``heti.anchored.produce`` climb to ``heti`` and reach coia."""
    assert alias_offenders_in(
        "from ...coia import create_alias\n",
        "anchored/produce/facets.py",
        "heti.anchored.produce",
    )
    assert not alias_offenders_in(
        "from ..consume import resolve\n",
        "anchored/produce/facets.py",
        "heti.anchored.produce",
    )


def test_package_of_answers_the_same_for_a_module_and_its_package_init() -> None:
    assert package_of(SRC / "ephemeral" / "keys.py") == "heti.ephemeral"
    assert package_of(SRC / "ephemeral" / "__init__.py") == "heti.ephemeral"
    assert package_of(SRC / "coia.py") == "heti"
