"""COIA: human-friendly aliases for identifiers no human can remember.

An opaque identifier — an AID, a DID, a public key, a payment address — is unusable as
a label, so every wallet and key manager lets its user attach a comment and then offers
no guidance about what to write. The Conventions for Opaque Identifier Aliases (COIA
2.0, https://github.com/dhh1128/coia) supply the guidance: answer three questions about
the subject — *who*, in what *role*, in what *scope* — expand them into a localized
template, normalize the result into a single lowercase token joined by hyphens, and
append any flags that warn about the identifier's semantics after a comma, so that
``marta-as-founder-at-acme,6`` survives a URL, a log file, a chat message and being read
aloud.

**An alias is creator-local and carries no security claim.** It delivers the
human-friendly corner of Zooko's triangle for the person who created it and for nobody
else. The spec is emphatic: an alias "may change at its creator's whim, is unresolvable
outside the creator's context, and parsing someone else's alias for strong meaning is a
dangerous antipattern."

So nothing downstream may infer authority, verification, or identity from an alias.
``cecilia-as-ceo-at-acme,0`` records that its creator has *not* established the alias
assertion; the absence of that flag records only that they decided otherwise, and §6.3 is
explicit that absence is never a guarantee. The flags are a reminder to a human, never an
input to a decision — the evidence a decision rests on is committed elsewhere, and an
alias is a label stuck on the outside of it. In heti that boundary is structural: nothing
under ``heti.anchored`` or ``heti.ephemeral`` may import this module, and
``tests/test_coia.py`` enforces the quarantine by AST inspection.

**What a flag qualifies is the whole assertion** — that the identifier is controlled by
the party the creator calls ``who``, that this party acts in the capacity ``role``, and
that it does so within the context ``scope`` — and never the subject alone.

This module implements the convention with the standard library alone. It arrived here
from bakobo/utina, where it was written to be portable, and it may yet move to a repo of
its own; a dependency would travel with it. That costs something: the spec's grammar uses
``\\p{L}``, ``\\p{N}`` and ``\\p{M}``, which Python's ``re`` cannot compile at all, so the
grammar is published as a string and implemented against ``unicodedata.category``. The
three normative character tables are embedded below as hex ranges rather than loaded from
the spec's ``tables.json``, because a data file would not travel with the module.

It imports nothing from ``heti`` and must not begin to: ``who``, ``role`` and ``scope``
are arguments, supplied by whatever composition root knows them.
``tests/test_coia.py`` enforces that by AST inspection.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Callable
from dataclasses import dataclass

__all__ = [
    "ALIAS_REGEX",
    "ARABIC",
    "ASSIGNED_FLAGS",
    "COIA_VERSION",
    "ENGLISH",
    "FLAG_COMPROMISED",
    "FLAG_DO_NOT_USE",
    "FLAG_MEANINGS",
    "FLAG_PAIRWISE",
    "FLAG_RETIRED",
    "FLAG_SECOND_HAND",
    "FLAG_TEST",
    "FLAG_UNFIT",
    "FLAG_UNVERIFIED",
    "HYPHEN",
    "HYPHEN_ALTERNATIVES",
    "LOCALIZATIONS",
    "ME",
    "PERMISSIVE_ALIAS_REGEX",
    "RESERVED_FLAGS",
    "SPLIT",
    "TATWEEL",
    "UNICODE_VERSION",
    "VIRAMA",
    "Localization",
    "canonical_flags",
    "create_alias",
    "joiner_licensed",
    "localization_for",
    "matches",
    "matches_alias",
    "normalize",
    "normalize_query",
    "parse_alias",
    "search",
]

COIA_VERSION = "2.0"
"""Which edition of the convention this module implements.

§10 requires an implementation to record the COIA version and the Unicode version an
alias was produced under, because a MAJOR change — to normalization, to the grammar, or
to the meaning of a flag digit — may stop a stored alias matching a freshly normalized
query. A matcher compares against the stored alias as it stands and must not assume the
current version produced it."""

UNICODE_VERSION = unicodedata.unidata_version
"""The Unicode version this interpreter carries, which is the other half of §10's record.

Read from the runtime rather than pinned, because it *is* a property of the runtime. The
tables below are enumerated precisely so that an upgrade does not silently change an
alias: a newly encoded character is preserved by default, since it is a letter."""

# --------------------------------------------------------------------------------------
# The flag registry (§6.3, defined in full in the spec's Appendix D).
# --------------------------------------------------------------------------------------

FLAG_UNVERIFIED = "0"
"""Doubt about the alias assertion is unresolved."""

FLAG_PAIRWISE = "1"
"""For one relationship only; do not share. (This was ``2`` in COIA 1.x.)"""

FLAG_UNFIT = "4"
"""Technical posture weak for high-stakes use, and not yet accepted."""

FLAG_SECOND_HAND = "5"
"""Imported, restored, synced, or accepted from another party."""

FLAG_TEST = "6"
"""Throwaway, test or demo; no real-world consequence. (This was ``9`` in COIA 1.x, where
``9`` now means compromised — the one renumbering that inverts a meaning, which is why a
v1 alias must never be read by a v2 reader as though its flags carried over.)"""

FLAG_DO_NOT_USE = "7"
"""The creator has decided not to transact."""

FLAG_RETIRED = "8"
"""No longer in service; historical references still resolve."""

FLAG_COMPROMISED = "9"
"""Positive evidence that the wrong party controls it."""

FLAG_MEANINGS: dict[str, str] = {
    FLAG_UNVERIFIED: (
        "Unverified: nobody has established that this identifier is controlled by the "
        "party named, acting in that capacity, in that context."
    ),
    FLAG_PAIRWISE: (
        "Pairwise: this identifier is meant for one relationship only, and sharing it "
        "anywhere else defeats what it was minted for."
    ),
    FLAG_UNFIT: (
        "Unfit: how this identifier is built is weaker than your policy asks for, and "
        "the weakness has not been accepted."
    ),
    FLAG_SECOND_HAND: (
        "Second-hand: this entry came from somewhere else — an import, a restore, a "
        "sync — so whatever checking its first creator did does not carry over."
    ),
    FLAG_TEST: (
        "Test: this identifier belongs to a throwaway, test or demo setting and has no "
        "real-world consequence."
    ),
    FLAG_DO_NOT_USE: (
        "Do not use: you decided not to transact with this party. Nothing is claimed "
        "about the identifier itself."
    ),
    FLAG_RETIRED: (
        "Retired: this identifier is out of service. References made before it was "
        "retired still resolve."
    ),
    FLAG_COMPROMISED: (
        "Compromised: there is positive evidence that a party other than the one named "
        "controls this identifier."
    ),
}
"""What each registry digit warns its reader about, in the words a screen can show.

Eight entries and never ten: ``2`` and ``3`` are reserved, and a generator must not emit
one. A digit outside this mapping is surfaced rather than ignored — it is a warning from a
later version of the specification, and §6.3 permits a reader to use its position as a
severity hint, since the digits are ordered by seriousness."""

RESERVED_FLAGS = frozenset({"2", "3"})
"""Digits the registry has not assigned. A generator MUST NOT emit one (§6.3).

``2`` carried "pairwise" in COIA 1.x. It is available for reassignment rather than
retired, because v1 wrote flags as a prefix and v2 writes them after a comma, so no v1
alias can be misread by a v2 reader."""

ASSIGNED_FLAGS = frozenset(FLAG_MEANINGS)
"""The digits a generator may emit into the first group."""

# --------------------------------------------------------------------------------------
# The normative character tables (Appendix B), as hex ranges.
#
# Written as hex rather than as literal characters on purpose: every one of them is
# invisible, a separator, or a combining mark, and a literal would be at the mercy of any
# editor, terminal or clipboard the file passes through. They change only when the
# specification changes — which is the point of enumerating them rather than naming
# Unicode properties, since a property-based definition would make an alias a function of
# each runtime's Unicode version.
# --------------------------------------------------------------------------------------

_SPLIT_RANGES = (
    # ASCII: tab through carriage return, space, quote, ampersand, apostrophe, comma,
    # full stop, hyphen-minus.
    "0009-000D 0020 0022 0026-0027 002C-002E "
    # Latin-1 and friends: next line, no-break space, guillemets.
    "0085 00A0 00AB 00BB "
    # Armenian hyphen, Hebrew maqaf, Arabic comma and semicolon, Urdu full stop.
    "058A 05BE 060C 061B 06D4 "
    # Devanagari danda and double danda; Thai, Myanmar, Ethiopic, Khmer sentence marks.
    "0964-0965 0E5A-0E5B 104A-104B 1362 17D4-17D5 "
    # Canadian syllabics hyphen, Ogham space, Mongolian vowel separator.
    "1400 1680 1806 "
    # General punctuation: the quad-to-hair spaces, the hyphen and dash block, the curly
    # quotes, line and paragraph separators, narrow no-break space, single guillemets,
    # fraction slash, swung dash, medium mathematical space.
    "2000-200A 2010-2015 2018-201F 2028-2029 202F 2039-203A 2044 2053 205F "
    # Superscript and subscript minus, minus sign.
    "207B 208B 2212 "
    # Supplemental punctuation and CJK: dashes, double low-reversed quote, ideographic
    # space and full stop, corner brackets, wave dash, katakana-hiragana double hyphen.
    "2E17 2E1A 2E3A-2E3B 2E40 2E42 2E5D 3000-3002 300C-300F 301C-301F 3030 30A0 "
    # Presentation, fullwidth and halfwidth forms.
    "FE31-FE32 FE41-FE44 FE58 FE63 FF02 FF07 FF0D FF62-FF63 "
    # Garay and Yezidi hyphens.
    "10D6E 10EAD"
)
"""Appendix B.1: every character that becomes a word separator.

Wider than any single Unicode property, and narrower than the union of the three v1 named:
what belongs here is what a reader hears a word boundary at. A comma leaves a break behind
so ``Acme, Inc.`` does not become ``acmeinc``; an exclamation mark does not, and is simply
discarded."""

_VIRAMA_RANGES = (
    # The Indic viramas, halants and killers: Devanagari through Malayalam and Sinhala,
    # then Thai phinthu, Lao, Tibetan, Myanmar, Tagbanwa, Buhid, Khmer, Buginese,
    # Balinese, Batak, Tifinagh, Syloti Nagri, Kharoshthi, Rejang, Javanese, Cham, Meetei.
    "094D 09CD 0A4D 0ACD 0B4D 0BCD 0C4D 0CCD 0D3B-0D3C 0D4D 0DCA 0E3A 0EBA 0F84 "
    "1039-103A 1714-1715 1734 17D2 1A60 1B44 1BAA-1BAB 1BF2-1BF3 2D7F A806 A82C A8C4 "
    "A953 A9C0 AAF6 ABED "
    # And the same class in the supplementary planes: Kaithi, Brahmi, Sharada, Khojki,
    # Grantha, Tirhuta, Modi, Takri, Ahom, Dogra, Nandinagari, Gunjala Gondi, Kawi.
    "10A3F 11046 11070 1107F 110B9 11133-11134 111C0 11235 112EA 1134D 113CE-113D0 "
    "11442 114C2 115BF 1163F 116B6 1172B 11839 1193D-1193E 119E0 11A34 11A47 11A99 "
    "11C3F 11D44-11D45 11D97 11F41-11F42 1612F"
)
"""Appendix B.2: the characters that license a following joiner (§5.1).

Canonical combining class 9. Modelled on IDNA2008's CONTEXTJ rule (RFC 5892 A.1), which
is what preserves Sinhala, Devanagari conjuncts and Malayalam chillus while discarding a
bare joiner between Latin letters — two aliases that would render identically."""

_ARABIC_RANGES = "0600-06FF 0750-077F 0870-089F 08A0-08FF"
"""Appendix B.3: the Arabic-script blocks that license a ZWNJ between two of their letters.

An approximation of RFC 5892 A.2, which tests Joining_Type — unreachable from Go and
JavaScript regular expressions, and several hundred table entries in any language. It
over-permits slightly, inside Arabic-script text only."""


def _expand(ranges: str) -> frozenset[int]:
    """A space-separated run of hex code points and ``lo-hi`` spans, as a set."""
    found: set[int] = set()
    for span in ranges.split():
        low, _, high = span.partition("-")
        found.update(range(int(low, 16), int(high or low, 16) + 1))
    return frozenset(found)


SPLIT = _expand(_SPLIT_RANGES)
VIRAMA = _expand(_VIRAMA_RANGES)
ARABIC = _expand(_ARABIC_RANGES)

TATWEEL = 0x0640
"""U+0640 ARABIC TATWEEL, elided rather than kept.

It is a modifier letter, and §5 keeps those — but it is decorative elongation carrying no
sound, so two spellings of one word would otherwise be two aliases."""

ZWJ = 0x200D
ZWNJ = 0x200C

FOLDS = {0x02BC: 0x02BB}
"""Appendix B.4: MODIFIER LETTER APOSTROPHE folds to MODIFIER LETTER TURNED COMMA.

The okina and the modifier apostrophe are used interchangeably for the same sound in
Hawaiian and in the Uzbek Latin alphabet, and no orthography distinguishes them."""

HYPHEN = "-"
"""The one separator a canonical alias contains: U+002D HYPHEN-MINUS."""

HYPHEN_ALTERNATIVES = frozenset(
    "‐"  # HYPHEN
    "‑"  # NON-BREAKING HYPHEN
    "‒"  # FIGURE DASH
    "–"  # EN DASH
    "−"  # MINUS SIGN
)
"""What a user's keyboard or word processor may have produced instead of a hyphen.

The five §8's permissive pattern tolerates. They are not tolerated in a *canonical* alias
— normalization never emits one — but a query typed on a locale keyboard or pasted out of
a document may well contain one."""

COMMA_VARIANTS = "、،，"
"""The delimiters a reader accepts besides U+002C (§6.2).

Ideographic, Arabic and fullwidth commas, so a person retyping an alias on their own
keyboard is understood. U+FF0C folds to U+002C under NFKC in any case; the other two do
not. A generator emits U+002C and nothing else."""

MAX_GROUPS = 2
"""How many flag groups an alias may carry: the registry's, then the private one."""

# --------------------------------------------------------------------------------------
# §8 grammar.
# --------------------------------------------------------------------------------------

ALIAS_REGEX = r"^[\p{L}\p{N}\p{M}]+(-[\p{L}\p{N}\p{M}]+)*$"
"""§8's pattern for the *body* of a canonical alias, verbatim.

Published as a string because that is all it can be here: ``re.compile`` rejects
``\\p{L}`` outright. Engines that implement Unicode property escapes — PCRE, Java, .NET,
JavaScript with the ``u`` flag, Python's third-party ``regex`` — take it as written.
``matches_alias`` is the working equivalent for callers who only have the standard
library. Marks are in the character class since v2; v1 deleted them, which destroyed every
Indic and Southeast Asian script and Yoruba and Igbo tone marking."""

PERMISSIVE_ALIAS_REGEX = (
    r"^[\p{L}\p{N}\p{M}]+([-‐‑‒–−][\p{L}\p{N}\p{M}]+)*$"
)
"""§8's more permissive pattern, which tolerates the hyphen a keyboard produced.

Use it on what a user typed, never on what was stored: normalization emits U+002D and
nothing else, so a stored alias that needs the permissive form did not come from
``create_alias``."""


class _Reflexive:
    """The type of :data:`ME`, so a stray value can never be mistaken for the sentinel."""

    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - a debugging affordance
        return "coia.ME"


ME = _Reflexive()
"""The sentinel a caller passes as ``who`` for an alias whose subject is its creator.

A distinguished object, and §4.1 says why it may not be the empty string: a caller who
omitted ``who`` by accident would otherwise mint a reflexive alias for a third party's
identifier — and a reflexive alias is exactly the one that may not carry the unverified
flag. COIA 1.x used the empty string here, and heti's v1 port inherited it.

``None`` is avoided for the same reason: it is what an absent value looks like."""


# --------------------------------------------------------------------------------------
# §5 normalization.
# --------------------------------------------------------------------------------------


def normalize(text: str) -> str:
    """Reduce a string to COIA canonical form. **Step order is normative.**

    NFKC, then full Unicode case folding, then one pass over the characters, then the
    runs of space become single hyphens. The character policy is an allowlist: letters,
    numbers and orthographic marks are kept, a listed set becomes separators, and
    everything else is discarded.

    Case *folding* rather than lowercasing, and not the locale-sensitive kind: Go's
    ``strings.ToLower`` produced ``odosigma`` where every other implementation produced
    ``odos``, and Java's locale-default ``toLowerCase`` produced a dotless ``i`` under a
    Turkish locale, so one string had two aliases depending on where it was normalized.

    The result is a token of letters, numbers and marks joined by U+002D, or the empty
    string if nothing survived.
    """
    text = unicodedata.normalize("NFKC", text).casefold()
    out: list[str] = []
    on_base = False  # may a combining mark attach here?
    for at, character in enumerate(text):
        code = ord(character)
        category = unicodedata.category(character)
        if code in SPLIT:
            out.append(" ")
            on_base = False
        elif code == TATWEEL:
            pass  # decorative elongation, carrying no sound
        elif category == "Cf":
            if _joiner_licensed(text, at):
                out.append(character)  # an orthographically required joiner
        elif category in ("Mn", "Mc"):
            if on_base:
                out.append(character)  # an orphaned mark has no base, so it goes
        elif category == "Me":
            pass  # enclosing marks are decorative: circles, keycaps, liturgical signs
        elif category[0] in "LN":
            out.append(chr(FOLDS.get(code, code)))
            on_base = True
        else:
            on_base = False
    # §5.4 splits on *runs* of space and discards empty parts, which is what bare
    # ``split()`` does and what ``split(" ")`` does not: the latter keeps an empty piece
    # for every doubled separator, so a full stop alone would normalize to a hyphen.
    return HYPHEN.join("".join(out).split())


def joiner_licensed(text: str, at: int) -> bool:
    """Whether the character at ``at`` is a joiner orthography requires there.

    Public because normalization is not the only caller that needs the question answered. A display
    layer filtering untrusted text has to strip format characters — a bidi override is a
    Trojan-Source attack and a bare joiner is a homograph — and stripping them all costs Sinhala,
    Devanagari, Malayalam, Persian and Urdu the joiner their words are spelled with. This is the
    line between the two, and it is the specification's own rather than anybody's guess.

    Answers ``False`` for every character that is not a joiner, so a caller can ask it about
    anything.
    """
    return _joiner_licensed(text, at)


def _joiner_licensed(text: str, at: int) -> bool:
    """Whether the format character at ``at`` is one orthography requires (§5.1).

    RFC 5892's CONTEXTJ rules, with the Arabic clause approximated by script block. A ZWJ
    is kept after a virama; a ZWNJ is kept after a virama or between two Arabic letters.
    Everything else in ``Cf`` is discarded — a bare joiner between Latin letters would
    otherwise produce two aliases that render identically.
    """
    code = ord(text[at])
    if code == ZWJ:
        return at > 0 and ord(text[at - 1]) in VIRAMA
    if code == ZWNJ:
        if at > 0 and ord(text[at - 1]) in VIRAMA:
            return True
        return (
            0 < at < len(text) - 1
            and ord(text[at - 1]) in ARABIC
            and ord(text[at + 1]) in ARABIC
        )
    return False


def normalize_query(query: str) -> str:
    """What a user typed, in the form it must be compared in.

    §7's rule: a person looking up an alias is remembering a name and a role rather than a
    token, so they will type capitals, spaces and punctuation. Normalizing the query makes
    ``Marta as Founder at Acme`` and ``MARTA-AS-FOUNDER-AT-ACME`` both find
    ``marta-as-founder-at-acme``.

    It is a distinct name rather than a comment on ``normalize`` so that a lookup path
    which forgot the rule reads as obviously wrong.
    """
    return normalize(query)


# --------------------------------------------------------------------------------------
# §6 flags.
# --------------------------------------------------------------------------------------


def parse_alias(text: str) -> tuple[str, str, str]:
    """Split a raw alias into its body, its registry flags and its private flags.

    **The groups come off before the body is normalized**, and §6.2 makes that order
    normative: normalization discards punctuation, so normalizing first would destroy the
    delimiter and leave the digits welded to the body as ordinary characters.

    Both groups come back canonical — deduplicated, folded to ASCII digits, sorted
    descending — whatever order or spelling they arrived in, so two readers of one alias
    agree. Trailing empty groups are dropped, since ``body,,`` is not canonical.
    """
    for variant in COMMA_VARIANTS:
        text = text.replace(variant, ",")
    parts = text.split(",")
    if len(parts) > MAX_GROUPS + 1:
        raise ValueError(
            f"An alias carries at most two flag groups, and {text!r} has "
            f"{len(parts) - 1}. The first group is the registry's and the second is "
            f"private; there is no third."
        )
    body = parts[0]
    registry = parts[1] if len(parts) > 1 else ""
    private = parts[2] if len(parts) > 2 else ""
    return normalize(body), _canonical_group(registry), _canonical_group(private)


def canonical_flags(digits: str) -> str:
    """One flag group in canonical form: deduplicated, folded to ASCII, sorted descending.

    The half of :func:`parse_alias` a caller wants when it is holding digits rather than a whole
    alias — setting a flag by hand, or comparing what an entry carries with what it should. Public
    because two readers of one group must agree on its spelling, and the ordering rule is not
    guessable: ``69`` and ``96`` are the same set, and only one of them is the alias.
    """
    return _canonical_group(digits)


def _canonical_group(digits: str) -> str:
    """One flag group, validated and put in canonical form.

    Descending, so the most serious flag appears first — COIA 1.x said "numerical order",
    which every implementation read as ascending. Duplicates collapse, because 1.x
    accepted ``00`` and ``0`` as different strings and therefore as different aliases for
    one state. Any Unicode decimal digit is accepted and folded to ASCII (§6.2).
    """
    if not digits:
        return ""
    seen: set[str] = set()
    for character in digits:
        value = unicodedata.decimal(character, None)
        if value is None:
            raise ValueError(
                f"A flag group holds decimal digits and nothing else, and {digits!r} "
                f"contains {character!r}."
            )
        seen.add(str(value))
    return "".join(sorted(seen, reverse=True))


# --------------------------------------------------------------------------------------
# §4 generation.
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Localization:
    """One language's templates, which is everything the convention localizes.

    English is the only localization this module ships (``ENGLISH``), because a
    localization that no test exercises is a claim rather than a feature. Appendix A of
    the spec tabulates a dozen more, and a caller who needs one registers it in
    ``LOCALIZATIONS`` — so a new language is data rather than a code change.
    """

    main_template: str | Callable[[str, str, str], str]
    """Either a format string expanded with ``who``, ``role`` and ``scope``, where
    ``scope`` arrives as the already-expanded phrase — the English form is
    ``{who} as {role}{scope}`` — or a callable taking the three raw values and returning
    the whole unexpanded alias.

    The callable form is what a language with allomorphy needs: Korean's connector agrees
    with the sound the role ends on, and Russian's scope preposition with the consonant
    cluster after it, and no constant template can say that."""

    scope_template: str
    """Expanded with ``org``, and carrying its own leading separator, because not every
    language separates the scope phrase from the role with a space. Unused, and by
    convention empty, when ``main_template`` is a callable."""

    pronoun: str
    """The word for "me", which fills ``who`` in a reflexive alias — one whose subject is
    the person creating it (Appendix A.2)."""


ENGLISH = Localization(
    main_template="{who} as {role}{scope}",
    scope_template=" at {org}",
    pronoun="me",
)
"""The English templates from Appendix A."""

LOCALIZATIONS: dict[str, Localization] = {"en": ENGLISH}
"""Localizations by ISO 639-1 code. One entry, and adding another means adding tests for
it: the repo gates on branch coverage, and a template nobody has ever expanded is exactly
the kind of thing that is wrong in a way no one notices until a demo."""


def localization_for(lang: str) -> Localization:
    """The registered localization for ``lang``, or a refusal naming the language.

    §4.2 requires a generator to reject a language it does not support rather than falling
    back to another, and falling back would be worse than failing here: an alias in the
    wrong language reads as though its creator chose it, and the creator is the only
    person it is for.
    """
    if lang not in LOCALIZATIONS:
        raise ValueError(
            f"No COIA localization is registered for {lang!r}. Register one in "
            f"LOCALIZATIONS; a generator must reject a language rather than fall back "
            f"to another."
        )
    return LOCALIZATIONS[lang]


def create_alias(
    lang: str,
    who: str | _Reflexive,
    role: str,
    scope: str = "",
    flags: str = "",
    private_flags: str = "",
) -> str:
    """An alias for the identifier that refers to ``who``, acting as ``role``.

    The creation steps of §4 in one call: choose the template by language, answer the
    three questions, expand in a single simultaneous pass, normalize, and append the flag
    groups.

    ``who`` may be :data:`ME`, which is the reflexive case — the alias names the person
    creating it — and takes the localized pronoun. ``scope`` may be empty, which is the
    spec's concise default for a context not worth constraining, and leaves the scope
    phrase out entirely rather than leaving an empty one behind.

    Substitution is one pass and the values are never rescanned (§4.2): a ``who`` of
    ``{role}`` produces that literal text, and a ``who`` containing ``$&`` produces those
    characters. Preconditions are evaluated on **normalized** values (§4.3), so a ``role``
    of ``.`` is refused even though the raw string is not empty.

    Every refusal is a plain ``ValueError`` rather than a Bakobo error code, which the
    repo's error standard would otherwise require. None is reachable by anything a user
    does — they are all programming errors in the composition root, and a programming
    error wants a traceback rather than a code a caller might try to handle.
    """
    localization = localization_for(lang)
    reflexive = isinstance(who, _Reflexive)
    subject = localization.pronoun if reflexive else who

    registry = _canonical_group(flags.strip())
    private = _canonical_group(private_flags.strip())
    for digit in registry:
        if digit in RESERVED_FLAGS:
            raise ValueError(
                f"Flag {digit!r} is reserved by the COIA registry, and a generator must "
                f"not emit one. Reserved digits: {', '.join(sorted(RESERVED_FLAGS))}."
            )
    if reflexive and FLAG_UNVERIFIED in registry:
        raise ValueError(
            "A reflexive alias must not carry the unverified flag: it names the person "
            "creating it, so there is no man in the middle for the flag to warn about."
        )

    if not normalize(role):
        raise ValueError(
            "The role cannot be empty once normalized. It is what distinguishes this "
            "facet of the subject from every other one, and an alias without it "
            "discriminates nothing."
        )
    if not reflexive and not normalize(subject):
        raise ValueError(
            "The who cannot be empty once normalized unless the alias is reflexive. Pass "
            "coia.ME for an identifier of the creator's own; the empty string is not the "
            "sentinel, so that a value omitted by accident cannot mint a reflexive alias "
            "for somebody else's identifier."
        )

    body = normalize(_expanded(localization, subject, role, scope))
    if not body:
        raise ValueError("The alias is empty once normalized, so there is nothing to name.")

    alias = body
    if registry or private:
        alias += "," + registry
    if private:
        alias += "," + private
    return alias


def _expanded(localization: Localization, who: str, role: str, scope: str) -> str:
    """One template filled in, in a single simultaneous pass and with nothing rescanned."""
    if callable(localization.main_template):
        return localization.main_template(who, role, scope)
    phrase = localization.scope_template.format(org=scope) if scope.strip() else ""
    return localization.main_template.format(who=who, role=role, scope=phrase)


# --------------------------------------------------------------------------------------
# §7 comparing and matching.
# --------------------------------------------------------------------------------------


def matches_alias(text: str, *, permissive: bool = False) -> bool:
    """Whether ``text`` is shaped like the *body* of an alias: §8's grammar as a predicate.

    ``permissive`` switches to ``PERMISSIVE_ALIAS_REGEX``, which also accepts the five
    hyphen alternatives in ``HYPHEN_ALTERNATIVES``. Use it on a query, not on stored data:
    normalization emits U+002D and nothing else, so a stored alias that needs the
    permissive form did not come from ``create_alias``.

    The body alone. Flag groups are §6.1's and come off through ``parse_alias`` first; a
    flagged alias handed here whole answers ``False``, because saying otherwise would hide
    a caller who skipped the split.

    Neither pattern is compiled, because ``re`` cannot compile either one. The Unicode
    properties are tested with ``unicodedata.category`` instead, which is what ``\\p{L}``,
    ``\\p{N}`` and ``\\p{M}`` mean.
    """
    separators = {HYPHEN} | HYPHEN_ALTERNATIVES if permissive else {HYPHEN}
    return all(_is_alias_characters(segment) for segment in _split(text, separators))


def matches(query: str, alias: str) -> bool:
    """§7's predicate: every term of the normalized query is a substring of the normalized,
    flag-stripped alias. Term order does not matter.

    Substring rather than segment comparison, because in a scriptio-continua language the
    whole alias is one segment and segment comparison could not find it by any word inside
    it. There is no minimum query length: a single character matching most of a corpus is
    correct behaviour for incremental search, and CJK names are routinely one character.
    """
    body, _, _ = parse_alias(alias)
    terms = _terms(parse_alias(query)[0])
    return bool(terms) and all(term in body for term in terms)


def search(query: str, aliases) -> list[str]:
    """Every match, in §7's normative order.

    Four keys: the number of query terms matching a whole segment descending, the position
    of the earliest matching term ascending, coverage descending, then the alias itself in
    codepoint order. The fourth leaves no ties, so the order is total and testable.

    This is the default that is correct with no information beyond the strings. An
    application holding its own signals — recency, frequency, favourites — may re-rank.
    """
    terms = _terms(parse_alias(query)[0])
    if not terms:
        return []
    scored = []
    for alias in aliases:
        body, _, _ = parse_alias(alias)
        if not all(term in body for term in terms):
            continue
        segments = body.split(HYPHEN)
        whole = sum(1 for term in terms if term in segments)
        earliest = min(body.find(term) for term in terms)
        coverage = sum(len(term) for term in terms) / len(body)
        scored.append((-whole, earliest, -coverage, alias))
    return [alias for *_, alias in sorted(scored)]


def _terms(query_body: str) -> list[str]:
    """A normalized query as its hyphen-delimited terms, empties dropped."""
    return [term for term in query_body.split(HYPHEN) if term]


def _split(text: str, separators: set[str]) -> list[str]:
    """``text`` cut at every separator, keeping the empty pieces.

    The empty pieces are the point: they are how a leading, trailing or doubled separator
    fails the pattern, which is what ``+`` between the separators means.
    """
    segments = [""]
    for character in text:
        if character in separators:
            segments.append("")
        else:
            segments[-1] += character
    return segments


def _is_alias_characters(segment: str) -> bool:
    """``[\\p{L}\\p{N}\\p{M}]+``: at least one character, all of them letters, numbers or
    marks."""
    if not segment:
        return False
    return all(unicodedata.category(character)[0] in ("L", "N", "M") for character in segment)
