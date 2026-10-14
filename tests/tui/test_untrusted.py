"""U12: text from outside, on its way to a terminal.

A terminal is an interpreter, and most of what heti prints was written by somebody else: a
schema's title and description are lifted out of fetched JSON, a credential's attributes are
whatever the issuer put in them, an OOBI is where a stranger says they live, and an alias in a
restore report comes out of an archive the person was handed. An escape sequence in any of them
is a program the terminal runs — one that can overwrite the standing line a screen just printed,
forge the mark that says a contact was confirmed, or write to the clipboard behind the person's
back (SEC-F1, ``reviews/2026-08-16-tui/security-hawk-tui.md``).

Three layers are tested here, and each is meant to be sufficient on its own for what it covers:

* ``safe`` and ``safe_all`` — the field rule. One field is one line, bounded, with nothing in it
  that a terminal would obey rather than draw.
* the guarded stream — the sink rule. Everything ``Console`` writes passes it, so a screen that
  forgets ``safe`` still cannot emit an escape sequence heti did not compose itself.
* the fitness test — the rule that keeps the first layer applied as screens are added.
"""

from .conftest import RECOVERY

import ast
import asyncio
import io
import pathlib

import pytest
from keri.core import scheming

import heti
from heti.anchored import produce
from heti.anchored.produce import CONTACT, Reresolution
from heti.anchored.produce import errors as produce_errors
from heti.anchored.produce.facets import OtherFacet
from heti.tui.commands import _reresolution_screen, run_line
from heti.tui.console import Console
from heti.tui.register import reword
from heti.tui.safe import FIELD_CAP, Guarded, printable, safe, safe_all
from heti.tui.session import Session

CLIPBOARD = "\x1b]52;c;aGlqYWNrZWQ=\x07"
"""OSC-52: everything between it and the bell is written to the person's clipboard."""

FORGERY = "\rStanding, checked just now: issued.\x1b[2K"
"""A carriage return puts the cursor back at the start of the line just printed, and what
follows overwrites it — so an attacker's sentence replaces the screen's own verdict."""

HOSTILE = f"Membership{CLIPBOARD}\n{FORGERY}"
"""What an attacker publishes: a plausible name, and a payload after it.

The newline is load-bearing. The guard on the stream has to let newlines through — a screen is
many lines — so a field that carries one is the case only the field rule can catch, and it is
what makes these tests fail when a screen drops ``safe`` rather than only when the guard does.
"""

OBEYED = ("\x1b", "\x07", "\r", "\x9b")
"""Characters a terminal acts on rather than draws. None of them may reach the stream."""

AN_AID = "E" + "M" * 43
"""An identifier no key history is needed for — ``test_contacts.py``'s own stand-in."""


def _schema(**words) -> bytes:
    return scheming.Schemer(sed={
        "$id": "", "type": "object",
        "properties": {"a": {"type": "object", "properties": {"grade": {"type": "string"}}}},
    } | words).raw


def _session(console_factory, box=None, **kwargs):
    session = Session(console=console_factory(**kwargs))
    session.lockbox = box
    return session


def _run(line, session):
    status = run_line(line, session)
    return status, session.console.out.getvalue(), session.console.err.getvalue()


@pytest.fixture
def box(home, passcode):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as opened:
        yield opened


# --- joiners: the two that orthography requires, and the ones that hide a homograph -------
#
# `safe` strips every format character, which was the right blunt instrument when the choice was
# between a shaping artifact and a homograph. COIA v2 supplies a sharper one: RFC 5892's CONTEXTJ
# rule says exactly where a joiner is orthographically required — after a virama, or between two
# Arabic letters — and heti carries those tables since the v2 port. So the joiner that Sinhala and
# Persian need survives, and the bare joiner between two Latin letters, which is the whole of the
# homograph attack, still does not.


def test_a_joiner_a_script_requires_survives_the_filter():
    """Sinhala's own name for Sri Lanka needs the ZWJ after its virama; without it the word is
    a different one. Same for Devanagari conjuncts and Malayalam chillus."""
    assert "\u200d" in safe("\u0dc1\u0dca\u200d\u0dbb\u0dd3")


def test_a_zwnj_between_arabic_letters_survives():
    """Persian and Urdu use it for a word-internal break that changes what a word says."""
    assert "\u200c" in safe("\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645")


def test_a_bare_joiner_between_latin_letters_is_still_stripped():
    """The homograph channel, and the reason the blunt rule existed. Two aliases that render
    identically on a surface whose whole job is recognition is a security failure; a shaping
    artifact is a cosmetic one, and this keeps the first ruling while paying less for it."""
    assert "\u200d" not in safe("alice\u200dbob")
    assert safe("alice\u200dbob") == "alicebob"


def test_a_joiner_with_nothing_before_it_is_stripped():
    """Nothing licenses a joiner at the start of a field, and a rule that let one through would
    be trusting position without checking it."""
    assert "\u200d" not in safe("\u200dalice")


def test_the_bidi_overrides_are_untouched_by_any_of_this():
    """The Trojan-Source characters are format characters too, and none of them is ever
    orthographically required — so they go, exactly as before."""
    for override in ("\u202a", "\u202b", "\u202d", "\u202e", "\u2066", "\u2067", "\u2069"):
        assert override not in safe(f"alice{override}bob")


def test_an_emoji_sequence_still_comes_apart_and_that_is_recorded():
    """Not fixed here, and worth stating rather than leaving somebody to discover. A family
    emoji is joined by ZWJ between pictographs, which no orthography licenses and which the
    standard library cannot identify (there is no Extended_Pictographic predicate in
    unicodedata). Approximating it with the symbol category would let a joiner through between
    any two symbols, which is a wider hole than the cosmetic loss is worth."""
    assert "\u200d" not in safe("\U0001f468\u200d\U0001f469\u200d\U0001f467")


# --- U12.1: the attack, end to end, through the screens the finding names ---


def test_a_hostile_schema_description_reaches_the_terminal_as_text_and_nothing_else(
        box, console_factory):
    """The finding's own worked example: OSC-52 and a forged standing line in a description.

    Both survive as *words*, which is the honest rendering of what the schema says about
    itself — and neither survives as an instruction, which is the whole of the fix.
    """
    said = box.learn_schema(raw=_schema(title="Membership", description=HOSTILE))

    status, out, err = _run(f"schema {said}", _session(console_factory, box))

    assert (status, err) == (0, "")
    assert not any(character in out for character in OBEYED)
    assert "Standing, checked just now: issued." not in out.splitlines(), \
        "the forgery may be read, and may never be a line of its own"
    described = [line for line in out.splitlines() if line.startswith("Membership]52;c;")]
    assert len(described) == 1, "a field is one line, whatever the field says"
    assert described[0].endswith("Standing, checked just now: issued.[2K")


def test_a_hostile_schema_title_is_filtered_in_a_listing_too(box, console_factory):
    """A listing is a screen like any other, and a title is shown in one before it is expanded."""
    box.learn_schema(raw=_schema(title=HOSTILE))

    status, out, err = _run("schemas", _session(console_factory, box))

    assert (status, err) == (0, "")
    assert not any(character in out for character in OBEYED)
    assert len(out.splitlines()) == 1, "one schema is one row, whatever its title says"


def test_a_hostile_contact_alias_is_filtered_wherever_it_is_shown(box, console_factory):
    """An alias is attacker-influenced text when a counterparty suggests one (§4)."""
    OtherFacet(lockbox=box, aid=AN_AID).rename(alias=HOSTILE)

    listed = _run("contacts", _session(console_factory, box))
    expanded = _run(f"whois {AN_AID}", _session(console_factory, box))

    for status, out, err in (listed, expanded):
        assert (status, err) == (0, "")
        assert not any(character in out for character in OBEYED)
    assert len(listed[1].splitlines()) == 1
    assert "Standing, checked just now: issued." not in expanded[1].splitlines()


async def test_a_hostile_credential_attribute_cannot_forge_the_standing_line(box,
                                                                             console_factory):
    """The damaging case the finding names: an ACDC attribute that imitates the screen's verdict.

    The credential screen ends with what re-verifying it *just* established, and a carriage
    return in an attribute value would put the issuer's own sentence over the top of it. The
    words are still shown, because surfacing what a credential says and never interpreting it is
    the doctrine (@3pszqp) — and they are shown where the credential says them, one line in the
    middle of the screen, with the standing still the last word.
    """
    box.learn_schema(raw=_schema(title="Membership"))
    club = await box.mint(alias="the-club", witnesses=(), toad=0)
    registry = await club.create_registry()
    await registry.issue(schema=scheming.Schemer(raw=_schema(title="Membership")).said,
                         attributes={"grade": HOSTILE})
    session = _session(console_factory, box)
    session.active = club
    kept, = club.credentials()

    status, out, err = await asyncio.to_thread(_run, f"credential {kept.said}", session)

    assert (status, err) == (0, "")
    assert not any(character in out for character in OBEYED)
    lines = out.splitlines()
    assert lines[-1] == "Standing, checked just now: issued.", "the screen's own last word"
    assert lines.count("Standing, checked just now: issued.") == 1, "and there is only one"
    assert len([line for line in lines if line.startswith("  grade: Membership]52;")]) == 1


def test_a_hostile_alias_in_an_archives_own_report_is_filtered(console_factory):
    """The one row nothing in heti parsed: a restore report is read out of the archive itself."""
    console = console_factory()

    _reresolution_screen(console, [
        Reresolution(aid=AN_AID, alias=HOSTILE, role=CONTACT, oobis=()),
    ])

    out = console.out.getvalue()
    assert not any(character in out for character in OBEYED)
    assert len(out.splitlines()) == 3, "the sentence, the one row, and the remedy"


def test_a_hostile_argument_echoed_by_a_refusal_is_filtered(box, console_factory):
    """An error is a screen too, and every one of them echoes what the person typed."""
    status, _, err = _run(f"whois {HOSTILE}", _session(console_factory, box))

    assert status == 2
    assert not any(character in err for character in OBEYED)


def test_the_words_a_refusal_echoes_are_filtered_where_they_are_filled_in():
    """``reword`` fills the register's templates, so that is where an arg is made safe."""
    _, detail, _ = reword(produce_errors.NO_SUCH_FACET(addressed=f"answering to {CLIPBOARD}"))

    assert not any(character in detail for character in OBEYED)
    assert "]52;c;" in detail, "what was typed is still reported, as text"


# --- U12.2: what `safe` strips, what it keeps, and what it bounds ---


@pytest.mark.parametrize("hidden", [
    "\x00", "\x07", "\x08", "\r", "\n", "\t", "\x1b", "\x7f",  # C0, and delete
    "\x9b", "\x84",                                            # C1, which needs no escape
    "\u200b", "\u200d", "\u202e",         # zero width, the joiner, and a bidi override
    "\u2028", "\u2029",                   # the separators that are line breaks of their own
])
def test_a_character_a_terminal_obeys_is_stripped_rather_than_escaped(hidden):
    """Stripped, not escaped: an escaped form is more text for a person to read past, and the
    thing it stands for was never wanted on a screen in the first place."""
    assert safe(f"a{hidden}b") == "ab"


@pytest.mark.parametrize("kept", ["会員資格", "Mitgliedschaft", "Членство", "naïve", "🜲", "—"])
def test_legitimate_text_in_any_script_is_kept_whole(kept):
    """A schema title in Chinese is an ordinary schema title. Stripping what is merely unfamiliar
    would mangle honest content while stopping no attack — a homoglyph is a letter."""
    assert safe(kept) == kept


def test_a_field_is_composed_before_it_is_shown():
    """"Normalize before echo" (§4): NFC, so what is counted is what a terminal draws — and
    composition only, because rewriting somebody's text is not displaying it."""
    assert safe("e\u0301") == "\u00e9", "the combining form composes"
    assert safe("\ufb01re \u00bd") == "\ufb01re \u00bd", "NFKC would have rewritten both"


def test_a_field_that_runs_long_is_cut_where_a_person_can_see_it():
    """Visible rather than silent: a screen that quietly dropped half a value would be lying
    about what it holds, and the count says how much is missing."""
    shown = safe("a" * (FIELD_CAP + 61))

    assert shown.startswith("a" * FIELD_CAP)
    assert shown == "a" * FIELD_CAP + "… (61 more characters, not shown)"


def test_a_field_at_the_bound_exactly_is_left_alone():
    assert safe("a" * FIELD_CAP) == "a" * FIELD_CAP


def test_a_value_that_is_not_a_string_is_rendered_as_one():
    """An attribute value may be a number or a nested block; a screen shows what it says."""
    assert safe(19) == "19"


def test_safe_all_applies_the_same_rule_to_every_item():
    assert safe_all([f"a{CLIPBOARD}", "b"]) == ("a]52;c;aGlqYWNrZWQ=", "b")


# --- U12.3: the sink, which is what makes forgetting `safe` survivable ---


def test_a_console_writes_through_a_guard():
    console = Console(out=io.StringIO(), err=io.StringIO())
    assert isinstance(console.out, Guarded) and isinstance(console.err, Guarded)


def test_wrapping_a_guarded_stream_again_changes_nothing():
    """``Console.over`` builds one console from another's streams in the app's own start-up."""
    once = Guarded(io.StringIO())
    assert Console(out=once, err=io.StringIO()).out is once


def test_the_guard_strips_an_escape_sequence_a_screen_forgot_to_filter():
    raw = io.StringIO()
    Guarded(raw).write(f"before{CLIPBOARD}after\n")
    assert raw.getvalue() == "before]52;c;aGlqYWNrZWQ=after\n"


def test_the_guard_keeps_the_colour_heti_itself_composes():
    """Only ``ESC [ … m`` — the sequence ``Style`` and entviz emit, which sets colour and does
    nothing else. A cursor move dressed as a CSI sequence is not one of those."""
    raw = io.StringIO()
    Guarded(raw).write("\x1b[1;31mERROR\x1b[0m\x1b[2J\x1b[10;10H\n")
    assert raw.getvalue() == "\x1b[1;31mERROR\x1b[0m[2J[10;10H\n"


def test_the_guard_reports_the_whole_of_what_it_was_given_as_written():
    """The caller handed over that text and none of it is still pending, whatever was dropped."""
    assert Guarded(io.StringIO()).write(f"ab{CLIPBOARD}") == 2 + len(CLIPBOARD)


def test_the_guard_is_otherwise_the_stream_it_wraps():
    """Everything a stream does that is not writing is the stream's own — ``getvalue`` for a
    test, ``flush`` and ``isatty`` for a terminal."""
    guarded = Guarded(io.StringIO())
    guarded.write("said")
    assert guarded.getvalue() == "said"


def test_printable_leaves_an_ordinary_screen_exactly_as_it_was():
    screen = "Membership — a schema this lockbox knows.\n  grade\n"
    assert printable(screen) == screen


# --- U12.4: the fitness test, which is what keeps the rule applied ---

UNTRUSTED = frozenset({
    "alias", "archive", "attributes", "created", "description", "issued_at", "oobis", "path",
    "title",
})
"""The attribute names that carry text somebody outside this lockbox wrote.

Identifiers — ``aid`` and ``said`` — are deliberately not here. They are shown whole by
doctrine (§4), and the library parses every one it hands over, so altering one on the way to a
screen would break the comparison a person is asked to make. The one identifier nothing parsed
is the one in an archive's own report, and it is shown inside the same ``safe`` call as the
alias beside it.
"""

FILTERS = frozenset({"safe", "safe_all"})
"""The calls that make untrusted text printable. Both live in ``heti.tui.safe``."""

EXEMPT = frozenset({
    # Matching and selecting are not showing. An alias is compared against what was typed, and
    # a title is searched the way an alias is; filtering either would search altered text.
    ("commands.py", "use_command", "alias"),
    ("commands.py", "_answering", "alias"),
    ("commands.py", "find_command", "alias"),
    ("commands.py", "find_command", "title"),
    ("commands.py", "contacts_command", "oobis"),
    # Whether an entry has any address at all, which decides a refusal rather than printing
    # anything: one written down rather than resolved has nowhere to be fetched from.
    ("commands.py", "refresh_command", "oobis"),
    # Which registry to issue in, matched against what was typed after `--registry`. The
    # same reason as the aliases above: filtering here would match altered text, so a
    # registry whose alias carried a stripped character could never be named at all. What
    # this function *shows* — the names in its refusals — goes through `_registry_name`.
    ("commands.py", "_issuing_registry", "alias"),
    # Keying the alias-to-identifier map `<@alias>` resolves against. The value that becomes
    # the key IS filtered — a person types what the screens showed them — and this is the
    # presence test beside it, which is selecting rather than showing.
    ("commands.py", "_by_alias", "alias"),
    # The path a backup closes and reopens the lockbox at. It reaches the library rather than a
    # screen, and a filtered path would name a different place on disk.
    ("commands.py", "backup_command", "path"),
    # heti's own prose, in the register's own table and in the library's error catalog. What is
    # untrusted in a refusal is the values filled into it, and `reword` filters those.
    ("register.py", "reword", "title"),
    # --- the standing witness set (`this.i` @7trt3us8) ---
    # Whether the settings a lockbox was handed name any witness at all, which chooses between
    # two sentences rather than printing anything. The sentence itself carries counts only.
    ("commands.py", "create_command", "oobis"),
    ("commands.py", "_set_worded", "oobis"),
    # The addresses in that file, on their way to `learn_witness` — the library, not a screen.
    # They are never shown: what `mint` prints about a standing set is how many there are and
    # how many must receipt, so a filtered address would resolve somewhere else for nothing.
    ("commands.py", "_posture", "oobis"),
    # Where the lockbox's own copy is written and read. The same reason as `backup_command`
    # above: these reach the filesystem, and a filtered path names a different place on disk.
    # What `mint` puts on screen goes through `safe` at the point of showing.
    ("commands.py", "create_command", "path"),
    ("commands.py", "_posture", "path"),
    # --- composing an alias (`this.i` @8t5uez4y, @8eunte04) ---
    # The stored label of a partless entry, on its way back into the store with a flag group
    # added or taken off. It is not being shown: what this returns is what the library will
    # keep, and the screens filter at the point of printing, as they always have. Filtering
    # here would be worse than useless — it would rewrite somebody's own label on every flag
    # change, so a name with a character `safe` strips would erode a little each time.
    ("aliasing.py", "rendered", "alias"),
    # Where the lockbox's own settings are, on the way to reading which language it composes
    # aliases in. The same reason as `create_command` and `_posture` above: it names a place on
    # disk rather than anything a screen prints.
    ("commands.py", "_language_of", "path"),
    # The stored name, read to find the flag digits on it rather than to show it. What the
    # flags screen prints goes through `_name` like every other screen; this is the split that
    # decides which digits are there at all, and filtering it would change them.
    ("commands.py", "_carried", "alias"),
    # Where this lockbox's own settings live, on the way to reading the fitness policy out of
    # them. The same reason as `_language_of` above: a path names a place on disk.
    ("commands.py", "_settings_of", "path"),
})
"""Every read of an untrusted field that is not a screen, with the reason it is not one."""


def _enclosing(tree: ast.AST) -> dict[int, str]:
    """Which function each node sits in, so a report names something a person can go and read."""
    where: dict[int, str] = {}

    def walk(node, name):
        for child in ast.iter_child_nodes(node):
            inner = (child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
                     else name)
            where[id(child)] = inner
            walk(child, inner)

    walk(tree, "<module>")
    return where


def _filtered(tree: ast.AST) -> set[int]:
    """Every node inside a call to one of the filters — an argument of one is a safe read."""
    covered: set[int] = set()
    for node in ast.walk(tree):
        called = isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        if called and node.func.id in FILTERS:
            covered.update(id(inner) for inner in ast.walk(node))
    return covered


def _reads(source: pathlib.Path) -> set[tuple[str, str, str]]:
    """Every read of an untrusted field in one module that is not inside a filter."""
    tree = ast.parse(source.read_text(), filename=str(source))
    where, covered = _enclosing(tree), _filtered(tree)
    return {
        (source.name, where[id(node)], node.attr)
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute) and node.attr in UNTRUSTED
        and id(node) not in covered
        # `os.path` is the standard library's module, not anybody's field.
        and not (isinstance(node.value, ast.Name) and node.value.id == "os")
    }


ASKS_ITS_OWN_WORDS = frozenset({
    # The type-a-word ceremonies. Every one of these prompts is heti's own prose, fixed at
    # the source and carrying nothing anybody else wrote.
    ("commands.py", "confirm_command"),
    ("commands.py", "forget_command"),
    ("commands.py", "abandon_command"),
    # The review step before an issuance anchors. Its prompt is heti's own sentence; what it
    # SHOWS above the prompt — the schema's field names and the answers — goes through `safe`.
    ("commands.py", "_reviewed"),
    # The two questions `mint` asks when nothing on the line named the identifier
    # (`this.i` @8t5uez4y). Both are module constants a few lines above it, and this helper
    # exists so that running out of input reads as a blank answer in one place rather than in
    # each caller — so what it passes through is always heti's own prose, and the guard cannot
    # see that from here because the question arrives as a parameter.
    ("commands.py", "_asked"),
    # The type-it-back step that confirms a new recovery code (`this.i` @7eg285mu). Its prompt
    # is a literal; the code it confirms was generated by heti a line earlier.
    ("commands.py", "_new_confirmed_recovery"),
})
"""Every place that asks a person a question in words heti wrote itself."""


def _filters(expression: ast.AST) -> bool:
    """Whether a filter is called anywhere inside one expression.

    Deliberately *not* written as `id(node) in _filtered(tree)`, the way the read rule
    below works. That set holds every descendant of every filter call, and CPython reuses
    singleton instances for expression contexts (`ast.Load`), so one `safe(...)` anywhere
    in the module puts the shared `Load` into the set and every expression then looks
    covered. The read rule is unaffected because it tests the attribute node itself; a rule
    that tests a subtree has to look for the call.
    """
    return any(
        isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        and node.func.id in FILTERS
        for node in ast.walk(expression)
    )


def _prompts(source: pathlib.Path) -> set[tuple[str, str]]:
    """Every `.ask(...)` whose prompt is not built through a filter.

    The filter has to be *in the prompt expression*, not merely somewhere upstream of it.
    That is a stricter rule than the data flow strictly requires, and it is the point: a
    local property is one this test can actually check, where "the value was filtered three
    lines ago" is one it would have to take on faith.
    """
    tree = ast.parse(source.read_text(), filename=str(source))
    where = _enclosing(tree)
    return {
        (source.name, where[id(node)])
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        and node.func.attr == "ask"
        and not any(_filters(argument) for argument in node.args)
    }


def test_a_prompt_built_from_somebody_elses_words_goes_through_the_filter():
    """The sibling of the rule below, for text that reaches a person as a *question*.

    The output rule cannot catch this. It walks attribute reads, and a schema's field names
    arrive as subscripts of parsed JSON — so `issue`'s wizard, which turns those names into
    the prompts a person answers, would have sailed straight past it. A prompt is a worse
    place for unfiltered text than a line of output, because a person is about to type into
    it: an escape sequence there can repaint the question that is being answered.

    So the default is the same as everywhere else — filtered — and asking in heti's own
    words is the thing that has to be declared.
    """
    tui = pathlib.Path(heti.__file__).parent / "tui"
    found = set().union(*(_prompts(source) for source in sorted(tui.rglob("*.py"))))

    assert found == ASKS_ITS_OWN_WORDS, \
        "a prompt is built from somebody else's text without `safe`, or an exemption is stale"


def test_every_untrusted_field_a_screen_shows_goes_through_the_filter():
    """The rule a new screen cannot forget quietly.

    A screen that reads a title, a description, an alias, an attribute or an address and puts it
    on a line without ``safe`` fails here, naming the module and the function. The exemptions are
    the reads that are not showing, each of which had to be argued for in ``EXEMPT`` — which is
    the effort that keeps the default safe: printing untrusted text raw is the thing you have to
    ask for.
    """
    tui = pathlib.Path(heti.__file__).parent / "tui"
    found = set().union(*(_reads(source) for source in sorted(tui.rglob("*.py"))))

    assert found == EXEMPT, "an untrusted field is shown without `safe`, or an exemption is stale"
