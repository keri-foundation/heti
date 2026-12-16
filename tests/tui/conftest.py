"""Fixtures the TUI suite shares.

The seam is the injected ``Console``: every screen is a pure function of (command, lockbox
state), captured over ``StringIO`` without any subprocess. ``assert_plain_parity`` is the
one property every golden screen carries, and it is what "color never carries a meaning
alone" promises (docs/history/tui-design.md §4): the uncolored rendering says everything the
colored one does.

Until entviz 0.18.3 that could be asserted as *stripping the escapes yields the uncolored
rendering exactly*. It cannot now, and the reason is that the promise is kept harder rather
than more weakly — entviz's uncolored rung substitutes braille glyphs carrying what color
would otherwise have said, so the two rungs differ **inside a pill** by design (`this.i`
@j8j0tlw0, entviz `docs/terminal-pill.md` §4.3). The property below is the honest form:
same width, no escapes, and every position where the two disagree is a pill glyph standing
in for a pill glyph.
"""

import io
import re

import pytest

from heti.anchored import produce

RECOVERY = produce.new_recovery_code()

PASSCODE = "0123456789abcdefghijk"
"""The passcode `create` generates in this suite, and the `passcode` fixture's value."""

PASSCODE_SHOWN = (
    f"Your passcode is {PASSCODE}.\n"
    "Save it in a password manager. You need it every time you open this lockbox, and "
    "heti never stores it. If you lose it, nothing can open this lockbox again.\n"
)
"""What `create` shows before anything else (`this.i` @58jdqk6c)."""


@pytest.fixture(autouse=True)
def fixed_recovery_code(monkeypatch):
    """Keep confirmation scripts and screen expectations deterministic."""
    monkeypatch.setattr(produce, "new_recovery_code", lambda: RECOVERY)


@pytest.fixture(autouse=True)
def fixed_passcode(monkeypatch):
    """`create` generates its passcode (`this.i` @58jdqk6c); pin it so scripts can open the box."""
    monkeypatch.setattr(produce, "new_passcode", lambda: PASSCODE)

_ANSI = re.compile(r"\x1b\[[0-9;]*m")

_CONSENT = re.compile(r"\b(departed|resigned|agreed|consent(?:ed|s|ing)?)\b", re.IGNORECASE)
"""Words no screen may say, swept over every console this suite renders through (tick `7qgq`).

A finished departure is byte-identical to an ejection in a gathered KEL, so a renderer reading
one back knows only that a member **was removed** — and `GroupRotation.consented`, the one place
agreement is visible at all, is a fact about the bytes in hand that does not survive assembly.

**Swept over every console rather than over the multisig screens**, because the trap is a screen
somebody adds later: a sweep scoped to today's screens stops guarding the moment the next one
lands. The cost is one regex per console at teardown.

The list is the four words that can only ever be a claim about somebody's agreement. Tick `7qgq`
also names "left", which is not here, because it has an innocent sense this suite already uses —
``heti demo`` says its lockboxes are "left behind so you can open one" — and an exemption list is
a hole somebody widens. "left" is guarded where it could lie instead: `test_multisig_acts.py`
asserts it appears on none of the screens that read a *gathered key history*, which is the only
place the word could be read as a claim about consent.
"""


def strip_ansi(text: str) -> str:
    """The text with its SGR escape sequences removed, and nothing else changed."""
    return _ANSI.sub("", text)


_BRAILLE = range(0x2800, 0x2900)
"""entviz draws the uncolored rung's prefix and separators from this block."""


def uncolored_pill(value: str) -> str:
    """What an uncolored screen prints for ``value``'s pill.

    **Not** ``Pill.plain``, which is the *painted* rung's text. The two agreed until entviz
    0.18.3 and using one for the other was a coincidence that read like a contract
    (`this.i` @j8j0tlw0). Screens still take their expectation from entviz rather than from
    a literal or from heti's own ``paint()`` — the pill is entviz's rendering, and asserting
    it against heti's wrapper would only prove heti agrees with itself.

    Imported lazily for the same reason ``heti.tui.pill`` does it: a base install carries no
    entviz, and the module-scope import would break collection rather than one test.
    """
    from entviz.terminal import ansi, pill

    return ansi(pill(value), color="none")


def uncolored_whois(value: str) -> str:
    """The whois line as an uncolored screen prints it. See :func:`uncolored_pill`."""
    from entviz.terminal import ansi, whois

    return ansi(whois(value), color="none")


def _substitutes(painted: str, uncolored: str) -> bool:
    """Whether one differing position is entviz swapping a pill glyph for a pill glyph.

    Deliberately narrow. The painted side must be one of entviz's block glyphs, which is
    the only thing its 256 rung ever draws a bar or a separator with, so a screen that
    diverges anywhere else — a word, a column, a marker that only appears in color — still
    fails. Checking positions rather than deleting a character class also keeps the case
    where a zero-fill bar paints as a space and substitutes as braille blank.
    """
    from entviz.terminal import EIGHTHS

    return painted in EIGHTHS and (uncolored in EIGHTHS or ord(uncolored) in _BRAILLE)


@pytest.fixture
def assert_plain_parity():
    """Assert the rung-parity property over one screen: render(color) for both colors.

    ``normalize`` is for the few screens that cannot be rendered twice identically — a mint
    creates a different identifier each time — and runs *after* the escapes are stripped,
    which is the only order that works now a screen carries a pill: painted, the value is
    broken into spans with escapes between them, so nothing could substitute it out.
    """

    def _assert(render, normalize=lambda text: text):
        colored, plain = normalize(strip_ansi(render(True))), normalize(render(False))
        assert strip_ansi(plain) == plain  # the plain form carries no escapes at all
        assert len(colored) == len(plain), "the rungs must print the same width"
        divergent = [(painted, uncolored)
                     for painted, uncolored in zip(colored, plain)
                     if painted != uncolored]
        assert all(_substitutes(painted, uncolored)
                   for painted, uncolored in divergent), (
            f"the rungs disagree outside a pill: {divergent!r}")
        return plain

    return _assert


@pytest.fixture
def rendered():
    """Every console `console_factory` made in one test, so the sweep can read all of them."""
    return []


@pytest.fixture(autouse=True)
def no_screen_ever_claims_consent(rendered):
    """The positive test for tick `7qgq`'s negative clause, over the whole suite.

    Runs after every test that rendered anything, on both streams, so a refusal's prose is held
    to it as tightly as a screen's. A screen that says somebody agreed is inventing consent heti
    cannot have — see `_CONSENT`.
    """
    yield
    for console in rendered:
        for which, stream in (("out", console.out), ("err", console.err)):
            text = stream.getvalue()
            found = _CONSENT.search(text)
            assert found is None, (
                f"a screen said {found.group(0)!r} on the {which} stream. A gathered key "
                f"history cannot show consent, so nothing may render one (tick 7qgq): "
                f"{text[max(0, found.start() - 90):found.end() + 90]!r}"
            )


def _next(feed):
    """The next scripted answer, or the refusal a real console gives at end of input.

    ``input`` raises ``EOFError`` when there is nothing left to read, and so does
    ``getpass``: a piped script that runs out of lines, or a terminal at Ctrl-D. A feed that
    raised ``StopIteration`` instead would put this fixture's own exception into a command's
    path, where nothing is written to catch it — so a screen that handles running out of
    input gracefully would look broken here, and one that did not would look fine.
    """
    try:
        return next(feed)
    except StopIteration as exhausted:
        raise EOFError("the scripted console has no more answers") from exhausted


@pytest.fixture
def console_factory(rendered):
    """Consoles over StringIO, with scripted answers for the two kinds of prompt."""
    from heti.tui.console import Console

    def _make(color=False, answers=(), secrets=(), prompts=None, recovery_answers=None,
              recovery_secret=None, passcode_answers=None):
        answer_feed, secret_feed = iter(answers), iter(secrets)
        recovery_feed = iter(recovery_answers) if recovery_answers is not None else None
        passcode_feed = iter(passcode_answers) if passcode_answers is not None else None

        def ask(prompt):
            if prompts is not None:
                prompts.append(prompt)
            if prompt == "Type the recovery code back: ":
                return RECOVERY if recovery_feed is None else _next(recovery_feed)
            if prompt == "Type the passcode back: ":
                return PASSCODE if passcode_feed is None else _next(passcode_feed)
            return _next(answer_feed)

        def ask_secret(prompt):
            if prompts is not None:
                prompts.append(prompt)
            if prompt == "Recovery code: ":
                return RECOVERY if recovery_secret is None else recovery_secret
            return _next(secret_feed)

        console = Console(
            out=io.StringIO(), err=io.StringIO(), color=color,
            ask=ask, ask_secret=ask_secret,
        )
        rendered.append(console)
        return console

    return _make


@pytest.fixture(autouse=True)
def no_developers_own_configuration(monkeypatch, tmp_path):
    """Point every test in this suite at an empty configuration directory.

    A standing witness set lives in an application config under ``~/.config/heti`` (`this.i`
    @7trt3us8), and the REPL's composition root reads it. A suite that left that alone would
    behave one way on a machine that has one and another way in CI, which has none — the same
    machine-dependence ``test_standing_witnesses.py`` guards the demo against, one layer up.
    Only ``XDG_CONFIG_HOME`` is moved, never ``HOME``: keripy resolves its own fallbacks from
    home, and this fixture has no business being in that conversation.

    The rows that are *about* the configuration set the variable again for themselves.
    """
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "no-such-config"))


@pytest.fixture
def home(tmp_path):
    """A directory that does not yet hold a lockbox — the produce suite's own pattern."""
    return str(tmp_path / "home")


@pytest.fixture
def passcode():
    """The passcode `create` generates here (see PASSCODE), in keripy's format (@58jdqk6c)."""
    return PASSCODE
