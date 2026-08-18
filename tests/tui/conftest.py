"""Fixtures the TUI suite shares.

The seam is the injected ``Console``: every screen is a pure function of (command, lockbox
state), captured over ``StringIO`` without any subprocess. ``assert_plain_parity`` is the
one property every golden screen carries — stripping the escape sequences from the colored
rendering yields the uncolored rendering exactly, which is what "color never carries a
meaning alone" promises (docs/tui-design.md §4).
"""

import io
import re

import pytest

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


@pytest.fixture
def assert_plain_parity():
    """Assert the ANSI-strip property over one screen: render(color) for both colors.

    ``normalize`` is for the few screens that cannot be rendered twice identically — a mint
    creates a different identifier each time — and runs *after* the escapes are stripped,
    which is the only order that works now a screen carries a pill: painted, the value is
    broken into spans with escapes between them, so nothing could substitute it out.
    """

    def _assert(render, normalize=lambda text: text):
        colored, plain = normalize(strip_ansi(render(True))), normalize(render(False))
        assert colored == plain
        assert strip_ansi(plain) == plain  # the plain form carries no escapes at all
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


@pytest.fixture
def console_factory(rendered):
    """Consoles over StringIO, with scripted answers for the two kinds of prompt."""
    from heti.tui.console import Console

    def _make(color=False, answers=(), secrets=(), prompts=None):
        answer_feed, secret_feed = iter(answers), iter(secrets)

        def ask(prompt):
            if prompts is not None:
                prompts.append(prompt)
            return next(answer_feed)

        def ask_secret(prompt):
            if prompts is not None:
                prompts.append(prompt)
            return next(secret_feed)

        console = Console(
            out=io.StringIO(), err=io.StringIO(), color=color,
            ask=ask, ask_secret=ask_secret,
        )
        rendered.append(console)
        return console

    return _make


@pytest.fixture
def home(tmp_path):
    """A directory that does not yet hold a lockbox — the produce suite's own pattern."""
    return str(tmp_path / "home")


@pytest.fixture
def passcode():
    """A passcode at keripy's 21-character floor."""
    return "0123456789abcdefghijk"
