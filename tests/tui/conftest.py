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
def console_factory():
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

        return Console(
            out=io.StringIO(), err=io.StringIO(), color=color,
            ask=ask, ask_secret=ask_secret,
        )

    return _make


@pytest.fixture
def home(tmp_path):
    """A directory that does not yet hold a lockbox — the produce suite's own pattern."""
    return str(tmp_path / "home")


@pytest.fixture
def passcode():
    """A passcode at keripy's 21-character floor."""
    return "0123456789abcdefghijk"
