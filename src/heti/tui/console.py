"""Where the TUI's words go, whether they take color, and how a person is asked.

The seam that makes every screen testable: a ``Console`` is injected everywhere output or
input happens, so a test captures whole screens over ``StringIO`` and scripts the answers
to prompts without a subprocess or a terminal. ``Console.over`` builds the real one, with
color decided by ``NO_COLOR`` over ``FORCE_COLOR`` over the stream itself — there is no
``--color`` flag, deliberately (docs/history/tui-design.md §4).

Two prompt seams rather than one, because a passcode must never echo: ``ask`` reads a line
in the open, ``ask_secret`` reads one the terminal keeps to itself.

Both output streams are guarded (:mod:`heti.tui.safe`), whoever supplied them: a terminal is
an interpreter, most of what heti prints was written by somebody else, and this is the one
place every screen's output passes through. What the guard lets by is the escape sequence heti
itself composes and nothing else, so the raw stream is not something a screen can reach by
accident — it would have to go around the console for one of its own.
"""

from __future__ import annotations

import getpass
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from typing import TextIO

from heti.tui.safe import guarded
from heti.tui.style import Style

__all__ = ["Console"]


def _ask_terminal(prompt: str) -> str:
    """The default open prompt: a line from the terminal, echoed as typed."""
    return input(prompt)


def _ask_terminal_secret(prompt: str) -> str:
    """The default secret prompt: a line the terminal does not echo."""
    return getpass.getpass(prompt)


@dataclass(frozen=True)
class Console:
    """Where output goes, whether it takes color, and how questions reach a person."""

    out: TextIO
    err: TextIO
    color: bool = False
    ask: Callable[[str], str] = dataclass_field(default=_ask_terminal)
    ask_secret: Callable[[str], str] = dataclass_field(default=_ask_terminal_secret)

    def __post_init__(self) -> None:
        """Guard both streams, however this console was built.

        Here rather than in :meth:`over`, because a console built straight from streams — which
        is what a test does, and what the app does when it substitutes its own — is the same
        surface with the same terminal behind it, and a rule that only held for one of the two
        ways of building one would be a rule with a hole in it. ``object.__setattr__`` is how a
        frozen dataclass finishes its own construction.
        """
        object.__setattr__(self, "out", guarded(self.out))
        object.__setattr__(self, "err", guarded(self.err))

    @classmethod
    def over(cls, out: TextIO, err: TextIO, *, environ: Mapping[str, str]) -> Console:
        """A console over real streams, with color decided by the stream itself."""
        return cls(out=out, err=err, color=_takes_color(out, environ))

    @property
    def style(self) -> Style:
        return Style(self.color)


def _takes_color(stream: TextIO, environ: Mapping[str, str]) -> bool:
    """``NO_COLOR`` beats ``FORCE_COLOR`` beats the stream, which is the usual precedence."""
    if environ.get("NO_COLOR"):
        return False
    if environ.get("FORCE_COLOR"):
        return True
    return stream.isatty()
