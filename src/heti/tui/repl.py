"""The loop: a prompt_toolkit session wrapped thinly around ``run_line``.

This is the one module that imports the ``heti[tui]`` extra's dependencies, which is what
lets ``heti.tui.app`` import it lazily and fail closed when they are absent. Flow-mode on
purpose — never an alternate screen — so terminal-native selection and copy work and the
scrollback is the audit trail (docs/history/tui-design.md §1). History and command completion come
from prompt_toolkit; the dispatching itself lives in ``heti.tui.commands`` where it is a
pure function of (line, session).
"""

from __future__ import annotations

import sys

from prompt_toolkit import PromptSession
from prompt_toolkit.completion import NestedCompleter
from prompt_toolkit.history import InMemoryHistory

from heti.tui import config
from heti.tui.commands import _in_flight, completions, run_line
from heti.tui.console import Console
from heti.tui.session import Session

__all__ = ["PROMPT", "completer", "loop"]

PROMPT = "heti> "


def completer() -> NestedCompleter:
    """What the line offers: every verb, and `delegation`'s own three ceremonies after it.

    Nested rather than a flat word list, because `delegation` is the one command whose
    second word is also a verb. A flat list would offer the ceremonies at the start of a
    line, where they mean nothing, and offer nothing after `delegation`, where they are
    the whole answer.
    """
    return NestedCompleter.from_nested_dict(completions())


def loop(
    console: Console, *, input=None, output=None, session: Session | None = None
) -> int:
    """Read lines until ``quit`` or the end of input; always end the sitting on the way out.

    Both paths below finish at :meth:`heti.tui.session.Session.close`, which is where whatever
    the sitting holds — the lockbox, and a throwaway witness if one was stood up — comes down,
    in an order it decides rather than whichever the interpreter reaches first.

    ``input`` and ``output`` are prompt_toolkit's own seams, threaded through so tests
    drive the loop with ``create_pipe_input`` and ``DummyOutput`` instead of a terminal.
    A ``Ctrl-C`` abandons the line being typed and keeps listening; the end of input is a
    quiet exit, because a pipe running dry is how a script says it is finished.

    Piped standard input takes a plain read loop instead: a pipe wants the commands' own
    output and nothing else, and prompt_toolkit would paint prompt redraws and a
    not-a-terminal warning into it.
    """
    # The composition root, and the ONLY place the machine's own configuration becomes a
    # session's (`this.i` @7trt3us8). A `Session` defaults to no application configuration at
    # all, so anything that builds its own — `heti demo`, above all — is pinned to none by
    # construction rather than by remembering to say so.
    session = (Session(console=console, config=config.application_file())
               if session is None else session)
    if session.lockbox is not None:
        # What waits is said on the way in, because a queue nobody looks at is the `kli`
        # failure this replaces (@3k0l2kdk). A session arrives holding a lockbox when one was
        # opened by passcode at startup (docs/history/tui-design.md §3); a person who types `open`
        # inside the session reads the same line from that command instead.
        _in_flight(session)
    if input is None and not sys.stdin.isatty():
        return _piped(session)
    prompts: PromptSession = PromptSession(
        history=InMemoryHistory(),
        completer=completer(),
        input=input,
        output=output,
    )
    try:
        while not session.done:
            try:
                line = prompts.prompt(PROMPT)
            except EOFError:
                break
            except KeyboardInterrupt:
                continue
            run_line(line, session)
    finally:
        session.close()
    return 0


def _piped(session: Session) -> int:
    """Standard input as a script: each line dispatched, no prompt ever painted."""
    try:
        for line in sys.stdin:
            run_line(line, session)
            if session.done:
                break
    finally:
        session.close()
    return 0
