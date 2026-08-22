"""The console script. ``heti`` starts here, whether or not the extra is installed.

The entry point is registered unconditionally, so this module must import from a base
install: everything it needs directly is the standard library plus heti's own error
machinery, and the REPL — the one module that imports ``prompt_toolkit`` — is imported
lazily, at the moment the interactive session is actually wanted. When that import fails,
heti fails closed with one complete sentence naming the install command
(docs/tui-design.md §2), through the same renderer every other failure uses.
"""

from __future__ import annotations

import importlib
import os
import sys
from collections.abc import Sequence

from heti.tui import errors
from heti.tui.commands import help_text
from heti.tui.console import Console

__all__ = ["main", "run"]


def _summary() -> str:
    """What ``heti --help`` prints: where you are, and the commands you will have."""
    return (
        "heti — an interactive session over a lockbox: create identifiers, manage keys,\n"
        "and live the credential life. Run `heti` with no arguments to start; inside the\n"
        "session, these commands are available.\n"
        "\n"
        + help_text()
    )


def run(argv: Sequence[str], console: Console) -> int:
    """One invocation. 0 if it answered, 2 if it could not."""
    if any(argument in ("-h", "--help") for argument in argv):
        console.out.write(_summary())
        return 0
    if argv and argv[0] == "demo":
        return _demo(list(argv[1:]), console)
    if argv:
        refusal = errors.COMMAND_MALFORMED(
            cause=f"heti takes no command-line arguments except --help and demo, and "
                  f"{argv[0]} arrived"
        )
        console.err.write(errors.render_error(refusal, console.style))
        return 2
    try:
        repl = importlib.import_module("heti.tui.repl")
    except ImportError:
        console.err.write(errors.render_error(errors.TUI_MISSING(), console.style))
        return 2
    return repl.loop(console)


def _demo(argv: list[str], console: Console) -> int:
    """``heti demo``: run the scripted three-party session, in one of its two modes.

    The one argument heti takes besides ``--help``, and the narrowest possible relaxation of a
    posture that refused everything: `demo` is a word, not a general command surface, and the
    non-interactive CLI over the verbs that `this.i` @5st68zfc rejected is still not being built.

    ``--home`` keeps the lockboxes somewhere a person can go and poke at afterwards; without it
    they go to a temporary directory that is left behind on purpose, since a demo whose evidence
    deletes itself cannot be inspected. Both are printed.

    ``--watch`` is the performance (@9ycr83cd): each line reaches the screen as it happens, in
    whatever colour this terminal takes, and the story pauses between acts so a person can go and
    poke at what exists so far. Without it the run is the oracle's — buffered, uncoloured, and
    printed at the end — because that is the run the golden transcript is compared against, and a
    demo nobody runs in CI is the rot @5st68zfc was written against.

    ``--keep-witnesses`` holds the witnesses serving after the last act, so the lockboxes left
    behind have something to talk to (@8d6t375k). It needs ``--watch``: an oracle run must never
    keep, and the delivery refuses to be built that way at all.

    Imported lazily for the same reason the REPL is: a base install carries no ``[tui]``, and
    ``heti --help`` must still answer.
    """
    home = None
    watching = keeping = False
    rest = list(argv)
    while rest:
        argument = rest.pop(0)
        if argument == "--home":
            if not rest:
                refusal = errors.COMMAND_MALFORMED(cause="`--home` takes a path after it")
                console.err.write(errors.render_error(refusal, console.style))
                return 2
            home = rest.pop(0)
        elif argument == "--watch":
            watching = True
        elif argument == "--keep-witnesses":
            keeping = True
        else:
            # The refused argument comes first, because a cause is shown to a bounded length
            # and the word a person needs to see is the one they typed.
            refusal = errors.COMMAND_MALFORMED(
                cause=f"{argument} is not one of `heti demo`'s arguments, which are "
                      f"--home, --watch and --keep-witnesses"
            )
            console.err.write(errors.render_error(refusal, console.style))
            return 2
    if keeping and not watching:
        refusal = errors.COMMAND_MALFORMED(
            cause="`--keep-witnesses` takes `--watch` with it, because an oracle run must "
                  "never keep a witness"
        )
        console.err.write(errors.render_error(refusal, console.style))
        return 2

    try:
        demo = importlib.import_module("heti.demo")
    except ImportError:
        console.err.write(errors.render_error(errors.TUI_MISSING(), console.style))
        return 2

    import asyncio
    import tempfile

    home = home or tempfile.mkdtemp(prefix="heti-demo-")
    # An oracle run is invoked exactly as it always was, with nothing said about delivery: the
    # default IS the oracle's, and what the flags do is add an argument.
    mode = ({"delivery": demo.Delivery.watching(console, keep_witnesses=keeping)}
            if watching else {})
    performance = asyncio.run(demo.perform(home=home, **mode))
    if not watching:
        # A watched run has already shown every line of this, as it happened.
        console.out.write(performance.transcript)
    console.out.write(f"\nThe three lockboxes are at {home}, left behind so you can open one:\n"
                      f"  heti  then  open {home}/alice\n")
    if performance.surprises:
        # A demo that shrugged at a refusal would report success while showing failure. This
        # is the exit status carrying what the transcript already says.
        console.err.write(
            "Some lines were refused that the story did not mean to be refused:\n"
            + "".join(f"  {line}\n" for line in performance.surprises)
        )
        return 2
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """The entry point ``pyproject.toml`` names."""
    console = Console.over(sys.stdout, sys.stderr, environ=os.environ)
    return run(sys.argv[1:] if argv is None else list(argv), console)
