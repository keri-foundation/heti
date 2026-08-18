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
    """``heti demo``: run the scripted three-party session and print its transcript.

    The one argument heti takes besides ``--help``, and the narrowest possible relaxation of a
    posture that refused everything: `demo` is a word, not a general command surface, and the
    non-interactive CLI over the verbs that `this.i` @5st68zfc rejected is still not being built.

    ``--home`` keeps the lockboxes somewhere a person can go and poke at afterwards; without it
    they go to a temporary directory that is left behind on purpose, since a demo whose evidence
    deletes itself cannot be inspected. Both are printed.

    Imported lazily for the same reason the REPL is: a base install carries no ``[tui]``, and
    ``heti --help`` must still answer.
    """
    if argv and argv[0] not in ("--home",):
        refusal = errors.COMMAND_MALFORMED(
            cause=f"the shape is `heti demo [--home <path>]`, and {argv[0]} is not one of its "
                  f"arguments"
        )
        console.err.write(errors.render_error(refusal, console.style))
        return 2
    if argv and len(argv) != 2:
        refusal = errors.COMMAND_MALFORMED(cause="`--home` takes a path after it")
        console.err.write(errors.render_error(refusal, console.style))
        return 2

    try:
        demo = importlib.import_module("heti.demo")
    except ImportError:
        console.err.write(errors.render_error(errors.TUI_MISSING(), console.style))
        return 2

    import asyncio
    import tempfile

    home = argv[1] if argv else tempfile.mkdtemp(prefix="heti-demo-")
    performance = asyncio.run(demo.perform(home=home))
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
