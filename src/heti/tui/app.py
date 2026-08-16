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
    if argv:
        refusal = errors.COMMAND_MALFORMED(
            cause=f"heti takes no command-line arguments except --help, and "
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


def main(argv: Sequence[str] | None = None) -> int:
    """The entry point ``pyproject.toml`` names."""
    console = Console.over(sys.stdout, sys.stderr, environ=os.environ)
    return run(sys.argv[1:] if argv is None else list(argv), console)
