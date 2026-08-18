"""The demo: a scripted three-party session over the interactive surface.

A portrait of the user rather than of the product (`this.i` @5st68zfc). Every act in it is a
line a person could type, dispatched through ``heti.tui.commands.run_line`` with the console's
own prompts answered from a script — so a capability with no screen does not appear here, and
what the demo exercises is exactly what the terminal can reach.

It ships, and it needs no dependency the library does not already carry: real witnesses come
from keripy, which is a base dependency, and the screens need the ``tui`` extra that ``heti``
itself fails closed without.
"""

from .run import perform
from .scrub import scrub

__all__ = ["perform", "scrub"]
