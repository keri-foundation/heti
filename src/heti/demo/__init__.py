"""The demo: a scripted three-party session over the interactive surface.

A portrait of the user rather than of the product (`this.i` @5st68zfc). Every act in it is a
line a person could type, dispatched through ``heti.tui.commands.run_line`` with the console's
own prompts answered from a script — so a capability with no screen does not appear here, and
what the demo exercises is exactly what the terminal can reach.

It ships, and it needs no dependency the library does not already carry: real witnesses come
from keripy, which is a base dependency, and the screens need the ``tui`` extra that ``heti``
itself fails closed without.

It runs in one of two modes, and :class:`~heti.demo.delivery.Delivery` is the whole of the
difference (`this.i` @9ycr83cd): the oracle run CI compares against `docs/demo-transcript.txt`,
and the performance a person watches at a terminal.
"""

from .delivery import Delivery
from .run import perform
from .scrub import scrub

__all__ = ["Delivery", "perform", "scrub"]
