"""The REPL's state: one lockbox, one acting facet, and one held recovery code.

The design is emphatic that this is all the state there is (docs/history/tui-design.md §3): the
open lockbox, one at a time, and the active facet — the capacity in which acts are
performed. heti the library must never default facet selection; the TUI may hold one
because the user set it, and every act-performing command echoes the acting facet's alias
so the capacity in play is always on screen. The recovery code is held only for this sitting,
cleared when another lockbox opens or this one closes (`this.i` @7eg285mu).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from heti.tui import errors
from heti.tui.console import Console
from heti.tui.safe import safe

if TYPE_CHECKING:  # pragma: no cover - @2l8n5g9x: imports for annotations only
    from heti.anchored.produce import Lockbox, OwnFacet
    from heti.tui.throwaway import Witness

__all__ = ["Session"]


@dataclass
class Session:
    """One person's sitting: the console, the open lockbox, the capacity, and whether to stop."""

    console: Console
    lockbox: Lockbox | None = None
    active: OwnFacet | None = None
    recovery: str | None = None
    """The recovery code entered for this lockbox during this sitting, never persisted."""
    done: bool = False

    config: str | None = None
    """Where this sitting's APPLICATION configuration lives, or ``None`` for none at all.

    Not a third piece of UI state either, and the rule above is untouched: what is open and in
    which capacity one is acting are still the whole of what a screen reads. This is a
    **composition-root argument** — where the standing witness set comes from (`this.i`
    @7trt3us8) — held here because `create` is the one command that reads it and a command
    receives nothing but a line and a session.

    ``None`` means *there is no application configuration*, and never "look in the usual
    place". That default is load-bearing rather than tidy. ``heti demo`` runs `create` three
    times and builds its own sessions, so a default that went looking would make the golden
    transcript depend on whoever ran it — regolding cleanly on a machine that has a config and
    failing in CI, which has none. :func:`heti.tui.repl.loop` is the only place a real path is
    filled in, which is what pins the demo by construction instead of by care.
    """

    witness: Witness | None = None
    """A throwaway witness this session stood up, if it stood one up (`this.i` @0xdmh6tv).

    Not a third piece of UI state, and the rule above is untouched: what is open and in which
    capacity one is acting are still the whole of what a screen reads. This is a **resource
    with a lifetime**, held here because the session is the only thing in the interface whose
    life matches the promise the command makes — that these witnesses die when this sitting
    does. It is what keeps a second `temp-witness` from stranding a first, and it is never
    consulted by a screen that is not about the witness itself.
    """

    def close(self) -> None:
        """End the sitting: take down everything it holds, in a defined order.

        The order is the reverse of the order things were acquired in. A lockbox is open from
        the start of a sitting and a throwaway witness is stood up inside one, so the witness
        goes first — and it is also the only one of the two the outside world can reach, so
        nothing new arrives while the rest is being closed. The lockbox close sits in a
        ``finally`` because a witness that will not come down must never leave a person's keys
        open behind it; the failure still surfaces rather than being swallowed.

        :func:`heti.tui.repl.loop` and its piped twin both end here. ``Witness.stop`` stays
        registered with ``atexit`` as well, which is not a duplicate of this: it is idempotent,
        it unregisters itself, and it is the only thing covering an embedder that drives
        ``run_line`` without ever reaching a teardown of its own.
        """
        try:
            if self.witness is not None:
                self.witness.stop()
        finally:
            try:
                if self.lockbox is not None:
                    self.lockbox.close()
            finally:
                self.recovery = None

    def acting(self) -> str:
        """What to call the acting capacity on screen: its alias, or its full AID.

        An un-aliased facet is named by its identifier in full — inventing a name would be
        a worse lie than showing the bytes, and a truncated identifier is never printed
        (docs/history/tui-design.md §4).

        An alias is one's own here, and it still passes ``safe``: a person's own lockbox is
        where a counterparty's suggested alias is adopted, so an alias is attacker-influenced
        text whoever last typed it (docs/history/tui-design.md §4).
        """
        if self.active is None:
            raise errors.NO_ACTIVE_FACET()
        # Acting for a multisig is named by the multisig: the act is the group's, made of this
        # member's contribution (@6z382ntl).
        named = getattr(self.active, "group", self.active)
        return safe(named.alias or named.aid)
