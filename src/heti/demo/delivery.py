"""How a run reaches whoever is watching it — the one seam the demo's two modes differ at.

The demo serves three uses and is one artifact (`this.i` @5st68zfc), and driving it for the
first time showed the three pulling apart: the transcript a test compares is accumulated in
memory and printed after the run has ended, so the person the demo exists for cannot watch the
thing being demonstrated. @9ycr83cd settles it as **two modes over one script**. The story is
written once; the mode is how it is delivered, never what happens.

* **Oracle mode** is exactly what it always was — buffered, uncoloured, unpausable, keeping no
  witness — and it stays the default, because the oracle is what makes the demo evidence rather
  than documentation.
* **Performance mode** streams each line as it happens, takes its colour decision from the outer
  console the way every other screen does (@79hc8zgy), pauses at act boundaries, and on request
  holds the witnesses after the last act so the lockboxes left behind have something to talk to
  (@8d6t375k).

Everything that differs is here, and it is four things: where a line goes, whether it is
coloured, what happens between acts, and what happens after the last one. The acts themselves
know nothing about any of it, which is what bounds the tradeoff @9ycr83cd names rather than
solves — a mode can change who saw what and when, and cannot change what happened.

**The refusals are the point of the class.** @8d6t375k rules that oracle mode must never pause
and never keep, "and that is a property rather than a default": a run that can be interrupted
and mutated is comparable to nothing. A default nobody passes leaves no failing test the day
somebody passes it, so a delivery that would pause or keep with nobody to ask refuses to exist.
"""

from __future__ import annotations

import asyncio
import io
from dataclasses import dataclass, field

from heti.tui.console import Console

__all__ = ["Delivery", "Transcript"]

_BOUNDARY = "\n    — between acts. Enter goes on, q stops the story here: "
"""What a person is asked at an act boundary.

The pause is also the seam an experiment happens at (tick `5ulu`): the run is stopped, the
lockboxes and the witnesses are there to be poked at from another terminal, and Enter starts the
story again. So the question is asked on a thread — the witness pool's own scheduler runs on this
loop, and a pause that blocked it would take away the very thing the person came to talk to."""

_HOLD = "\n    The witnesses stop when you say you are done with them: "

_STOP = "q"
"""The answer that ends the story where it is. Anything else goes on, because a person who
typed something by accident meant to continue rather than to end the demo."""


class Transcript:
    """Everything the run said, and — when somebody is watching — the console it says it to.

    One object rather than two paths: every line still goes through here, so the modes cannot
    diverge in *what* was written, only in who saw it and when. The flush is load-bearing rather
    than defensive: Python block-buffers a pipe, and a run that wrote every line and flushed none
    would arrive all at once, which is the defect performance mode exists to fix.
    """

    def __init__(self, live=None) -> None:
        self._kept = io.StringIO()
        self._live = live

    def write(self, text: str) -> int:
        self._kept.write(text)
        if self._live is not None:
            self._live.write(text)
            self._live.flush()
        return len(text)

    def getvalue(self) -> str:
        """The whole transcript, which is what the oracle compares and the scrub reads."""
        return self._kept.getvalue()


@dataclass
class Delivery:
    """Which of the two modes this run is, and everything that follows from it.

    ``live`` is the console the run is being watched at, and its absence *is* oracle mode: with
    nobody to show a line to there is nobody to ask a question of either, which is why the two
    performance-only flags cannot be set without it.
    """

    live: Console | None = None
    pause: bool = False
    keep_witnesses: bool = False

    _asking: bool = field(default=True, init=False, repr=False, compare=False)
    """Whether there is still anybody to ask. A pause nobody can answer is not a refusal to go
    on, so the run goes on and stops asking — see :meth:`boundary`."""

    def __post_init__(self) -> None:
        for wanted, what in ((self.pause, "pause"), (self.keep_witnesses, "keep witnesses")):
            if wanted and self.live is None:
                raise ValueError(
                    f"an oracle run cannot {what}: there is no console to ask through, and a "
                    f"run that can be interrupted and mutated is comparable to nothing"
                )

    @classmethod
    def oracle(cls) -> Delivery:
        """The run CI makes and the golden comes from: buffered, uncoloured, uninterrupted."""
        return cls()

    @classmethod
    def watching(cls, console: Console, *, keep_witnesses: bool = False) -> Delivery:
        """A run somebody is watching at ``console``, which pauses between acts."""
        return cls(live=console, pause=True, keep_witnesses=keep_witnesses)

    @property
    def color(self) -> bool:
        """The outer console's own decision — ``NO_COLOR`` over ``FORCE_COLOR`` over the
        stream, decided once in :meth:`heti.tui.console.Console.over` and never here."""
        return False if self.live is None else self.live.color

    def transcript(self) -> Transcript:
        """Where this run's lines go."""
        return Transcript(None if self.live is None else self.live.out)

    async def boundary(self) -> bool:
        """Between two acts. ``True`` to go on with the story.

        An oracle run never asks, which is not a default it was handed but the only thing it can
        do: it has no console at all.
        """
        if not (self.pause and self._asking):
            return True
        answer = await self._ask(_BOUNDARY)
        if answer is None:
            return True
        return answer.strip().lower() != _STOP

    async def hold(self, pool, home) -> None:
        """After the last act: the witnesses, still serving, for as long as they are wanted.

        The lockboxes are already closed by now — the run shuts every one of them on its way
        out, exactly as the REPL does — so what is being held open is the half a person cannot
        stand up again for themselves. A witness is a fresh AID every time, and an identifier
        whose witnesses have gone cannot be given new ones without a rotation the dead witnesses
        would have to receipt (@8d6t375k).

        Which is why this says where the lockboxes are as well as where the witnesses are. The
        two facts are only useful together, and a person parked here with one of them would have
        to go back up the transcript for the other.
        """
        if not self.keep_witnesses:
            return
        self.live.out.write(
            "\n    The witnesses are still serving, so the lockboxes left behind have "
            "something to talk to:\n"
            + "".join(f"      {url}\n" for url in pool.urls.values())
            + f"    Open one in another terminal — `heti`, then `open {home}/alice`.\n"
        )
        await self._ask(_HOLD)

    async def _ask(self, prompt: str) -> str | None:
        """One question, on a thread so the witnesses keep answering while it waits.

        **The question is written through the console and handed to ``ask`` empty.** Not a
        style choice: ``input(prompt)`` writes its prompt to whatever ``sys.stdout`` is bound to
        *at that instant*, and the witness pool takes ``sys.stdout`` for the length of each turn
        of its scheduler so keripy's own announcements never land in the story (tick `4wg3`).
        A prompt written that way lands in the witnesses' noise instead of on the screen, and a
        person then waits at a question nothing ever showed them. Seen happening on 2026-08-22,
        at the hold. A console holds the stream it was built over, so writing through it cannot
        be reached by that swap at all.

        ``None`` when there is nobody at the other end — a run with its input redirected away
        still has a story to finish, and nothing further is asked of a person who is not there.
        """
        self.live.out.write(prompt)
        self.live.out.flush()
        try:
            return await asyncio.to_thread(self.live.ask, "")
        except EOFError:
            self._asking = False
            return None
