"""What a verify consults for an issuer's key state: the lockbox's key-state policy (@58m9nwx0).

A policy is configuration a deployment chooses once per lockbox. It answers one question per
identifier, "where should I look, in what order?", as a plan of steps, and heti walks the plan.
The plan is data rather than code so that choosing where to look is all a policy can do: heti does
every consulting and every measuring, so no policy can assert an age, mark evidence fresh, or skip
the replay (@3t2th0fp).

Three steps exist. :class:`AskWatcher` reads one watcher, typically the enterprise's own
bakobo/watcher through :class:`~heti.anchored.consume.RemoteWatcher`, which tells the issuer's
witnesses nothing. :class:`AskWitnesses` is the gather every verify paid before this node, fresh
as of the verify and seen by whoever runs those witnesses. :class:`UseHeld` judges the KEL the
lockbox already holds by the instant it last learned it. The default plan is today's: gather,
then what is held.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from heti.anchored.consume import Watcher


@dataclass(frozen=True)
class AskWatcher:
    """Read ``watcher``'s held history for the identifier."""

    watcher: Watcher

    def __post_init__(self) -> None:
        if not isinstance(self.watcher, Watcher):
            raise TypeError(f"AskWatcher takes a Watcher, not {type(self.watcher).__name__}")


@dataclass(frozen=True)
class AskWitnesses:
    """Gather the identifier's KEL from its own designated witnesses, as add_other does."""


@dataclass(frozen=True)
class UseHeld:
    """Judge the KEL this lockbox already holds, by the instant it last learned it."""


Step = AskWatcher | AskWitnesses | UseHeld


@runtime_checkable
class KeyStatePolicy(Protocol):
    """Anything that can plan, per identifier, where a verify looks for its key state."""

    def plan(self, *, aid: str) -> Sequence[Step]: ...


@dataclass(frozen=True, init=False)
class Consult:
    """The same plan for every identifier: ``Consult(AskWatcher(remote), UseHeld())``."""

    steps: tuple[Step, ...]

    def __init__(self, *steps: Step) -> None:
        object.__setattr__(self, "steps", checked(steps))

    def plan(self, *, aid: str) -> tuple[Step, ...]:
        return self.steps


def checked(plan) -> tuple[Step, ...]:
    """A plan heti can walk, or a refusal: never an empty one, never a step it cannot take."""
    steps = tuple(plan)
    if not steps:
        raise ValueError("A key-state plan needs at least one step.")
    for step in steps:
        if not isinstance(step, (AskWatcher, AskWitnesses, UseHeld)):
            raise TypeError(f"{type(step).__name__} is not a key-state step: use AskWatcher, "
                            "AskWitnesses or UseHeld.")
    return steps


DEFAULT_KEY_STATE = Consult(AskWitnesses(), UseHeld())
"""What a lockbox nobody configured consults: the gather @5j6lwe52 made every verify pay, then
what it holds under recency. Exactly the behaviour before @58m9nwx0."""
