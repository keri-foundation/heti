"""Announcing an anchor's local write to callbacks in this process (@8zd6zygg).

A notice says one thing: this lockbox has just written and signed an interaction event into an
OwnFacet's local KEL, and here is when. It is not the event reaching toad, which comes later and is
the anchoring verb's own business, and it is not durable — the KEL is the record, and a notice is a
clock reading taken at the right instant.

Named for what it does rather than "observer", because heti already has an Observer, the
verifier-side service that follows issuers' TELs, and the two have nothing in common.
"""

from __future__ import annotations

import dataclasses
import datetime
import inspect
import logging
import threading
from collections.abc import Callable

logger = logging.getLogger(__name__)


@dataclasses.dataclass(frozen=True)
class Anchored:
    """One interaction event an OwnFacet wrote locally, as it stood the moment it was written.

    ``aid`` is the facet, ``sn`` and ``said`` the event's sequence number and SAID, ``seals`` the
    seals exactly as written into the event — every caller's, when concurrent anchors coalesced
    into it (@69ln7vtw) — and ``at`` the UTC time read immediately after the local write, before
    any witness was asked for a receipt.

    The seals are this callback's own copies, so changing them changes nothing in heti and nothing
    another callback sees.
    """

    aid: str
    sn: int
    said: str
    seals: tuple[dict, ...]
    at: datetime.datetime


class Announcer:
    """The callbacks one lockbox announces its anchors to, in the order they were registered.

    Safe to share across threads, as the lockbox is: registration and dispatch take a snapshot
    under a lock, and no callback ever runs while that lock is held.
    """

    def __init__(self) -> None:
        self._callbacks: list[tuple[object, Callable[[Anchored], object]]] = []
        self._lock = threading.Lock()

    def add(self, callback: Callable[[Anchored], object]) -> Callable[[], None]:
        """Register ``callback`` and return the function that unregisters it, safe to call twice.

        Each registration is its own, so one callable registered twice is called twice, and each
        returned function gives back exactly the registration it came from.
        """
        if not callable(callback):
            raise TypeError(
                f"an anchor callback must be callable, not {type(callback).__name__}."
            )
        if (inspect.iscoroutinefunction(callback)
                or inspect.iscoroutinefunction(getattr(type(callback), "__call__", None))):
            raise TypeError(
                "an anchor callback must be a plain function: heti calls it on the writer's "
                "thread and has nowhere to await a coroutine; hand the notice to your own loop."
            )
        token = object()
        with self._lock:
            self._callbacks.append((token, callback))

        def remove() -> None:
            with self._lock:
                self._callbacks[:] = [held for held in self._callbacks if held[0] is not token]

        return remove

    def capture(self, *, aid: str, serder: Callable[[], object]) -> tuple | None:
        """The facts of the event just written, read right after the write.

        ``serder`` produces that event, and is called only when somebody is listening, so an
        unobserved anchor pays for nothing but a length check and gets ``None``. The caller makes
        sure it names the event written even if another thread writes the next one an instant
        later: the keystore path calls this under the per-AID lock, and the external-signer path
        looks the event up by its sn.
        """
        if not self._callbacks:
            return None
        at = datetime.datetime.now(datetime.timezone.utc)
        event = serder()
        return (aid, event.sn, event.said, tuple(dict(seal) for seal in event.ked["a"]), at)

    def announce(self, captured: tuple | None) -> None:
        """Call every callback with its own notice, in registration order, swallowing failures.

        An exception a callback raises, or raises while its returned coroutine is closed, is logged
        and goes no further — every one but ``KeyboardInterrupt`` and ``SystemExit``: an observer can never change the outcome of a heti act, and one broken callback
        does not silence the ones after it. A coroutine one returns is closed unrun and logged.
        """
        if captured is None:
            return
        aid, sn, said, seals, at = captured
        with self._lock:
            callbacks = [callback for _, callback in self._callbacks]
        for callback in callbacks:
            notice = Anchored(aid=aid, sn=sn, said=said,
                              seals=tuple(dict(seal) for seal in seals), at=at)
            try:
                returned = callback(notice)
                if inspect.iscoroutine(returned):
                    returned.close()
                    logger.warning("An anchor callback for %s at sn %d returned a coroutine, which "
                                   "heti never awaits; it was closed unrun.", aid, sn)
            except (KeyboardInterrupt, SystemExit):
                raise  # the process's own exits, not the observer's failure
            except BaseException:
                # CancelledError and GeneratorExit too: a synchronous callback is never what its
                # task's cancellation targets, so one raised in here is the callback's failure, and
                # letting it out would fail a call whose event is already written.
                logger.exception("An anchor callback raised for %s at sn %d; ignored.", aid, sn)
