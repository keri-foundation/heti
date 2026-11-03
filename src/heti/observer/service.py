"""The Observer's judgment: batches in order, chains verified against KEL it gathers itself
(@4fgkgc3t)."""

from __future__ import annotations

import asyncio
import base64
import binascii
import logging
import re
import secrets
from contextvars import ContextVar
from dataclasses import dataclass
from time import monotonic as _monotonic

from keri import kering
from keri.acdc import regeventing

# The Observer judges a registry chain exactly as verify_acdc does, so it reuses the verifier's own
# parse (_chain), KEL gather (_observe) and refusal translation (_translated) rather than a second
# copy that could drift. They stay underscored on purpose: they are shared inside heti, where both
# callers hold the same invariants, and are not API for anyone outside it (verifying's __all__).
from heti.anchored.produce import verifying
from heti.errors import BakoboError

logger = logging.getLogger(__name__)

_batch_observations: ContextVar[dict[str, _BatchObservation] | None] = ContextVar(
    "observer_batch_observations", default=None)
"""One KEL observation per issuer per batch (@4fgkgc3t's 2026-09-25 follow-up), or per retry tick
(@3prxc795), set by `receive` around its head loop and by `retry` around its tick, and read by
`judge`. A ContextVar rather than a parameter because `judge` is also called on its own, where it
must gather afresh: the default None means "neither", so no caller has to say which it is."""

MAX_PENDING_HEADS = 250_000
"""The most refused heads kept for a retry. They live in the store, not in memory, because the
backlog to survive is a full batch's worth (@3prxc795); the cap is there because the Registrar is
untrusted, and passing it resubscribes rather than forgetting a head."""
MAX_PENDING_BYTES = 256 * 1024 * 1024
RETRY_TICK_LIMIT = 64
RETRY_BASE = 1.0
RETRY_CEILING = 60.0
MAX_QUEUED_BATCHES = 64
MAX_QUEUED_BYTES = 64 * 1024 * 1024
GAP_GRACE = 5.0

PAGE_GRACE = 600.0
"""How long a batch waits for its next page when the Observer is built without its resync
interval (@8n6c2cl4): longer than any delivery deadline a Registrar may be given, which is at
most half its window, for windows up to twenty minutes."""
BATCH_JUDGE_TIMEOUT = 120.0
"""The least time a queued batch is given to be judged, whatever it carries."""

BATCH_JUDGE_PER_HEAD = 0.01
"""More time for each head a batch carries (@8rsvyujq): about five times the indexed cost of
judging one, so a full batch is never outgrown by a fixed deadline."""

_REGID = re.compile(r"[A-Za-z0-9_-]{1,128}")
"""A registry identifier's shape, as the read checks it (server.py). A head sent under any other
name can never match the chain it carries, so it is never retained for a retry: retaining it would
let the Registrar store names of any size (codex's hostile pass on this land)."""


@dataclass
class _Queued:
    batch: dict
    arrived: float
    size: int
    registries: tuple[str, ...]


@dataclass
class _Paged:
    """The pages of one batch received so far, held until all of them are in (@8n6c2cl4)."""

    full: bool
    pages: int
    arrived: float
    received: dict[int, tuple[list, int, tuple[str, ...]]]
    """Each page received, by its place: its heads as sent, its size in bytes, and the
    registries it names as ``_heads`` read them (land p3.1)."""


@dataclass
class _BatchObservation:
    at: float
    failure: BakoboError | None


class MalformedBatch(ValueError):
    """A batch that does not have the shape the Registrar sends."""


def _judge_deadline(batch) -> float:
    """How long a queued batch may take to be judged: the floor plus a time for each head."""
    return BATCH_JUDGE_TIMEOUT + BATCH_JUDGE_PER_HEAD * len(batch["heads"])


def _place(batch) -> tuple[int, int] | None:
    """A page's place and its batch's page count, or None for a batch sent whole (@8n6c2cl4)."""
    if "page" not in batch and "pages" not in batch:
        return None
    page, pages = batch.get("page"), batch.get("pages")
    if any(isinstance(value, bool) or not isinstance(value, int) for value in (page, pages)) \
            or not 1 <= page <= pages:
        raise MalformedBatch("a page names its place, from 1 to its batch's page count, and that "
                             "count")
    return page, pages


def _heads(batch) -> list[dict]:
    """The batch's shape checked, and each head's chain decoded; nothing judged yet."""
    if not isinstance(batch, dict):
        raise MalformedBatch("a batch is a JSON object")
    number, full, heads = batch.get("number"), batch.get("full"), batch.get("heads")
    if isinstance(number, bool) or not isinstance(number, int) or number < 1 or \
            not isinstance(full, bool) or not isinstance(heads, list) or \
            not isinstance(batch.get("subscription"), str):
        raise MalformedBatch("a batch has a positive number, a boolean full, a heads list and "
                             "its subscription's nonce")
    decoded = []
    for head in heads:
        try:
            decoded.append({"registry": str(head["registry"]),
                            "chain": base64.b64decode(head["chain"], validate=True)})
        except (TypeError, KeyError, binascii.Error) as failure:
            raise MalformedBatch(f"a head is malformed ({type(failure).__name__})") from None
    return decoded


class Observer:
    """Keeps each registry's newest verified chain; recovers from a gap by resubscribing."""

    def __init__(self, *, store, lockbox, registrar, recency: float,
                 page_grace: float = PAGE_GRACE) -> None:
        self.store, self.lockbox, self.registrar, self.recency = store, lockbox, registrar, recency
        self._queued: dict[int, _Queued] = {}
        self._pages: dict[int, _Paged] = {}
        self.page_grace = page_grace
        """How long a held batch waits for its next page before it is a gap (@8n6c2cl4)."""
        self._page_timers: dict[int, asyncio.Task] = {}
        self._queued_bytes = 0
        self._drain_task: asyncio.Task | None = None
        self._missing_task: asyncio.Task | None = None
        self._recovery_task: asyncio.Task | None = None

    async def enqueue(self, batch, *, now: float, size: int) -> dict:
        """Accept a bounded, shaped batch promptly; judgment runs in number order afterward."""
        heads = _heads(batch)
        place = _place(batch)
        if batch["subscription"] != self.store.subscription():
            return {"ignored": "foreign"}
        number = batch["number"]
        if number <= self.store.sequence()[0] or number in self._queued:
            return {"ignored": "old"}
        pending = self._pages.get(number)
        if pending is not None or (place is not None and place[1] > 1):
            if pending is not None and (place is None or (pending.full, pending.pages)
                                        != (batch["full"], place[1])):
                # A whole batch, or a page of another shape, under a number whose pages are
                # held contradicts them (land p1.2).
                raise MalformedBatch("a page disagrees with its batch's other pages")
            held = None if pending is None else pending.received.get(place[0])
            if held is not None:
                if held[0] != batch["heads"]:
                    raise MalformedBatch("a page arrived twice with different heads")
                return {"queued": number, "page": place[0]}
            if self._full(size, slot=pending is None):  # completing needs no slot (land p1.4)
                return self._busy()
            if pending is None:
                pending = self._pages[number] = _Paged(batch["full"], place[1], now, {})
            pending.received[place[0]] = (batch["heads"], size,
                                          tuple(head["registry"] for head in heads))
            self._queued_bytes += size
            if len(pending.received) < pending.pages:
                # Acknowledged now, so what it names stops reading as current now (land p1.1),
                # and a batch whose pages stop coming is a gap after the grace (land p1.3).
                self.store.mark_queued(tuple(head["registry"] for head in heads),
                                       full=batch["full"], missing=True)
                self._await_pages(number)
                return {"queued": number, "page": place[0]}
            # All its pages are in: from here it is one batch, as if it had been sent whole.
            self._cancel_page_timer(number)
            del self._pages[number]
            size = sum(each for _, each, _ in pending.received.values())
            self._queued_bytes -= size
            batch = {key: value for key, value in batch.items() if key not in ("page", "pages")}
            batch["heads"] = [head for page in sorted(pending.received)
                              for head in pending.received[page][0]]
            heads, now = _heads(batch), pending.arrived
        if self._full(size):
            return self._busy()
        item = _Queued(batch, now, size, tuple(head["registry"] for head in heads))
        self._queued[number] = item
        self._queued_bytes += size
        self.store.release(None if batch["full"] else item.registries)
        expected = self.store.sequence()[0] + 1
        missing = bool(self._pages)  # a batch still waiting for pages is missing (land p2.1)
        for queued_number in sorted(self._queued):
            if queued_number != expected:
                missing = True
                break
            expected += 1
        self.store.mark_queued(item.registries, full=batch["full"], missing=missing)
        self._start_drain()
        return {"queued": number}

    def _full(self, size: int, *, slot: bool = True) -> bool:
        """Whether one more batch or page of ``size`` bytes would pass the queue's bounds; held
        pages count against them like a queued batch (@8n6c2cl4). ``slot`` is whether it needs
        a batch slot of its own, which a page of a batch already held does not."""
        return ((slot and len(self._queued) + len(self._pages) >= MAX_QUEUED_BATCHES)
                or self._queued_bytes + size > MAX_QUEUED_BYTES)

    def _await_pages(self, number: int) -> None:
        """(Re)start the grace for ``number``'s remaining pages, measured from its latest page;
        each held batch has its own (land p2.2)."""
        self._cancel_page_timer(number)
        self._page_timers[number] = asyncio.create_task(
            self._pages_overdue(number, self.store.subscription()))

    def _cancel_page_timer(self, number: int | None = None) -> None:
        """Cancel ``number``'s grace timer, or every one when it is None."""
        for held in (list(self._page_timers) if number is None else [number]):
            timer = self._page_timers.pop(held, None)
            if timer is not None and timer is not asyncio.current_task():
                timer.cancel()

    def _later_work(self, number: int) -> list[tuple[tuple[str, ...], bool]]:
        """The registries, and whether it is full, of each batch after ``number`` that is queued
        or still waiting for pages: what judging ``number`` must not let read as current."""
        queued = [(item.registries, item.batch["full"])
                  for other, item in self._queued.items() if other > number]
        held = [(tuple(regid for _, _, named in paged.received.values() for regid in named),
                 paged.full) for other, paged in self._pages.items() if other > number]
        return queued + held

    async def _pages_overdue(self, number: int, subscription: str | None) -> None:
        await asyncio.sleep(self.page_grace)
        if subscription != self.store.subscription() or number not in self._pages:
            return
        self.store.open_gap()
        await self._recovered()

    def _busy(self) -> dict:
        nonce = self._begin_recovery()
        self._recovery_task = asyncio.create_task(self._finish_started_recovery(nonce))
        return {"busy": True}

    async def _finish_started_recovery(self, nonce: str) -> str | None:
        try:
            await self._finish_recovery(nonce)
        except BakoboError as failure:
            logger.warning("Resubscribing after backlog failed; the gap stays open: %s", failure)
            return failure.code
        return None

    async def wait_recovery(self) -> None:
        if self._recovery_task is not None:
            await self._recovery_task

    def _start_drain(self) -> None:
        if self._drain_task is None or self._drain_task.done():
            self._drain_task = asyncio.create_task(self._drain())

    async def _drain(self) -> None:
        try:
            while self._queued:
                wanted = self.store.sequence()[0] + 1
                item = self._queued.get(wanted)
                if item is None:
                    if self._missing_task is None or self._missing_task.done():
                        self._missing_task = asyncio.create_task(
                            self._missing_after(wanted, self.store.subscription()))
                    return
                try:
                    await asyncio.wait_for(
                        self.receive(item.batch, now=item.arrived, queued=True),
                        _judge_deadline(item.batch))
                except Exception:
                    logger.exception("A queued batch could not be judged; resubscribing.")
                    self.store.open_gap()
                    await self._recovered()
                    return
                if self._queued.get(wanted) is item:
                    del self._queued[wanted]
                    self._queued_bytes -= item.size
        finally:
            self._drain_task = None

    async def _missing_after(self, wanted: int, subscription: str | None) -> None:
        await asyncio.sleep(GAP_GRACE)
        if subscription != self.store.subscription():
            return
        if self.store.sequence()[0] + 1 != wanted or wanted in self._queued:
            return
        if wanted in self._pages:
            return  # not missing but arriving in pages: its own page grace decides
        self.store.open_gap()
        await self._recovered()

    async def wait_idle(self) -> None:
        """Wait for the current ordered judgment worker to finish its available batches."""
        while self._drain_task is not None:
            await self._drain_task

    async def judge(self, chain: bytes) -> tuple[str, str]:
        """Verify one registry chain against its issuer's KEL, gathered by this lockbox.

        The KEL the Registrar sent alongside is never used: the Observer must not rely on the
        Registrar's word (@4fgkgc3t). Returns (registry SAID, issuer AID) or raises by name.
        """
        rip, updates = verifying._chain(chain)
        issuer = rip.sad["i"]
        observations = _batch_observations.get()
        cached = observations.get(issuer) if observations is not None else None
        if cached is None or _monotonic() - cached.at > self.recency:
            try:
                observation = await verifying._observe(self.lockbox, issuer, self.recency, None)
            except BakoboError as failure:
                if observations is not None:
                    observations[issuer] = _BatchObservation(_monotonic(), failure)
                raise
            if observations is not None:
                cached = observations[issuer] = _BatchObservation(
                    _monotonic() - observation.age, None)
        if cached is not None and cached.failure is not None:
            raise cached.failure
        try:
            record = regeventing.vet(rip, updates, db=self.lockbox._hby.db)
        except (kering.ValidationError, kering.InvalidValueError) as failure:
            raise verifying._translated(failure, rip) from failure
        return record.regid, issuer

    async def receive(self, batch, *, now: float, queued: bool = False) -> dict:
        """Take one batch of the current subscription: in order, or ignore it as old or
        foreign, or open a gap and recover."""
        heads = _heads(batch)
        number, full = batch["number"], batch["full"]
        if batch["subscription"] != self.store.subscription():
            return {"ignored": "foreign"}  # an earlier subscription's batch, replayed or late
        held, _, gap = self.store.sequence()
        if number <= held:
            return {"ignored": "old"}
        if number != held + 1 or (gap and not (full and number == 1)):
            logger.warning("Batch %s after %s: resubscribing to close the gap.", number, held)
            self.store.open_gap()
            failed = await self._recovered()
            return {"gap": True} if failed is None else {"gap": True, "recovering": failed}
        verified, refused, retryable = {}, {}, {}
        token = _batch_observations.set({})
        try:
            for head in heads:
                try:
                    regid, issuer = await self.judge(head["chain"])
                    if regid != head["registry"]:
                        raise MalformedBatch("the chain is not the registry it was sent as")
                except (BakoboError, MalformedBatch) as failure:
                    refused[head["registry"]] = getattr(failure, "code", "e.input.format.batch.f")
                    if isinstance(failure, BakoboError) and failure.retryable:
                        retryable[head["registry"]] = head["chain"]
                    continue
                verified[regid] = (issuer, head["chain"])
        finally:
            _batch_observations.reset(token)
        later = self._later_work(number) if queued else []
        outcomes = self.store.apply(
            subscription=batch["subscription"], number=number, arrived=now, full=full,
            verified=verified, refused=refused,
            queued_registries={regid for registries, _ in later for regid in registries},
            queued_full=any(later_full for _, later_full in later))
        if outcomes is None:  # recovered from, or overtaken, while its heads were judged
            return {"ignored": "superseded"}
        self.store.release(None if full else [head["registry"] for head in heads])
        kept = {regid: chain for regid, chain in retryable.items()
                if _REGID.fullmatch(regid) and regid not in verified and not any(
                    later_full or regid in registries for registries, later_full in later)}
        if not self.store.retain(kept, due=now + RETRY_BASE, max_heads=MAX_PENDING_HEADS,
                                 max_bytes=MAX_PENDING_BYTES):
            # Forgetting a refused head would leave its registry gapped for good (@3prxc795):
            # resubscribe instead, so the next full batch 1 delivers every head again.
            logger.warning("Too many refused heads to keep for a retry; resubscribing.")
            self.store.open_gap()
        refused.update({regid: outcome for regid, outcome in outcomes.items()
                        if outcome not in ("kept", "same")})
        return {"kept": [regid for regid, outcome in outcomes.items()
                         if outcome in ("kept", "same")], "refused": refused}

    async def retry(self, *, now: float) -> None:
        """Rejudge due transient refusals, with one bounded slice of work per tick and one KEL
        gather per issuer across it, until each verifies, fails for good, or is superseded
        (@3prxc795)."""
        token = _batch_observations.set({})
        try:
            for item in self.store.due(now, RETRY_TICK_LIMIT):
                await self._retry_one(item, now)
        finally:
            _batch_observations.reset(token)

    def _queued_for(self, regid: str) -> bool:
        return any(queued.batch["full"] or regid in queued.registries
                   for queued in self._queued.values())

    async def _retry_one(self, item, now: float) -> None:
        regid = item.regid
        if self._queued_for(regid):
            return
        stamp = self.store.retry_stamp(regid)
        try:
            judged, issuer = await self.judge(item.chain)
        except BakoboError as failure:
            if failure.retryable:
                attempts = item.attempts + 1
                # The inner min is not dead: it bounds 2**n should RETRY_CEILING ever be raised.
                self.store.reschedule(
                    regid, item.token, attempts=attempts,
                    due=now + min(RETRY_CEILING, RETRY_BASE * 2 ** min(attempts, 16)))
            else:
                self.store.release_if(regid, item.token)
            return
        if judged == regid:
            outcome = self.store.accept_retry(regid, issuer, item.chain, expected=stamp,
                                              queued_for=lambda: self._queued_for(regid))
            if outcome is None:
                self.store.reschedule(regid, item.token, due=now + RETRY_BASE,
                                      attempts=item.attempts)
                return
        self.store.release_if(regid, item.token)

    async def resync(self) -> str | None:
        """Ask again while a gap is open: None when there is none, "resubscribed", or the code
        that stopped it. The Observer's main loop calls this every resync interval."""
        if not self.store.sequence()[2]:
            return None
        if 1 in self._queued and self._queued[1].batch["full"]:
            return None
        if 1 in self._pages and self._pages[1].full:
            return None  # batch 1 is arriving in pages; its own grace decides (page-grace land)
        if self._recovery_task is not None and not self._recovery_task.done():
            return None
        failed = await self._recovered()
        return "resubscribed" if failed is None else failed

    async def _recovered(self) -> str | None:
        """Recover, returning the refusal's code instead of raising it: the gap stays open and
        nothing held is trusted as current until a full batch 1 arrives."""
        try:
            await self.recover()
        except BakoboError as failure:
            logger.warning("Resubscribing failed; the gap stays open: %s", failure)
            return failure.code
        return None

    async def recover(self) -> None:
        """Unsubscribe and subscribe again under a fresh nonce: only a new subscription restarts
        at a full batch 1 (witness this.i @o64bkgtl), and only batches carrying that nonce are
        taken, so nothing sent to an earlier subscription can close this gap."""
        nonce = self._begin_recovery()
        await self._finish_recovery(nonce)

    def _begin_recovery(self) -> str:
        """Gap the store and invalidate queued work before any network wait."""
        nonce = secrets.token_urlsafe(24)
        self._queued.clear()
        self._pages.clear()
        self._cancel_page_timer()
        self._queued_bytes = 0
        if self._missing_task is not None and self._missing_task is not asyncio.current_task():
            self._missing_task.cancel()
        self._missing_task = None
        self.store.restart_sequence(nonce)
        return nonce

    async def _finish_recovery(self, nonce: str) -> None:
        await self.registrar.unsubscribe()
        await self.registrar.subscribe(nonce)
