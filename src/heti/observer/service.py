"""The Observer's judgment: batches in order, chains verified against KEL it gathers itself
(@4fgkgc3t)."""

from __future__ import annotations

import asyncio
import base64
import binascii
import logging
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
"""One KEL observation per issuer per batch (@4fgkgc3t's 2026-09-25 follow-up), set by `receive`
around its head loop and read by `judge`. A ContextVar rather than a parameter because `judge` is
also reached from `retry`, outside any batch, where each call must gather afresh: the default None
means "no batch", so neither caller has to say which kind of call it is."""

MAX_PENDING_HEADS = 64
MAX_PENDING_BYTES = 16 * 1024 * 1024
RETRY_TICK_LIMIT = 8
RETRY_BASE = 1.0
RETRY_CEILING = 60.0
MAX_QUEUED_BATCHES = 64
MAX_QUEUED_BYTES = 64 * 1024 * 1024
GAP_GRACE = 5.0
BATCH_JUDGE_TIMEOUT = 120.0


@dataclass
class _Pending:
    chain: bytes
    due: float
    attempts: int = 0


@dataclass
class _Queued:
    batch: dict
    arrived: float
    size: int
    registries: tuple[str, ...]


@dataclass
class _BatchObservation:
    at: float
    failure: BakoboError | None


class MalformedBatch(ValueError):
    """A batch that does not have the shape the Registrar sends."""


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

    def __init__(self, *, store, lockbox, registrar, recency: float) -> None:
        self.store, self.lockbox, self.registrar, self.recency = store, lockbox, registrar, recency
        self._pending: dict[str, _Pending] = {}
        self._queued: dict[int, _Queued] = {}
        self._queued_bytes = 0
        self._drain_task: asyncio.Task | None = None
        self._missing_task: asyncio.Task | None = None
        self._recovery_task: asyncio.Task | None = None

    async def enqueue(self, batch, *, now: float, size: int) -> dict:
        """Accept a bounded, shaped batch promptly; judgment runs in number order afterward."""
        heads = _heads(batch)
        if batch["subscription"] != self.store.subscription():
            return {"ignored": "foreign"}
        number = batch["number"]
        if number <= self.store.sequence()[0] or number in self._queued:
            return {"ignored": "old"}
        if len(self._queued) >= MAX_QUEUED_BATCHES or self._queued_bytes + size > MAX_QUEUED_BYTES:
            nonce = self._begin_recovery()
            self._recovery_task = asyncio.create_task(self._finish_started_recovery(nonce))
            return {"busy": True}
        item = _Queued(batch, now, size, tuple(head["registry"] for head in heads))
        self._queued[number] = item
        self._queued_bytes += size
        if batch["full"]:
            self._pending.clear()
        else:
            for regid in item.registries:
                self._pending.pop(regid, None)
        expected = self.store.sequence()[0] + 1
        missing = False
        for queued_number in sorted(self._queued):
            if queued_number != expected:
                missing = True
                break
            expected += 1
        self.store.mark_queued(item.registries, full=batch["full"], missing=missing)
        self._start_drain()
        return {"queued": number}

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
                        BATCH_JUDGE_TIMEOUT)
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
        later = [item for other_number, item in self._queued.items()
                 if queued and other_number > number]
        outcomes = self.store.apply(
            subscription=batch["subscription"], number=number, arrived=now, full=full,
            verified=verified, refused=refused,
            queued_registries={regid for item in later for regid in item.registries},
            queued_full=any(item.batch["full"] for item in later))
        if outcomes is None:  # recovered from, or overtaken, while its heads were judged
            return {"ignored": "superseded"}
        if full:
            self._pending.clear()
        for head in heads:
            regid = head["registry"]
            self._pending.pop(regid, None)
            if (regid in retryable and regid not in verified and not any(
                    item.batch["full"] or regid in item.registries for item in later)):
                chain = retryable[regid]
                if len(self._pending) < MAX_PENDING_HEADS and (
                        sum(len(item.chain) for item in self._pending.values()) + len(chain)
                        <= MAX_PENDING_BYTES):
                    self._pending[regid] = _Pending(chain, now + RETRY_BASE)
        refused.update({regid: outcome for regid, outcome in outcomes.items()
                        if outcome not in ("kept", "same")})
        return {"kept": [regid for regid, outcome in outcomes.items()
                         if outcome in ("kept", "same")], "refused": refused}

    async def retry(self, *, now: float) -> None:
        """Rejudge due transient refusals, with one bounded slice of work per tick."""
        due = [(regid, item) for regid, item in self._pending.items() if item.due <= now]
        for regid, item in due[:RETRY_TICK_LIMIT]:
            if any(queued.batch["full"] or regid in queued.registries
                   for queued in self._queued.values()):
                continue
            stamp = self.store.retry_stamp(regid)
            try:
                judged, issuer = await self.judge(item.chain)
            except BakoboError as failure:
                if self._pending.get(regid) is not item:
                    continue
                if failure.retryable:
                    item.attempts += 1
                    # The inner min is not dead: it bounds 2**n should RETRY_CEILING ever be raised.
                    item.due = now + min(RETRY_CEILING, RETRY_BASE * 2 ** min(item.attempts, 16))
                else:
                    del self._pending[regid]
                continue
            if self._pending.get(regid) is not item:
                continue
            if judged == regid:
                outcome = self.store.accept_retry(
                    regid, issuer, item.chain, expected=stamp,
                    queued_for=lambda: any(
                        queued.batch["full"] or regid in queued.registries
                        for queued in self._queued.values()))
                if outcome is None:
                    item.due = now + RETRY_BASE
                    continue
            del self._pending[regid]

    async def resync(self) -> str | None:
        """Ask again while a gap is open: None when there is none, "resubscribed", or the code
        that stopped it. The Observer's main loop calls this every resync interval."""
        if not self.store.sequence()[2]:
            return None
        if 1 in self._queued and self._queued[1].batch["full"]:
            return None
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
        self._queued_bytes = 0
        if self._missing_task is not None and self._missing_task is not asyncio.current_task():
            self._missing_task.cancel()
        self._missing_task = None
        self._pending.clear()
        self.store.restart_sequence(nonce)
        return nonce

    async def _finish_recovery(self, nonce: str) -> None:
        await self.registrar.unsubscribe()
        await self.registrar.subscribe(nonce)
