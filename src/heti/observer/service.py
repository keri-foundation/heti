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
from heti.anchored.produce import keystate, verifying
from heti.errors import BakoboError

logger = logging.getLogger(__name__)

_batch_observations: ContextVar[dict[str, _BatchObservation] | None] = ContextVar(
    "observer_batch_observations", default=None)
"""One KEL observation per issuer per batch (@4fgkgc3t's 2026-09-25 follow-up), or per retry tick
(@3prxc795), set by `receive` around its head loop and by `retry` around its tick, and read by
`judge`. A ContextVar rather than a parameter because `judge` is also called on its own, where
nothing is shared: the default None means "neither", so no caller has to say which it is. Either
way an issuer the lockbox observed within recency is judged first against what it holds, and
gathered only if that cannot accept the chain (@6nwugfvw)."""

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
BATCH_JUDGE_TIMEOUT = 120.0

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
        self.store.release(None if batch["full"] else item.registries)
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
        if cached is None and self._held(issuer):
            # A held observation within recency is what any verify would accept, so the witnesses
            # are not asked again for every batch (@6nwugfvw). Only an acceptance is taken from
            # it: a chain the held KEL cannot vet, a head anchored after it above all, falls
            # through to a gather, so a refusal always rests on a fresh observation.
            try:
                record = regeventing.vet(rip, updates, db=self.lockbox._hby.db)
            except (kering.ValidationError, kering.InvalidValueError):
                pass
            else:
                # Not cached for the batch: the next head may be anchored past the held KEL, and
                # a cached observation would judge it without the gather it needs.
                return record.regid, issuer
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

    def _held(self, issuer: str) -> bool:
        """Whether the lockbox's own observation of ``issuer`` is within recency (@6nwugfvw).

        Never for the lockbox's own identifiers, whose gather asks nobody and so has nothing to
        save, nor for an issuer this process has not dated, which a gather must date first, nor
        under a key-state plan with no UseHeld step, which would never accept a held observation
        (land hostile pass 1), nor under one that asks a watcher before it, since a watcher may
        report a fork the held KEL does not show (the land's fix pass).
        """
        lockbox = self.lockbox
        instant = lockbox._observed.get(issuer)
        if issuer in lockbox._hby.habs or instant is None:
            return False
        steps = keystate.checked(lockbox._key_state.plan(aid=issuer))
        held = next((at for at, step in enumerate(steps) if isinstance(step, keystate.UseHeld)),
                    None)
        if held is None or not all(isinstance(step, keystate.AskWitnesses)
                                   for step in steps[:held]):
            return False  # the shortcut stands in for a witness gather, and for nothing else
        return lockbox._now() - instant <= self.recency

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
        self.store.release(None if full else [head["registry"] for head in heads])
        kept = {regid: chain for regid, chain in retryable.items()
                if _REGID.fullmatch(regid) and regid not in verified and not any(
                    item.batch["full"] or regid in item.registries for item in later)}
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
        self.store.restart_sequence(nonce)
        return nonce

    async def _finish_recovery(self, nonce: str) -> None:
        await self.registrar.unsubscribe()
        await self.registrar.subscribe(nonce)
