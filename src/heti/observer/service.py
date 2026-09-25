"""The Observer's judgment: batches in order, chains verified against KEL it gathers itself
(@4fgkgc3t)."""

from __future__ import annotations

import base64
import binascii
import logging
import secrets

from keri import kering
from keri.acdc import regeventing

from heti.anchored.produce import verifying
from heti.errors import BakoboError

logger = logging.getLogger(__name__)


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

    async def judge(self, chain: bytes) -> tuple[str, str]:
        """Verify one registry chain against its issuer's KEL, gathered by this lockbox.

        The KEL the Registrar sent alongside is never used: the Observer must not rely on the
        Registrar's word (@4fgkgc3t). Returns (registry SAID, issuer AID) or raises by name.
        """
        rip, updates = verifying._chain(chain)
        issuer = rip.sad["i"]
        await verifying._observe(self.lockbox, issuer, self.recency, None)
        try:
            record = regeventing.vet(rip, updates, db=self.lockbox._hby.db)
        except (kering.ValidationError, kering.InvalidValueError) as failure:
            raise verifying._translated(failure, rip) from failure
        return record.regid, issuer

    async def receive(self, batch, *, now: float) -> dict:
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
        verified, refused = {}, {}
        for head in heads:
            try:
                regid, issuer = await self.judge(head["chain"])
                if regid != head["registry"]:
                    raise MalformedBatch("the chain is not the registry it was sent as")
            except (BakoboError, MalformedBatch) as failure:
                refused[head["registry"]] = getattr(failure, "code", "e.input.format.batch.f")
                continue
            verified[regid] = (issuer, head["chain"])
        outcomes = self.store.apply(subscription=batch["subscription"], number=number,
                                    arrived=now, full=full, verified=verified, refused=refused)
        if outcomes is None:  # recovered from, or overtaken, while its heads were judged
            return {"ignored": "superseded"}
        refused.update({regid: outcome for regid, outcome in outcomes.items()
                        if outcome not in ("kept", "same")})
        return {"kept": [regid for regid, outcome in outcomes.items()
                         if outcome in ("kept", "same")], "refused": refused}

    async def resync(self) -> str | None:
        """Ask again while a gap is open: None when there is none, "resubscribed", or the code
        that stopped it. The Observer's main loop calls this every resync interval."""
        if not self.store.sequence()[2]:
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
        nonce = secrets.token_urlsafe(24)
        self.store.restart_sequence(nonce)
        await self.registrar.unsubscribe()
        await self.registrar.subscribe(nonce)
