"""The Observer's durable state (@0yw7j8jp, @8pj9mv50).

One SQLite file, locked for the Observer's lifetime through its real path, owner-only, and never
pruned: per registry the newest verified chain and whether it is gapped, plus the batch bookkeeping
(last number, when it arrived, the current subscription's nonce, whether the subscription is in a
gap) and the Observer's own signing seed. Every batch is applied in one transaction, and a read
takes a registry's chain and freshness in one snapshot.
"""

from __future__ import annotations

import fcntl
import os
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import NamedTuple

import fiki

_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS registries (regid TEXT PRIMARY KEY, issuer TEXT NOT NULL, "
    "chain BLOB NOT NULL, gap INTEGER NOT NULL DEFAULT 1)",
    "CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value)",
)


class RetryStamp(NamedTuple):
    """A compare-and-swap token: what a retry saw before it awaited KEL judgment. The retry is
    kept only if all three still match when it lands, so no batch can have gapped or grown the
    registry, or the subscription, in between."""

    registry_changes: int
    """How many times this registry's held state or gap has changed in this process."""
    global_changes: int
    """How many times the subscription-wide missing flag has changed in this process."""
    gap: int | None
    """This registry's gap flag, or None when the store holds nothing for it."""


class StoreBusy(RuntimeError):
    """Another Observer process already owns this store."""


class ObserverStore:
    def __init__(self, path) -> None:
        path = Path(path)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(path.parent, 0o700)
        real = Path(os.path.realpath(path))
        previous = os.umask(0o077)
        try:
            self._lockfile = open(real, "ab")  # noqa: SIM115 - held for the store's lifetime
            try:
                fcntl.flock(self._lockfile, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                self._lockfile.close()
                raise StoreBusy(f"Another Observer already holds {real}.") from None
            self._db = sqlite3.connect(real, check_same_thread=False, isolation_level=None,
                                       timeout=10)
        finally:
            os.umask(previous)
        os.chmod(real, 0o600)
        self._lock = threading.Lock()
        self._registry_changes: dict[str, int] = {}
        self._global_changes = 0
        self._closed = False
        self._db.execute("PRAGMA synchronous=FULL")
        with self._tx():
            for statement in _SCHEMA:
                self._db.execute(statement)
            for name, value in (("number", 0), ("arrived", None), ("gap", 1),
                                ("missing", 0), ("nonce", None),
                                ("seed", fiki.Key.generate().seed)):
                self._db.execute("INSERT OR IGNORE INTO meta VALUES (?, ?)", (name, value))

    @contextmanager
    def _tx(self):
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._db.close()
            self._lockfile.close()

    def _meta(self, name: str):
        return self._db.execute("SELECT value FROM meta WHERE name=?", (name,)).fetchone()[0]

    def _set(self, name: str, value) -> None:
        self._db.execute("UPDATE meta SET value=? WHERE name=?", (value, name))

    def _touch(self, regid: str) -> None:
        self._registry_changes[regid] = self._registry_changes.get(regid, 0) + 1

    def key(self) -> fiki.Key:
        """The Observer's own key, which its subscription is signed with and identified by."""
        with self._lock:
            return fiki.Key.from_seed(bytes(self._meta("seed")))

    def held(self, regid: str) -> bytes | None:
        with self._lock:
            row = self._db.execute("SELECT chain FROM registries WHERE regid=?",
                                   (regid,)).fetchone()
        return None if row is None else bytes(row[0])

    def snapshot(self, regid: str) -> tuple[bytes, float | None, bool] | None:
        """One registry's chain, the last batch's arrival, and whether either the subscription
        or this registry is gapped, read together so no batch can commit between them."""
        with self._tx():
            row = self._db.execute("SELECT chain, gap FROM registries WHERE regid=?",
                                   (regid,)).fetchone()
            if row is None:
                return None
            return bytes(row[0]), self._meta("arrived"), bool(
                row[1] or self._meta("gap") or self._meta("missing"))

    def _keep(self, regid: str, issuer: str, chain: bytes) -> str:
        """Keep a verified chain only if it extends the one held: "kept", "same", "stale" or
        "fork". A chain is never replaced by one that does not extend it; a refused one gaps the
        registry."""
        row = self._db.execute("SELECT chain FROM registries WHERE regid=?", (regid,)).fetchone()
        outcome = "kept"
        if row is not None:
            held = bytes(row[0])
            if chain == held:
                outcome = "same"
            elif not chain.startswith(held):
                self._db.execute("UPDATE registries SET gap=1 WHERE regid=?", (regid,))
                self._touch(regid)
                return "stale" if held.startswith(chain) else "fork"
        self._db.execute("INSERT OR REPLACE INTO registries VALUES (?, ?, ?, 0)",
                         (regid, issuer, chain))
        self._touch(regid)
        return outcome

    def apply(self, *, subscription: str, number: int, arrived: float, full: bool,
              verified: dict, refused, queued_registries=(), queued_full=False) -> dict | None:
        """Take one in-order batch in one transaction and return each verified head's outcome,
        or None, changing nothing, if the batch is no longer the one expected.

        Judging a batch's heads awaits KEL gathering, and a recovery or the batch's successor can
        land meanwhile. So ``subscription`` must still be the current nonce and ``number`` still
        the next one, checked here, inside the transaction that would apply it.

        ``verified`` maps a registry to the (issuer, chain) that passed judgment; ``refused``
        names the registries whose head did not. A refused registry is gapped, and so is every
        registry a full batch leaves out, until a later batch delivers a verified head for it.
        A full batch 1 closes the subscription's gap.
        """
        with self._tx():
            if self._meta("nonce") != subscription or self._meta("number") != number - 1:
                return None
            outcomes = {regid: self._keep(regid, issuer, chain)
                        for regid, (issuer, chain) in verified.items()}
            for regid in refused:
                self._db.execute("UPDATE registries SET gap=1 WHERE regid=?", (regid,))
                self._touch(regid)
            if full:
                held = [row[0] for row in self._db.execute("SELECT regid FROM registries")]
                for regid in held:
                    if regid not in verified:
                        self._db.execute("UPDATE registries SET gap=1 WHERE regid=?", (regid,))
                        self._touch(regid)
            if queued_full:
                self._db.execute("UPDATE registries SET gap=1")
                self._global_changes += 1
            else:
                for regid in queued_registries:
                    self._db.execute("UPDATE registries SET gap=1 WHERE regid=?", (regid,))
                    self._touch(regid)
            self._set("number", number)
            self._set("arrived", arrived)
            if full and number == 1:
                self._set("gap", 0)
                self._global_changes += 1
        return outcomes

    def mark_queued(self, registries, *, full: bool, missing: bool) -> None:
        """An acknowledged head cannot let the older verified head appear current."""
        with self._tx():
            if full:
                self._db.execute("UPDATE registries SET gap=1")
                self._global_changes += 1
            else:
                for regid in registries:
                    self._db.execute("UPDATE registries SET gap=1 WHERE regid=?", (regid,))
                    self._touch(regid)
            if bool(self._meta("missing")) != missing:
                self._set("missing", int(missing))
                self._global_changes += 1

    def retry_stamp(self, regid: str) -> RetryStamp:
        """The gap generation a retry saw before it awaited KEL judgment."""
        with self._lock:
            return self._stamp(regid)

    def _stamp(self, regid: str) -> RetryStamp:
        row = self._db.execute("SELECT gap FROM registries WHERE regid=?", (regid,)).fetchone()
        return RetryStamp(registry_changes=self._registry_changes.get(regid, 0),
                          global_changes=self._global_changes,
                          gap=None if row is None else int(row[0]))

    def accept_retry(self, regid: str, issuer: str, chain: bytes, *, expected,
                     queued_for) -> str | None:
        """Keep a retry only if its gap generation and queue still match, atomically."""
        with self._tx():
            if (self._stamp(regid) != expected or self._meta("gap") or self._meta("missing") or
                    queued_for()):
                return None
            return self._keep(regid, issuer, chain)

    def sequence(self) -> tuple[int, float | None, bool]:
        """(last batch number, when it arrived, whether the subscription is in a gap)."""
        with self._lock:
            return self._meta("number"), self._meta("arrived"), bool(self._meta("gap"))

    def subscription(self) -> str | None:
        """The nonce the current subscription's batches must carry."""
        with self._lock:
            return self._meta("nonce")

    def open_gap(self) -> None:
        with self._tx():
            self._set("gap", 1)
            self._global_changes += 1

    def restart_sequence(self, nonce: str) -> None:
        """A new subscription is about to start under ``nonce``: expect its full batch 1 before
        trusting anything, and trust no registry until that batch delivers a verified head."""
        with self._tx():
            self._set("number", 0)
            self._set("gap", 1)
            self._set("missing", 0)
            self._set("nonce", nonce)
            self._db.execute("UPDATE registries SET gap=1")
            self._global_changes += 1
