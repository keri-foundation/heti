"""The Observer's durable state (@0yw7j8jp, @8pj9mv50).

One SQLite file, locked for the Observer's lifetime through its real path, owner-only, and never
pruned: per registry the newest verified chain and whether it is gapped, plus the batch bookkeeping
(last number, when it arrived, the current subscription's nonce, whether the subscription is in a
gap) and the Observer's own signing seed. Every batch is applied in one transaction, and a read
takes a registry's chain and freshness in one snapshot.

Beside the verified chains it keeps the heads refused for a retryable reason, one per registry, so
a retry can judge them again (@3prxc795). They are unverified and never answered from; a new
subscription clears them, since its full batch 1 delivers every head again.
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
    "CREATE TABLE IF NOT EXISTS pending (regid TEXT PRIMARY KEY, chain BLOB NOT NULL, "
    "due REAL NOT NULL, attempts INTEGER NOT NULL, token INTEGER NOT NULL)",
    "CREATE INDEX IF NOT EXISTS pending_due ON pending (due, token)",
)


_SIZE = "(length(CAST(regid AS BLOB)) + length(chain))"
"""What one retained head costs against the byte cap: its registry name as well as its chain, since
both come from the untrusted Registrar and both are stored (codex's hostile pass on this land)."""


def _size(regid: str, chain: bytes) -> int:
    return len(regid.encode()) + len(chain)


class Retained(NamedTuple):
    """One head kept for a retry: unverified, so it is judged again and never answered from."""

    regid: str
    chain: bytes
    attempts: int
    token: int
    """Which retention this is. A head retained again for the same registry gets a new token, so
    a retry that judged the older one cannot reschedule or release the newer."""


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
            # The instance lock is an flock on a sidecar beside the database, never on the
            # database itself: on macOS flock and SQLite's POSIX fcntl locks are one lock family,
            # and an flock on the database made SQLite's own first lock fail with "database is
            # locked". Named from the resolved path, so a symlinked store meets the same lock.
            self._lockfile = open(f"{real}.lock", "ab")  # noqa: SIM115 - held for the lifetime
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
            count, size, token = self._db.execute(
                f"SELECT count(*), coalesce(sum({_SIZE}), 0), coalesce(max(token), 0) "
                "FROM pending").fetchone()
        self._retained_count, self._retained_bytes, self._token = count, size, token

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

    def retain(self, heads: dict[str, bytes], *, due: float, max_heads: int,
               max_bytes: int) -> bool:
        """Keep each refused head for a retry, replacing any older one for its registry, and
        say whether every one fit under the caps. A head that does not fit is not kept; the
        caller must not let its registry depend on it (@3prxc795)."""
        fitted = True
        with self._tx():
            for regid, chain in heads.items():
                row = self._db.execute(f"SELECT {_SIZE} FROM pending WHERE regid=?",
                                       (regid,)).fetchone()
                count = self._retained_count - (row is not None)
                size = self._retained_bytes - (row[0] if row is not None else 0)
                if count + 1 > max_heads or size + _size(regid, chain) > max_bytes:
                    fitted = False
                    continue
                self._token += 1
                self._db.execute("INSERT OR REPLACE INTO pending VALUES (?, ?, ?, 0, ?)",
                                 (regid, chain, due, self._token))
                self._retained_count = count + 1
                self._retained_bytes = size + _size(regid, chain)
        return fitted

    def release(self, regids=None) -> None:
        """Forget the retained heads for ``regids``, or every one when it is None: a later head
        or a new subscription supersedes them."""
        with self._tx():
            self._release(regids)

    def _release(self, regids) -> None:
        if regids is None:
            self._db.execute("DELETE FROM pending")
            self._retained_count = self._retained_bytes = 0
            return
        for regid in regids:
            row = self._db.execute(f"DELETE FROM pending WHERE regid=? RETURNING {_SIZE}",
                                   (regid,)).fetchone()
            if row is not None:
                self._retained_count -= 1
                self._retained_bytes -= row[0]

    def release_if(self, regid: str, token: int) -> None:
        """Forget a retained head only if it is still the retention a retry judged."""
        with self._tx():
            row = self._db.execute(
                f"DELETE FROM pending WHERE regid=? AND token=? RETURNING {_SIZE}",
                (regid, token)).fetchone()
            if row is not None:
                self._retained_count -= 1
                self._retained_bytes -= row[0]

    def reschedule(self, regid: str, token: int, *, due: float, attempts: int) -> None:
        """Move a retained head's next judgment, unless a newer head has replaced it."""
        with self._tx():
            self._db.execute("UPDATE pending SET due=?, attempts=? WHERE regid=? AND token=?",
                             (due, attempts, regid, token))

    def due(self, now: float, limit: int) -> list[Retained]:
        """The retained heads whose judgment is due, soonest first, at most ``limit``."""
        with self._lock:
            rows = self._db.execute(
                "SELECT regid, chain, attempts, token FROM pending WHERE due<=? "
                "ORDER BY due, token LIMIT ?", (now, limit)).fetchall()
        return [Retained(regid, bytes(chain), attempts, token)
                for regid, chain, attempts, token in rows]

    def retained(self) -> dict[str, tuple[float, int]]:
        """Every retained head's (due, attempts), by registry."""
        with self._lock:
            return {regid: (due, attempts) for regid, due, attempts in self._db.execute(
                "SELECT regid, due, attempts FROM pending")}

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
            self._release(None)
            self._global_changes += 1
