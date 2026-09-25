"""The Observer's durable state (@0yw7j8jp, @8pj9mv50).

One SQLite file, locked for the Observer's lifetime through its real path, owner-only, and never
pruned: per registry the newest verified chain, plus the batch bookkeeping (last number, when it
arrived, whether a gap is open) and the Observer's own signing seed.
"""

from __future__ import annotations

import fcntl
import os
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

import fiki

_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS registries (regid TEXT PRIMARY KEY, issuer TEXT NOT NULL, "
    "chain BLOB NOT NULL)",
    "CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value)",
)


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
        self._closed = False
        self._db.execute("PRAGMA synchronous=FULL")
        with self._tx():
            for statement in _SCHEMA:
                self._db.execute(statement)
            for name, value in (("number", 0), ("arrived", None), ("gap", 1),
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

    def key(self) -> fiki.Key:
        """The Observer's own key, which its subscription is signed with and identified by."""
        with self._lock:
            return fiki.Key.from_seed(bytes(self._meta("seed")))

    def held(self, regid: str) -> bytes | None:
        with self._lock:
            row = self._db.execute("SELECT chain FROM registries WHERE regid=?",
                                   (regid,)).fetchone()
        return None if row is None else bytes(row[0])

    def keep(self, regid: str, issuer: str, chain: bytes) -> str:
        """Keep a verified chain only if it extends the one held: "kept", "same", "stale" or
        "fork". A chain is never replaced by one that does not extend it."""
        with self._tx():
            row = self._db.execute("SELECT chain FROM registries WHERE regid=?",
                                   (regid,)).fetchone()
            if row is not None:
                held = bytes(row[0])
                if chain == held:
                    return "same"
                if held.startswith(chain):
                    return "stale"
                if not chain.startswith(held):
                    return "fork"
            self._db.execute("INSERT OR REPLACE INTO registries VALUES (?, ?, ?)",
                             (regid, issuer, chain))
        return "kept"

    def sequence(self) -> tuple[int, float | None, bool]:
        """(last batch number, when it arrived, whether a gap is open)."""
        with self._lock:
            return self._meta("number"), self._meta("arrived"), bool(self._meta("gap"))

    def accept(self, *, number: int, arrived: float, full: bool) -> None:
        """Record a batch taken in order. A full first batch of a subscription closes a gap."""
        with self._tx():
            self._set("number", number)
            self._set("arrived", arrived)
            if full and number == 1:
                self._set("gap", 0)

    def open_gap(self) -> None:
        with self._tx():
            self._set("gap", 1)

    def restart_sequence(self) -> None:
        """A new subscription is about to start: expect batch 1, full, before trusting anything."""
        with self._tx():
            self._set("number", 0)
            self._set("gap", 1)
