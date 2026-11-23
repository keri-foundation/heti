"""Five keripy methods, replaced until heti's keripy pin can move (ticks 6ftf, the P2 row, @2efs0w8j,
@6nwugfvw, @8rsvyujq).

The decision and its reasoning are in ``this.i``, beneath @7z63w6ld. In brief: keripy's
``Kever.locallyContributedIndices`` — which ``valSigsWigsDel`` uses to drop a remotely supplied
signature claiming to be a LOCAL member's — takes the index of the local member's *current* key
and raises ``ValueError`` when it is not in the event's signing list. A member the others removed
is exactly that case, so its lockbox could never take in its own removal (tick 6sad).

The replacement answers with every key in the list that the local member has ever had. It drops
every signature keripy's would, plus those under an older key of a member that has since rotated
its own identifier, and it never crashes. ``tests/produce/test_keripatch.py`` carries the guard
that fails once keripy's own method stops raising, which is the signal to delete this module.

The fourth is a witness's ``GET /query``, which gains a first-seen ordinal ``fn`` for a KEL query so
a consumer that holds a key history asks only for what the witness first saw since (@6nwugfvw). It
reaches every witness running in a process that imports heti, which is heti's demo witnesses and
the test pool; a stock witness ignores ``fn`` and serves the whole history, as it always did.

The fifth is the fork's ``regeventing._scanKel``, the anchor walk ``vetAnchor`` runs for every
registry event a verifier or the Observer vets, answered through the same seal index keyed by
digest, so judging a head reads what is new rather than the issuer's KEL from sn 0 (@8rsvyujq).
"""

from __future__ import annotations

import threading
import weakref

import falcon
from keri.acdc import regeventing
from keri.app import indirecting
from keri.core import coring, eventing, serdering
from keri.core.structing import SealEvent
from keri.db import basing
from keri.kering import Version

from . import readthrough

ORIGINAL = eventing.Kever.locallyContributedIndices
"""keripy's own method, kept so the guard test can ask whether it is still needed."""


def contributed(self, verfers) -> list[int]:
    """Indices of keys in ``verfers`` that this group's local member has ever held.

    Read off the member's own establishment events, so a key it has since rotated away from
    still identifies it in an older group event. Empty when it contributed nothing — a removed
    member's case — which is the answer keripy's version crashes on.
    """
    habord = self.db.habs.get(keys=(self.prefixer.qb64,))
    held = set()
    for message in self.db.clonePreIter(pre=habord.mid):
        held.update(serdering.SerderKERI(raw=bytes(message)).ked.get("k") or ())
    return [index for index, verfer in enumerate(verfers) if verfer.qb64 in held]


eventing.Kever.locallyContributedIndices = contributed


ORIGINAL_WITNESS_STATE = eventing.Kevery.fetchWitnessState
"""keripy's own walk, kept for what the replacement does not answer and for the equivalence test."""


def witness_state(self, pre, sn):
    """The witness list in force at ``sn``, read off key state when the walk would end there.

    keripy's ``fetchWitnessState`` walks the KEL backwards from ``sn`` to the last establishment
    event, and ``processReceipt`` calls it for every receipt — so on an identifier that anchors with
    interaction events each receipt costs a scan of everything since its last rotation (@3hdhgz66).
    For any ``sn`` at or after the kever's last establishment event that walk ends at that event,
    whose stored witness list is the kever's current one, so the answer is read straight off it.
    Anything earlier, or a prefix with no kever, goes to keripy's own method unchanged.
    """
    kever = readthrough.kever(self.kevers, pre)
    if kever is not None and sn >= kever.lastEst.s:
        return [coring.Prefixer(qb64=witness) for witness in kever.wits]
    return ORIGINAL_WITNESS_STATE(self, pre, sn)


eventing.Kevery.fetchWitnessState = witness_state


ORIGINAL_SEALING = basing.Baser.fetchLastSealingEventByEventSeal
"""keripy's own forward walk from ``sn``, kept for the equivalence test."""


class SealIndex:
    """Which sequence numbers' last events carry each event seal, for one prefix (@2efs0w8j).

    Built lazily and extended on every lookup over the events written since, so a lookup costs
    the new events and the seal's own entries rather than the KEL. A KEL rewritten beneath it, which
    is what a recovery rotation does, is noticed by the event at the index's high-water mark having
    changed or by an establishment event at or below it, and the index is then built again from
    sn 0; an ordinary rotation lands above the mark and only extends it. An event whose body was
    missing when it was reached is a gap, read again on each lookup until the body is there, as
    keripy's walk would find it then.
    """

    def __init__(self) -> None:
        self._sns: dict[tuple, list[int]] = {}
        self._through = -1
        self._said = None
        self._establishment = None
        self._gaps: set[int] = set()

    def lookup(self, kel, seal: tuple, start: int) -> list[int]:
        """The sequence numbers at or after ``start`` whose last event carried ``seal`` when seen.

        ``kel`` is a view with ``last(on)``, ``items(start)``, ``seals_at(on)`` and
        ``establishment()``, the last of which is the (sn, SAID) of the latest establishment event.
        """
        establishment = kel.establishment()
        if self._through >= 0 and (
                kel.last(self._through) != self._said or
                (establishment != self._establishment and establishment[0] <= self._through)):
            self.__init__()
        self._establishment = establishment
        for on in sorted(self._gaps):
            seals = kel.seals_at(on)
            if seals is not None:
                self._gaps.discard(on)
                self._add(on, seals)
        for on, said, seals in kel.items(self._through + 1):
            if seals is None:
                self._gaps.add(on)
            else:
                self._add(on, seals)
            self._through, self._said = on, said
        return sorted(on for on in self._sns.get(seal, ()) if on >= start)

    def _add(self, on: int, seals) -> None:
        for one in seals:
            self._sns.setdefault(one, []).append(on)


class _View:
    """One prefix's KEL in a keripy Baser, as :class:`SealIndex` reads it."""

    def __init__(self, db, preb: bytes, kever) -> None:
        self._db, self._preb, self._kever = db, preb, kever

    def last(self, on: int):
        return self._db.kels.getLast(keys=self._preb, on=on)

    def items(self, start: int):
        for _, on, said in self._db.kels.getLastItemIter(keys=self._preb, on=start):
            yield on, said, self._seals(said)

    def seals_at(self, on: int):
        said = self.last(on)
        return None if said is None else self._seals(said)

    def _seals(self, said):
        serder = _event(self._db, self._preb, said)
        return None if serder is None else tuple(_keyed(serder.seals))

    def establishment(self):
        return self._kever.lastEst.s, self._kever.lastEst.d


def _event(db, preb: bytes, said):
    """The event's body, or None when it is missing or cannot be read, as keripy's walk skips it."""
    try:
        return db.evts.get(keys=(preb, said))
    except Exception:
        return None


def _keyed(seals):
    """Each seal of an event that keripy would compare as a SealEvent, as a hashable key."""
    for seal in seals or ():
        if tuple(seal) == SealEvent._fields:
            try:
                yield _key(seal)
            except TypeError:
                continue


def _key(seal) -> tuple:
    key = tuple(seal[field] for field in SealEvent._fields)
    hash(key)
    return key


_INDEXES: "weakref.WeakKeyDictionary" = weakref.WeakKeyDictionary()
_LOCK = threading.Lock()


def sealing_event(self, pre, seal, sn=0):
    """keripy's ``fetchLastSealingEventByEventSeal``, answered through a :class:`SealIndex`.

    The same answer: the first sequence number at or after ``sn`` whose last event carries the
    seal and is fully witnessed, or None. Anything the index cannot answer exactly — a seal of
    another shape, a value that cannot be hashed, an ``sn`` that is not a plain non-negative
    integer, a prefix with no key state — goes to keripy's own walk.
    """
    if tuple(seal) != SealEvent._fields:
        return None
    try:
        wanted = _key(seal)
    except TypeError:
        return ORIGINAL_SEALING(self, pre, seal, sn)
    if type(sn) is not int or sn < 0:
        return ORIGINAL_SEALING(self, pre, seal, sn)
    preb = pre.encode() if isinstance(pre, str) else bytes(pre)
    try:
        aid = preb.decode()
    except UnicodeDecodeError:
        return ORIGINAL_SEALING(self, pre, seal, sn)
    kever = readthrough.kever(self.kevers, aid)
    if kever is None:
        return ORIGINAL_SEALING(self, pre, seal, sn)
    with _LOCK:
        indexes = _INDEXES.setdefault(self, {})
        index = indexes.setdefault(preb, SealIndex())
        candidates = index.lookup(_View(self, preb, kever), wanted, sn)
    for on in candidates:
        said = self.kels.getLast(keys=preb, on=on)
        serder = None if said is None else _event(self, preb, said)
        if serder is None or wanted not in set(_keyed(serder.seals)):
            continue  # no longer the last event there, or no longer carrying the seal
        if self.fullyWitnessed(serder):
            return serder
    return None


basing.Baser.fetchLastSealingEventByEventSeal = sealing_event


ORIGINAL_SCAN = regeventing._scanKel
"""The fork's own anchor walk, kept for the equivalence tests and for what the index cannot key."""


def _digests(serder) -> tuple:
    """The seal digests ``regeventing.sealDigests`` reads from an event, those that can be keyed.

    A digest that cannot be hashed equals no SAID, so leaving it out changes no answer.
    """
    keyed = []
    for digest in regeventing.sealDigests(serder):
        try:
            hash(digest)
        except TypeError:
            continue
        keyed.append(digest)
    return tuple(keyed)


class _DigestView(_View):
    """One prefix's KEL as :class:`SealIndex` reads it, keyed by seal digest (@8rsvyujq)."""

    def _seals(self, said):
        # Read as the walk reads, so a read that raises is not taken for a missing body
        # (codex on the land): only an absent body is a gap.
        serder = self._db.evts.get(keys=(self._preb, said))
        return None if serder is None else _digests(serder)


_DIGEST_INDEXES: "weakref.WeakKeyDictionary" = weakref.WeakKeyDictionary()


def anchoring_scan(db, pre, said):
    """The fork's ``regeventing._scanKel``, answered through a :class:`SealIndex` by digest.

    The same answer (@8rsvyujq): ``(sn, SAID)`` of the lowest sequence number up to the prefix's
    current one whose last event carries ``said`` among its seal digests, or None. A SAID that is
    not a string, a prefix that is not UTF-8, or an event the index cannot read goes to the fork's
    own walk, which raises exactly when it reaches an unreadable event before an anchor.
    """
    if not isinstance(said, str):
        return ORIGINAL_SCAN(db, pre, said)
    preb = pre.encode() if isinstance(pre, str) else bytes(pre)
    try:
        preb.decode()
    except UnicodeDecodeError:
        return ORIGINAL_SCAN(db, pre, said)
    kever = regeventing._kever(db, pre)
    if kever is None:
        return None
    try:
        with _LOCK:
            index = _DIGEST_INDEXES.setdefault(db, {}).setdefault(preb, SealIndex())
            candidates = index.lookup(_DigestView(db, preb, kever), said, 0)
    except Exception:
        # An event the index could not read: the walk answers, raising only if it reaches that
        # event before an anchor, and the index resumes from its last good event next time.
        return ORIGINAL_SCAN(db, pre, said)
    for on in candidates:
        if on > kever.sn:
            break  # an interaction a recovery superseded, past the KEL the walk reads
        digest = db.kels.getLast(keys=pre, on=on)
        serder = None if digest is None else db.evts.get(keys=(pre, digest))
        if serder is not None and said in regeventing.sealDigests(serder):
            return (on, serder.said)
    return None


regeventing._scanKel = anchoring_scan


ORIGINAL_QUERY = indirecting.QueryEnd.on_get
"""keripy's own ``GET /query``, which everything but a first-seen-ordinal KEL query still reaches."""


def query(self, req, rep):
    """``GET /query?typ=kel&pre=<aid>&fn=<n>``: the key history from first-seen ordinal ``n`` (@6nwugfvw).

    keripy's endpoint serves the whole first-seen log for a KEL query, or every event at or after a
    sequence number for ``sn``, and ignores ``fn``. A consumer refreshing a key history it already
    holds needs only what the witness first saw after it last asked, and first-seen order is the one
    that also delivers a recovery rotation superseding events it holds. This is ``clonePreIter`` from
    that ordinal, exactly as keripy's own replay produces it, so the bytes for ``fn=0`` are the bytes
    the endpoint served before. Everything else — no ``fn``, or another ``typ`` — is keripy's.
    """
    if req.get_param("typ") != "kel" or req.get_param("fn") is None:
        return ORIGINAL_QUERY(self, req, rep)
    pre = req.get_param("pre")
    if not pre:
        raise falcon.HTTPBadRequest(description="'pre' query param is required")
    if req.get_param("sn") is not None:
        raise falcon.HTTPBadRequest(
            description="a KEL query names a sequence number or a first-seen ordinal, not both")
    fn = req.get_param_as_int("fn", min_value=0)
    # The answer is still built whole and held three times over, as keripy's own is (~3ylh).
    version = self.hab.kevers[pre].serder.pvrsn if pre in self.hab.kevers else Version
    events = bytearray()
    for message in self.hab.db.clonePreIter(pre=pre, fn=fn, version=version):
        events.extend(message)
    rep.set_header("Content-Type", indirecting.CESR_CONTENT_TYPE)
    rep.status = falcon.HTTP_200
    rep.data = bytes(events)


indirecting.QueryEnd.on_get = query
