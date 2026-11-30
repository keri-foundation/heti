"""The store: one keripy environment per home, opened and owned by heti (`this.i` @3qsuwul8).

A caller never receives a ``Habery``, a ``Hab``, a ``Keeper`` or a ``Manager``, and never opens one
alongside heti's. The reason is correctness rather than trust — unlike a frozen dataclass a caller
could reconstruct for itself, a second handle onto one keystore can destroy key material heti is
responsible for, and heti can actually prevent that.

**And a second program, not only a second handle** (@43f5l56f). A home is held for the lifetime of
the lockbox by an advisory lock the kernel takes back when the holder dies, so "stop the service
before you open the TUI" is a mechanism rather than a convention. What that stops is not LMDB-level
corruption, which LMDB's own documentation says it resists across processes, but the layer above
it: a home is three environments, atomicity is per environment, and the per-AID locks in
:mod:`.locking` are threading objects that reach no further than this interpreter.

**One environment per home, not per AID.** A ``Habery`` is a shared environment holding many habs
keyed by prefix, so the alternative was real: an environment per AID would remove every shared
structure, at the price of turning a home with ten facets into ten keystores. The core is meant to
be one movable, backup-able unit, and the parallelism the split would buy is recovered almost
entirely by locking per AID instead (@6gd83l6k).
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import pathlib
import secrets
import shutil
import string
import threading
import time
import urllib.parse
from collections.abc import Callable
from typing import NamedTuple

import httpx
from keri import kering
from keri.kering import Ilks, Version, Vrsn_1_0, Vrsn_2_0
from keri.acdc.regbasing import RegBaser
from keri.acdc.registering import RegistryStore
from keri.acdc.registraring import Registry as TelRegistry
from keri.app import configing, habbing, keeping, organizing
from keri.core import coring, eventing, parsing, routing, scheming, serdering
from keri.core.counting import Counter
from keri.db import basing, dbing
from keri.help import helping

from heti.anchored import errors as anchored_errors
from heti.anchored import stores
from heti.anchored.consume import Evidence, Segment, resolve_key_state
from heti.anchored.consume.resolve import establishes, forked_at, genusify, read_key_state

from . import archive as archiving
from . import (algorithms, credentials, declaring, designation, errors, escrow, external, grouping,
               keystate, notifying, pending, readthrough, schemas, sealing, witnessing)
from . import copies as copies_
from . import mounts
from .algorithms import Algorithm
from .egress import Egress
from .lanes import Lanes
from .facets import OtherFacet, OwnFacet, demand_held
from .naming import Naming
from .locking import Claim, Locks

PASSCODE_LENGTH = 21
"""Characters in a passcode: exactly what keripy reads (keri/app/habbing.py:265)."""

PASSCODE_CHARS = string.ascii_letters + "123456789"
"""What :func:`new_passcode` draws from, as ``kli passcode generate`` does (no 0, so nothing is
mistaken for O). Every one of them is a base64 character, which is what keripy reads."""

_BASE64URL = frozenset(string.ascii_letters + string.digits + "-_")


def new_passcode() -> str:
    """A passcode for a new lockbox, made the way ``kli passcode generate`` makes one (@58jdqk6c).

    21 characters drawn at random from :data:`PASSCODE_CHARS`, about 124 bits. heti generates every
    passcode, because the word means a secret nobody chose. Keep it in a password manager or an
    application's secret store; nothing recovers a lockbox without it."""
    return "".join(secrets.choice(PASSCODE_CHARS) for _ in range(PASSCODE_LENGTH))

ENVIRONMENT = "lockbox"
"""The keripy environment name inside a home. Fixed: one home holds one lockbox."""

ALIAS_FIELD = "alias"
"""Where an alias lives in keripy's contact store, for own facets and others alike.

heti keeps no contact book of its own (@9ezdh7cn). keripy already has one — an ``Organizer`` over
``db.cons`` — and own facets share it rather than using keripy's hab *name*, because that name is
enforced unique and an alias must not be: uniqueness is not an alias's to promise, and two facets
carrying one nickname is a case the API is required to allow.
"""

WHO_FIELD = "who"
ROLE_FIELD = "role"
SCOPE_FIELD = "scope"
REFLEXIVE_FIELD = "reflexive"
FLAGS_FIELD = "flags"
"""What an alias was rendered from, and what qualifies it (@8t5uez4y, @8eunte04).

Beside the alias rather than in a store of the display layer's own, because the library can already
change an alias and a second store would drift from it silently. This plane stores the five values
and reads none of them: what a rendering looks like and what a flag digit means belong to
``heti.tui``, which is the only place that may import ``heti.coia``.
"""

REFLEXIVE_MARK = "yes"
"""What ``reflexive`` holds when the subject of an entry is this lockbox's owner. Text, because
keripy's field store takes no booleans — the same reason ``confirmed`` is a word."""

ACCEPTED_FIELD = "accepted"
"""Which weaknesses in an identifier's construction somebody has decided to live with.

Opaque text, replaced whole. COIA §6.4 requires an implementation to have a policy for when the
unfit flag is re-set and deliberately supplies none, so the policy — and the vocabulary it records
weaknesses in — is the display layer's (@4dyjv053). What is stored here is its answer."""

CONFIRMED_FIELD = "confirmed"
"""Whether a human vouched for who is behind a contact's AID. Never set by anything automatic."""

CONFIRMED_MARK = "yes"
"""What that field holds when they have. Text, because keripy's field store takes no booleans."""

GROUND_FIELD = "ground"
"""What a confirmation rested on, in the words whoever made it used (@7zqsgz78).

Absence of the unverified flag asserts nothing on its own, so what makes an unflagged entry worth
anything on a screen is being able to say what somebody decided and why. Empty where nobody
recorded one, which is what every confirmation made before this existed carries."""

OOBI_FIELD = "oobi"
"""The URL a contact was bootstrapped from, kept so a refresh knows where to look again."""

class Lockbox:
    """One party's private store: created or opened with a passcode, and closed explicitly.

    Safe to share across threads. Mutators serialize per AID, and inception additionally across the
    environment, which is the discipline @6gd83l6k measured the need for.

    **Share it rather than opening a second one.** That is true within this process, where a second
    handle is refused outright, and across the machine, where the home is held until this lockbox
    closes and another program asking for it is told who has it (@43f5l56f).
    """

    # --- construction ---

    def __init__(self, *, path: str, hby, locks: Locks, claim: Claim,
                 timeout: float, now=time.monotonic,
                 retention: float = escrow.RETENTION,
                 key_state: keystate.KeyStatePolicy = keystate.DEFAULT_KEY_STATE,
                 egress=None) -> None:
        """Private. Use :meth:`create` or :meth:`open`, which is what owns the lifetime."""
        self._path = path
        self._egress = egress
        """The deployment's say over which addresses heti may reach, or None to reach any
        (@7kp370s5)."""
        self._key_state = key_state
        """Where a verify looks for another identifier's key state (@58m9nwx0)."""
        self._hby = hby
        sealing.install_switches(self)
        self._retention = retention
        """Seconds a grant short of its threshold is held (@029hw48g). The application-level
        default every operation inherits; ``admit`` takes a per-call override."""
        self._kramer = None
        """This home's timeliness cache, built on first use and never a background loop."""
        self._window = retention
        """The window the cache is currently configured for, so a call asking for a different
        one reconfigures and a call asking for the same one does not."""
        self._locks = locks
        self._claim = claim
        """The home's hold, in this process and on this machine, given back at :meth:`close`."""
        self._timeout = timeout
        self._now = now
        self._lanes = Lanes(box=self, now=now)
        self._announcer = notifying.Announcer()
        """Who hears of each anchor's local write (@8zd6zygg); see :meth:`on_anchor`."""
        self._anchorings: dict = {}
        """Per witnessed facet, the queue its concurrent anchors coalesce in (@69ln7vtw)."""
        """One long-lived lane per witness, shared by every AID (@887nwptd)."""
        self._contacts = organizing.Organizer(hby=hby)
        self._registries = None
        self._retained = None
        self._copy_bindings = None
        self._presenting = threading.Lock()
        self._claiming_copies: set[str] = set()
        self._claiming_contexts: dict[str, str] = {}
        """Copies and contexts a presentation is claiming right now, so a second one in flight
        never takes either (@6ffesq9d). In memory: a claim interrupted by a crash leaves its
        seal in the KEL, which is the record that outlives the process."""
        self._issuing: set[tuple[str, str]] = set()
        """The (facet, credential) issues running in this process, whose in-flight markers
        reconciliation leaves alone (@6x3jtpzh). In memory for @6ffesq9d's reason: what outlives
        a crash is the marker itself, and a marker no running call holds is one to reconcile."""
        self._closed = False
        self._sealing_key: bytes | None = None
        self._signers: dict[str, external.Binding] = {}
        """The external signer bound to each identifier that has one, for this session only
        (@5t0f8uuy)."""
        self._observed: dict[str, float] = {}
        """When this process last learned each contact's KEL first-hand, from a corroborated
        gather or from a watcher's poll as the watcher dated it, on this lockbox's own clock — the instants recency is measured against (@3t2th0fp,
        @5j6lwe52). In memory deliberately: heti's own observations, never a persisted
        assertion a restarted process would inherit without having observed anything."""
        self._silence: dict[str, tuple[str, ...]] = {}
        """Per contact, the designated witnesses the last gather asked that contributed
        nothing — the omission caveat a verdict carries (@oiuds2)."""
        self._cursors: dict[tuple[str, str], _Cursor] = {}
        """Per contact and designated witness, how many of the contact's events that witness has
        served this lockbox in first-seen order that keripy accepted, and the last of them, which
        a refresh asks it to open with (@6nwugfvw). In memory: a lost cursor costs one whole
        fetch."""

    @classmethod
    def create(cls, *, path, passcode: str, recovery: str, now=time.monotonic,
               timeout: float = witnessing.DEFAULT_TIMEOUT,
               retention: float = escrow.RETENTION,
               key_state: keystate.KeyStatePolicy = keystate.DEFAULT_KEY_STATE,
               egress=None) -> Lockbox:
        """Build a lockbox at ``path``, refusing anything already there.

        ``passcode`` is one :func:`new_passcode` made, or one in the same format, which is
        keripy's: 21 base64url characters. Anything else is refused, because a passcode is
        generated rather than chosen (@58jdqk6c).

        ``key_state`` is the policy every verify follows for another identifier's key state
        (@58m9nwx0). The default gathers from that identifier's own witnesses, then falls back to
        what is held; sedi's G8 configuration asks the enterprise's watcher instead, and never the
        witnesses.

        ``egress``, here and on :meth:`open`, is the deployment's say over which addresses heti may
        reach: called with each URL somebody else chose before anything is sent there, and only
        ``True`` permits it. ``None`` permits every address, which is what heti did before it
        existed (@7kp370s5). It belongs to the deployment rather than the store, so it is not kept.
        """
        _check_policy(key_state)
        passcode = _check_passcode(passcode)
        sealing._key(recovery)

        home = _resolve(path)
        parent = pathlib.Path(home).parent
        if not parent.is_dir():
            raise errors.NO_PARENT(parent=str(parent))
        if _keystore(home).exists():
            raise errors.LOCKBOX_EXISTS(path=home)
        stores.map_size()  # a size that is not one refuses before anything is built (@023sxlw5)
        _prepare(home)

        claim = Claim(home)
        with claim:
            box = cls(path=home, hby=_environment(home, passcode), locks=Locks(), claim=claim,
                      timeout=timeout, now=now, retention=retention,
                      key_state=key_state, egress=egress)
            try:
                sealing.install(box, recovery)
            except BaseException:
                box._shut()
                raise
            return box

    @classmethod
    def open(cls, *, path, passcode: str, recovery: str | None = None, now=time.monotonic,
             timeout: float = witnessing.DEFAULT_TIMEOUT,
             retention: float = escrow.RETENTION,
             key_state: keystate.KeyStatePolicy = keystate.DEFAULT_KEY_STATE,
             egress=None) -> Lockbox:
        """Open the lockbox at ``path``, refusing if there is none or the passcode does not fit.

        ``key_state`` and ``egress`` are as for :meth:`create`: a policy is configuration, never
        stored, so a reopened lockbox follows whatever policy it is opened with."""
        _check_policy(key_state)
        passcode = _check_passcode(passcode)
        home = _resolve(path)
        if not _keystore(home).exists():
            raise errors.NO_LOCKBOX(path=home, found=_describe(home))
        stores.map_size()
        _prepare(home)

        claim = Claim(home)
        with claim:
            box = cls(path=home, hby=_environment(home, passcode), locks=Locks(), claim=claim,
                      timeout=timeout, now=now, retention=retention,
                      key_state=key_state, egress=egress)
            try:
                if recovery is not None:
                    box._sealing_key = sealing.resolve(box, recovery)
                    # Nothing else can be running yet, so this is where a seal interrupted by
                    # a crash mid-rotation is repaired for every identifier at once.
                    sealing.sweep(box, box._sealing_key)
            except BaseException:
                box._shut()
                raise
            box._lanes.resume()
            return box

    @property
    def has_recovery(self) -> bool:
        self._open_or_raise()
        return sealing.has_recovery(self)

    def set_recovery(self, *, recovery: str) -> None:
        """Give a lockbox from before recovery codes its one permanent code."""
        self._open_or_raise()
        if sealing.has_recovery(self):
            raise errors.RECOVERY_EXISTS()
        sealing.install(self, recovery)

    # --- moving one: an archive out, and a lockbox back (@0sp4ygs0) ---

    @classmethod
    def back_up(cls, *, path, passcode: str, archive, secret: str | None = None,
                force: bool = False) -> archiving.Backup:
        """Write the lockbox at ``path`` into one AES-256 zip, and say what that turned out to be.

        A classmethod, beside :meth:`create` and :meth:`open`, because **a coherent snapshot is
        only possible when nobody is inside**. A lockbox is three LMDB environments under one
        home, and a copy taken while one of them is being written can hold a key history whose
        keys are not in the keystore — which signs perfectly and can never rotate again, the one
        loss KERI calls unrecoverable (@6gd83l6k). LMDB will hand out a consistent copy of *one*
        environment on demand, and three such copies are three instants; so the store is shut for
        the duration instead, and a torn archive becomes impossible rather than unlikely. The
        path is claimed throughout, so nothing in this process can open it in the meantime, and
        the store this ran against is unchanged when it finishes.

        ``passcode`` is required and is **proved**, by opening the store with it before anything
        is written. That is what makes the default key trustworthy: leave ``secret`` out and the
        archive is keyed by the lockbox's own passcode, so there is one secret to lose rather than
        two, and an archive keyed by a mistyped one would only be discovered by whoever needed it.
        Pass ``secret`` to key it differently on purpose; it is held to the passcode's format,
        one :func:`new_passcode` made, because the archive protects everything the lockbox protects.

        Refuses to write over a file that is already there unless ``force`` says to.
        """
        passcode = _check_passcode(passcode)
        chosen = _check_secret(secret, passcode)

        home = _resolve(path)
        if not _keystore(home).exists():
            raise errors.NO_LOCKBOX(path=home, found=_describe(home))
        stores.map_size()
        _prepare(home)

        claim = Claim(home, refusal=errors.LOCKBOX_BUSY, release=True)
        with claim:
            reader = cls(path=home, hby=_environment(home, passcode), locks=Locks(), claim=claim,
                         timeout=witnessing.DEFAULT_TIMEOUT)
            try:
                manifest = archiving.describe(lockbox=reader, created=helping.nowIso8601())
            finally:
                reader._shut()
            # The hold stays; the record of who holds it does not. Everything under the home
            # travels verbatim (@0sp4ygs0), and this is the one file under it whose truth is
            # about a running machine — a copy that named the process which took it would say
            # something false the moment it was written (@43f5l56f).
            claim.anonymize()
            return archiving.write(home=home, archive=archive, secret=chosen,
                                   manifest=manifest, force=force)

    @classmethod
    def restore(cls, *, archive, path, secret: str) -> archiving.Restoration:
        """Unpack an archive into a lockbox at ``path``, and say what it could not carry.

        **Not a pure inverse, and the surface says so.** What comes back holds every byte the
        store held, and what it knows about where other parties live is what was true when the
        archive was made — heti cannot tell which of those addresses has moved since. So the
        return value names the identifiers whose whereabouts should be established again: the
        contacts in the address book, and the witnesses this party's own identifiers designate.
        A restore that stayed silent about that would hand back a party that believes it can
        reach its own witnesses (@0sp4ygs0, @6rhk39t8).

        The lockbox is left **closed**. ``secret`` opens the archive and the passcode opens the
        lockbox, and they are only the same string when nobody chose otherwise, so handing back
        an open store would mean asking for both secrets to do one thing. :meth:`open` is the
        next act, exactly as it is after :meth:`create`.

        Refuses over an existing lockbox, and never over anything else either — the destination is
        written by moving a fully unpacked tree onto it, so a refusal anywhere leaves the path as
        it was found. No claim is taken on the destination: every claimant is a lockbox and a
        lockbox needs a keystore, so a path this would agree to write to is a path nobody holds.
        """
        if not isinstance(secret, str):
            raise TypeError(f"secret must be a str, not {type(secret).__name__}")

        home = _resolve(path)
        parent = pathlib.Path(home).parent
        if not parent.is_dir():
            raise errors.NO_PARENT(parent=str(parent))
        if _keystore(home).exists():
            raise errors.LOCKBOX_EXISTS(path=home)
        # A restore writes the same three stores a create makes, so it asks the same question
        # before staging a byte, rather than leaving key material on a mount open would refuse.
        # It stages in the parent, so the parent is asked too: a local destination under a
        # network parent would otherwise put the unpacked lockbox on the mount first.
        _demand_local_stores(home)
        mounts.demand_local(path=str(parent))
        secret = _plain(secret)
        if not _well_formed(secret):
            raise errors.MALFORMED_SECRET()
        return archiving.read(archive=archive, home=home, secret=secret)

    # --- the lifetime ---

    @property
    def path(self) -> str:
        """Where this lockbox lives, resolved."""
        return self._path

    @property
    def closed(self) -> bool:
        return self._closed

    def close(self) -> None:
        """Shut the environment and release the path. Calling it twice is not an error."""
        if self._closed:
            return
        try:
            self._shut()
        finally:
            self._claim.release()

    def _shut(self) -> None:
        """Shut the stores without giving the path back.

        Split out for :meth:`back_up`, which needs the store closed and the claim still held: the
        window between letting go of a path and reading the files on it is exactly where a second
        handle would get in, and that is the window a coherent copy cannot have.
        """
        self._closed = True
        self._sealing_key = None
        self._lanes.close()
        if self._registries is not None:
            self._registries.close(clear=False)
        self._hby.close()

    def __enter__(self) -> Lockbox:
        return self

    def __exit__(self, kind, value, traceback) -> bool:
        self.close()
        return False

    def _open_or_raise(self) -> None:
        """Every public verb starts here. A closed lockbox never quietly reopens itself."""
        if self._closed:
            raise errors.LOCKBOX_CLOSED()

    def on_anchor(self, *, callback: Callable[[notifying.Anchored], object]) -> Callable[[], None]:
        """Call ``callback`` with an :class:`Anchored` each time an anchor's event is written here.

        Returns a zero-argument function that unregisters it, and calling that twice is harmless.

        The notice comes once per interaction event an OwnFacet of this lockbox writes into its
        local KEL — through ``anchor``, ``issue``, ``revoke`` or a registry's inception alike —
        after the event is signed and stored and before any witness is asked for a receipt. When
        concurrent anchors coalesce (@69ln7vtw), the one event carrying all their seals is one
        notice. Establishment events (inception, rotation, abandonment) are not announced, nor are a
        GroupFacet's interaction events, nor a retry that finds its seals already written, since it
        writes nothing (@8zd6zygg).

        **Keep it cheap.** The callback runs synchronously on the writing thread, inside the
        anchoring caller's own call, so whatever it costs every anchor pays. Hand the notice off
        rather than doing work in it.

        **It cannot change an outcome.** An exception the callback raises, ``asyncio.CancelledError``
        included, is logged on heti's logger and swallowed, and later callbacks still run; only
        ``KeyboardInterrupt`` and ``SystemExit`` escape. Callbacks run in registration order. A
        coroutine function, or an object whose ``__call__`` is one, is refused with ``TypeError``; a
        coroutine a plain callback returns is closed unrun and logged.

        **It is not durable.** A process that dies between the write and the callback, or that
        registers after the write, never hears of it; the KEL remains the record.
        """
        self._open_or_raise()
        return self._announcer.add(callback)

    def prune(self) -> None:
        """Release every held grant whose window has lapsed (@029hw48g).

        Exists so heti never has to start a loop. ``Kramer`` ships its pruner as an hio ``Doer``
        on a one-second period, and a library that has refused a background thread since
        `@8vhr5458` cannot adopt one — so the schedule is the application's, and this is the verb
        it drives. An application that never calls it is not broken: pruning late is safe in the
        direction that matters, because monotonicity is what refuses a replay and the window only
        bounds how much is kept, so an entry left too long refuses more rather than less. Every
        ``admit`` that reaches the escrow prunes on the way in, so a process that admits at all
        keeps itself tidy without this.

        No strategy switch sits beside it. Background-versus-on-call differs only in when disk is
        reclaimed, and a knob nobody can choose between on evidence is one that should not exist.
        """
        self._open_or_raise()
        escrow.prune(lockbox=self, retention=self._retention)

    # --- what is in it ---

    def facets(self) -> tuple:
        """Every facet this lockbox knows about, mine and other people's.

        Only the owner ever gets this list. An enumeration of a party's facets is the correlation
        handle isolation exists to deny, so nothing else in heti exposes one (@3v6pr7st).
        """
        self._open_or_raise()
        registries = self._rips()
        # A group is a contact, never one of mine, even though its hab lives in this store: what
        # is mine is the identifier I take part in it with (@6z382ntl).
        held = [grouping.own_facet(lockbox=self, aid=aid) for aid in self._hby.habs]
        mine = [facet for facet in held if not isinstance(facet, grouping.GroupFacet)]
        groups = [facet for facet in held if isinstance(facet, grouping.GroupFacet)]
        theirs = [
            OtherFacet(lockbox=self, aid=entry["id"])
            for entry in self._contacts.list()
            if entry["id"] not in self._hby.habs and entry["id"] not in registries
        ]
        return tuple(mine + groups + theirs)

    def facet(self, *, aid: str | None = None, alias: str | None = None):
        """One facet, addressed by its AID or by an alias — never both, and never neither.

        An AID is an identity and an alias is a guess at one, so mixing the two in a single call
        leaves it ambiguous which the caller meant to be authoritative.
        """
        self._open_or_raise()
        if (aid is None) == (alias is None):
            raise TypeError("address a facet by exactly one of aid= or alias=")

        if aid is not None:
            if aid in self._hby.habs:
                return grouping.own_facet(lockbox=self, aid=aid)
            # A registry's nickname lives in the same store a contact's does, and a registry is
            # not a facet — neither mine nor theirs — so its SAID must never come back as one.
            if self._contacts.get(aid) is not None and aid not in self._rips():
                return OtherFacet(lockbox=self, aid=aid)
            raise errors.NO_SUCH_FACET(addressed=f"with the AID {aid}")

        matches = [facet for facet in self.facets() if facet.alias == alias]
        if not matches:
            raise errors.NO_SUCH_FACET(addressed=f"under the alias {alias}")
        if len(matches) > 1:
            raise errors.AMBIGUOUS_ALIAS(count=len(matches), alias=alias)
        return matches[0]

    def pending(self) -> tuple[pending.Pending, ...]:
        """Everything this party has in flight: what waits, and whose move it is (@3k0l2kdk).

        A read model over the escrows keripy already keeps, so it needs no transport and no
        background loop and never touches a courier — which is what makes a queue possible at all,
        instead of a script somebody has to leave running.

        Per row it names the identifier, what kind of act is waiting, how much is in hand against
        how much is required, from whom the rest is owed, and **whether the next move is this
        party's**. That last one is the point: somebody opening a wallet wants to know who they
        are blocking. Ordered by ``(aid, sn, act)``, so a screen refreshing sees the same list in
        the same order rather than a reshuffle.

        Own facets only. heti can neither publish for somebody else nor approve on their behalf,
        so a contact's key state is never in anybody's queue here.
        """
        self._open_or_raise()
        return pending.waiting(lockbox=self)

    # --- learning where a witness lives ---

    async def learn_witness(self, *, oobi: str, timeout: float = 10.0) -> str:
        """Resolve a witness's OOBI, so this lockbox knows an address and not merely a name.

        An AID is not an address, so a witness heti has only been *named* is one it can never send
        an event to. Resolution is plain HTTP rather than keripy's Doer-based ``Oobiery``: a
        witness serves ``/oobi/<aid>/controller`` unauthenticated, and what comes back is its own
        inception plus its signed end-role and loc-scheme replies — everything needed, signed by the
        witness itself rather than asserted by whoever passed the URL along (@6rhk39t8).

        Returns the AID the OOBI turned out to be for, which is the value a caller passes to
        ``mint``.
        """
        self._open_or_raise()
        named = _aid_in(oobi) if isinstance(oobi, str) else _demand_url(oobi)
        content = await self._fetch(oobi, timeout)

        with self._locks.environment:
            _absorb_replies(self._hby.db, content)
        if not _endpoints(self._hby.db, named):
            if named not in self._hby.kevers:  # an identifier without endpoints is not a document
                _misdirected(str(oobi), content, named)
            raise errors.NO_ENDPOINT(aid=named)
        return named

    def inherited(self, *, witnesses) -> declaring.Inherited:
        """What an identifier designating ``witnesses`` inherits from them (`this.i` @0uq4v4fg).

        A witness can declare that it is laboratory infrastructure, and an AID witnessed by one
        inherits that. The union is monotone: one declaring witness is enough, and no quorum of
        silent ones excuses it, because a witness set is only as production-ready as its least
        production-ready member.

        **Observing is recording, and this call writes.** @dhh2gnvv leaves monotonicity to the
        consumer and keeps the derivation pure, and it has to: BADA keeps only a declarer's latest
        reply, so a witness that re-declares with an empty tag list overwrites what keripy holds —
        and this lockbox re-resolves its standing witnesses at every mint. Without a record of its
        own, a laboratory witness would launder every identifier minted against it afterwards
        simply by re-declaring. So what is seen here goes into the lockbox's memory, union only,
        and nothing ever takes a tag back out.

        Silence is never assurance, and ``Inherited`` keeps the two kinds of not-knowing apart:
        a witness reached that said nothing is ``silent``, and one this lockbox has no address for
        is ``unasked``.
        """
        self._open_or_raise()
        asked = tuple(dict.fromkeys(witnesses))
        fresh = {aid: declaring.declared_in(db=self._hby.db, aid=aid) for aid in asked}
        with self._locks.environment:
            declaring.remember(home=self._path,
                               seen={aid: tags for aid, tags in fresh.items() if tags})
            held = declaring.remembered(home=self._path)
        return declaring.inherit(witnesses=asked, fresh=fresh, held=held,
                                 reachable=lambda aid: bool(_endpoints(self._hby.db, aid)))

    async def add_other(self, *, oobi: str, alias: str | None = None,
                        timeout: float = 10.0) -> OtherFacet:
        """Resolve somebody else's OOBI and put them in this lockbox's address book.

        The general form of the same mechanism ``learn_witness`` uses, and the one the consume
        half's gather begins at (@9ezdh7cn). It establishes the AID's key state by replaying what
        the OOBI served, and accepts an endpoint only where the designation is signed by that AID's
        own controller.

        It establishes **nothing** about who is behind the identifier, so the entry arrives with
        ``confirmed`` false and stays that way until a human says otherwise. Resolving an AID that
        is already known updates it rather than adding a second entry.
        """
        self._open_or_raise()
        if alias is not None and not isinstance(alias, str):
            raise TypeError(f"alias must be a str, not {type(alias).__name__}")
        named = _aid_in(oobi) if isinstance(oobi, str) else _demand_url(oobi)
        group = grouping._is_group(self, named)
        if named in self._hby.habs and not group:
            raise errors.ALREADY_MINE(aid=named)

        await self._resolve_other(aid=named, oobi=oobi, timeout=timeout)
        self._contacts.set(pre=named, field=OOBI_FIELD, val=oobi)
        if alias is not None:
            self._contacts.set(pre=named, field=ALIAS_FIELD, val=alias)
        # A group this lockbox takes part in is a contact like any other, so resolving its OOBI
        # is allowed and answers with its group facet (@6z382ntl).
        if group:
            return grouping.GroupFacet(lockbox=self, aid=named)
        return OtherFacet(lockbox=self, aid=named)

    async def present(self, *, copies, schema: str, recipient: str, context=None, far=None,
                      message: str = "", challenge: str | None = None):
        """Grant a credential from the copy a context owns, binding a fresh one on first contact.

        ``copies`` names this lockbox's own holder AIDs that each hold one copy of a credential
        of ``schema``. The context is ``recipient``'s AID unless ``context`` names another:
        ``ONE_TIME`` for a fresh copy no context is shown again, or a label of the caller's that
        groups verifiers which are not one-to-one with AIDs. A copy belongs to at most one
        context, ever, and when a new context finds no fresh copy this refuses rather than
        reusing one (@6ffesq9d).

        A first contact anchors a digest seal of the grant in the copy's KEL before returning,
        so it waits on the copy's witnesses; returning to a context writes nothing and needs no
        network. Returns a :class:`Presentation` whose ``grant`` the caller conveys.
        ``OwnFacet.grant`` stays the unrestricted, unrecorded manual path.
        """
        return await copies_.present(lockbox=self, copies=copies, schema=schema,
                                     recipient=recipient, context=context, far=far,
                                     message=message, challenge=challenge)

    def remember(self, *, aid: str, alias: str | None = None) -> OtherFacet:
        """Write an identifier that carries its own key into the address book, under an alias.

        **Synchronous, because there is nothing to resolve.** A non-transferable AID *is* its own
        public key, so there is no key state to learn and nothing an OOBI could establish that the
        identifier does not already carry; writing one down is sound with no resolution at all,
        and an endpoint becomes a separate optional fact about it rather than a precondition for
        knowing it (@93zcwvcs). The signature says so: a caller who has to await this would
        rightly wonder whom heti was asking.

        **Nothing here keys off "is a witness."** Non-transferability is a property of AIDs and a
        person's own throwaway identifier has it too, so this is the general door and a witness
        reaches an alias through it like anything else. What it makes possible is the designation
        one: a witness becomes nameable to ``mint`` and ``rotate`` by the entry this writes.

        A **transferable** AID is refused (``e.input.format.contact.trans.f``). Its key state is
        exactly what a bare prefix cannot carry, so an entry made from the identifier alone would
        name something heti knows nothing about and could not check a signature from —
        :meth:`add_other` is the door for those, and resolution is what makes them knowable.

        ``confirmed`` stays false and stays a human act. An AID that carries its own key proves
        what it signs and still says nothing about who is behind it, and the gap between proved
        and guessed is where a man in the middle lives (@6rhk39t8, @9ezdh7cn).
        """
        self._open_or_raise()
        if alias is not None and not isinstance(alias, str):
            raise TypeError(f"alias must be a str or None, not {type(alias).__name__}")
        _demand_own_key(aid)
        # No `ALREADY_MINE` check, and its absence is not an oversight: every facet this lockbox
        # can mint is transferable, so one's own identifier is already refused a line above — and
        # a guard nothing can reach is a branch no test could ever cover.
        #
        # One AID is one entry whatever door it came through, so writing down an identifier this
        # lockbox already holds an entry for renames it rather than filing it twice.
        self._contacts.set(pre=aid, field=ALIAS_FIELD, val=alias)
        return OtherFacet(lockbox=self, aid=aid)

    async def _resolve_other(self, *, aid: str, oobi: str | None = None, timeout: float = 10.0):
        """Resolve one contact: bootstrap from an OOBI, then corroborate across its own witnesses.

        Shared by the first resolution and every later refresh, so the two cannot drift in what
        they check. Two phases, because they learn different things (@7xvdw8yv). The bootstrap is
        the only step that can teach an ENDPOINT — loc-scheme and end-role are replies signed by
        their subject, and for an AID heti has no address for there is nowhere else to ask.
        Corroboration then re-asks the witnesses the *proved* state designates, which is a set
        nothing could have known before that first answer was replayed.
        """
        self._open_or_raise()
        where = oobi if oobi is not None else self._contacts.get(aid, OOBI_FIELD)
        # A group this lockbox took part in has key state and designated witnesses without ever
        # having been resolved from an OOBI, so its own witnesses are where to ask (tick 6sad).
        witnessed_group = grouping._is_group(self, aid) and aid in self._hby.kevers
        if witnessed_group:
            # keripy counts a group as LOCALLY OWNED until `db.groups` lists it, and files a
            # remote event about a locally owned prefix in its misfit escrow, so a rotation the
            # other members made would never reach this lockbox's copy. keripy fills that set on
            # reload for every group hab that has key state (keri/db/basing.py:1435); this applies
            # the same rule now rather than waiting for a reopen. A group with no key state yet
            # stays out of it, which is the case grouping._derive warns about.
            self._hby.db.groups.add(aid)
        if where is None and not witnessed_group:
            # An entry can exist with no address behind it since @93zcwvcs — an identifier that
            # carries its own key is worth writing down before anybody has fetched anything — so
            # the refresh every other entry answers has nowhere to ask here, and says so rather
            # than reaching for a URL that is not there.
            raise errors.NO_OOBI(aid=aid)
        # A refresh already has a proved witness set and signed endpoints. A silent introducing
        # witness must not consume the whole deadline before those witnesses can be tried.
        candidates = [where] if where is not None else []
        where = where if where is not None else f"the designated witnesses of {aid}"
        with self._locks.environment:
            previous = self._established(aid) if aid in self._hby.kevers else None
            if previous is not None:
                for witness in previous.witnesses:
                    for url in _endpoints(self._hby.db, witness):
                        candidate = f"{url.rstrip('/')}/oobi/{aid}/witness/{witness}"
                        if candidate not in candidates:
                            candidates.append(candidate)
        deadline = time.monotonic() + timeout
        last_failure = None
        for index, candidate in enumerate(candidates):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise errors.OOBI_UNANSWERED(oobi=where, cause="the deadline expired")
            try:
                content, since = await self._answer(aid, candidate,
                                                    remaining / (len(candidates) - index))
            except errors.BakoboError as failure:
                # A refused candidate is passed over like a silent one, so a policy naming the
                # deployment's own witnesses still refreshes through them (@7kp370s5).
                if failure.code not in (errors.OOBI_UNANSWERED.code, errors.EGRESS_REFUSED.code,
                                        errors.EGRESS_ADDRESS.code):
                    raise
                last_failure = failure
                continue
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise errors.OOBI_UNANSWERED(oobi=candidate, cause="the deadline expired")
            with self._locks.environment:
                head = self._held_head(aid) if previous is not None else None
            carried = await self._replay(aid=aid, oobi=candidate, content=content,
                                         deadline=deadline)
            self._advance(aid, candidate, carried, since)
            # A refresh credits an answer only if it agrees with the KEL already held, so a host
            # that answered with something else does not stand in for the designated witnesses.
            # A fork it revealed dominates, as it does everywhere (@d6gxvs): it never agrees, and
            # it is reported below rather than passed over for the next candidate.
            if (previous is None
                    or _credits(self._hby.db, aid, content, carried, since=since, head=head)
                    or forked_at(db=self._hby.db, aid=aid)):
                where = candidate
                break
        else:
            if last_failure is not None:
                raise last_failure
            raise errors.OOBI_UNANSWERED(oobi=where, cause="no designated witness answered")

        with self._locks.environment:
            try:
                state = self._established(aid)
            except errors.BakoboError as failure:
                if failure.code != errors.MISSING_KEL.code or previous is not None:
                    raise
                _misdirected(where, content, aid)
                raise

        # The introducing witness counts only if the state it just proved still designates it. An
        # OOBI written down before a witness rotation names somebody who no longer witnesses
        # anything, and that is the case this design exists for rather than an error (@7xvdw8yv).
        # What is left of the one deadline, replay charged (land hostile pass 1): a replay that
        # spent it leaves corroboration nothing, and an unanswered witness fails closed.
        introducer = _eid_in(where)
        return await self._corroborate(
            aid=aid, state=state, host=where,
            credited={introducer} if introducer else set(),
            timeout=deadline - time.monotonic(),
        )

    async def _replay(self, *, aid: str, oobi: str, content: bytes, deadline: float):
        """Replay an answer into this lockbox in steps, and return what it carried (@557x8ypw).

        Only what the lockbox does not already hold reaches keripy (:func:`_skim`), so a refresh
        costs what is new. A first resolution has nothing to skip and is the one replay that can
        be long, so the steps look at the deadline between them and yield to the event loop: a
        key history too long for one deadline stops with what was replayed kept, and the retry
        that ``e.state.pending.replay.r`` invites skims those events and starts after them.

        The environment-wide lock is held for each step and never across the yield, for
        @7xvdw8yv's reason: the parse writes through the shared ``Kevery``.
        """
        with self._locks.environment:
            skimmed = _skim(self._hby.db, content)
        total = len(skimmed.messages)
        for index, step in enumerate(skimmed.steps(REPLAY_STEP)):
            if index and time.monotonic() >= deadline:
                raise errors.REPLAY_UNFINISHED(aid=aid, oobi=oobi, replayed=index * REPLAY_STEP,
                                               total=total)
            with self._locks.environment:
                _parse(self._hby.db, step)
            await asyncio.sleep(0)
        with self._locks.environment:
            return skimmed.confirmed(self._hby.db)

    def _take_watched(self, aid: str, segment, *, received: float) -> bool:
        """Replay a watcher's answer about ``aid`` as a gathered KEL is replayed, then date it.

        keripy checks every signature and the receipt threshold, and duplicity is read exactly as
        after a gather (@lg5q7y, @d6gxvs): the watcher is trusted for when it last looked, never
        for what the key state is. ``received`` is when the answer arrived, so the time replay
        takes is not credited to it.

        The held instant dates what is held, so it may never be newer than the newest part of it
        (@58m9nwx0). An answer that moved the head is dated by its own poll even when an older
        observation was dated later, since those events were seen only then; one that moved
        nothing can only confirm what is held, and the later instant stands. Returns whether the
        answer vouches for the head the lockbox now holds.
        """
        if not establishes(aid=aid, stream=segment.stream):
            raise anchored_errors.WATCHER_UNAVAILABLE(
                url=segment.source.aid, cause=f"its answer does not establish {aid}")
        own = resolve_key_state(aid=aid, evidence=Evidence(parts=(segment,))).key_state.said
        with self._locks.environment:
            before = self._head(aid)
            _absorb_replies(self._hby.db, segment.stream)
            self._established(aid)
            after = self._head(aid)
        # An answer vouches for the head only if its own replay reaches it. One that ends before
        # a head this lockbox learned elsewhere saw nothing of that head, so it dates nothing
        # (hostile pass on heti#57).
        # Its replay alone, so an event the lockbox's escrow completes is not counted: fails
        # closed, and an honest watcher serves full clones (~6f4u).
        vouches = own == after[1]
        instant = received - segment.age
        if vouches and (after != before or instant > self._observed.get(aid, float("-inf"))):
            self._observed[aid] = instant
            self._silence[aid] = ()
        return vouches

    def _head(self, aid: str):
        kever = readthrough.kever(self._hby.kevers, aid)
        return None if kever is None else (kever.sn, kever.serder.said)

    def _refuse_if_forked(self, aid: str, segment) -> None:
        """Raise DUPLICITY if ``segment`` and what is held for ``aid`` fork, holding nothing new.

        The scratch replay of the consume half, over what this lockbox holds plus the answer, so a
        fork across the two is found the way the consume half finds one across sources (@d6gxvs).
        Any other reason the two do not resolve is not this check's to report.
        """
        held = b""
        with self._locks.environment:
            if aid in self._hby.kevers:
                held = b"".join(bytes(message) for message in self._hby.db.clonePreIter(pre=aid))
        parts = (segment,) + ((Segment(stream=genusify(held), source=None),) if held else ())
        try:
            resolve_key_state(aid=aid, evidence=Evidence(parts=parts))
        except anchored_errors.BakoboError as failure:
            if failure.code == errors.DUPLICITY.code:
                raise

    def _established(self, aid: str):
        """What the lockbox's database now holds for ``aid``, or why it holds nothing usable.

        Duplicity dominates, exactly as it does in the consume half: an identifier with two valid
        versions of one event has no key state to report, so there is nothing for a caller to be
        given (@d6gxvs). Under corroboration this is also the check that finally has something to
        find — a fork between two witnesses cannot appear in either one's answer.
        """
        if aid not in self._hby.kevers:
            raise errors.MISSING_KEL(aid=aid)
        forked = forked_at(db=self._hby.db, aid=aid)
        if forked:
            raise errors.DUPLICITY(aid=aid, sn=min(forked))
        return read_key_state(self._hby.kevers[aid].state())

    async def _corroborate(self, *, aid, state, host, credited, timeout):
        """Ask this identifier's own witnesses about it until ``toad`` of them have answered.

        The threshold counts ANSWERS, not votes. keripy already escrows an event short of toad, so
        whatever state a replay adopts is fully witnessed before heti sees it and needs no second
        opinion about its validity; what a replay cannot see is a witness silently withholding a
        rotation it receipted. Pooling defends that by union — one honest witness supplying the
        rotation is enough to take it up — so the quantity worth bounding is how many designated
        witnesses contributed at all (@7xvdw8yv, @3j4skx).

        The set is re-derived after every answer, because an answer may carry a rotation that
        changes it. A contact that has moved onto witnesses heti has not asked is a contact whose
        controller has stopped standing behind the ones it did ask.

        That re-derivation is what makes the loop look unbounded and is also what bounds it: every
        pass either asks a witness or teaches a host, each at most once, and the only way to grow
        either pool is to absorb a validly signed rotation — so the ceiling is the number of
        distinct witnesses the supplied evidence names. There is no counter because there is
        nothing for one to catch.

        The environment-wide lock rather than a per-AID one, for @6gd83l6k's reason unchanged: the
        parse writes through the shared ``Kevery`` and the environment-wide key-state map, which is
        the second of the two places keripy breaks per-AID independence. It is held around each
        write and never across an await.
        """
        # One deadline for the whole loop (land hostile pass 2): each witness asked in turn is
        # given its share of what the ones before it left, never the whole timeout again, and a
        # share rather than all of it for the reason the bootstrap divides its time — one
        # silent witness must not consume the deadline before the others are tried (@7xvdw8yv).
        deadline = time.monotonic() + timeout
        asked, taught = set(credited), set()
        while True:
            wanted = state.witness_threshold
            if sum(1 for witness in state.witnesses if witness in credited) >= wanted:
                # The observation instant and the silence caveat are facts about *this* gather,
                # recorded where the gather concludes so verify_acdc's recency has heti's own
                # instants to measure against (@3t2th0fp) and the verdict can name who was
                # asked and gave nothing (@oiuds2).
                self._observed[aid] = self._now()
                self._silence[aid] = tuple(sorted(asked - credited))
                return state

            unasked = [witness for witness in state.witnesses if witness not in asked]
            reachable = [witness for witness in unasked if _endpoints(self._hby.db, witness)]
            if not reachable:
                if unasked and (teacher := self._who_knows_the_set(state, credited, host, taught)):
                    taught.add(teacher)
                    await self._learn_where_witnesses_live(aid, teacher,
                                                           deadline - time.monotonic())
                    continue
                raise errors.PENDING_CORROBORATION(
                    aid=aid, threshold=wanted,
                    answered=sum(1 for witness in state.witnesses if witness in credited),
                    unreachable=", ".join(unasked) or "nowhere — every witness was asked",
                )

            witness = reachable[0]
            asked.add(witness)
            share = (deadline - time.monotonic()) / len(reachable)
            if await self._ask_witness(aid, witness, share):
                credited.add(witness)
            with self._locks.environment:
                state = self._established(aid)

    def _who_knows_the_set(self, state, credited, host, taught) -> str | None:
        """A host that might know where the *current* witness set lives, best-informed first.

        An address heti does not hold is not an answer it can chase, and the set to hold addresses
        for is a moving target: an answer may carry the very rotation that adds a witness nobody has
        yet said how to reach. The bootstrap host cannot help there — it listed the set as it stood
        when it answered, which is the set that rotation replaced.

        So the witnesses that have already corroborated the *current* state are asked first: each
        one demonstrably holds that state, so each one holds the loc-schemes that go with it. The
        bootstrap host stays as the last resort, for the first pass when nothing has corroborated
        anything yet. Each host is asked at most once, since asking the same endpoint the same
        question twice cannot produce a different answer.
        """
        for witness in state.witnesses:
            if witness in credited:
                for url in _endpoints(self._hby.db, witness):
                    if (base := url.rstrip("/")) not in taught:
                        return base
        return None if (fallback := host.split("/oobi/")[0]) in taught else fallback

    async def _learn_where_witnesses_live(self, aid: str, host: str, timeout: float) -> None:
        """Ask one host for the whole witness role rather than the single witness a path named.

        keripy's OOBI end filters loc-schemes by the EID in the path, so ``/oobi/<aid>/witness/<eid>``
        teaches exactly one address while ``/oobi/<aid>/witness`` teaches the set. What comes back
        is each witness's own signed loc-scheme reply — the host is relaying a designation, not
        making one — so the standard @6rhk39t8 set for accepting an endpoint still holds.

        Failure here is not an error. It leaves some witnesses unreachable, which the corroboration
        loop already knows how to report.
        """
        role = f"{host.rstrip('/')}/oobi/{aid}/witness"
        try:
            content = await self._fetch(role, timeout)
        except errors.BakoboError:
            return
        with self._locks.environment:
            _absorb_replies(self._hby.db, content)

    async def _ask_witness(self, aid: str, witness: str, timeout: float) -> bool:
        """Fetch one witness's answer about ``aid``, and say whether it contributed anything.

        Contributed means the answer agrees with the KEL the lockbox holds once it is replayed, up
        to the head it held before (:func:`_credits`, @557x8ypw, @6x6gfmql). A witness that answers
        about somebody else, or with something that is not a stream at all, has not answered the
        question, and crediting it toward the threshold would let one witness satisfy a quorum by
        replying with noise.
        """
        for url in _endpoints(self._hby.db, witness):
            oobi = f"{url.rstrip('/')}/oobi/{aid}/witness/{witness}"
            try:
                content, since = await self._answer(aid, oobi, timeout)
            except errors.BakoboError:
                continue
            with self._locks.environment:
                head = self._held_head(aid)
                carried = _absorb_replies(self._hby.db, content)
                self._advance(aid, oobi, carried, since)
                if _credits(self._hby.db, aid, content, carried, since=since, head=head):
                    return True
        return False

    async def _answer(self, aid: str, oobi: str, timeout: float) -> tuple[bytes, int | None]:
        """One witness's answer about ``aid``, from its cursor when heti holds one (@6nwugfvw).

        Returns the bytes and the first-seen ordinal they were asked from, ``None`` when they are
        the whole OOBI answer, or :data:`BY_SEQUENCE` when they were asked by sequence number. A
        cursor is only ever held for a designated witness at one of its own endpoints, so ``oobi``
        is rewritten to that witness's KEL query from one before the cursor's count. The answer
        must open with the event heti took there last. One that does not, an empty one included,
        and a refusal of the route itself (:func:`_refused_route`), are not by themselves a break
        in that witness's log (@6x6gfmql): the witness is asked by sequence number from that event
        (:meth:`_tail`), and only an answer there that opens on another event, or a refusal of
        that query too, drops the cursor and asks the OOBI. A whole answer, from a witness that
        ignores ``fn``, opens with the inception and is kept as it is. A query that is not
        answered raises, and leaves the cursor where it was (@2vdu69r6): a failure to arrive says
        nothing about the witness's log, and the same host's whole OOBI is the one answer that
        cannot finish once the KEL is large.

        With no cursor for a witness of a KEL heti holds, the cursor is seeded at the held head:
        for an undisputed KEL a witness's first-seen ordinal is the sequence number, and the
        opening check proves or refutes that. Only a first resolution, with nothing held, starts
        whole.
        """
        with self._locks.environment:
            witness = self._witness_at(aid, oobi)
            cursor = self._cursor_for(aid, witness)
        if cursor is not None:
            started = time.monotonic()
            since = cursor.count - 1
            query = urllib.parse.urlencode({"typ": "kel", "pre": aid, "fn": since})
            try:
                content = await self._fetch(f"{_host(oobi)}/query?{query}", timeout)
            except errors.BakoboError as failure:
                if not _refused_route(failure):
                    raise
            else:
                opening = self._opening(aid, content)
                if opening is not None and opening[0] == 0:
                    return content, None
                if opening == (cursor.sn, cursor.said):
                    return content, since
            # A miss is not by itself a break in that witness's log (@6x6gfmql): its first-seen
            # order is what is in doubt, so it is asked by sequence number before anything whole.
            timeout -= time.monotonic() - started
            if timeout <= 0:
                raise errors.OOBI_UNANSWERED(oobi=oobi, cause="the deadline expired")
            started = time.monotonic()
            tail = await self._tail(aid, oobi, cursor, timeout)
            if tail is not None:
                return tail
            self._cursors.pop((aid, witness), None)
            timeout -= time.monotonic() - started
            if timeout <= 0:
                raise errors.OOBI_UNANSWERED(oobi=oobi, cause="the deadline expired")
        return await self._fetch(oobi, timeout), None

    async def _tail(self, aid: str, oobi: str, cursor, timeout: float):
        """One witness's events from the cursor's sequence number on, or None to ask it whole.

        Asked when a first-seen answer missed its opening (@6x6gfmql), and returned as ``_answer``
        returns. keripy's stock query serves a sequence number on every witness. An answer that
        opens with the cursor's event is the witness's tail, and one that opens with the inception
        is its whole history, already in hand. A witness that holds no event there, answering 400
        or nothing of the identifier's at all, is behind heti and has nothing to add, so it counts
        as not having answered and is asked nothing whole. Some other event there, or a refusal of
        the query itself, is a break, and only that costs the whole OOBI.
        """
        query = urllib.parse.urlencode({"typ": "kel", "pre": aid, "sn": cursor.sn})
        url = f"{_host(oobi)}/query?{query}"
        try:
            content = await self._fetch(url, timeout)
        except errors.BakoboError as failure:
            if _behind(failure):
                raise errors.OOBI_UNANSWERED(
                    oobi=url, cause="the witness holds no event at the sequence number heti holds",
                ) from failure
            if _refused_route(failure) or _answered_status(failure) == BEHIND_STATUS:
                return None
            raise
        opening = self._opening(aid, content)
        if opening is None:
            raise errors.OOBI_UNANSWERED(
                oobi=url, cause="the witness answered with none of the identifier's events")
        if opening[0] == 0:
            return content, None
        return (content, BY_SEQUENCE) if opening == (cursor.sn, cursor.said) else None

    def _opening(self, aid: str, content: bytes):
        """The first of ``aid``'s events an answer carries, as (sn, said), or None."""
        with self._locks.environment:
            return next(((sn, said) for prefix, sn, said
                         in _skim(self._hby.db, content).carried if prefix == aid), None)

    def _held_head(self, aid: str) -> tuple[int, str]:
        """The sequence number and SAID of the latest event this lockbox holds for ``aid``."""
        kever = readthrough.kever(self._hby.kevers, aid)
        return kever.sn, kever.serder.said

    def _cursor_for(self, aid: str, witness: str | None):
        """The cursor to ask ``witness`` from: the one held, or one seeded at the held head.

        ``witness`` is already one of ``aid``'s designated witnesses at one of its own endpoints
        (:meth:`_witness_at`), or ``None``, which places no cursor at all.
        """
        if witness is None:
            return None
        cursor = self._cursors.get((aid, witness))
        if cursor is not None:
            return cursor
        kever = readthrough.kever(self._hby.kevers, aid)
        return _Cursor(count=kever.sn + 1, sn=kever.sn, said=kever.serder.said)

    def _witness_at(self, aid: str, oobi: str) -> str | None:
        """The designated witness of ``aid`` that ``oobi`` names, if it is at one of its endpoints.

        Only a witness's own signed loc-scheme says where it lives, so an answer fetched anywhere
        else is not evidence of that witness's first-seen order and may not place its cursor.
        """
        witness = _eid_in(oobi)
        kever = readthrough.kever(self._hby.kevers, aid)
        if witness is None or kever is None or witness not in kever.wits:
            return None
        here = _host(oobi)
        if not any(url.rstrip("/") == here for url in _endpoints(self._hby.db, witness)):
            return None
        return witness

    def _advance(self, aid: str, oobi: str, carried, since: int | None) -> None:
        """Move one witness's cursor over the events of an answer keripy accepted (@6nwugfvw).

        An answer that carries the inception counts from nought, whatever it was asked from: a
        witness that ignores the ordinal answers with everything. Otherwise it counts from where
        it was asked. The count stops at the first event keripy did not accept, so an event held
        in escrow is asked for again.
        """
        with self._locks.environment:
            witness = self._witness_at(aid, oobi)
            if witness is None:
                return
            if since == BY_SEQUENCE:
                # Its first-seen order is what was in doubt, so the next ask is seeded afresh.
                self._cursors.pop((aid, witness), None)
                return
            whole = since is None or any(prefix == aid and sn == 0 for prefix, sn, _ in carried)
            accepted = _accepted(self._hby.db, aid, carried)
            if not accepted:
                self._cursors.pop((aid, witness), None)
                return
            _, sn, said = [event for event in carried if event[0] == aid][accepted - 1]
            self._cursors[(aid, witness)] = _Cursor(
                count=(0 if whole else since) + accepted, sn=sn, said=said)

    # --- making one ---

    async def mint(self, *, witnesses, toad: int | None = None, alias: str | None = None,
                   establishment_only: bool = False, do_not_delegate: bool = False,
                   delegator: str | None = None, algorithm=None,
                   timeout: float | None = None, recovery: str | None = None,
                   signer=None, signer_timeout: float | None = None):
        """Create a facet: a new transferable AID, witnessed as the caller says and no other way.

        ``witnesses`` has no default, because incepting without any is supported and is not a good
        posture in any deployment — so a library default is precisely how the weak posture would be
        adopted silently. Applications may and should default; heti is not the layer that knows a
        deployment's witnesses (@0wrjurj0).

        Every designated witness must already have a known address, checked before an event exists.
        The witness set is written into the inception event permanently, so a set naming somewhere
        heti cannot reach is a defect the caller can fix in one line now and never afterwards
        without a rotation (@6rhk39t8).

        Falling short of toad raises ``e.state.pending.witness.r`` **and the facet still exists** —
        incepted and witnessed are separate states, and the AID is in the local KEL either way.
        ``OwnFacet.publish`` is how the receipts are then finished.

        ``establishment_only`` fixes the ``EO`` trait into the inception event, restricting this
        facet's key history to establishment events for good. It is a *narrowing*, so the default
        is the ordinary posture rather than a weak one — but it cannot be rotated away from later,
        which is why it is stated at mint or not at all.

        ``algorithm`` fixes the signing algorithm the same way and for the same reason: it is
        written into the inception event and carried by every rotation afterwards, so it is stated
        once here or never (@xln7d5dw). Silence means Ed25519 — unlike the witness set, where
        silence means nothing and the caller must speak, because a default that refused to exist
        would break every caller who has no reason to care. ``Algorithm.P256`` is the one to reach
        for when an EU verifier will see the signatures, since the ECCG list the ARF binds every
        actor to does not agree EdDSA at all.

        ``signer`` makes an identifier whose keys this lockbox never holds (@0kzj6lfu): the signer
        makes the current key and commits to the next, heti builds the inception on them and
        awaits the signature holding no lock. The algorithm is then the signer's, and a recovery
        code has nothing to seal, so passing either alongside it is a mistake. ``signer_timeout``
        bounds every operation of that signer in this session, and is absent by default because a
        person may be the one signing. The binding lasts while this lockbox is open; after a
        reopen, :meth:`attach_signer` binds it again. With ``delegator`` as well, the inception is
        a ``dip`` and the facet comes back unapproved, exactly as it does for keys this lockbox
        holds (@02wuqkny).
        """
        self._open_or_raise()
        if delegator is not None:
            _demand_delegator(delegator)
        binding = None
        if signer is None:
            if signer_timeout is not None:
                raise TypeError("signer_timeout bounds an external signer; pass one, or drop it")
        else:
            binding = external.bind(signer, signer_timeout)
            if algorithm is not None:
                raise TypeError("an external signer's keys fix its algorithm; drop algorithm=")
            if recovery is not None:
                raise TypeError("a recovery code seals next keys this lockbox holds, and an "
                                "external signer holds its own; drop recovery=")
        key = sealing.resolve(self, recovery) if binding is None else None
        if alias is not None and not isinstance(alias, str):
            raise TypeError(f"alias must be a str, not {type(alias).__name__}")
        chosen = Algorithm.ED25519 if algorithm is None else algorithms.named(algorithm)
        designated, threshold = designation.designate(witnesses=witnesses, toad=toad)
        for witness_aid in designated:
            if not _endpoints(self._hby.db, witness_aid):
                raise errors.NO_ENDPOINT(aid=witness_aid)

        # Held from before the inception is written, so another thread's loop using the lanes
        # refuses this mint while nothing exists yet, rather than after (@2895dm2h).
        with self._lanes.using() if designated else contextlib.nullcontext():
            if binding is not None:
                aid = await external.incept(self, binding=binding, wits=designated,
                                            toad=threshold,
                                            establishment_only=bool(establishment_only),
                                            do_not_delegate=bool(do_not_delegate),
                                            delegator=delegator)
                self._signers[aid] = binding
            else:
                # Inside the transient span, so neither key keripy creates here is ever written
                # under the passcode before heti decides where it lives (@7eg285mu).
                with self._locks.environment, sealing.transient(self, key):
                    hab = self._hby.makeHab(
                        # keripy insists this be unique; an alias need not be
                        name=secrets.token_urlsafe(9),
                        transferable=True,
                        wits=list(designated),
                        toad=threshold,
                        estOnly=bool(establishment_only),
                        DnD=bool(do_not_delegate),
                        delpre=delegator,
                        algo=keeping.Algos.randy,
                        # Only icode is passed: the fork defaults the next-key commitment to the
                        # same algorithm, and every later rotation recovers it from the current
                        # key. Naming ncode here too would state twice what must never disagree.
                        icode=chosen.seed_code,
                    )
                    sealing.repair(self, hab.pre, key)
                aid = hab.pre
            if alias is not None:
                self._contacts.set(pre=aid, field=ALIAS_FIELD, val=alias)

            facet = OwnFacet(lockbox=self, aid=aid)
            reached = await self._witness(aid, timeout=timeout)
        if delegator is not None:
            # Approval is not heti's to finish, so its absence is the normal outcome of step one
            # rather than a failure — and an unwitnessed delegated event is expected too, since a
            # delegator has not yet seen it (@8vhr5458). The facet says approved=False and refuses
            # everything a verifier would reject.
            return facet
        if reached < threshold:
            raise errors.PENDING_WITNESS(aid=aid)
        return facet

    async def attach_signer(self, *, aid: str, signer, timeout: float | None = None) -> None:
        """Bind an external signer to one of this lockbox's identifiers for this session.

        A lockbox stores no signer configuration, because what reaches an HSM is the deployment's
        to hold (@5t0f8uuy), so every reopen binds its signers again. The signer must stand where
        the key history does, or one rotation ahead of it when a rotation it promoted never
        landed; any other signer is refused before it can sign anything.
        """
        self._open_or_raise()
        binding = external.bind(signer, timeout)
        if not isinstance(aid, str) or aid not in self._hby.habs:
            raise errors.NO_SUCH_FACET(addressed=f"with the AID {aid}")
        hab = self._hby.habs[aid]
        if not external.is_external(hab):
            raise errors.SIGNER_LOCAL(aid=aid)
        await external.demand_matches(hab, binding)
        self._signers[aid] = binding

    # --- the schema tier: immutable, SAID-keyed, loaded before anything issues against it ---

    def learn_schema(self, *, raw: bytes) -> str:
        """Store a credential schema in this lockbox's immutable tier, and return its SAID.

        Immutable because content-addressed: the key is the SAID computed over the schema with its
        ``$id`` empty, so the same bytes land on the same key and different bytes cannot collide
        with them. A schema whose ``$id`` does not reproduce that SAID is refused — a name that is
        not tamper-evident is not a name an issuer can safely promise a verifier.
        """
        self._open_or_raise()
        if not isinstance(raw, (bytes, bytearray)):
            raise TypeError(f"a schema must be bytes, not {type(raw).__name__}")
        return self._store(_demand_schema(bytes(raw)))

    def schemas(self) -> tuple[schemas.SchemaEntry, ...]:
        """Every schema this lockbox knows about, known and merely pointed at alike.

        Ordered by SAID, which is the only name a schema has and the only order that is the same
        on two machines holding the same schemas. A title would be a nicer sort and is the
        schema's own word about itself rather than a key — two schemas may share one.
        """
        self._open_or_raise()
        pointers = self._pointers()
        known = {keys[-1]: schemer for keys, schemer in self._hby.db.schema.getTopItemIter()}
        return tuple(
            schemas.read(said=said, schemer=known.get(said), oobis=pointers.get(said, ()))
            for said in sorted(set(known) | set(pointers))
        )

    def schema(self, *, said: str) -> schemas.SchemaEntry:
        """What this lockbox knows about one schema, or the refusal that it knows nothing.

        Knowing *of* a schema is enough to answer: a SAID that is only pointed at comes back as
        an entry saying so, because "I have an OOBI for that and have not fetched it" is a real
        answer and a different one from "I have never heard of it" (@7xfg5kqq).
        """
        self._open_or_raise()
        if not isinstance(said, str):
            raise TypeError(f"a schema is named by its SAID, a str, not {type(said).__name__}")
        for entry in self.schemas():
            if entry.said == said:
                return entry
        raise errors.UNKNOWN_SCHEMA(said=said)

    def note_schema(self, *, said: str, oobi: str) -> None:
        """Record that a SAID can be fetched from an OOBI, without fetching it.

        This is the whole of the pointed-at state. Fetching is a network act with a timing signal
        and belongs to a verb somebody chose to run, so noting where a schema lives never reaches
        for it (@7xfg5kqq) — which is what makes a bootstrap profile listing a hundred schemas
        cost nothing until one is wanted.

        Nothing here is established. The SAID is not checked against the OOBI's answer, because
        nobody has asked for one; :meth:`resolve_schema` is where the answer has to reproduce the
        SAID or be refused.
        """
        self._open_or_raise()
        if not isinstance(said, str):
            raise TypeError(f"a schema is named by its SAID, a str, not {type(said).__name__}")
        _demand_data_oobi(oobi)
        self._hby.db.oobis.pin(
            keys=(oobi,), val=basing.OobiRecord(said=said, date=helping.nowIso8601()),
        )

    async def resolve_schema(self, *, said: str | None = None, oobi: str | None = None,
                             timeout: float = 10.0) -> str:
        """Fetch a schema and learn it, by its SAID or from an OOBI — never both, never neither.

        The two forms are the two situations. An OOBI is what somebody hands over, and whatever it
        answers with is learned if it addresses itself; a SAID is a pointer this lockbox already
        holds, and then the answer must be *that* schema — a host serving a different one is
        refused rather than learned, since a pointer that resolves to something else is exactly
        the substitution content-addressing exists to catch.

        Resolving one already known fetches nothing and answers with the SAID: a schema is learned
        once and never updated, so there is nothing a second copy could correct.
        """
        self._open_or_raise()
        if (said is None) == (oobi is None):
            raise TypeError("resolve a schema by exactly one of said= or oobi=")

        if oobi is not None:
            _demand_data_oobi(oobi)
            return self._learn_fetched(await self._fetch(oobi, timeout), oobi=oobi, wanted=None)

        entry = self.schema(said=said)  # UNKNOWN_SCHEMA when nothing here points at it either
        if entry.known:
            return entry.said

        # Every place this lockbox was told to look, until one answers. A pointer set with a dead
        # mirror in it still resolves; a host that answers with the wrong schema stops the walk,
        # because that is a finding rather than a miss.
        refusal = None
        for where in entry.oobis:
            try:
                fetched = await self._fetch(where, timeout)
            except errors.BakoboError as failure:
                refusal = failure
                continue
            return self._learn_fetched(fetched, oobi=where, wanted=said)
        raise refusal

    def _learn_fetched(self, body: bytes, *, oobi: str, wanted: str | None) -> str:
        """Accept fetched bytes as a schema, or refuse them before anything is stored."""
        schemer = _demand_schema(body)
        if wanted is not None and schemer.said != wanted:
            raise errors.MISNAMED_SCHEMA(asked=wanted, served=schemer.said, oobi=oobi)
        said = self._store(schemer)
        self.note_schema(said=said, oobi=oobi)
        return said

    def _store(self, schemer) -> str:
        """Pin one verified schema under its own SAID. The same bytes always land on the same key,
        so learning twice is learning once and no learning is ever an update."""
        self._hby.db.schema.pin(keys=schemer.said, val=schemer)
        return schemer.said

    def _pointers(self) -> dict[str, tuple[str, ...]]:
        """Every OOBI on record that names a SAID, grouped by the SAID it names.

        keripy's own OOBI record store, used the way it is shaped: keyed by URL, with the ``said``
        field that a data OOBI — one naming a SAID rather than an AID and a role — is exactly
        what it is for. heti runs no ``Oobiery``, so nothing else writes here, and a record with no
        SAID in it is not a schema pointer and is passed over rather than guessed about.
        """
        found: dict[str, list[str]] = {}
        for keys, record in self._hby.db.oobis.getTopItemIter():
            if record.said:
                found.setdefault(record.said, []).append(".".join(keys))
        return {said: tuple(urls) for said, urls in found.items()}

    def _schema(self, said):
        """The stored schema behind a SAID, or the refusal Y7 names — before anything anchors."""
        if not isinstance(said, str):
            raise TypeError(f"a schema is named by its SAID, a str, not {type(said).__name__}")
        found = self._hby.db.schema.get(keys=said)
        if found is None:
            raise errors.UNKNOWN_SCHEMA(said=said)
        return found

    # --- the verify half: bytes in, one verdict out (@5j6lwe52) ---

    async def verify_acdc(self, *, acdc, tel=None, recency, timeout: float | None = None,
                          far=None, blinders=None, as_of=None, rule=None,
                          strict_direct: bool = True):
        """Verify an ACDC from bytes, gathering the issuer's KEL for itself.

        ``acdc`` is the credential, in any serialization ``SerderACDC`` parses, genus-pinned or
        bare (@2ce9tr0y). ``tel`` is the registry evidence the presenter handed over — the
        chain from ``Issuance``/``Revocation`` — or ``None`` for a direct registry-less ACDC
        whose own SAID is sealed in the issuer's KEL (@89kk7cft). ``recency``, in seconds, is
        **required with no default**: it bounds how old heti's own observation of the issuer's
        key history may be, and only the caller's policy knows what stale means (@3t2th0fp).

        ``far`` is the chain the credential rests on: a list of ``(acdc, tel)`` byte pairs, one per
        far node its edges reach (directly or through another far node), ``tel`` being ``None``
        for a direct far node. A far node on a blinded registry is an ``(acdc, tel, blinders)``
        triple instead, its disclosures in any form ``blinders`` takes (@2esspycr). When given, heti verifies each far node as a credential in its own
        right, gathers each far issuer's KEL within the same ``recency``, and judges every edge
        through the fork's ``keri.acdc.edging``; the verdict's ``walked`` names what it walked.
        When omitted, an edge-bearing credential is handled as before: ``E1E`` surfaced unwalked,
        anything else refused (@7x58x34w, @7glgxqpp).

        ``blinders`` are the disclosures of a blinded registry's state: one keripy ``Blinder``,
        several, or their CESR text or bytes. A verifier needs one for every blinded update from
        the head back to the latest that binds the credential, churn included, and keripy's
        ``vetBinds`` checks each against the update that committed to it (tick 7vhf). A missing
        or mismatched disclosure refuses by name; a public or direct credential has no blind
        commitment to disclose (@3zy8whss).

        ``as_of`` maps each registry-backed credential SAID to a TEL sequence number or event
        SAID; every reached link needs a position. ``rule`` chooses the position per link and
        defaults to ``AT_ACT`` when ``as_of`` is supplied, or ``CURRENT`` otherwise. A custom
        rule receives ``(said, near, entry)`` and returns a position or ``HEAD`` (@5lt7thzh).
        ``as_of`` must come from the caller's own record — typically ``verdict.as_of`` saved
        when the act was accepted — and never from the presenter: whoever chooses the positions
        chooses which state is judged, so a presenter-chosen position is a presenter-chosen
        verdict, exactly as a request-asserted KEL ``as_of`` would be (@nh3txp).

        ``strict_direct`` selects the rule for a credential presented without registry evidence,
        near or far. ``True``, the default, is sedi-1's: its schema must forbid ``rd`` and only the
        digest seal ``{d}`` of its SAID commits it. ``False`` is ACDC v1.0's: any schema, and any
        seal of the issuer's whose digest is the SAID (@8k0xerwm).

        Returns an :class:`~heti.anchored.produce.AcdcVerdict` — what was verified and nothing
        more, and never a presenter claim: bytes have no presenter, so verifying a targeted
        ACDC this way proves what the artifact is, not who conveys it (@8wgrc4ld).
        """
        from . import verifying

        return await verifying.verify(lockbox=self, acdc=acdc, tel=tel, recency=recency,
                                      timeout=timeout, far=far, blinders=blinders,
                                      as_of=as_of, rule=rule, strict_direct=strict_direct)

    async def verify_current_acdc(self, *, acdc, source, freshness, recency,
                                  timeout: float | None = None, far=None, blinders=None,
                                  now=time.time):
        """Verify an ACDC against the registry state a local Observer holds (@347crmn4).

        ``source`` is a :class:`~heti.anchored.produce.observed.RegistrySource` naming the
        verifier's own Observer. The credential's TEL comes from that Observer, never from the
        presenter, so a holder who withholds a revocation cannot hide it. The Observer is asked
        for the registry by SAID alone and is the only thing asked: an Observer that is down,
        in a gap, or has never heard of the registry is a named refusal, never an acceptance,
        and none of them causes a fetch from the issuer.

        ``freshness``, in seconds, is **required with no default**, like ``recency``: how old
        the Observer's last batch may be before its state is not trusted as current. That is the
        verifier's policy, which is why the Observer reports when its last batch arrived and the
        comparison happens here. Everything else is :meth:`verify_acdc`'s.
        """
        from . import verifying

        if isinstance(freshness, bool) or not isinstance(freshness, (int, float)) or \
                not 0 < freshness < float("inf"):
            raise TypeError("freshness is required: a positive, finite number of seconds")
        verifying._demand_near_bounded(acdc, None)
        serder = verifying._acdc(bytes(acdc))
        regid = serder.sad.get("rd")
        if not regid:
            raise errors.NO_REGISTRY(said=serder.said)
        observed = await source.read(regid=regid)
        if observed.gap:
            raise errors.OBSERVER_GAP()
        from .observed import current_age

        current_age(observed, freshness=freshness, now=now(), url=source.url)
        # ~6h4x — far nodes keep the TEL evidence the presenter supplied; only the presented
        # credential's own registry is Observer-sourced in this round (@347crmn4).
        return await verifying.verify(lockbox=self, acdc=acdc, tel=observed.chain,
                                      recency=recency, timeout=timeout, far=far,
                                      blinders=blinders)

    async def verify_signed_acdc(self, *, acdc: bytes, recency: float,
                                 timeout: float | None = None):
        """Verify one signed, unanchored ACDC against the issuer's named establishment event."""
        from . import verifying
        self._open_or_raise()
        return await verifying.verify_signed(lockbox=self, acdc=acdc, recency=recency,
                                             timeout=timeout)

    async def verify_nonce_seal(self, *, aid: str, nonce: str, recency: float,
                                timeout: float | None = None):
        """Require an exact SealNonce in an AID's verified KEL and return its observation."""
        from . import verifying
        self._open_or_raise()
        return await verifying.verify_nonce_seal(lockbox=self, aid=aid, nonce=nonce,
                                                 recency=recency, timeout=timeout)

    # --- the registry store: RegBaser in this environment, fed through keripy's issuer engine ---

    @property
    def _reger(self):
        """The registry event store, opened the first time a registry needs it.

        Lazy for the same reason the lanes are: most lockboxes hold no registries, and those pay
        nothing. It lives inside this lockbox's home like every other store (@3qsuwul8), and
        :meth:`close` shuts it with the rest.
        """
        if self._registries is None:
            # Mapped for a Utah issuer, whose registries are what filled keripy's 100 MiB first
            # (@023sxlw5).
            with stores.opening(RegBaser, where=str(_registry_store(self._path))) as size:
                registries = RegBaser(name=ENVIRONMENT, base="", temp=False,
                                      headDirPath=self._path, reopen=True)
            self._registries = stores.held(registries, size)
        return self._registries

    @property
    def _kept(self):
        """Where retained credentials live: two sub-dbs on the registry store's environment.

        Lazy like the store beneath it, and for the same reason — a lockbox that has neither
        issued nor admitted anything pays nothing. What it holds is evidence bytes and nothing
        derived from them, which is what keeps a verdict from having anywhere to sit
        (@368skmjs).
        """
        if self._retained is None:
            self._retained = credentials.store(reger=self._reger)
        return self._retained

    @property
    def _bindings(self):
        """Which copy each context owns, both ways, beside retention and lazy like it (@6ffesq9d)."""
        if self._copy_bindings is None:
            self._copy_bindings = copies_.store(reger=self._reger)
        return self._copy_bindings

    def _ingest(self, serder) -> None:
        """Run one of this lockbox's own registry events through keripy's issuer engine (@7wd9j4m4).

        heti's produce side runs its own events through the engine keripy ships, so an event heti
        cannot verify is an event heti refuses to have issued — which is why this happens *before*
        the anchoring act exists. The missing anchor is therefore expected: the event sits in the
        store's escrow, and :meth:`_drain` accepts it once its seal has settled at toad. The
        acceptance markers are the settle state, not a parallel bookkeeping (@7xcwp495).
        """
        with self._locks.environment:
            # False is the engine's word for escrowed, as designed; acceptance is the drain's job.
            self._registrar(serder.said if serder.ilk == kering.Ilks.rip else serder.sad["rd"],
                            issuer=serder.sad.get("i")).processEvent(serder)

    def _drain(self) -> None:
        """Re-attempt acceptance of escrowed registry events, after anchors have settled."""
        with self._locks.environment:
            reger = self._reger
            pending = {keys[0] for escrow in (reger.maes, reger.ooes)
                       for keys, _, _ in escrow.getTopItemIter()}
            for regid in sorted(pending):
                rip = reger.evts.get(keys=regid)
                if rip is None or rip.sad.get("i") not in self._hby.habs:
                    continue  # nothing this lockbox can anchor, so nothing it can accept
                self._registrar(regid, issuer=rip.sad["i"]).processEscrows()

    def _registrar(self, regid: str, *, issuer: str | None):
        """keripy's engine for one registry, bound to the hab whose KEL anchors it.

        Built per call because the engine holds nothing the store does not: its head, its
        escrows and its anchors all live in the RegBaser. A ``bup`` names no issuer, so the
        issuer is read off the registry's own inception, which is in the store before any update
        can be accepted.
        """
        if issuer is None:
            rip = self._reger.evts.get(keys=regid)
            issuer = rip.sad["i"] if rip is not None else None
        hab = self._hby.habs.get(issuer) if issuer is not None else None
        if hab is None:
            raise kering.ValidationError(f"no local issuer for registry {regid}")
        bound = self._reger.evts.get(keys=regid) is not None
        return TelRegistry(hab=hab, store=RegistryStore(self._reger),
                         regk=regid if bound else None)

    def _rips(self, aid: str | None = None) -> tuple[str, ...]:
        """SAIDs of the registry inceptions in the store — one facet's, or everyone's.

        Escrowed ones included: a registry short of its receipts exists, the way a minted facet
        short of its receipts exists. Answers without opening the store when no registry was ever
        created here, so a lockbox that holds none never pays for one.
        """
        if self._registries is None and not _registry_store(self._path).exists():
            return ()
        return tuple(
            keys[-1]
            for keys, serder in self._reger.evts.getTopItemIter()
            if serder.ilk == kering.Ilks.rip and (aid is None or serder.sad["i"] == aid)
        )

    # --- what a facet needs from its store, and nothing a caller can reach ---

    def _hab(self, aid: str):
        self._open_or_raise()
        return self._hby.habs[aid]

    def _anchoring(self, facet):
        """The queue that coalesces one witnessed facet's anchors, on the calling loop (@69ln7vtw).

        Made on first use and kept for the life of the lockbox. One made on a loop that has since
        gone is replaced, which is all a caller running each operation under its own
        ``asyncio.run`` ever sees: nothing of a finished loop's is still queued.
        """
        from . import coalescing

        loop = asyncio.get_running_loop()
        # The caller holds the lanes under ``using`` (@2895dm2h), so this loop is the only one
        # making or reading queues, and one made on a loop the lanes have left is replaced.
        held = self._anchorings.get(facet.aid)
        if held is None or held._loop is not loop:
            held = self._anchorings[facet.aid] = coalescing.Anchoring(
                facet_for=lambda: facet, loop=loop)
        return held

    def _demand_held(self, aid: str, act: str) -> None:
        """Refuse ``act`` for an identifier an external signer holds, for modules that must not
        import the facets (the courier is a leaf of this half, C18)."""
        demand_held(self, aid, act)

    async def _witness(self, aid: str, *, timeout: float | None) -> int:
        """Drive receipting for one facet's latest event, and report the count reached."""
        hab = self._hab(aid)
        return await self._lanes.receipted(
            hab, toad=hab.kever.toader.num,
            timeout=self._timeout if timeout is None else timeout,
        )

    # --- delegation, which neither party can finish alone (@8vhr5458, @9uedl5cg) ---

    def _sealed(self, aid: str) -> bool:
        """Whether a delegator's approving seal for this facet's latest ESTABLISHMENT event is on
        record.

        Read off keripy's authorizer-event-seal store, which is where ``accept`` puts it and where
        ``clonePreIter`` later reads it from to attach the ``-S`` couple. So the question heti
        answers is the same one a third party's replay will ask.

        The latest establishment event, and not simply the latest event. A delegator seals ``dip``
        and ``drt`` and nothing else (spec-body.md:1615) — an interaction event changes no keys and
        needs nobody's approval — so asking about the latest event of any kind poses a question no
        delegation ever answers, and answers it wrong the moment a delegated facet anchors
        anything: ``approved`` would go false for good, and every verb behind ``_demand_approved``
        would then refuse on a facet whose delegator had done everything asked of it. The two
        readings agree everywhere else, because ``_take_approval`` pins the seal at a moment when
        the latest event *is* the establishment event under decision.
        """
        hab = self._hab(aid)
        # A DND delegator's seal approves nothing, including one recorded before accept refused
        # them, and a delegator whose key state cannot be read cannot be checked (@02wuqkny).
        # Asked only of a delegated identifier: ``approved`` answers a root one itself.
        delegator = readthrough.kever(self._hby.kevers, hab.kever.delpre)
        if delegator is None or delegator.doNotDelegate:
            return False
        return self._hby.db.aess.get(keys=(aid.encode(), hab.kever.lastEst.d.encode())) is not None

    async def _take_approval(self, aid: str, approval: bytes, *, timeout):
        """Absorb a delegator's KEL, find the seal for this facet's latest event, and record it."""
        hab = self._hab(aid)
        delegator = hab.kever.delpre
        if delegator is None:
            raise errors.NOT_DELEGATED(aid=aid)

        with self._locks.environment:
            _absorb_replies(self._hby.db, approval)
            if delegator not in self._hby.kevers:
                raise errors.MISSING_KEL(aid=delegator)
            # A validator drops a delegated event whose delegator carries DND, and keripy skips that
            # here because this lockbox owns the delegatee's event (@02wuqkny).
            if self._hby.kevers[delegator].doNotDelegate:
                raise errors.DELEGATION_FORBIDDEN(aid=aid, delegator=delegator)
            seal = dict(i=aid, s=hab.kever.serder.ked["s"], d=hab.kever.serder.said)
            sealing = self._hby.db.fetchLastSealingEventByEventSeal(delegator, seal=seal)
            if sealing is None:
                raise errors.PENDING_APPROVAL(aid=aid, delegator=delegator)
            # keripy's own move, from Anchorer.processUnanchoredEscrow: record the authorizer event
            # seal so a later replay of this KEL says where the approval lives.
            self._hby.db.aess.pin(
                keys=(aid.encode(), hab.kever.serder.saidb),
                val=(coring.Number(num=sealing.sn, code=coring.NumDex.Huge),
                     coring.Diger(qb64b=sealing.saidb)),
            )
        return read_key_state(hab.kever.state())

    async def _approve(self, aid: str, request: bytes, *, timeout) -> bytes:
        """Check a delegatee's request against the spec's delegator obligations, then seal it."""
        subject = _demand_request(request)

        with self._locks.environment:
            # LOCAL, deliberately. The spec forbids a delegator approving a remote-sourced delegable
            # event (spec-body.md:1777), and heti's caller carrying the artifact by hand IS the
            # protected channel that rule is about — a request that arrived any other way is the
            # caller's to have refused before handing it over.
            _absorb_replies(self._hby.db, request, local=True)
            serder = _demand_delegable(self._hby.db, subject)
            # Read AFTER absorbing, and it is still the state *before* the event under decision:
            # keripy holds a delegable event in escrow rather than accepting it, which is the whole
            # reason this method exists. So this is the witness pool the rotation is changing.
            prior = self._hby.db.states.get(keys=subject)

        named = serder.ked.get("di") if serder.ked["t"] == "dip" else (prior.di if prior else None)
        if named != aid:
            raise errors.WRONG_DELEGATOR(aid=aid, named=named or "nobody")
        _demand_safe_witness_change(serder, prior)

        await OwnFacet(lockbox=self, aid=aid).anchor(
            seals=[dict(i=serder.pre, s=serder.ked["s"], d=serder.said)], timeout=timeout,
        )
        return self.facet(aid=aid).kel()

    def _set_naming(self, aid: str, named: Naming) -> None:
        """Write everything an entry is called, in one call to the store.

        ``update`` rather than a field at a time: it serializes the whole contact record once and
        signs it once, so the alias and the parts it was rendered from land together. That is as
        close to atomic as this store gets, and it is what makes @8eunte04's "neither can be
        updated without the other" a property of the storage rather than a convention the callers
        keep.

        Every field is written on every call, including the empty ones. A merge would let a rename
        leave a part standing that the alias it just wrote no longer shows, which is the
        disagreement this whole arrangement exists to prevent.
        """
        self._contacts.update(aid, {
            ALIAS_FIELD: named.alias,
            WHO_FIELD: named.who,
            ROLE_FIELD: named.role,
            SCOPE_FIELD: named.scope,
            REFLEXIVE_FIELD: REFLEXIVE_MARK if named.reflexive else "",
            FLAGS_FIELD: named.flags,
        })

    def _set_alias(self, aid: str, alias: str | None) -> None:
        """Name something with a string alone, and no parts.

        The door for the entries that are named rather than composed: a credential registry and a
        group's assembled identifier are both given a label by whoever performed the act, and a
        registry is not a party at all — its identifier is a SAID naming an artifact, so there is
        no who, no role and no scope to render one from.

        It clears any parts that were there, which is ``rename``'s rule and the same reason for it:
        a rendering left standing beside parts that no longer produced it is the disagreement the
        single mutator exists to prevent.
        """
        self._set_naming(aid, Naming(alias=alias))

    def _naming_of(self, aid: str) -> Naming:
        entry = self._contacts.get(aid) or {}
        return Naming(
            alias=entry.get(ALIAS_FIELD),
            who=entry.get(WHO_FIELD) or "",
            role=entry.get(ROLE_FIELD) or "",
            scope=entry.get(SCOPE_FIELD) or "",
            reflexive=entry.get(REFLEXIVE_FIELD) == REFLEXIVE_MARK,
            flags=entry.get(FLAGS_FIELD) or "",
        )

    def _accepted_of(self, aid: str) -> str:
        return (self._contacts.get(aid) or {}).get(ACCEPTED_FIELD) or ""

    def _set_accepted(self, aid: str, record: str) -> None:
        self._contacts.set(pre=aid, field=ACCEPTED_FIELD, val=record)

    def _is_confirmed(self, aid: str) -> bool:
        return (self._contacts.get(aid) or {}).get(CONFIRMED_FIELD) == CONFIRMED_MARK

    def _set_confirmed(self, aid: str, settled: bool, *, ground: str = "") -> None:
        # keripy's field store takes text, so the flag is a word rather than a bool. Storing "yes"
        # rather than "true" keeps it obvious in a raw dump that this was somebody's answer.
        #
        # One `update`, so the decision and what it rested on land together: a ground beside a
        # decision that was never made would read as evidence for something nobody recorded.
        self._contacts.update(aid, {
            CONFIRMED_FIELD: CONFIRMED_MARK if settled else "",
            GROUND_FIELD: ground if settled else "",
        })

    def _ground_of(self, aid: str) -> str:
        return (self._contacts.get(aid) or {}).get(GROUND_FIELD) or ""

    def _oobis_for(self, aid: str) -> tuple[str, ...]:
        """The bootstrap URL, then one per witness the AID's own key state designates."""
        found = []
        bootstrap = (self._contacts.get(aid) or {}).get(OOBI_FIELD)
        if bootstrap:
            found.append(bootstrap)
        # Read through (see readthrough): `.get` collapsed this to the bootstrap URL alone for
        # every contact in a freshly opened lockbox, measured 2026-08-16.
        kever = readthrough.kever(self._hby.kevers, aid)
        for witness_aid in (kever.wits if kever else ()):
            for url in _endpoints(self._hby.db, witness_aid):
                found.append(f"{url.rstrip('/')}/oobi/{aid}/witness/{witness_aid}")
        return tuple(dict.fromkeys(found))

    def _alias_of(self, aid: str) -> str | None:
        """Just the rendered string, for the callers that only ever wanted that much — a
        re-resolution report, a pending row, a group's member list, a registry's own name."""
        return self._naming_of(aid).alias

    def _permit(self, url: str) -> None:
        """Refuse ``url`` unless the deployment's egress policy says yes to it (@7kp370s5).

        Asked before any byte goes out, on every path that reaches an address somebody else chose.
        Only ``True`` permits, so a policy answering something merely truthy fails closed; an
        exception from the policy is the deployment's own and propagates as it is.
        """
        if self._egress is not None and self._egress(url) is not True:
            raise errors.EGRESS_REFUSED(url=url)

    async def _permitted(self, url: str) -> None:
        """:meth:`_permit`, asked in a thread, for every path that runs on an event loop.

        The ``egress=`` protocol is synchronous, and a policy may block: :class:`Egress` resolves a
        name with the system resolver, which no timeout bounds. Asked on the loop, a slow lookup
        would stall every other task the loop runs (@2pzupjyw).
        """
        if self._egress is not None:
            await asyncio.to_thread(self._permit, url)

    async def _fetch(self, url: str, timeout: float) -> bytes:
        """:func:`_fetch`, behind the egress policy."""
        await self._permitted(url)
        # heti's own policy also pins the connection to the address it checked, which a
        # predicate over a URL cannot do (@2pzupjyw).
        if isinstance(self._egress, Egress):
            return await _fetch(url, timeout, transport=self._egress.transport())
        return await _fetch(url, timeout)

    def _pinned(self) -> dict:
        """httpx client options that pin each connection to the address heti's policy checked.

        Empty unless the policy is heti's own :class:`Egress`, since a predicate over a URL has no
        address to pin to (@2pzupjyw). Environment proxies are ignored with it, because a proxy
        resolves the name itself and would carry the request past the check.
        """
        if isinstance(self._egress, Egress):
            return {"transport": self._egress.transport(), "trust_env": False}
        return {}

    def _reachable_at(self, aid: str) -> tuple[str, ...]:
        """The addresses this lockbox holds for one AID, whether or not it is a facet.

        A witness is not a facet — non-transferable, no KEL to extend, nobody's counterparty
        (@6rhk39t8) — so there is no facet to ask, and an archive's re-resolution report is
        exactly about the witnesses a facet designates. Same read ``mint`` makes before it will
        designate one.
        """
        return _endpoints(self._hby.db, aid)


# --- module-level helpers, kept out of the class so the public surface stays the surface ---


def _demand_delegator(delegator) -> None:
    """Refuse a ``delegator=`` that is not a canonical, transferable prefix, before anything is made.

    Before, because an external signer's ``incept`` cannot be undone: refusing afterwards would
    leave that signer holding keys no identifier uses, and a corrected retry refusing it (@02wuqkny).
    """
    if not isinstance(delegator, str):
        raise TypeError(f"delegator must be an identifier prefix, not {type(delegator).__name__}")
    try:
        prefixer = coring.Prefixer(qb64=delegator)
    except Exception:
        prefixer = None
    if prefixer is None or prefixer.qb64 != delegator:
        raise ValueError(f"delegator must be an identifier prefix, not {delegator!r}")
    if not prefixer.transferable:
        raise ValueError(f"delegator must be a transferable identifier, since {delegator} has no "
                         f"key history to seal an approval into")


def _check_policy(key_state) -> None:
    """Refused before anything is built: a lockbox whose verifies could not plan is no lockbox."""
    if not isinstance(key_state, keystate.KeyStatePolicy):
        raise TypeError(f"key_state must be a key-state policy with plan(*, aid), not "
                        f"{type(key_state).__name__}")


def _check_passcode(passcode) -> str:
    """Refuse a passcode that is not keripy's own format (@58jdqk6c): 21 base64url characters.

    The format is no secret, so saying a passcode is malformed tells a guesser nothing a wrong one
    would not. A string in the format can still be a weak one a person typed; the format is what
    heti can check, and new_passcode is what makes the right thing the easy one."""
    if not isinstance(passcode, str):
        raise TypeError(f"passcode must be a str, not {type(passcode).__name__}")
    plain = _plain(passcode)
    if not _well_formed(plain):
        raise errors.MALFORMED_PASSCODE()
    return plain


def _plain(value: str) -> str:
    """The exact characters a str holds, as a plain str.

    A subclass can report one length and iterate other characters than it holds, while encoding
    and hashing use what it holds (hostile pass on #80). So a passcode or secret is judged and
    used as the plain string it is, never as the object it was handed in as."""
    return str.__str__(value)


def _well_formed(code: str) -> bool:
    return len(code) == PASSCODE_LENGTH and all(char in _BASE64URL for char in code)


def _check_secret(secret, passcode: str) -> str:
    """Which secret an archive is keyed by, canonical, and refused if heti did not generate it.

    The passcode when nothing else was chosen (@0sp4ygs0: one secret to lose rather than two). A
    secret chosen in its place is held to the passcode's format (@58jdqk6c), because the archive
    holds everything the lockbox holds.
    """
    if secret is not None and not isinstance(secret, str):
        raise TypeError(f"secret must be a str or None, not {type(secret).__name__}")
    chosen = _plain(passcode if secret is None else secret)
    if not _well_formed(chosen):
        raise errors.MALFORMED_SECRET()
    return chosen


def _resolve(path) -> str:
    """One directory has many spellings; the claim registry compares only the resolved one."""
    return os.path.realpath(os.fspath(path))


def _keystore(home: str) -> pathlib.Path:
    """Where keripy puts the encrypted key store for this environment, measured 2026-08-12."""
    return pathlib.Path(home) / "keri" / "ks" / ENVIRONMENT


def _events(home: str) -> pathlib.Path:
    """And where it puts the event database — the other half of a lockbox on disk."""
    return pathlib.Path(home) / "keri" / "db" / ENVIRONMENT


def _registry_store(home: str) -> pathlib.Path:
    """Where keripy's RegBaser puts the registry event store, inside the same home."""
    return pathlib.Path(home) / "keri" / "acdc" / "reg" / ENVIRONMENT


def _describe(home: str) -> str:
    """What was there instead, so P8 does not read like a wrong passcode."""
    where = pathlib.Path(home)
    if not where.exists():
        return "nothing is there at all"
    if not where.is_dir():
        return "that path is a file"
    return "the directory is there but holds no keystore"


def _demand_local_stores(home: str) -> None:
    """Refuse unless each LMDB store a lockbox keeps in ``home`` would sit on a local disk.

    Three of them: keys, events and registries, since LMDB forbids a network filesystem for each
    (@50ccwdj4). Asked of the nearest directory that exists, so it makes nothing.
    """
    for store in (_keystore(home), _events(home), _registry_store(home)):
        mounts.demand_local(path=str(store))


def _prepare(home: str) -> None:
    """Make the directories heti wants, so hio never has to and never gets to choose.

    Two jobs in one call. It **proves** the location works, by doing the actual thing rather than
    asking ``os.access`` whether it would be allowed — a permission bit is not a read-only mount, a
    full disk, an ACL or an NFS squash, and the syscall knows about all of them. And it **removes**
    hio's own creation path, whose failure handler silently relocates the store to ``~/.keri``
    (@4ee64h25): ``Filer.remake`` only calls ``makedirs`` when the path does not already exist, so
    a path that already exists is a path it cannot move.

    Before either, it asks whether each of the three LMDB stores (keys, events, registries) would
    sit on a local disk, because LMDB forbids a
    network filesystem and a writable one is not therefore a safe one (@50ccwdj4). That is asked
    first so a refusal makes nothing. Any other refusal here is the operating system's, and it is
    reported in the operating system's own words.
    """
    _demand_local_stores(home)
    try:
        for wanted in (_keystore(home), _events(home), pathlib.Path(home, "keri", "cf")):
            os.makedirs(wanted, exist_ok=True)  # cf holds a file, so only its directory is ours
    except OSError as failure:
        raise errors.FILESYSTEM_REFUSED(
            path=home, cause=failure.strerror or str(failure),
        ) from failure


_FALLBACK = ".relocated"
"""Where hio's own fallback is redirected to, inside the home the caller chose."""

_OPENING = threading.Lock()
"""Held across the redirect below, which mutates class attributes hio reads at open time."""


def _environment(home: str, passcode: str):
    """Open keripy's environment where heti asked, or not at all.

    ``habbing.Habery`` will not fail on an unusable path: hio's ``Filer.remake`` catches the
    ``OSError`` from ``makedirs`` and silently relocates the store to ``~/.keri`` — "use alt instead
    should always succeed". Key material then lands somewhere the caller did not choose, and the
    half-built store poisons every later lockbox on the machine, which is how the hazard was found
    (@4ee64h25).

    Two moves close that. hio's fallback is pointed *inside* the home for the duration of the open,
    so a relocation can only land somewhere the caller already owns; and the resulting store paths
    are then checked against the two heti actually asked for.
    """
    with _OPENING, stores.opening(basing.Baser, keeping.Keeper, where=home) as size:
        # Sized before keripy opens the stores, so one that filled at a smaller map has room
        # again before anything is written to it (@023sxlw5).
        redirected = [basing.Baser, keeping.Keeper, configing.Configer]
        restore = [(klas, klas.AltHeadDirPath, klas.AltTailDirPath) for klas in redirected]
        old_max_dbs = keeping.Keeper.MaxNamedDBs
        try:
            keeping.Keeper.MaxNamedDBs = max(old_max_dbs, 256)
            for klas in redirected:
                klas.AltHeadDirPath = home
                klas.AltTailDirPath = str(pathlib.PurePath(_FALLBACK, klas.TailDirPath))
            hby = habbing.Habery(name=ENVIRONMENT, base="", temp=False, headDirPath=home,
                                 bran=passcode)
        except kering.KeriError as failure:
            # AuthError for a passcode that does not decrypt, and DatabaseError for a store this
            # build cannot read. Both are "this passcode does not open this box" from outside.
            raise errors.BAD_PASSCODE() from failure
        finally:
            keeping.Keeper.MaxNamedDBs = old_max_dbs
            for klas, head, tail in restore:
                klas.AltHeadDirPath, klas.AltTailDirPath = head, tail

    if pathlib.Path(hby.ks.path) != _keystore(home) or pathlib.Path(hby.db.path) != _events(home):
        hby.close()
        shutil.rmtree(pathlib.Path(home, _FALLBACK), ignore_errors=True)
        raise errors.FILESYSTEM_REFUSED(
            path=home, cause=f"the store would have been relocated to {hby.db.path}",
        )
    stores.held(hby.db, size)
    stores.held(hby.ks, size)
    return hby


def _demand_request(request) -> str:
    """The identifier a request is about, or a refusal saying the bytes are not a key history."""
    if not isinstance(request, (bytes, bytearray)):
        raise TypeError(f"a request must be bytes, not {type(request).__name__}")
    try:
        body = bytes(request)[len(bytes(Counter.makeGVC(version=Version))):]
        return serdering.SerderKERI(raw=body).pre
    except Exception as failure:
        raise errors.MALFORMED_REQUEST(cause=type(failure).__name__) from failure


def _demand_delegable(db, subject: str):
    """The spec's MUSTs, checked by letting keripy check them (:1777, @4zqk7d).

    A delegator cannot simply accept a delegatee's event into its own copy of that KEL — keripy
    holds it back precisely because the delegator has not sealed it yet, which is the whole point.
    What keripy *does* do on the way there is verify the controller signatures and require the
    delegatee's own toad, and only an event that survives both reaches the delegable escrow. So the
    escrow is the record of "this is ready for a decision", and reading it is how heti gets the
    spec's obligations enforced by the implementation that already knows how.

    An event that got no further than the partially-signed or partially-witnessed escrows is not
    there, and each says which shortfall it was.

    ~6luf — when both parties live in one lockbox, keripy's ``locallyOwned`` short-circuit accepts
    the delegatee's own event outright, so it never reaches this escrow and a request that is
    genuinely ready is refused as though nothing were waiting. ``pending()`` will truthfully say
    the move is this party's while offering no verb to make it.
    """
    # keripy's own iteration order, from processEscrowDelegables: the key is (pre, sn) and the
    # value is the event's SAID.
    waiting = sorted(
        (int(sn, 16), said) for (pre, sn), said in db.delegables.getTopItemIter()
        if pre == subject
    )
    if waiting:
        return db.evts.get(keys=(subject.encode(), waiting[-1][1]))
    if _escrowed_for(db.pwes, subject):
        # Signatures satisfied the delegatee's own threshold — keripy kept the event — so what it
        # is short of is receipts, which the spec makes the delegator's business (:1777).
        raise errors.PENDING_WITNESS(aid=subject)
    # Everything else lands here together, and deliberately so: a key history with no delegated
    # event in it, and one whose signatures did not verify, are both "there is nothing here for a
    # delegator to decide about". Reporting the second as a signature verdict would be a guess,
    # since keripy drops what it cannot verify rather than telling heti why.
    raise errors.MALFORMED_REQUEST(
        cause=f"nothing in {subject}'s key history is waiting for this delegator's approval",
    )


def _escrowed_for(sub, aid: str) -> bool:
    return any(item[0][0] == aid for item in sub.getAllItemIter())


def _demand_safe_witness_change(serder, prior) -> None:
    """The spec's SHOULD NOT, as a refusal (:1777, @9uedl5cg).

    An attacker holding the delegatee's pre-rotated keys issues a rotation that swaps in witnesses
    it controls, which is how it escapes the local-only protection a witness pool provides. heti
    cannot tell that from a lawful migration and will not ask a caller to, so it refuses and names
    the remedy: migrate in steps smaller than the prior threshold.
    """
    if serder.ked["t"] != "drt" or prior is None:
        return  # an inception designates a pool rather than changing one
    before = tuple(prior.b)
    after = [witness for witness in before if witness not in serder.ked.get("br", ())]
    after += [witness for witness in serder.ked.get("ba", ()) if witness not in after]
    changed = len(set(before) ^ set(after))
    if before and changed >= int(prior.bt, 16):
        raise errors.UNSAFE_WITNESS_CHANGE(
            aid=serder.pre, changed=changed, toad=int(prior.bt, 16),
        )


def _aid_in(oobi: str) -> str:
    """The AID an OOBI names, read out of its path.

    heti resolves ``/oobi/<aid>/<role>[/<eid>]`` and the role-less ``/oobi/<aid>``. The role-less
    form is ambiguous in keripy itself: its server serves that AID's key history there, and its
    client reads the same path as a data OOBI naming a document's SAID. heti takes the server's
    reading on purpose, since that is what a keripy witness actually serves, and when the guess is
    wrong :func:`_misdirected` says so rather than reporting an empty key history (@9kvpvtr5).
    Schemas have their own door, :meth:`Lockbox.resolve_schema`. A bare ``/oobi`` and the
    ``.well-known`` form do not say whose they are, and are refused.
    """
    parts = [part for part in urllib.parse.urlparse(oobi).path.split("/") if part]
    if len(parts) < 2 or parts[0] != "oobi":
        raise TypeError(
            f"{oobi!r} is not an /oobi/<aid>[/<role>[/<eid>]] URL, which is the form heti "
            f"resolves an identifier from."
        )
    return parts[1]


def _misdirected(oobi: str, content: bytes, aid: str) -> None:
    """Why a role-less OOBI established nothing, when the reason is that it names a document.

    Called only once nothing was established. A role means the path is an identifier's by every
    reading, so there is nothing to suspect. Without one, a schema whose SAID is the segment the
    path named settles it, and anything else may still be either (@9kvpvtr5).
    """
    parts = [part for part in urllib.parse.urlparse(oobi).path.split("/") if part]
    if len(parts) > 2:
        return
    try:
        said = _demand_schema(content).said
    except errors.BakoboError:
        raise errors.ROLELESS_OOBI_EMPTY(oobi=oobi, aid=aid) from None
    if said == aid:
        raise errors.DATA_OOBI(oobi=oobi, said=said)
    raise errors.ROLELESS_OOBI_EMPTY(oobi=oobi, aid=aid)


def _eid_in(oobi: str) -> str | None:
    """The endpoint provider an OOBI names, if it names one.

    ``/oobi/<cid>/<role>/<eid>`` says which witness is making the introduction; ``/oobi/<cid>/<role>``
    does not. Read rather than assumed, because whether that witness is still in the identifier's
    designated set is what decides whether its answer counts toward the threshold — and it is never
    what decides whether the OOBI is acceptable (@7xvdw8yv).
    """
    parts = [part for part in urllib.parse.urlparse(oobi).path.split("/") if part]
    return parts[3] if len(parts) > 3 else None


def _demand_own_key(aid) -> None:
    """An identifier that carries its own key, or the reason this one cannot be written down.

    Both refusals are read off the value itself — keripy's ``Prefixer`` parses the derivation
    code, and the code says whether the keys can move — so nothing here consults the network, a
    keystore or a KEL, and a caller pays nothing for a mistake. The shape check is
    ``designation._judged``'s, for the same measured reason: ``Prefixer`` reads the length its
    code declares and ignores whatever follows, so trailing rubbish is accepted there and would
    otherwise file an entry under an identifier nobody named.
    """
    if not isinstance(aid, str):
        raise TypeError(f"an identifier is a str, not {type(aid).__name__}")
    try:
        prefixer = coring.Prefixer(qb64=aid)
    except (kering.KeriError, ValueError) as failure:
        raise errors.MALFORMED_CONTACT(given=aid) from failure
    if prefixer.qb64 != aid:
        raise errors.MALFORMED_CONTACT(given=aid)
    if prefixer.transferable:
        raise errors.TRANSFERABLE_CONTACT(aid=aid)


def _demand_url(oobi) -> str:
    """An OOBI is a URL, and anything else is the calling programmer's mistake."""
    raise TypeError(f"an oobi must be a str URL, not {type(oobi).__name__}")


def _demand_data_oobi(oobi) -> str:
    """A schema's OOBI, which is a different shape from an AID's and is checked as one.

    ``/oobi/<cid>/<role>`` says whose key state to fetch; a *data* OOBI names a SAID and has no
    role, because what comes back addresses itself — its SAID reproduces from the bytes or the
    bytes are refused, and nobody has to have signed anything for that to hold. So the path is
    read for one thing only: ``/oobi/<aid>/<role>``, an identifier's OOBI by every reading, is
    refused by name before anything is fetched (@9kvpvtr5). Any other http or https URL is
    somewhere heti can send a GET, and the bytes decide.
    """
    if not isinstance(oobi, str):
        raise TypeError(f"an oobi must be a str URL, not {type(oobi).__name__}")
    parsed = urllib.parse.urlparse(oobi)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise TypeError(f"{oobi!r} is not an http or https URL, which is what heti can fetch.")
    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) >= 3 and parts[0] == "oobi":
        raise errors.IDENTIFIER_OOBI(oobi=oobi)  # the mirror of _misdirected (@9kvpvtr5)
    return oobi


def _demand_schema(raw: bytes):
    """Bytes as a schema that names itself, or the refusal that they do not.

    keripy's ``Schemer`` recomputes the SAID over the schema with its ``$id`` emptied and checks
    it against the ``$id`` that is there, so this one call is both the parse and the proof.
    """
    try:
        return scheming.Schemer(raw=bytes(raw))
    except Exception as failure:
        raise errors.MALFORMED_SCHEMA(cause=str(failure)) from failure


FETCH_CAP = 32 * 1024 * 1024
"""The most heti will take from one answer (`this.i` @43yrwwmz).

A flood guard rather than an opinion about payloads, which is what fixes its size. The largest
legitimate answer heti fetches is a witness replaying an identifier's whole key history with its
receipts; a KERI event runs to hundreds of bytes and receipts add a little per witness, so even an
identifier with ten thousand events sits an order of magnitude inside this. What it stops is the
answer that is arbitrarily large, which nothing downstream can help with, because every check heti
makes runs on bytes that are already in memory."""


async def _fetch(oobi: str, timeout: float, *, transport=None) -> bytes:
    """GET an OOBI, translating every way it can fail to answer into one retryable code.

    Nothing has been written when this raises, which is what makes retrying honest rather than
    hopeful.

    **The body is read in chunks and stopped at :data:`FETCH_CAP`.** Never a ``Content-Length``
    check: that header is chosen by whoever sent the body, may lie, and is absent altogether on a
    chunked response, so testing it protects nothing while looking as though it does. Reading and
    stopping means heti never holds more than the bound whatever the far end sends — which is the
    property worth having, since a URL is somebody else's choice and every check heti makes about
    what bytes mean runs after they are in memory (@43yrwwmz). Only identity encoding, read raw:
    decoding a compressed answer would count bytes heti manufactured rather than bytes that
    arrived, so one small gzip could expand far past the bound before it was checked.
    """
    try:
        # With a transport, environment proxies are ignored: a proxy resolves the name itself and
        # would carry the fetch past the transport's check (@2pzupjyw). Without one, the client is
        # built exactly as it was before there was a choice.
        pinned = {} if transport is None else {"transport": transport, "trust_env": False}
        async with httpx.AsyncClient(timeout=timeout, **pinned) as client:
            async with client.stream("GET", oobi,
                                     headers={"Accept-Encoding": "identity"}) as answer:
                if answer.status_code == BEHIND_STATUS:
                    # What the refusal says, to its bound, so a witness that holds no event at a
                    # sequence number can be told from one that refused the query (@6x6gfmql).
                    # Inside the same deadline, since a peer can drip it (codex's fix pass), and
                    # one cut off is a failure to arrive, which keeps the cursor (@2vdu69r6).
                    said = bytearray()
                    try:
                        async with asyncio.timeout(timeout):
                            async for chunk in answer.aiter_raw():
                                said += chunk[:REFUSAL_CAP - len(said)]
                                if len(said) >= REFUSAL_CAP:
                                    break
                    except TimeoutError as slow:
                        raise httpx.ReadTimeout("the refusal outlasted the deadline",
                                                request=answer.request) from slow
                    answer.heti_refusal = bytes(said)
                answer.raise_for_status()
                if answer.headers.get("Content-Encoding", "identity").lower() != "identity":
                    raise httpx.DecodingError("heti reads only identity-encoded answers",
                                              request=answer.request)
                held = bytearray()
                async for chunk in answer.aiter_raw():
                    # Measured before it is kept: one transport chunk may be far larger
                    # than what is left of the bound, and appending first would hold all of
                    # it (Copilot on #25).
                    if len(held) + len(chunk) > FETCH_CAP:
                        raise errors.OVERSIZE(where=oobi, cap=str(FETCH_CAP))
                    held += chunk
    except httpx.HTTPError as failure:
        raise errors.OOBI_UNANSWERED(oobi=oobi, cause=type(failure).__name__) from failure
    return bytes(held)


def _absorb_replies(db, stream: bytes, *, local: bool = False) -> tuple:
    """Parse a witness's own introduction into this lockbox's database.

    Not lax about who signed what: the end-role and loc-scheme replies in an OOBI are signed by the
    witness, and the parser verifies them against the inception event carried alongside. What is
    unverified is dropped, so a URL that answers with somebody else's bytes teaches heti nothing.

    Key events the lockbox already holds are skimmed off first (@557x8ypw), and what comes back is
    every key event the stream carried, held or not, for :func:`_credits` to judge, with any whose
    bytes are not the ones the lockbox verified marked as held by no KEL (@9h5punc5).
    """
    skimmed = _skim(db, stream)
    _parse(db, skimmed.stream, local=local)
    return skimmed.confirmed(db)


def _parse(db, stream: bytes, *, local: bool = False) -> None:
    """Hand ``stream`` to keripy as it is, then let keripy's escrows run."""
    router = routing.Router()
    revery = routing.Revery(db=db, rtr=router, lax=False, local=False)
    kevery = eventing.Kevery(db=db, lax=False, local=local, rvy=revery)
    kevery.registerReplyRoutes(router=router)
    parsing.Parser(framed=True, kvy=kevery, rvy=revery).parse(ims=bytearray(stream), local=local)
    kevery.processEscrows()


REPLAY_STEP = 100
"""Messages heti hands keripy between two looks at the deadline (@557x8ypw).

keripy accepts a new key event in about 2 ms on this pin, so a step is a fifth of a second: short
enough that a deadline is overrun by at most that much and other coroutines are not starved, long
enough that the yields between steps cost nothing worth measuring."""

_KEY_EVENTS = frozenset({Ilks.icp, Ilks.rot, Ilks.ixn, Ilks.dip, Ilks.drt})
"""The ilks keripy logs in a KEL, which are the only messages a skim may drop."""

_GENERA = (Vrsn_1_0, Vrsn_2_0)


class _Skimmed(NamedTuple):
    """An answer with the key events the lockbox already holds taken out (@557x8ypw)."""

    genus: bytes
    """The genus pin the answer opened with, restated before every step so each frames alike."""

    messages: tuple
    """Each message kept, attachments and all, in the order the answer gave them."""

    rest: bytes
    """Whatever followed the last message heti could frame, passed through unread."""

    carried: tuple
    """``(prefix, sn, said)`` of every key event the answer carried, held or not, as claimed."""

    unconfirmed: tuple = ()
    """``(index into carried, body)`` of each key event handed to keripy rather than dropped,
    whose claim only keripy's replay can bear out (@9h5punc5)."""

    def confirmed(self, db) -> tuple:
        """``carried`` after replay, with every event whose bytes are not the ones the lockbox
        now holds under its SAID made one no KEL contains, so no credit rule counts it."""
        carried = list(self.carried)
        for index, body in self.unconfirmed:
            prefix, sn, said = carried[index]
            if not _verified(db, prefix, said, body):
                carried[index] = (prefix, sn, "")
        return tuple(carried)

    @property
    def stream(self) -> bytes:
        return self.genus + b"".join(self.messages) + self.rest

    def steps(self, size: int) -> list[bytes]:
        """The kept stream in steps of ``size`` messages; at least one, so escrows always run."""
        chunks = [self.messages[at:at + size] for at in range(0, len(self.messages), size)]
        chunks = chunks or [()]
        return [self.genus + b"".join(chunk) + (self.rest if last else b"")
                for last, chunk in ((index == len(chunks) - 1, chunk)
                                    for index, chunk in enumerate(chunks))]


def _skim(db, stream: bytes) -> _Skimmed:
    """Take out of ``stream`` every key event this lockbox has already accepted (@557x8ypw).

    keripy treats an event it holds as a likely duplicate and walks back to the last establishment
    event to re-verify it, so replaying a held KEL of interaction events costs reads quadratic in
    its length. Dropping those events before keripy sees them makes a refresh cost what is new.

    Framing reads only what the bytes say about their own extent: the version string sizes the
    body and the attachment group counts its quadlets. The first message heti cannot frame that
    way ends the skim, and it and everything after it go to keripy untouched, so the skim can make
    heti cheaper and never makes it refuse what keripy would have taken. An event is dropped only
    if its claimed prefix, sequence number and SAID name an event the lockbox has accepted, and
    never one of the lockbox's own prefixes, whose receipts may still be arriving, and only when
    its body is byte for byte the lockbox's own copy (@9h5punc5). A claim alone once sufficed, on
    the reasoning that nothing dropped is believed, but the credit rule read the claim, so a body
    naming a held SAID and nothing else counted as a witness's answer (F-B3DT).
    """
    gvrsn, at = Version, 0
    for genus in _GENERA:
        pin = bytes(Counter.makeGVC(version=genus))
        if stream.startswith(pin):
            gvrsn, at = genus, len(pin)
    head, view = stream[:at], memoryview(stream)
    kept, carried, unconfirmed = [], [], []
    while at < len(stream):
        framed = _frame(view, at, gvrsn)
        if framed is None:
            break
        event, body, end = framed
        if event is not None:
            prefix, sn, said = event
            carried.append(event)
            # Dropped only when the body is the very one the lockbox verified (@9h5punc5): a
            # claim alone is what a forger can make, a SAID being public and often the AID.
            if (prefix not in db.prefixes and said in db.kels.get(keys=prefix, on=sn)
                    and _verified(db, prefix, said, view[at:body])):
                at = end
                continue
            unconfirmed.append((len(carried) - 1, bytes(view[at:body])))
        kept.append(bytes(view[at:end]))
        at = end
    return _Skimmed(genus=head, messages=tuple(kept), rest=bytes(view[at:]), carried=tuple(carried),
                    unconfirmed=tuple(unconfirmed))


def _verified(db, prefix: str, said: str, body) -> bool:
    """Whether ``body`` is byte for byte the event the lockbox holds under ``prefix`` and ``said``.

    The lockbox's copy is the one keripy verified when it took it, signatures and all, so a body
    identical to it is that event; anything else is a claim (@9h5punc5).
    """
    stored = db.evts.get(keys=(prefix, said))
    return stored is not None and bytes(stored.raw) == bytes(body)


def _frame(view, at: int, gvrsn):
    """Where the message at ``at`` ends, with ``(prefix, sn, said)`` if it is a key event.

    ``None`` if heti cannot tell. Every field is read inside the guard, since a body framed
    without verification may say anything (land hostile pass 1: a malformed ``s`` raised).
    """
    try:
        size = kering.smell(view[at:at + kering.SMELLSIZE]).size
        serder = serdering.SerderKERI(raw=bytearray(view[at:at + size]), verify=False)
        event = ((serder.pre, serder.sn, serder.said) if serder.ilk in _KEY_EVENTS else None)
        end = body = at + serder.size
        if end < len(view) and view[end] == ord("-"):
            counter = Counter(qb64b=bytes(view[end:end + _COUNTER_SPAN]), version=gvrsn)
            if counter.name not in ("AttachmentGroup", "BigAttachmentGroup"):
                return None
            end += counter.byteSize() + counter.byteCount()
    except Exception:
        # Bytes heti cannot frame go to keripy as they are, and keripy decides what they are; a
        # narrower catch could only turn a skim that gave up into a refusal keripy would not make.
        return None
    return (event, body, end) if end <= len(view) else None


_COUNTER_SPAN = 8
"""Enough of the stream to hold the longest attachment-group counter, so one is read whole."""


class _Cursor(NamedTuple):
    """Where heti stands in one witness's first-seen log of one contact (@6nwugfvw)."""

    count: int
    """How many of the contact's events, from ordinal nought, heti has accepted from it."""

    sn: int
    said: str
    """The last of them, which the next answer from this witness must open with."""


def _credits(db, aid: str, content: bytes, carried, *, since: int | None,
             head: tuple[int, str]) -> bool:
    """Whether an answer about a held ``aid`` counts toward corroboration (@6nwugfvw, @6x6gfmql).

    ``head`` is the latest event the lockbox held before the answer was replayed, and only the
    prefix keripy verified up to it is credited (:func:`_reaches`). One that carries the inception,
    or was asked from nought, must carry the inception. One asked from a cursor opens with the
    event heti took from that witness last, so it needs no inception, but it must be nothing but
    ``aid``'s key events in bytes heti can frame: an empty answer, another identifier's events, or
    bytes heti cannot read are not an answer about ``aid`` at all.
    """
    own = [(sn, said) for prefix, sn, said in carried if prefix == aid]
    if not since or any(sn == 0 for sn, _ in own):
        return any(sn == 0 for sn, _ in own) and _reaches(db, aid, own, head)
    return (bool(own) and len(own) == len(carried) and not _skim(db, content).rest
            and _reaches(db, aid, own, head))


def _reaches(db, aid: str, own, head: tuple[int, str]) -> bool:
    """Whether ``own`` events agree with the KEL up to the held ``head`` and reach it (@6x6gfmql).

    Only the prefix keripy verified, up to the head heti held before the answer was replayed, is
    credited. An event at or below that head that is not in the KEL contradicts it. Events past it,
    accepted or escrowed, neither credit nor contradict. An answer that does not carry the held
    head itself is not credited, so a refresh never succeeds on held state alone.
    """
    held_sn, _ = head
    if any(sn <= held_sn and said not in db.kels.get(keys=aid, on=sn) for sn, said in own):
        return False
    return head in own


def _accepted(db, aid: str, carried) -> int:
    """How many of ``aid``'s events lead an answer, in its order, before one keripy did not accept."""
    count = 0
    for prefix, sn, said in carried:
        if prefix != aid:
            continue
        if said not in db.kels.get(keys=aid, on=sn):
            break
        count += 1
    return count


BY_SEQUENCE = -1
"""What :meth:`Lockbox._answer` returns for ``since`` when the answer was asked by sequence number.

Truthy and never a first-seen ordinal, so :func:`_credits` judges it as a cursor answer, opening
with the cursor's event, and :meth:`Lockbox._advance` places no first-seen cursor from it."""

BEHIND_STATUS = 400
"""How keripy's KEL query answers a sequence number the witness holds no event at."""

BEHIND_SAYS = (b"non-existant event at seq-num", b"non-existent event at seq-num")
"""What keripy's query says in that 400, in its own spelling and the corrected one."""

REFUSAL_CAP = 1024
"""How much of a 400's body heti reads to learn what it says."""


def _behind(failure: errors.BakoboError) -> bool:
    """Whether a refused ask by sequence number says the witness holds no event there.

    Only keripy's own words count (kimi and codex on @6x6gfmql): a 400 that says
    anything else, an unsupported query for one, is a refusal of the query, not news about the
    witness's log.
    """
    if _answered_status(failure) != BEHIND_STATUS:
        return False
    said = getattr(failure.__cause__.response, "heti_refusal", b"")
    return any(phrase in said for phrase in BEHIND_SAYS)

_ROUTE_REFUSALS = frozenset({404, 405, 501})
"""HTTP statuses that say a server has no KEL query route at all, rather than that it failed."""


def _refused_route(failure: errors.BakoboError) -> bool:
    """Whether a failed KEL query was answered with a refusal of the route itself (@2vdu69r6).

    Read from the HTTP error :func:`_fetch` wraps. A timeout, a connection that failed, a 5xx or
    an oversized answer is a failure to arrive and says nothing about whether the witness serves
    the query; only one of :data:`_ROUTE_REFUSALS`, answered, does.
    """
    return _answered_status(failure) in _ROUTE_REFUSALS


def _answered_status(failure: errors.BakoboError) -> int | None:
    """The HTTP status a host answered with, from the error :func:`_fetch` wraps, or None."""
    cause = failure.__cause__
    if failure.code == errors.OOBI_UNANSWERED.code and isinstance(cause, httpx.HTTPStatusError):
        return cause.response.status_code
    return None


def _host(oobi: str) -> str:
    """The scheme and authority an OOBI is served from, without a trailing slash."""
    return oobi.split("/oobi/", 1)[0].rstrip("/")


def _endpoints(db, aid: str) -> tuple[str, ...]:
    """The URLs this lockbox knows for ``aid``, by the same route keripy's own client takes.

    ``Hab.fetchUrls`` is a read over ``db.locs`` and nothing else, so this asks the identical
    question without needing a hab — which matters, because minting has to answer it before there
    is one.
    """
    return tuple(
        record.url for _, record in db.locs.getTopItemIter(keys=(aid, "")) if record.url
    )
