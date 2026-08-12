"""The store: one keripy environment per home, opened and owned by heti (`this.i` @3qsuwul8).

A caller never receives a ``Habery``, a ``Hab``, a ``Keeper`` or a ``Manager``, and never opens one
alongside heti's. The reason is correctness rather than trust — unlike a frozen dataclass a caller
could reconstruct for itself, a second handle onto one keystore can destroy key material heti is
responsible for, and heti can actually prevent that.

**One environment per home, not per AID.** A ``Habery`` is a shared environment holding many habs
keyed by prefix, so the alternative was real: an environment per AID would remove every shared
structure, at the price of turning a home with ten facets into ten keystores. The core is meant to
be one movable, backup-able unit, and the parallelism the split would buy is recovered almost
entirely by locking per AID instead (@6gd83l6k).
"""

from __future__ import annotations

import os
import pathlib
import secrets
import shutil
import threading

from keri import kering
from keri.app import configing, habbing, keeping, organizing
from keri.db import basing

from . import errors
from .facets import OwnFacet
from .locking import Locks

PASSCODE_FLOOR = 21
"""keripy's own minimum, restated here because heti refuses *before* keripy would."""

ENVIRONMENT = "lockbox"
"""The keripy environment name inside a home. Fixed: one home holds one lockbox."""

ALIAS_FIELD = "alias"
"""Where an alias lives in keripy's contact store, for own facets and others alike."""

_CLAIMED: dict[str, None] = {}
_CLAIMS = threading.Lock()


class Lockbox:
    """One party's private store: created or opened with a passcode, and closed explicitly.

    Safe to share across threads. Mutators serialize per AID, and inception additionally across the
    environment, which is the discipline @6gd83l6k measured the need for.
    """

    # --- construction ---

    def __init__(self, *, path: str, hby, locks: Locks) -> None:
        """Private. Use :meth:`create` or :meth:`open`, which is what owns the lifetime."""
        self._path = path
        self._hby = hby
        self._locks = locks
        self._contacts = organizing.Organizer(hby=hby)
        self._closed = False

    @classmethod
    def create(cls, *, path, passcode: str) -> Lockbox:
        """Build a lockbox at ``path``, refusing anything already there.

        The passcode floor is checked here and nowhere else. On create it is a refusal to build
        something weak, which is a decision still worth making; on open it is only a passcode that
        does not work, and saying which way it failed helps whoever is guessing (@60sgyvuq).
        """
        _check_passcode(passcode)
        if len(passcode) < PASSCODE_FLOOR:
            raise errors.SHORT_PASSCODE(floor=PASSCODE_FLOOR, length=len(passcode))

        home = _resolve(path)
        parent = pathlib.Path(home).parent
        if not parent.is_dir():
            raise errors.NO_PARENT(parent=str(parent))
        if _keystore(home).exists():
            raise errors.LOCKBOX_EXISTS(path=home)
        _prepare(home)

        with _claim(home):
            return cls(path=home, hby=_environment(home, passcode), locks=Locks())

    @classmethod
    def open(cls, *, path, passcode: str) -> Lockbox:
        """Open the lockbox at ``path``, refusing if there is none or the passcode does not fit."""
        _check_passcode(passcode)
        home = _resolve(path)
        if not _keystore(home).exists():
            raise errors.NO_LOCKBOX(path=home, found=_describe(home))
        _prepare(home)

        with _claim(home):
            return cls(path=home, hby=_environment(home, passcode), locks=Locks())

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
        self._closed = True
        try:
            self._hby.close()
        finally:
            with _CLAIMS:
                _CLAIMED.pop(self._path, None)

    def __enter__(self) -> Lockbox:
        return self

    def __exit__(self, kind, value, traceback) -> bool:
        self.close()
        return False

    def _open_or_raise(self) -> None:
        """Every public verb starts here. A closed lockbox never quietly reopens itself."""
        if self._closed:
            raise errors.LOCKBOX_CLOSED()

    # --- what is in it ---

    def facets(self) -> tuple:
        """Every facet this lockbox knows about, mine and other people's.

        Only the owner ever gets this list. An enumeration of a party's facets is the correlation
        handle isolation exists to deny, so nothing else in heti exposes one (@3v6pr7st).
        """
        self._open_or_raise()
        return tuple(OwnFacet(lockbox=self, aid=aid) for aid in self._hby.habs)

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
                return OwnFacet(lockbox=self, aid=aid)
            raise errors.NO_SUCH_FACET(addressed=f"with the AID {aid}")

        matches = [facet for facet in self.facets() if facet.alias == alias]
        if not matches:
            raise errors.NO_SUCH_FACET(addressed=f"under the alias {alias}")
        if len(matches) > 1:
            raise errors.AMBIGUOUS_ALIAS(count=len(matches), alias=alias)
        return matches[0]

    # --- making one ---

    async def mint(self, *, witnesses, toad: int | None = None, alias: str | None = None):
        """Create a facet: a new transferable AID, witnessed as the caller says and no other way.

        ``witnesses`` has no default, because incepting without any is supported and is not a good
        posture in any deployment — so a library default is precisely how the weak posture would be
        adopted silently. Applications may and should default; heti is not the layer that knows a
        deployment's witnesses (@0wrjurj0).
        """
        self._open_or_raise()
        if alias is not None and not isinstance(alias, str):
            raise TypeError(f"alias must be a str, not {type(alias).__name__}")
        designation = _designate(witnesses, toad)

        with self._locks.environment:
            hab = self._hby.makeHab(
                name=secrets.token_urlsafe(9),  # keripy insists this be unique; heti's alias need not be
                transferable=True,
                wits=list(designation[0]),
                toad=designation[1],
            )
        if alias is not None:
            self._contacts.set(pre=hab.pre, field=ALIAS_FIELD, val=alias)
        return OwnFacet(lockbox=self, aid=hab.pre)

    # --- what a facet needs from its store, and nothing a caller can reach ---

    def _hab(self, aid: str):
        self._open_or_raise()
        return self._hby.habs[aid]

    def _alias_of(self, aid: str) -> str | None:
        return (self._contacts.get(aid) or {}).get(ALIAS_FIELD)


# --- module-level helpers, kept out of the class so the public surface stays the surface ---


def _check_passcode(passcode) -> None:
    if not isinstance(passcode, str):
        raise TypeError(f"passcode must be a str, not {type(passcode).__name__}")


def _resolve(path) -> str:
    """One directory has many spellings; the claim registry compares only the resolved one."""
    return os.path.realpath(os.fspath(path))


def _keystore(home: str) -> pathlib.Path:
    """Where keripy puts the encrypted key store for this environment, measured 2026-08-12."""
    return pathlib.Path(home) / "keri" / "ks" / ENVIRONMENT


def _events(home: str) -> pathlib.Path:
    """And where it puts the event database — the other half of a lockbox on disk."""
    return pathlib.Path(home) / "keri" / "db" / ENVIRONMENT


def _describe(home: str) -> str:
    """What was there instead, so P8 does not read like a wrong passcode."""
    where = pathlib.Path(home)
    if not where.exists():
        return "nothing is there at all"
    if not where.is_dir():
        return "that path is a file"
    return "the directory is there but holds no keystore"


class _claim:
    """Hold a path for one lockbox, and give it back if construction fails.

    In-process only, deliberately. A cross-process lock would need a lock file, a staleness policy
    and a recovery story, and would still not stop a second *program*; this guards the case heti
    can actually see, which is also the case that happens.
    """

    def __init__(self, home: str) -> None:
        self.home = home

    def __enter__(self):
        with _CLAIMS:
            if self.home in _CLAIMED:
                raise errors.LOCKBOX_OPEN(path=self.home)
            _CLAIMED[self.home] = None
        return self

    def __exit__(self, kind, value, traceback) -> bool:
        if kind is not None:
            with _CLAIMS:
                _CLAIMED.pop(self.home, None)
        return False


def _prepare(home: str) -> None:
    """Make the directories heti wants, so hio never has to and never gets to choose.

    Two jobs in one call. It **proves** the location works, by doing the actual thing rather than
    asking ``os.access`` whether it would be allowed — a permission bit is not a read-only mount, a
    full disk, an ACL or an NFS squash, and the syscall knows about all of them. And it **removes**
    hio's own creation path, whose failure handler silently relocates the store to ``~/.keri``
    (@4ee64h25): ``Filer.remake`` only calls ``makedirs`` when the path does not already exist, so
    a path that already exists is a path it cannot move.

    Any refusal here is the operating system's, and it is reported in the operating system's own
    words.
    """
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
    with _OPENING:
        redirected = [basing.Baser, keeping.Keeper, configing.Configer]
        restore = [(klas, klas.AltHeadDirPath, klas.AltTailDirPath) for klas in redirected]
        try:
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
            for klas, head, tail in restore:
                klas.AltHeadDirPath, klas.AltTailDirPath = head, tail

    if pathlib.Path(hby.ks.path) != _keystore(home) or pathlib.Path(hby.db.path) != _events(home):
        hby.close()
        shutil.rmtree(pathlib.Path(home, _FALLBACK), ignore_errors=True)
        raise errors.FILESYSTEM_REFUSED(
            path=home, cause=f"the store would have been relocated to {hby.db.path}",
        )
    return hby


def _designate(witnesses, toad):
    """Validate a witness designation, returning it normalised.

    Lives here in skeleton form only: the full arithmetic — duplicates, transferable witnesses,
    malformed AIDs, cuts and adds — belongs to the mint and rotate slices and arrives with them.
    """
    designated = tuple(witnesses)
    if designated and toad is None:
        raise TypeError("toad has no default when witnesses are designated; state the threshold")
    return designated, 0 if toad is None else toad
