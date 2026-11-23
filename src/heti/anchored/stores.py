"""How big heti maps each persistent LMDB store, and what a store's own failure is called.

keripy maps every store at 100 MiB, and keri-bench filled an issuer's registry store to that cap at
24,681 credentials (`this.i` @023sxlw5). heti therefore chooses the map for every persistent store
it opens, and wraps each one's environment so that whatever LMDB raises out of a transaction
arrives as a heti code rather than as a raw ``lmdb`` exception keripy translates on some paths and
not on others.

Three steps, because keripy opens most stores inside constructors heti does not own and catches
its own failures in many places.
:func:`opening` sets the size on keripy's classes for the duration of an open, so a store that
already filled at a smaller size is reopened with room before anything writes to it; LMDB keeps
the larger of the requested map and the one recorded in the file. :func:`held` then sets the size
on the open environment itself, which nothing keripy reads afterwards can shrink, and installs the
translation. :func:`surface` then wraps each published class, so a store error keripy caught and
re-raised as one of its own still reaches the caller by its own name.
"""

from __future__ import annotations

import contextlib
import functools
import inspect
import os
import threading

import lmdb
from keri.db import basing

from . import errors

MAP_SIZE_VARIABLE = "HETI_LMDB_MAP_SIZE"
"""The process-wide override, in bytes, for every persistent store heti opens."""

DEFAULT_MAP_SIZE = 16 * 1024 ** 3
"""16 GiB: a million credentials at the measured 4.2 KB each, with almost four times headroom.

On Linux and macOS a map is reserved address space, and the file grows only as pages are written,
so an idle home pays nothing for the larger number."""

_CLASSES = threading.RLock()
"""Held while :func:`opening` has keripy's class attributes changed."""

_ABSENT = object()

_DIGITS = 19
"""As many digits as :data:`_LARGEST` has, and well inside the length Python will convert, so a
longer value is refused by code rather than by ``int``."""

_LARGEST = 2 ** 63 - 1  # ~3hnx
"""The largest map size py-lmdb accepts; a larger one overflows before LMDB sees it."""

_KERI_VARIABLE = basing.KERIBaserMapSizeKey
"""keripy's own override, which Baser reads in its constructor after heti set the class's size."""


def map_size() -> int:
    """The map size this process gives a persistent store, refusing a value that is not one."""
    raw = os.environ.get(MAP_SIZE_VARIABLE)
    if raw is None:
        return DEFAULT_MAP_SIZE
    text = raw.strip()
    if (len(text) > _DIGITS or not text.isascii() or not text.isdigit()
            or not 0 < int(text) <= _LARGEST):
        raise errors.MAP_SIZE_INVALID(value=raw)
    return int(text)


@contextlib.contextmanager
def opening(*classes, where: str = "a store being opened"):
    """Map stores of ``classes`` at heti's size while they are opened inside this block.

    The size is read before anything is changed, so a bad setting refuses with nothing opened.
    Each class gets back exactly what it had: an inherited size is inherited again rather than
    pinned to the value it inherited. An LMDB failure while the stores open, raised or wrapped
    by whatever met it, is renamed here, because no environment is held yet to rename it.
    """
    size = map_size()
    # ~4o2w — a keripy store some other thread opens inside this window inherits the size too.
    with _CLASSES:
        saved = [(klas, vars(klas).get("MapSize", _ABSENT)) for klas in classes]
        # Only a Baser reads keripy's variable, so only opening one has cause to touch it (p3.1);
        # a Baser another thread opens inside this window is ~4o2w's.
        reads = any(isinstance(klas, type) and issubclass(klas, basing.Baser) for klas in classes)
        keripys = os.environ.get(_KERI_VARIABLE) if reads else None
        try:
            for klas in classes:
                klas.MapSize = size
            if keripys is not None:
                # heti's size governs every store it opens (@023sxlw5), including while it opens.
                os.environ[_KERI_VARIABLE] = str(size)
            yield size
        except Exception as failure:
            if _is_store_error(failure) or (cause := _lmdb_cause(failure)) is None:
                raise
            raise translated(cause, path=where, size=size) from failure
        finally:
            if keripys is not None:
                os.environ[_KERI_VARIABLE] = keripys
            for klas, before in saved:
                if before is _ABSENT:
                    del klas.MapSize
                else:
                    klas.MapSize = before


def held(store, size: int):
    """Give an open keripy store ``size`` bytes of map and heti's names for its failures."""
    env = store.env
    try:
        env.set_mapsize(size)
    except lmdb.Error as failure:
        raise translated(failure, path=store.path, size=size) from failure
    store.MapSize = size  # so keripy's own messages report the map it actually has
    store.env = _Environment(env, path=store.path, size=size)
    return store


def translated(failure: lmdb.Error, *, path: str, size: int):
    """The heti error that stands for one LMDB failure in the store at ``path``."""
    if isinstance(failure, lmdb.MapFullError):
        return errors.STORE_FULL(path=path, size=size)
    return errors.STORE_FAILED(path=path, kind=type(failure).__name__, cause=str(failure))


class _Environment:
    """An LMDB environment whose transactions report failures in heti's codes.

    keripy reaches LMDB only through ``env.begin`` inside a ``with``, so a failure raised by a put,
    a get, a cursor or the commit passes out through the transaction's exit, which is the one
    place this needs to stand. Everything else is the environment's own.
    """

    def __init__(self, wrapped, *, path: str, size: int):
        self.wrapped = wrapped
        self._path = path
        self._size = size

    def __getattr__(self, name):
        found = getattr(self.wrapped, name)
        if not callable(found):
            return found

        @functools.wraps(found)
        def renamed(*args, **kwargs):
            # open_db, stat, copy and the rest fail outside any transaction.
            try:
                return found(*args, **kwargs)
            except lmdb.Error as failure:
                raise translated(failure, path=self._path, size=self._size) from failure
        return renamed

    def begin(self, *args, **kwargs):
        try:
            txn = self.wrapped.begin(*args, **kwargs)
        except lmdb.Error as failure:
            raise translated(failure, path=self._path, size=self._size) from failure
        return _Transaction(txn, path=self._path, size=self._size)


class _Transaction:
    """One LMDB transaction, entered as keripy enters it, with its failures renamed on exit."""

    def __init__(self, wrapped, *, path: str, size: int):
        self._wrapped = wrapped
        self._path = path
        self._size = size

    def __getattr__(self, name):
        return getattr(self._wrapped, name)

    def __enter__(self):
        return self._wrapped.__enter__()

    def __exit__(self, kind, value, traceback):
        try:
            handled = self._wrapped.__exit__(kind, value, traceback)
        except lmdb.Error as failure:
            # The commit itself failed, which is where a full map often shows.
            raise translated(failure, path=self._path, size=self._size) from failure
        if isinstance(value, lmdb.Error):
            # The body failed inside the transaction, which LMDB has now aborted.
            raise translated(value, path=self._path, size=self._size) from value
        return handled


_STORE_CODES = (errors.STORE_FULL, errors.STORE_FAILED)


def _is_store_error(failure) -> bool:
    return getattr(failure, "entry", None) in _STORE_CODES


def _lmdb_cause(failure: BaseException):
    """The first LMDB failure in ``failure``'s chain, itself included, or None."""
    seen, pending = set(), [failure]
    while pending:
        current = pending.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, lmdb.Error):
            return current
        pending += [current.__cause__, current.__context__]
    return None


def stored(failure: BaseException):
    """A fresh copy of the store error somewhere in ``failure``'s chain of causes, or None.

    Both links are followed, since keripy re-raises with ``from`` in some places and inside a bare
    ``except`` in others, and the walk stops at anything it has already seen.
    """
    seen, pending = set(), [failure]
    while pending:
        current = pending.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        if _is_store_error(current):
            entry = current.entry
            return entry(**dict(zip(entry.args, current.code_args)))
        pending += [current.__cause__, current.__context__]
    return None


def _surfaced(function):
    """``function``, re-raising a store error it carries inside some other failure."""
    if getattr(function, "__heti_surfaced__", False):
        return function

    def resurface(failure):
        if _is_store_error(failure):
            return None
        return stored(failure)

    if inspect.iscoroutinefunction(function):
        @functools.wraps(function)
        async def wrapper(*args, **kwargs):
            try:
                return await function(*args, **kwargs)
            except Exception as failure:
                if (found := resurface(failure)) is None:
                    raise
                raise found from failure
    else:
        @functools.wraps(function)
        def wrapper(*args, **kwargs):
            try:
                return function(*args, **kwargs)
            except Exception as failure:
                if (found := resurface(failure)) is None:
                    raise
                raise found from failure
    wrapper.__heti_surfaced__ = True
    return wrapper


def surface(klas):
    """Wrap every public method and property ``klas`` itself defines, once.

    Generators are left alone: what they raise is raised while the caller iterates, outside any
    call this could wrap, and no published one writes to a store.
    """
    for name, member in list(vars(klas).items()):
        if name.startswith("_"):
            continue
        if isinstance(member, (classmethod, staticmethod)):
            inner = member.__func__
            if inspect.isfunction(inner) and not inspect.isgeneratorfunction(inner):
                setattr(klas, name, type(member)(_surfaced(inner)))
        elif isinstance(member, property):
            if member.fget is not None:
                setattr(klas, name, member.getter(_surfaced(member.fget)))
        elif inspect.isfunction(member) and not (inspect.isgeneratorfunction(member)
                                                 or inspect.isasyncgenfunction(member)):
            setattr(klas, name, _surfaced(member))
    return klas
