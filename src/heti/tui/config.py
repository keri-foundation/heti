"""The standing witness set: one file a person writes, and the copy each lockbox keeps.

`this.i` @7trt3us8. Every ``mint`` used to name its witnesses and its toad on the command line,
which is the notary re-selected for every house; a person picks the notaries they trust once and
refers to them afterwards. So heti the **application** carries a default set, under
``~/.config/heti``, and ``create`` copies that file into the new lockbox.

**A copy, not a reference.** After creation the lockbox's own copy is the only thing consulted:
there is no runtime precedence, no fallback, and no second source of truth. The application file
is a template for new lockboxes rather than a source of truth for existing ones — a reference
would let an edit here silently change what an existing lockbox mints under, retroactively and
invisibly, which is the one thing @7trt3us8 rejects everywhere it looks. The tradeoff it names is
that somebody editing this file will expect existing lockboxes to follow, so the screen that
takes a copy has to say that it took one.

**heti the library never learns any of this exists.** @0wrjurj0 rules that heti has no default
witness posture and that the caller states the set and the threshold per AID — and, in the same
breath, that "applications may and should default; heti is not the layer that knows a
deployment's witnesses." This module is that application, and the boundary is enforced rather
than remembered: ``tests/test_config_quarantine.py`` fails if anything under ``heti.anchored`` or
``heti.ephemeral`` imports this, parses TOML, or so much as names the file. What the library does
with a lockbox's copy is carry it into a backup as one more opaque file under the home, which is
what ``archive._tree`` already does for everything there.

**TOML, read with the standard library, and never written.** ``tomllib`` reads and cannot write,
which is exactly the shape wanted: heti parses this file to report what is in it and copies its
bytes verbatim, so what a lockbox receives is what the person typed, comments and all. There is
no write path to get wrong and no dependency to add.

**Witnesses are listed by address rather than by identifier**, and resolution is lazy — it
happens at ``mint``, not at ``create``, so making a lockbox stays offline. A bare AID in this
file would name a witness heti could never send an event to; an address is the thing a person
can actually copy from whoever runs the witness.

The shape::

    # ~/.config/heti/config.toml
    [witnesses]
    oobis = [
      "http://witness.example:5642/oobi/BGKV.../controller",
      "http://witness.example:5643/oobi/BFY7.../controller",
    ]
    toad = 2

**The set carries its toad**, because a set without a threshold is not usable as a default.
@0wrjurj0's objection was to *heti* picking a threshold, not to a person picking one once and
recording it — and here the knob stays on the record, in a file the person wrote.

Every refusal below is a **typo**, and reads like one: this file is prose a human typed, so a
misspelled key is refused rather than ignored. ``oobi`` where ``oobis`` belongs would otherwise
parse to a set with no witnesses in it, which is the weak posture arriving in silence — the exact
thing @0wrjurj0 forbids.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass

from heti import coia
from heti.anchored.produce import errors as produce_errors
from heti.tui import errors

__all__ = ["DEFAULT_LANGUAGE", "FILE", "FOLDER", "Settings", "application_file", "copy_into",
           "language_of", "lockbox_file",
           "min_witnesses_of", "read"]

FILE = "config.toml"
"""What the file is called, in the application's directory and inside a lockbox alike.

One name in both places on purpose: the copy inside a lockbox *is* the application file, moved,
and a person who opens one should recognise the other."""

FOLDER = "heti"
"""heti's own directory under the configuration root, per the XDG base directory convention."""

WITNESSES = "witnesses"
"""The witnesses a new lockbox designates by default, and how many must receipt."""

OOBIS = "oobis"
TOAD = "toad"

ALIAS = "alias"
"""How this lockbox writes the nicknames it composes (`this.i` @8t5uez4y).

The second table this build reads. An unknown one is still refused rather than skipped — see the
module docstring on misspelled keys."""

LANGUAGE = "language"

FITNESS = "fitness"
"""What this lockbox's owner asks of an identifier's construction before relying on it
(`this.i` @4dyjv053).

The third and last table. Only the part that is taste lives here: whether a witness count and a
threshold admit duplicity detection is arithmetic the protocol fixes, and heti checks that
whatever anybody writes in a file."""

MIN_WITNESSES = "min_witnesses"

DEFAULT_LANGUAGE = "en"
"""What a lockbox writes aliases in when nobody has said otherwise.

A value rather than a silence, because every alias needs a language to be composed in. What the
language decides is narrow — COIA 2.0 localizes the reflexive pronoun and nothing else, so it
changes an alias only when the identifier is one's own — and a person who writes their notes in
another of the twelve names it here."""


@dataclass(frozen=True)
class Settings:
    """What one configuration file says, and the bytes it said it in."""

    source: str
    """Where these bytes were read from. Carried so every refusal and every screen can name the
    file a person would open, rather than describing where it might be."""

    raw: bytes
    """The file exactly as it was found. This is what ``create`` copies: heti reads this file and
    never edits one, so a lockbox's copy is the person's own text, comments and formatting
    included."""

    oobis: tuple[str, ...]
    """The witnesses' addresses, in the order they were written. Addresses rather than
    identifiers, and unresolved — ``mint`` resolves them, so ``create`` stays offline."""

    toad: int | None
    """How many of them must receipt a key event, or ``None`` where no witness is named. A set
    with no threshold is not a default anybody could use, so the two arrive together or not at
    all."""

    language: str = DEFAULT_LANGUAGE
    """Which language this lockbox composes aliases in. One setting per lockbox rather than one
    per entry: a person who writes their notes in one language writes all of them in it."""

    min_witnesses: int | None = None
    """How many witnesses this lockbox's owner wants an identifier to designate, or ``None``
    where nobody has said. ``None`` is an absence of opinion rather than a zero: a lockbox with
    no policy does not think an unwitnessed identifier is weak, it simply has not been asked."""


def application_file(environ=None) -> str:
    """Where this machine keeps heti's configuration, whether or not anything is there.

    The XDG base directory convention, which is what ``~/.config`` is a special case of: a person
    who has moved their configuration root has moved heti's with it, and a test can put one
    somewhere harmless without moving this process's idea of home out from under keripy.
    """
    reading = os.environ if environ is None else environ
    root = reading.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(root, FOLDER, FILE)


def lockbox_file(home: str) -> str:
    """Where a lockbox keeps its own copy: the top of the home, beside keripy's ``keri`` tree.

    At the top rather than inside ``keri`` because heti owns the home and keripy owns that
    subtree, and because a backup is the whole home — so the copy travels with the lockbox for
    free, which is what makes a restored lockbox mint under the set it was created with.
    """
    return os.path.join(home, FILE)


def read(path: str | None) -> Settings | None:
    """What is configured at ``path``, or ``None`` where nothing is.

    ``None`` for a path that is not there, and ``None`` for no path at all, because those are one
    answer: this machine has no standing set. Only a file that exists and cannot be made sense of
    is a refusal — an absent one is the ordinary case and the way heti behaved before any of this
    existed.
    """
    if path is None:
        return None
    try:
        with open(path, "rb") as source:
            raw = source.read()
    except FileNotFoundError:
        return None
    except OSError as failure:
        raise produce_errors.FILESYSTEM_REFUSED(
            path=path, cause=failure.strerror or str(failure),
        ) from failure

    try:
        read_back = tomllib.loads(raw.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as failure:
        raise errors.CONFIG_UNREADABLE(path=path, cause=str(failure)) from failure

    oobis, toad = _witnesses(read_back, path)
    return Settings(source=path, raw=raw, oobis=oobis, toad=toad,
                    language=_language(read_back, path),
                    min_witnesses=_fitness(read_back, path))


def language_of(settings: Settings | None) -> str:
    """Which language to compose in, for a lockbox that may have no configuration at all.

    ``read`` answers ``None`` where there is no file, and that is not the same as having no
    language: a lockbox made before any of this existed still has to write its aliases in
    something. One place answers the question so no screen has to remember the default.
    """
    return DEFAULT_LANGUAGE if settings is None else settings.language


def min_witnesses_of(settings: Settings | None) -> int | None:
    """How many witnesses this lockbox asks for, for a lockbox that may have no settings at all.

    ``None`` either way, and it means the same thing both times: nobody has stated a number, so
    heti has no opinion about how many is enough.
    """
    return None if settings is None else settings.min_witnesses


def _fitness(read_back: dict, path: str) -> int | None:
    """The ``[fitness]`` table: what a person asks of an identifier before relying on it.

    ``None`` where the table is absent, which is an absence of opinion and not a zero. What is
    NOT here is the duplicity-detection threshold: that one is the protocol's arithmetic rather
    than anybody's preference, so it is not a knob (@4dyjv053).
    """
    if FITNESS not in read_back:
        return None
    table = read_back[FITNESS]
    if not isinstance(table, dict):
        raise errors.CONFIG_MALFORMED(
            path=path, cause=f"puts a value where the `[{FITNESS}]` table belongs",
        )
    _demand_only(table, {MIN_WITNESSES}, path, f"inside `[{FITNESS}]`")
    if MIN_WITNESSES not in table:
        raise errors.CONFIG_MALFORMED(
            path=path, cause=f"has a `[{FITNESS}]` table that decides nothing",
        )
    wanted = table[MIN_WITNESSES]
    if isinstance(wanted, bool) or not isinstance(wanted, int) or wanted < 0:
        raise errors.CONFIG_MALFORMED(
            path=path,
            cause=f"gives `{MIN_WITNESSES}` something other than a count of witnesses",
        )
    return wanted


def _language(read_back: dict, path: str) -> str:
    """The ``[alias]`` table, checked against the languages heti actually carries.

    Checked here rather than at the first ``mint``, because §4.2 requires a generator to reject a
    language it does not support and the useful moment to say so is when the person writes the
    file. The refusal names the codes that would have worked, since picking one of them is their
    next move.
    """
    if ALIAS not in read_back:
        return DEFAULT_LANGUAGE
    table = read_back[ALIAS]
    if not isinstance(table, dict):
        raise errors.CONFIG_MALFORMED(
            path=path, cause=f"puts a value where the `[{ALIAS}]` table belongs",
        )
    _demand_only(table, {LANGUAGE}, path, f"inside `[{ALIAS}]`")
    if LANGUAGE not in table:
        raise errors.CONFIG_MALFORMED(
            path=path, cause=f"has an `[{ALIAS}]` table that decides nothing",
        )
    chosen = table[LANGUAGE]
    if isinstance(chosen, bool) or not isinstance(chosen, str):
        raise errors.CONFIG_MALFORMED(
            path=path, cause=f"gives `{LANGUAGE}` something other than a language code",
        )
    if chosen not in coia.PRONOUNS:
        known = ", ".join(sorted(coia.PRONOUNS))
        raise errors.CONFIG_MALFORMED(
            path=path,
            cause=f"asks for aliases in {chosen!r}, which is not a language heti writes them "
                  f"in; it has {known}",
        )
    return chosen


def _witnesses(read_back: dict, path: str) -> tuple[tuple[str, ...], int | None]:
    """The ``[witnesses]`` table, checked rather than coerced.

    Untrusted input never carries authority, and a file a person typed is untrusted in the way
    that matters here: what is wrong with it is a mistake rather than an attack, and the cost of
    guessing what they meant is a witness set they did not choose.
    """
    _demand_only(read_back, {WITNESSES, ALIAS, FITNESS}, path, "at the top level")
    if WITNESSES not in read_back:
        return (), None
    table = read_back[WITNESSES]
    if not isinstance(table, dict):
        raise errors.CONFIG_MALFORMED(
            path=path, cause=f"puts a value where the `[{WITNESSES}]` table belongs",
        )
    _demand_only(table, {OOBIS, TOAD}, path, f"inside `[{WITNESSES}]`")

    oobis = table.get(OOBIS, [])
    if not isinstance(oobis, list) or not all(
        isinstance(url, str) and url.strip() for url in oobis
    ):
        raise errors.CONFIG_MALFORMED(
            path=path, cause=f"does not give `{OOBIS}` a list of witness addresses",
        )

    toad = table.get(TOAD)
    if toad is None:
        if oobis:
            raise errors.CONFIG_MALFORMED(
                path=path, cause=f"lists witnesses and gives no `{TOAD}`",
            )
        return (), None
    if isinstance(toad, bool) or not isinstance(toad, int):
        raise errors.CONFIG_MALFORMED(
            path=path, cause=f"gives `{TOAD}` something other than a whole number",
        )
    if not 0 <= toad <= len(oobis):
        raise errors.CONFIG_MALFORMED(
            path=path,
            cause=f"asks {toad} of a set of {len(oobis)}, which no set that size could meet",
        )
    return tuple(oobis), (toad if oobis else None)


def _demand_only(table: dict, allowed: set[str], path: str, where: str) -> None:
    """Refuse a key this build does not read, rather than passing over it.

    The whole reason this file is checked at all. A key heti skipped would take a person's
    decision with it: ``oobi`` for ``oobis`` reads as a witness set and designates nobody, and
    nothing on any screen would ever say so.

    Every cause here stays inside ``bakobo.errors.ARG_CAP``, the bound an echoed value may not
    exceed: what a refusal has to carry is the file and the mistake, and the shape it should
    have had lives in the hint, which is not filled from values and is not clipped.
    """
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise errors.CONFIG_MALFORMED(
            path=path,
            cause=f"uses {', '.join(repr(name) for name in unknown)} {where}, which heti "
                  f"does not read",
        )


def copy_into(home: str, settings: Settings) -> str:
    """Put a copy of ``settings`` inside the lockbox at ``home``, and say where it went.

    The bytes as they were read, never re-serialized: a rewritten file would drop the person's
    comments and reorder their choices, and heti has no business editing a file it was handed.
    """
    where = lockbox_file(home)
    try:
        with open(where, "wb") as sink:
            sink.write(settings.raw)
    except OSError as failure:
        raise produce_errors.FILESYSTEM_REFUSED(
            path=where, cause=failure.strerror or str(failure),
        ) from failure
    return where
