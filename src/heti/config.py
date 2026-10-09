"""heti's application configuration, read only when a caller asks for it.

Usage::

    from heti import config

    settings = config.load()          # ~/.config/heti/config.toml, or None if there is none
    if settings is not None:
        designated = [await box.learn_witness(oobi=o) for o in settings.oobis]
        facet = await box.mint(witnesses=designated, toad=settings.toad)

:func:`load` returns a :class:`Settings` (the standing witness OOBIs and their toad, the alias
language, the fitness policy, and the file's bytes), or ``None`` when the file does not exist. It
raises ``e.input.format.config.f`` for a file that is not TOML,
``e.input.format.config.witnesses.f`` for one that is TOML in the wrong shape, and the library's
own filesystem refusal for one the operating system will not let it read.

**Why the library has this at all.** @7trt3us8 put the standing witness set in the TUI's
configuration and kept the library ignorant of it. That left an embedding application no way to
share the TUI's defaults short of re-deriving this format, so @5lz940sh moved the reader here,
where anybody may call it. **Nothing in ``heti.anchored`` or ``heti.ephemeral`` does**, and
``tests/test_config_quarantine.py`` enforces that by AST rather than by review: a lockbox still
mints under exactly what its caller states (@0wrjurj0), and the library never reads a file in the
user's home behind its caller's back. ``Lockbox.create`` and ``mint`` reading this file when no
witnesses were given was considered and rejected, because it turns silence into a
security-relevant default. The copy each lockbox takes of this file is the TUI's business and lives
in ``heti.tui.config``.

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
from heti.errors import ErrorCode

__all__ = ["CONFIG_MALFORMED", "CONFIG_UNREADABLE", "DEFAULT_LANGUAGE", "FILE", "FOLDER",
           "Settings", "application_file", "language_of", "load", "min_witnesses_of", "read"]

# --- what this file can be wrong about ---
#
# Both of these are a **typo**, and both read like one. The file is prose a human typed into an
# editor, so what a refusal owes them is which file, what is wrong with it, and the shape it
# should have had — never a parser's complaint on its own. Permanent, every time: nothing about
# asking again fixes a misspelled key.
#
# Minted in heti.tui.errors and moved here unchanged when the reader became library surface
# (@5lz940sh); the TUI re-exports both, and the code strings are a contract dependents match on.

CONFIG_UNREADABLE = ErrorCode(
    "e.input.format.config.f",
    "Your heti settings are not readable as TOML, so I did nothing with them.",
    detail="I could not read {path} as TOML: {cause}.",
    args=("path", "cause"),
    hint="Open that file and fix the line it names. heti only ever reads this file — nothing "
         "here has changed it, and there is nothing to undo.",
)

CONFIG_MALFORMED = ErrorCode(
    # A child of the leaf above, on the same reading as `UNKNOWN_COMMAND` under
    # `COMMAND_MALFORMED`: a settings file heti cannot act on IS-A settings file it could not
    # read, decidable from the bytes alone.
    #
    # An unknown key is refused rather than skipped, and that is the whole reason this exists.
    # `oobi` where `oobis` belongs parses perfectly and means a witness set with nobody in it —
    # so a build that passed over it would mint the weak posture and no screen would ever say
    # so, which is exactly what @0wrjurj0 forbids.
    "e.input.format.config.witnesses.f",
    "Your heti settings do not say which witnesses they mean, so I did nothing with them.",
    detail="{path} {cause}.",
    args=("path", "cause"),
    hint="The shape is a `[witnesses]` table with `oobis = [\"<address>\", ...]` and "
         "`toad = <n>`, where an address is what `witness <url>` takes and the toad is how "
         "many of them must receipt a key event. A set carries its threshold, because a set "
         "without one is not something heti will choose on your behalf.",
)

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


def load(path: str | os.PathLike | None = None) -> Settings | None:
    """Read heti's application configuration, because the caller asked for it (@5lz940sh).

    Args:
        path: the file to read; omitted, the application file :func:`application_file` names,
            which is the one the TUI reads.

    Returns:
        the :class:`Settings` the file states, or ``None`` when there is no file there.

    Raises:
        BakoboError: ``e.input.format.config.f`` for a file that is not TOML,
            ``e.input.format.config.witnesses.f`` for one in the wrong shape, and the library's
            filesystem refusal for one the operating system will not let heti read.
    """
    return read(application_file() if path is None else os.fspath(path))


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
        raise CONFIG_UNREADABLE(path=path, cause=str(failure)) from failure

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
        raise CONFIG_MALFORMED(
            path=path, cause=f"puts a value where the `[{FITNESS}]` table belongs",
        )
    _demand_only(table, {MIN_WITNESSES}, path, f"inside `[{FITNESS}]`")
    if MIN_WITNESSES not in table:
        raise CONFIG_MALFORMED(
            path=path, cause=f"has a `[{FITNESS}]` table that decides nothing",
        )
    wanted = table[MIN_WITNESSES]
    if isinstance(wanted, bool) or not isinstance(wanted, int) or wanted < 0:
        raise CONFIG_MALFORMED(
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
        raise CONFIG_MALFORMED(
            path=path, cause=f"puts a value where the `[{ALIAS}]` table belongs",
        )
    _demand_only(table, {LANGUAGE}, path, f"inside `[{ALIAS}]`")
    if LANGUAGE not in table:
        raise CONFIG_MALFORMED(
            path=path, cause=f"has an `[{ALIAS}]` table that decides nothing",
        )
    chosen = table[LANGUAGE]
    if isinstance(chosen, bool) or not isinstance(chosen, str):
        raise CONFIG_MALFORMED(
            path=path, cause=f"gives `{LANGUAGE}` something other than a language code",
        )
    if chosen not in coia.PRONOUNS:
        known = ", ".join(sorted(coia.PRONOUNS))
        raise CONFIG_MALFORMED(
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
        raise CONFIG_MALFORMED(
            path=path, cause=f"puts a value where the `[{WITNESSES}]` table belongs",
        )
    _demand_only(table, {OOBIS, TOAD}, path, f"inside `[{WITNESSES}]`")

    oobis = table.get(OOBIS, [])
    if not isinstance(oobis, list) or not all(
        isinstance(url, str) and url.strip() for url in oobis
    ):
        raise CONFIG_MALFORMED(
            path=path, cause=f"does not give `{OOBIS}` a list of witness addresses",
        )

    toad = table.get(TOAD)
    if toad is None:
        if oobis:
            raise CONFIG_MALFORMED(
                path=path, cause=f"lists witnesses and gives no `{TOAD}`",
            )
        return (), None
    if isinstance(toad, bool) or not isinstance(toad, int):
        raise CONFIG_MALFORMED(
            path=path, cause=f"gives `{TOAD}` something other than a whole number",
        )
    if not 0 <= toad <= len(oobis):
        raise CONFIG_MALFORMED(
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
        raise CONFIG_MALFORMED(
            path=path,
            cause=f"uses {', '.join(repr(name) for name in unknown)} {where}, which heti "
                  f"does not read",
        )
