"""One encrypted archive, and a restore that says what it could not carry (`this.i` @0sp4ygs0).

A backup could have been "copy the folder", since one home is one movable unit (@3qsuwul8). It is
not, and the reason is not convenience. A lockbox encrypts secret **values** under the passcode and
leaves AIDs, aliases and contacts in the clear (measured, `this.i`:812), so a plain copy publishes
the whole correlation map — every identifier a party holds and everyone it knows — to anyone who
finds the file, while the keys themselves stay perfectly safe. Encrypting the archive protects the
thing the store does not.

**Zip with AES-256, over a sealed tarball.** A person can confirm a backup exists and is theirs
with ordinary tools: ``unzip -l`` lists the entries of an AES zip without any secret at all, which
matters for an artifact whose whole purpose is to be trusted years later when heti may not be at
hand. The cost is one dependency, since the standard library's ``zipfile`` reads AES and cannot
write it.

**The lockbox's own passcode is the default key**, so there is one secret to lose rather than two,
and a different one may be chosen deliberately. Whichever it is, it carries the same floor a
passcode does: the archive protects exactly what the lockbox protects, so a weak secret here is
the weakness :meth:`Lockbox.create` already refuses, one artifact along.

**The whole home travels, verbatim.** Not "the keystore and the event database" — every file under
the home, whatever keripy has put there. heti does not own that layout and a list of the files that
matter would be a guess that goes stale the first time keripy grows a store; retention already
proved the point by adding a third LMDB environment after the first two were written down.

That is also how a lockbox's own **configuration** travels, and it is worth naming because
something depends on it. A lockbox keeps its own copy of the standing witness set the application
handed it when it was created, at the top of the home; Daniel ruled 2026-08-22 that a lockbox
rather than a machine is the higher-priority config surface, so a restored lockbox mints under the
set it was created with rather than adopting whatever the restoring machine says that day
(@7trt3us8). Nothing here reads that file, or knows its name, or would behave differently if it
held something else — it is one more file under the home, and copying it is the whole of what this
module does with it. ``tests/test_config_quarantine.py`` is what keeps that true.

**A manifest rides inside, so an archive can be judged before it is unpacked.** One JSON entry at a
fixed name, encrypted with everything else: reading it proves the secret, names the format and its
version, and carries what a restore has to confess. It says as little as it can — no identifiers of
one's own, no counts — because a manifest is one more copy of the map, and the map is what the
encryption is for.

What it does carry is the **re-resolution report**. A restore is not a pure inverse and the surface
has to say so: what an archive holds about where other parties live is what was true at the moment
it was made, and heti cannot tell which of those addresses has moved since. So a restore hands back
the identifiers whose whereabouts should be established again — the contacts in the address book,
and the witnesses this party's own identifiers designate — and the caller is told rather than left
to find out when a publish reaches nobody (@6rhk39t8).

An export format for the divided posture — a lockbox living encrypted on a server, decrypted at the
edge — is **deferred whole** (@0sp4ygs0). The manifest's version field is what a later format would
turn on, and that is the only accommodation made for it here.
"""

from __future__ import annotations

import contextlib
import json
import os
import pathlib
import shutil
import stat
import tempfile
from dataclasses import dataclass

import pyzipper

from . import errors
from .facets import OwnFacet

__all__ = ["Backup", "CONTACT", "Reresolution", "Restoration", "VERSION", "WITNESS"]

VERSION = 1
"""The archive format this build writes, and the only one it restores.

A version rather than a guess at compatibility: an archive is meant to be read years after it was
written, and "try it and see" is not a thing to do with the only copy of somebody's keys.
"""

MAGIC = "heti-lockbox-backup"
"""What the manifest calls itself, so a zip that is not one of these is refused by name."""

MANIFEST = "heti-backup.json"
"""Where the manifest sits in the archive. A fixed, content-free name: entry names in an AES zip
are **not** encrypted, so the one thing a stranger learns from the listing must say nothing about
whose lockbox this is."""

WITNESS = "witness"
"""The role of an identifier a re-resolution row is about: a witness one of this party's own
identifiers designates, whose address is what publishing an event depends on."""

CONTACT = "contact"
"""And of another party in the address book, whose key state may have moved on as well as its
address. The two are different rows because the act that re-establishes them is different."""


@dataclass(frozen=True)
class Reresolution:
    """One identifier a restored lockbox should establish the whereabouts of again.

    Not a failure and not a warning: a value the caller renders and a test asserts on. What the
    archive carried about this identifier was true when the archive was made, and nothing in the
    archive can say whether it is true now.
    """

    aid: str
    """The identifier itself, in full. Never truncated: this is a party, not an artifact."""

    alias: str | None
    """The local nickname this lockbox knew it by, or ``None``. A convenience for whoever reads
    the report, and never a key — an alias is local, non-unique and nobody's promise."""

    role: str
    """``witness`` or ``contact`` — which kind of thing this is, and so which act re-establishes
    it. A witness is reached by resolving its own OOBI, because only a witness can publish its own
    address; a contact is refreshed, which re-reads its key history as well."""

    oobis: tuple[str, ...]
    """Where the archive says this identifier was reachable, as of the moment it was made. Offered
    so a caller has somewhere to start rather than as a claim that any of them still answers."""


@dataclass(frozen=True)
class Backup:
    """What one archive turned out to be: where it went, and how much of it there is."""

    archive: str
    """The path written, resolved — so a caller is never told about a path it did not mean."""

    size: int
    """The archive's size in bytes, as the filesystem reports it once the file is in place."""

    files: int
    """How many files out of the home went in, not counting the manifest."""

    created: str
    """When the archive was made, in ISO 8601. The same string the manifest carries, so what a
    later restore reports and what the backup reported are one value rather than two."""


@dataclass(frozen=True)
class Restoration:
    """What a restore produced, and what it could not promise about it."""

    path: str
    """Where the lockbox now lives, resolved. Opening it is a separate act with a separate
    secret: the archive may have been keyed by something other than the lockbox's passcode."""

    created: str
    """When the archive was made, by its own account — how old the store just restored is."""

    files: int
    """How many files were written out, which is what the archive said it held."""

    reresolutions: tuple[Reresolution, ...]
    """Every identifier whose whereabouts this lockbox should establish again, ordered by role
    and then by identifier. Empty is an ordinary answer: a lockbox with no witnesses designated
    and nobody in its address book has nothing to re-resolve."""


# --- writing one ---


def describe(*, lockbox, created: str) -> dict:
    """The manifest for a lockbox, read while it is still open.

    Computed here rather than at restore, and that is the whole reason a restore needs no passcode:
    the facts are about the store, the store is open exactly once during a backup, and reading them
    then means the archive is self-describing afterwards.

    Deliberately thin. It carries the format's own name and version, and the re-resolution report,
    and nothing else about the party — a manifest listing a party's identifiers would be the
    correlation map again, in a second place, protected only by the same secret (@3v6pr7st).
    """
    rows: list[dict] = []
    seen: set[str] = set()
    """Witnesses already written down. Two of a party's own identifiers commonly designate the
    same witness, and one row per witness is what a person has to act on; the address book needs
    no such guard, because it holds one entry per identifier already."""
    for facet in lockbox.facets():
        if isinstance(facet, OwnFacet):
            for witness in facet.key_state.witnesses:
                if witness in seen:
                    continue
                seen.add(witness)
                rows.append({
                    "aid": witness,
                    "alias": lockbox._alias_of(witness),
                    "role": WITNESS,
                    "oobis": list(lockbox._reachable_at(witness)),
                })
        else:
            rows.append({
                "aid": facet.aid,
                "alias": facet.alias,
                "role": CONTACT,
                "oobis": list(facet.oobis),
            })
    return {
        "heti": MAGIC,
        "version": VERSION,
        "created": created,
        "reresolve": sorted(rows, key=lambda row: (row["role"], row["aid"])),
    }


def write(*, home: str, archive, secret: str, manifest: dict, force: bool) -> Backup:
    """Write the whole of ``home`` into one AES-256 zip at ``archive``.

    Written to a temporary file beside the destination and moved into place at the end, so an
    interrupted backup leaves nothing that looks like a backup. A half-written archive that opens
    is worse than no archive: it is discovered by the person who needed it.
    """
    where = _demand_free(archive, force=force)
    parent = os.path.dirname(where) or "."
    partial = None
    try:
        handle, partial = tempfile.mkstemp(dir=parent, prefix=".heti-backup-", suffix=".part")
        os.close(handle)
        files = _pack(partial, home=home, secret=secret, manifest=manifest)
        os.replace(partial, where)
    except OSError as failure:
        _discard(partial)
        raise errors.FILESYSTEM_REFUSED(
            path=str(archive), cause=failure.strerror or str(failure),
        ) from failure
    except BaseException:
        _discard(partial)
        raise
    return Backup(archive=where, size=os.path.getsize(where), files=files,
                  created=manifest["created"])


def _pack(partial: str, *, home: str, secret: str, manifest: dict) -> int:
    """Everything under the home, plus the manifest, into one encrypted zip. Returns the count.

    Deflated first and then encrypted, which is the only order that compresses anything: ciphertext
    does not compress, and a lockbox's LMDB files are mostly empty pages, so this is the difference
    between an archive the size of the store and one a fraction of it.
    """
    with pyzipper.AESZipFile(partial, "w", compression=pyzipper.ZIP_DEFLATED) as sink:
        sink.setencryption(pyzipper.WZ_AES, nbits=256)
        sink.setpassword(secret.encode("utf-8"))
        sink.writestr(MANIFEST, json.dumps(manifest, indent=2, sort_keys=True))
        counted = 0
        for full, name in _tree(home):
            sink.write(full, arcname=name)
            counted += 1
    return counted


def _tree(home: str):
    """Every file under the home, with the name it takes inside the archive.

    Sorted, so two backups of one unchanged store differ only where the store differs. Forward
    slashes, because that is what a zip entry name is on every platform.
    """
    root = pathlib.Path(home)
    for full in sorted(path for path in root.rglob("*") if path.is_file()):
        yield str(full), full.relative_to(root).as_posix()


def _demand_free(archive, force: bool) -> str:
    """The archive path, resolved, or the refusal that something is already there."""
    if not isinstance(archive, (str, os.PathLike)):
        raise TypeError(f"an archive is named by a path, not {type(archive).__name__}")
    where = os.path.abspath(os.fspath(archive))
    if os.path.exists(where) and not force:
        raise errors.ARCHIVE_EXISTS(path=where)
    return where


def _discard(partial: str | None) -> None:
    """Take the half-written archive away. A failure that left one would be the worse failure.

    ``None`` when the failure was that no temporary file could be made at all, which is the case
    where the destination itself is the thing that refused.
    """
    if partial is None:
        return
    with contextlib.suppress(OSError):
        os.unlink(partial)


# --- reading one back ---


def read(*, archive, home: str, secret: str) -> Restoration:
    """Unpack an archive into ``home``, judging the whole of it before writing anything.

    The order is the point. Everything decidable about the archive — that it is a zip, that it is
    one of heti's, that the secret opens it, that its version is one this build restores, that no
    entry name escapes the home, and that what it holds is shaped like a lockbox — is settled from
    the manifest and the entry list, and only then is a byte written. So a refusal always leaves
    the destination exactly as it was found.

    First of all, the platform: where permission bits do not decide who may read a file, the
    permissions :func:`_match_mode` restores would be a promise the platform does not keep, so
    nothing is unpacked at all (@6u09gqsv).
    """
    if not _modes_decide_access():
        raise errors.UNENFORCEABLE_PERMISSIONS(platform=os.name)
    where = _demand_readable(archive)
    with where as source:
        described = _demand_manifest(source, secret=secret)
        rows = _demand_report(described.get("reresolve"))
        names = _demand_entries(source)
        return _unpack(source, names=names, home=home, rows=rows,
                       created=str(described.get("created", "")))


def _demand_readable(archive):
    """The archive as a zip, or the refusal that it is not one.

    A truncated file and a file that was never a zip are one fact from here — there is no header
    to read — and both are permanent: no amount of asking again completes a file that is not there.
    """
    if not isinstance(archive, (str, os.PathLike)):
        raise TypeError(f"an archive is named by a path, not {type(archive).__name__}")
    try:
        return pyzipper.AESZipFile(os.fspath(archive))
    except pyzipper.BadZipFile as failure:
        raise errors.MALFORMED_ARCHIVE(cause=str(failure)) from failure
    except OSError as failure:
        raise errors.FILESYSTEM_REFUSED(
            path=str(archive), cause=failure.strerror or str(failure),
        ) from failure


def _demand_manifest(source, *, secret: str) -> dict:
    """The manifest, proved to be one of heti's and readable with this secret.

    Reading it is also how the secret is checked, and that is deliberate rather than incidental:
    the manifest is the first entry written, so a secret that opens it opens the rest, and nothing
    has been unpacked when the answer turns out to be no.
    """
    if MANIFEST not in source.namelist():
        raise errors.FOREIGN_ARCHIVE(cause="it carries no heti manifest")
    source.setpassword(secret.encode("utf-8"))
    try:
        raw = source.read(MANIFEST)
    except RuntimeError as failure:
        # pyzipper reports a password that does not verify as a plain RuntimeError. One leaf
        # whatever is wrong with the secret, exactly as a passcode is: from outside, wrong and
        # empty are one fact, and telling them apart tells somebody guessing which half to keep.
        raise errors.BAD_SECRET() from failure
    except pyzipper.BadZipFile as failure:
        raise errors.MALFORMED_ARCHIVE(cause=str(failure)) from failure

    try:
        described = json.loads(raw)
    except ValueError as failure:
        raise errors.FOREIGN_ARCHIVE(cause="its manifest is not readable as JSON") from failure
    if not isinstance(described, dict) or described.get("heti") != MAGIC:
        raise errors.FOREIGN_ARCHIVE(cause="its manifest does not say it is a heti backup")
    if described.get("version") != VERSION:
        raise errors.UNSUPPORTED_BACKUP(version=described.get("version"), supported=VERSION)
    return described


def _demand_entries(source) -> tuple[str, ...]:
    """The names to unpack, each proved to stay inside the home, and shaped like a lockbox.

    An entry named ``../`` or with a root on it is the oldest trick there is against an unpacker,
    and it is refused rather than sanitized: silently rewriting a name would restore *something*
    from an archive that was trying to write somewhere else, and there is no benign archive that
    contains one.
    """
    names = tuple(name for name in source.namelist() if name != MANIFEST)
    for name in names:
        parts = pathlib.PurePosixPath(name).parts
        if os.path.isabs(name) or "\\" in name or ".." in parts:
            raise errors.MALFORMED_ARCHIVE(
                cause=f"it holds an entry named {name}, which points outside the lockbox",
            )
    for wanted in ("keri/ks/", "keri/db/"):
        if not any(name.startswith(wanted) for name in names):
            raise errors.MALFORMED_ARCHIVE(
                cause=f"it says it is a heti backup and holds nothing under {wanted}",
            )
    return names


def _unpack(source, *, names, home: str, rows, created: str) -> Restoration:
    """Write the entries out beside the destination, then move the whole tree into place.

    Never into the destination directly. A restore that failed part-way through would otherwise
    leave a half-store where a person is about to look for their keys, and cleaning up after
    itself would mean deleting a directory it did not create.
    """
    parent = str(pathlib.Path(home).parent)
    staged = tempfile.mkdtemp(dir=parent, prefix=".heti-restore-")
    try:
        for name in names:
            written = source.extract(name, path=staged)
            _match_mode(source.getinfo(name), written, home=home)
        os.replace(staged, home)
    except pyzipper.BadZipFile as failure:
        # AES over a zip authenticates as well as encrypts, and an entry whose bytes were altered
        # after it was written fails that check here rather than at the manifest. It is the same
        # finding either way — this file is not the archive it says it is — and the same refusal,
        # so a damaged store never reaches the destination.
        shutil.rmtree(staged, ignore_errors=True)
        raise errors.MALFORMED_ARCHIVE(cause=str(failure)) from failure
    except OSError as failure:
        shutil.rmtree(staged, ignore_errors=True)
        # Whatever the destination turned out to be — a file, a directory with something in it,
        # a place this process may not write — the refusal is the operating system's and it is
        # reported in the operating system's own words, exactly as `_prepare` reports one.
        raise errors.FILESYSTEM_REFUSED(
            path=home, cause=failure.strerror or str(failure),
        ) from failure
    except BaseException:
        shutil.rmtree(staged, ignore_errors=True)
        raise
    return Restoration(path=home, created=created, files=len(names), reresolutions=rows)


def _match_mode(entry, written: str, *, home: str) -> None:
    """Give a restored file the permissions it had when it was archived.

    Python's own extraction does not, so a keystore that was readable by its owner alone comes
    back readable by everyone on the machine — a loosening nobody asked for, introduced by the
    act of restoring. An archive from a platform that recorded no mode leaves it alone.

    Who may read and write, and nothing beyond that: the mode word is masked to ``0o777``, so
    the setuid, setgid and sticky bits an archive records are dropped rather than honoured. What
    this exists to undo is a loosening of readability, and those three bits say something about
    the restoring machine that whoever wrote the archive had no standing to decide — a backup is
    something a person is handed, and untrusted input never carries authority.

    That holds only where the mode bits are the access check, which is why :func:`read` refuses
    anywhere else before calling this (@6u09gqsv): on Windows ``os.chmod`` keeps the read-only bit
    and nothing more.
    """
    mode = entry.external_attr >> 16
    if mode:
        os.chmod(written, mode & 0o0777)
        # A POSIX platform is not a POSIX filesystem: Linux FAT reports the chmod as done and
        # keeps nothing. The staged copy sits beside the destination, on its filesystem, so the
        # mode read back here is the one the restored keystore would have (@6u09gqsv).
        if stat.S_IMODE(os.stat(written).st_mode) != mode & 0o0777:
            raise errors.PERMISSIONS_NOT_KEPT(path=home)


def _modes_decide_access() -> bool:
    """Whether POSIX permission bits are what decides who may read a file here."""
    return os.name == "posix"


def _demand_report(rows) -> tuple[Reresolution, ...]:
    """The re-resolution report the manifest carries, read before anything is unpacked.

    Read here rather than on the way out, so a manifest heti cannot make sense of is a refusal
    that leaves the destination as it found it, exactly like every other refusal in this module.
    """
    if not isinstance(rows, list):
        raise errors.MALFORMED_ARCHIVE(
            cause="its manifest does not say what would need resolving again",
        )
    return tuple(_row(row) for row in rows)


def _row(row) -> Reresolution:
    """One re-resolution row out of the manifest, or the refusal that it is not one.

    Checked rather than coerced, and the standard is the repo's: untrusted input never carries
    authority, and where something cannot be checked the effect does not land. A row is not
    decoration — it names an identifier and the act that re-establishes it — so a row heti cannot
    read is a row it must not render, and a row naming a third kind of thing is a manifest this
    build has no act for. Coercing either into "contact" would put a sentence on somebody's
    screen telling them to do the wrong thing.
    """
    named = row if isinstance(row, dict) else {}
    aid, alias, role = named.get("aid"), named.get("alias"), named.get("role")
    oobis = named.get("oobis", [])
    if not (isinstance(aid, str) and aid) or role not in (WITNESS, CONTACT) \
            or not isinstance(alias, (str, type(None))) \
            or not (isinstance(oobis, list) and all(isinstance(url, str) for url in oobis)):
        raise errors.MALFORMED_ARCHIVE(
            cause="its manifest holds an entry that is not an identifier to resolve again",
        )
    return Reresolution(aid=aid, alias=alias, role=role, oobis=tuple(oobis))
