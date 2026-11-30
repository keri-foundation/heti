"""Backup and restore: one encrypted archive, and a restore that says what it could not carry.

The governing node is `this.i` @0sp4ygs0. A backup could have been "copy the folder", since one
home is one movable unit (@3qsuwul8) — and it is not, because a lockbox encrypts secret *values*
under the passcode and leaves AIDs, aliases and contacts in the clear, so a plain copy publishes
the whole correlation map while the keys stay perfectly safe. Encrypting the archive protects the
thing the store itself does not.

The strongest test here is the round trip, and it is deliberately first: a lockbox holding all
three kinds of state — an identifier of one's own, somebody else's entry in the address book, and
a retained credential — backed up, restored somewhere else, opened, and each of the three still
there and still usable. Everything below it is a refusal.

The round trip runs against real witnesses and a real second party, the way `test_others.py`
arranges one, because the two things worth doubting about an archive are exactly the two a
witnessless fixture cannot show: that a *third* LMDB environment came along, and that what the
lockbox knew about the outside world came with it.
"""

import json
import os
import pathlib
import zipfile

import pyzipper
import pytest
from bakobo.errors import ARG_CAP
from pyzipper.zipfile_aes import AESZipInfo

from heti.anchored import produce
from heti.anchored.produce import archive as archiving
from heti.anchored.produce import errors

from . import issuing
from .test_others import introduce
from .test_registries import ATTRS, SCHEMA_RAW
from .witnesses import Pool

NONE = dict(witnesses=(), toad=0)
"""No witnesses, threshold nil: the one posture that completes with no network at all."""

SECRET = "zyxwvutsrqponmlkjihgf"
"""A secret chosen in place of the passcode, in the format heti generates (@58jdqk6c)."""
"""A second secret, so "keyed by the passcode by default" is testable against an alternative."""


@pytest.fixture
async def pool():
    running = await Pool(count=2).start()
    try:
        yield running
    finally:
        await running.stop()


@pytest.fixture
def stranger(tmp_path, passcode, recovery):
    """A second party with a lockbox of its own — somebody else, not a mock of one."""
    with produce.Lockbox.create(path=str(tmp_path / "stranger"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
def elsewhere(tmp_path):
    """A path no lockbox has been restored to. Its parent exists; it does not."""
    return str(tmp_path / "restored")


@pytest.fixture
def archive(tmp_path):
    """Where an archive is written. Its parent exists; the file itself does not."""
    return str(tmp_path / "lockbox.zip")


@pytest.fixture
async def simple(home, passcode, recovery):
    """One witnessless lockbox with a single identifier in it, closed and ready to be copied.

    Every refusal below wants a lockbox that exists and nothing more, and standing up witnesses
    to reach a refusal about a zip file would be paying for evidence the refusal never looks at.
    """
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        await box.mint(alias="work", **NONE)
    return home


# --- the oracle: everything a lockbox holds, over the archive and back ---


async def test_a_lockbox_survives_the_round_trip_whole(home, passcode, archive, elsewhere,
                                                       stranger, pool, recovery):
    """An identifier that still signs, a contact still in the book, a credential still retained.

    The retained credential is the sharpest of the three: it is the newest thing on disk, it
    lives in a *third* LMDB environment beside the keystore and the event database, and an
    archive that copied only the two heti's docs name would restore a lockbox that looks
    perfect and has forgotten everything its owner was issued (@368skmjs).
    """
    theirs, oobi = await introduce(stranger, pool)
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
        witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
        mine = await box.mint(alias="work", witnesses=witnesses, toad=2)
        contact = await box.add_other(oobi=oobi, alias="the other party")
        contact.confirm()

        said = box.learn_schema(raw=SCHEMA_RAW)
        issuance = await mine.issue(schema=said, attributes=ATTRS, issuee=theirs.aid)

        aid, other = mine.aid, contact.aid
        signature = mine.sign(data=b"before the archive")
        before = mine.credentials()
        assert len(before) == 1, "the fixture issued exactly one credential"

    produce.Lockbox.back_up(path=home, passcode=passcode, archive=archive)
    produce.Lockbox.restore(archive=archive, path=elsewhere, secret=passcode)

    with produce.Lockbox.open(path=elsewhere, passcode=passcode) as box:
        again = box.facet(aid=aid)
        assert again.alias == "work"
        assert again.sign(data=b"before the archive") == signature, "the same key, still here"
        assert again.key_state.witnesses == witnesses

        found = box.facet(aid=other)
        assert isinstance(found, produce.OtherFacet)
        assert found.alias == "the other party"
        assert found.confirmed is True, "a human's word about who is behind an identifier"
        assert found.key_state.keys == theirs.key_state.keys

        after = again.credentials()
        assert [entry.said for entry in after] == [entry.said for entry in before]
        assert after[0].acdc == before[0].acdc, "the credential's own bytes, byte for byte"
        assert after[0].tel == before[0].tel, "and the registry chain that came with them"
        assert after[0].role == before[0].role
        assert issuing.disclosures(again, issuance.said) == issuance.blinder.encode(), \
            "and the registry's salt, without which the issuer could not disclose its own state"


async def test_the_restored_lockbox_can_be_written_to_as_well_as_read(simple, passcode, archive,
                                                                     elsewhere, recovery):
    """A restore that produced a readable store and an unrotatable one would look like a success.

    Rotation is the act @6gd83l6k names as the one whose loss is unrecoverable and silent: a
    keystore out of step with the KEL signs perfectly and can never rotate again. So the round
    trip is not proved by reading — it is proved by rotating, twice, which is the second one
    keeping its own commitment.
    """
    produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)
    produce.Lockbox.restore(archive=archive, path=elsewhere, secret=passcode)

    with produce.Lockbox.open(path=elsewhere, passcode=passcode, recovery=recovery) as box:
        facet = box.facet(alias="work")
        assert (await facet.rotate()).sn == 1
        assert (await facet.rotate()).sn == 2


async def test_the_original_lockbox_is_untouched_by_being_backed_up(simple, passcode, archive, recovery):
    """A backup reads. Whatever it has to do to read coherently, what it read is unchanged."""
    produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)

    with produce.Lockbox.open(path=simple, passcode=passcode, recovery=recovery) as box:
        facet = box.facet(alias="work")
        assert (await facet.rotate()).sn == 1


# --- what the archive is, as an artifact somebody may have to open in ten years ---


def test_the_archive_is_one_file_and_the_report_says_where_and_how_big(simple, passcode, archive):
    """One file, not a directory of them: an archive is a thing to carry, and carrying is why."""
    report = produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)

    assert pathlib.Path(archive).is_file()
    assert report.archive == archive
    assert report.size == os.path.getsize(archive)
    assert report.size > 0
    assert report.files == len(list(pathlib.Path(simple).rglob("*"))) - _directories(simple)
    assert report.created


def _directories(home) -> int:
    return sum(1 for path in pathlib.Path(home).rglob("*") if path.is_dir())


def test_an_ordinary_tool_can_confirm_a_backup_exists_without_any_secret(simple, passcode,
                                                                        archive):
    """@0sp4ygs0's reason for a zip: years later, with no heti, `unzip -l` still answers.

    The entry names are readable and the contents are not, which is also why the manifest's name
    says nothing about whose lockbox this is.
    """
    produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)

    with zipfile.ZipFile(archive) as listing:
        names = listing.namelist()
    assert archiving.MANIFEST in names
    assert any(name.startswith("keri/ks/") for name in names)
    assert any(name.startswith("keri/db/") for name in names)


def test_the_contents_are_unreadable_without_the_secret(simple, passcode, archive):
    """The whole point: a plain copy publishes the correlation map, and this one does not."""
    with produce.Lockbox.open(path=simple, passcode=passcode) as box:
        aid = box.facet(alias="work").aid
    produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)

    assert aid.encode() in pathlib.Path(simple).joinpath("keri/db/lockbox/data.mdb").read_bytes()
    assert aid.encode() not in pathlib.Path(archive).read_bytes(), (
        "an identifier is sitting in the clear in the archive"
    )

    with pyzipper.AESZipFile(archive) as source:
        with pytest.raises(RuntimeError):
            source.read(archiving.MANIFEST)


def test_every_file_under_the_home_travels(simple, passcode, archive, elsewhere):
    """Not "the keystore and the event database" — whatever keripy put there.

    heti does not own that layout, and retention already added a third LMDB environment after the
    first two were written down. A restored tree that matches the original file for file is the
    property, and it is checked by comparison rather than by a list somebody maintains.
    """
    produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)
    produce.Lockbox.restore(archive=archive, path=elsewhere, secret=passcode)

    def files(root):
        return {
            (path.relative_to(root).as_posix(), path.read_bytes())
            for path in pathlib.Path(root).rglob("*") if path.is_file()
        }

    assert files(elsewhere) == files(simple)


def test_a_file_the_library_knows_nothing_about_travels_verbatim(simple, passcode, archive,
                                                                  elsewhere):
    """The property @7trt3us8 leans on, stated where it is relied upon rather than inferred.

    A lockbox keeps its own copy of the application's standing witness set, at the top of the
    home, and **the archive carries it** — Daniel ruled 2026-08-22 that a lockbox rather than a
    machine is the higher-priority config surface, so a restored lockbox mints under the set it
    was created with rather than adopting whatever the restoring machine says that day.

    Nothing in ``produce`` parses this file, and this row is careful not to imply otherwise: it
    plants bytes that are not valid anything, and asserts they come back unchanged. The
    quarantine that keeps it that way is ``tests/test_config_quarantine.py``.
    """
    opaque = pathlib.Path(simple) / "config.toml"
    opaque.write_bytes(b"\xff\xfe not toml, not json, not the library's business \x00\n")

    produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)
    produce.Lockbox.restore(archive=archive, path=elsewhere, secret=passcode)

    assert (pathlib.Path(elsewhere) / "config.toml").read_bytes() == opaque.read_bytes()


def test_a_restored_keystore_is_no_more_readable_than_the_one_it_came_from(simple, passcode,
                                                                          archive, elsewhere):
    """Restoring must not loosen anything. Python's own extraction does, so heti puts it back."""
    keystore = pathlib.Path(simple, "keri", "ks", "lockbox", "data.mdb")
    keystore.chmod(0o600)

    produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)
    produce.Lockbox.restore(archive=archive, path=elsewhere, secret=passcode)

    restored = pathlib.Path(elsewhere, "keri", "ks", "lockbox", "data.mdb")
    assert restored.stat().st_mode & 0o777 == 0o600


# --- the secret: the passcode by default, and something else deliberately ---


def test_the_default_key_is_the_lockboxs_own_passcode(simple, passcode, archive, elsewhere):
    """@0sp4ygs0: one secret to lose rather than two."""
    produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)
    restored = produce.Lockbox.restore(archive=archive, path=elsewhere, secret=passcode)
    assert restored.path == elsewhere


def test_a_chosen_secret_replaces_it_rather_than_joining_it(simple, passcode, archive, elsewhere,
                                                            raises_code):
    """Deliberately: an archive keyed by something else is not also keyed by the passcode."""
    produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive, secret=SECRET)

    with raises_code(errors.BAD_SECRET):
        produce.Lockbox.restore(archive=archive, path=elsewhere, secret=passcode)
    assert not pathlib.Path(elsewhere).exists()

    assert produce.Lockbox.restore(archive=archive, path=elsewhere, secret=SECRET).files


def test_a_malformed_secret_is_refused_before_anything_is_written(simple, passcode, archive,
                                                                   raises_code):
    """The archive holds everything the lockbox holds, so its secret is held to the passcode's
    format (@58jdqk6c)."""
    with raises_code(errors.MALFORMED_SECRET):
        produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive, secret="short")
    assert not pathlib.Path(archive).exists()


@pytest.mark.parametrize("bad", [b"0123456789abcdefghijk", 12345, ["a"]])
def test_a_secret_of_the_wrong_type_is_a_programmer_error(simple, passcode, archive, bad):
    """A contract violation is a ``TypeError``, never a wire-facing code (@cohnne)."""
    with pytest.raises(TypeError):
        produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive, secret=bad)
    with pytest.raises(TypeError):
        produce.Lockbox.restore(archive=archive, path="/tmp/nowhere-at-all", secret=bad)


@pytest.mark.parametrize("bad", [None, 12345, ["a"]])
def test_an_archive_named_by_something_that_is_not_a_path_is_a_programmer_error(simple, passcode,
                                                                               bad):
    with pytest.raises(TypeError):
        produce.Lockbox.back_up(path=simple, passcode=passcode, archive=bad)
    with pytest.raises(TypeError):
        produce.Lockbox.restore(archive=bad, path="/tmp/nowhere-at-all", secret="x" * 21)


# --- what a backup refuses ---


def test_backing_up_where_there_is_no_lockbox_says_what_was_there_instead(home, passcode, archive,
                                                                         raises_code):
    """`open`'s own refusal, for the same reason: this is not a passcode problem."""
    with raises_code(errors.NO_LOCKBOX):
        produce.Lockbox.back_up(path=home, passcode=passcode, archive=archive)
    assert not pathlib.Path(archive).exists()


def test_the_wrong_passcode_writes_no_archive(simple, archive, raises_code):
    """The passcode is proved by opening the store, which is what makes the default key sound."""
    with raises_code(errors.BAD_PASSCODE):
        produce.Lockbox.back_up(path=simple, passcode="kjihgfedcba9876543210", archive=archive)
    assert not pathlib.Path(archive).exists()


async def test_backing_up_an_open_lockbox_is_refused_and_says_to_close_it(home, passcode, archive,
                                                                         raises_code, recovery):
    """A coherent snapshot is only possible when nobody is inside, so this is the whole design.

    Distinct from LOCKBOX_OPEN, which is about a second handle and whose remedy is the opposite:
    share the one you have.
    """
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        await box.mint(**NONE)
        with raises_code(errors.LOCKBOX_BUSY) as caught:
            produce.Lockbox.back_up(path=home, passcode=passcode, archive=archive)
        assert home in str(caught.value)
        assert not pathlib.Path(archive).exists()
        assert not box.closed, "the refusal cost the open lockbox nothing"


def test_backing_up_a_home_another_program_holds_is_refused_by_that_program(simple, passcode,
                                                                            archive, raises_code):
    """A backup wants the store standing still, and a store another program is writing to is not.

    LOCKBOX_HELD rather than LOCKBOX_BUSY, and one leaf rather than a per-act pair: the reason
    LOCKBOX_BUSY exists is that its remedy differs from LOCKBOX_OPEN's, and once the holder is
    somebody else's process both acts have the same one — go and stop it (@43f5l56f).
    """
    from .test_lockbox import held  # the second-descriptor stand-in, documented there

    with held(simple):
        with raises_code(errors.LOCKBOX_HELD) as caught:
            produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)
    assert "imbu (pid 4821)" in str(caught.value)
    assert not pathlib.Path(archive).exists()


def test_an_archive_names_nobody_as_the_holder_of_what_is_in_it(simple, passcode, archive,
                                                                elsewhere):
    """A home inside an archive is held by nobody, and its copy of the holder record says so.

    The whole home travels verbatim and this module knows nothing about what any file in it means
    — so the record is emptied by the half that *does* know, before the copy is taken, rather than
    excluded by a rule here. Which also keeps the file-for-file property above true: the source
    ends its backup holding nothing, and so does the copy.
    """
    from heti.anchored.produce import locking

    produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)
    produce.Lockbox.restore(archive=archive, path=elsewhere, secret=passcode)

    assert pathlib.Path(elsewhere, locking.RECORD).read_bytes() == b""


def test_a_backup_gives_the_home_back_to_another_program(simple, passcode, archive):
    """`back_up` finishes with the path rather than keeping it, and that has to be true of the
    kernel-held lock as well as of the in-process claim — otherwise a backup would lock a home
    against every other program until heti exited."""
    from .test_lockbox import held

    produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)
    with held(simple):
        pass  # would raise if the backup were still holding it


def test_the_path_is_free_again_once_a_backup_finishes(simple, passcode, archive):
    """The claim is a lifetime and not a permanent hold on a directory, exactly as `open`'s is."""
    produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)
    with produce.Lockbox.open(path=simple, passcode=passcode) as box:
        assert box.facet(alias="work")


def test_an_archive_that_is_already_there_is_refused_unless_force_says_otherwise(simple, passcode,
                                                                                archive,
                                                                                raises_code):
    """What is at that path may be the only copy of a lockbox somebody still needs."""
    pathlib.Path(archive).write_bytes(b"somebody else's backup")

    with raises_code(errors.ARCHIVE_EXISTS) as caught:
        produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)
    assert pathlib.Path(archive).read_bytes() == b"somebody else's backup"
    # The shared error library caps every string arg at ARG_CAP and keeps the head, so a path
    # deeper than 80 characters arrives with its basename cut off — the one part that says which
    # file is meant. Asserted as it behaves, not as it should behave (~4nes).
    named = archive if len(archive) <= ARG_CAP else archive[:ARG_CAP - 1] + "…"
    assert named in str(caught.value)

    produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive, force=True)
    assert pathlib.Path(archive).read_bytes() != b"somebody else's backup"


def test_a_backup_that_cannot_be_written_says_so_in_the_systems_own_words(simple, passcode,
                                                                          tmp_path, raises_code):
    """heti did not decide this one, so it says who did — `create`'s posture, unchanged."""
    parent = tmp_path / "readonly"
    parent.mkdir()
    parent.chmod(0o500)
    try:
        with raises_code(errors.FILESYSTEM_REFUSED) as caught:
            produce.Lockbox.back_up(path=simple, passcode=passcode,
                                    archive=str(parent / "lockbox.zip"))
        assert "ermission denied" in str(caught.value)
    finally:
        parent.chmod(0o700)


def test_a_backup_that_fails_part_way_leaves_nothing_that_looks_like_a_backup(simple, passcode,
                                                                              archive,
                                                                              monkeypatch):
    """A half-written archive that opens is worse than none: it is found by whoever needed it."""
    def collapse(*_args, **_kwargs):
        raise KeyboardInterrupt("the person changed their mind")

    monkeypatch.setattr(archiving, "_pack", collapse)
    with pytest.raises(KeyboardInterrupt):
        produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)

    assert not pathlib.Path(archive).exists()
    assert [path.name for path in pathlib.Path(archive).parent.iterdir()
            if path.name.startswith(".heti-backup-")] == []


# --- what a restore refuses, always before a byte is written ---


def _forged(where, *, secret, manifest="{}", entries=()):
    """An archive somebody else wrote: whatever manifest and whatever entries a test needs."""
    with pyzipper.AESZipFile(where, "w", compression=pyzipper.ZIP_DEFLATED) as sink:
        sink.setencryption(pyzipper.WZ_AES, nbits=256)
        sink.setpassword(secret.encode("utf-8"))
        if manifest is not None:
            sink.writestr(archiving.MANIFEST, manifest)
        for name, body in entries:
            sink.writestr(name, body)
    return str(where)


def _manifest(**overrides) -> str:
    body = {"heti": archiving.MAGIC, "version": archiving.VERSION,
            "created": "2026-08-16T00:00:00.000000+00:00", "reresolve": []}
    return json.dumps(body | overrides)


_SHAPED = (("keri/ks/lockbox/data.mdb", b"x"), ("keri/db/lockbox/data.mdb", b"y"))
"""The least an archive can hold and still be shaped like a lockbox."""


async def test_restoring_over_an_existing_lockbox_is_refused(home, passcode, archive, raises_code, recovery):
    """The `create` posture, reused rather than re-minted: key material is never written over."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        aid = (await box.mint(alias="work", **NONE)).aid
    produce.Lockbox.back_up(path=home, passcode=passcode, archive=archive)

    with raises_code(errors.LOCKBOX_EXISTS):
        produce.Lockbox.restore(archive=archive, path=home, secret=passcode)

    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        assert [facet.aid for facet in box.facets()] == [aid], "the refusal cost it nothing"


def test_restoring_into_a_tree_that_does_not_exist_is_refused(simple, passcode, archive, tmp_path,
                                                              raises_code):
    """`create`'s reason unchanged: silently building a path is how keys end up nowhere meant."""
    produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)
    nested = str(tmp_path / "absent" / "deeper" / "home")

    with raises_code(errors.NO_PARENT):
        produce.Lockbox.restore(archive=archive, path=nested, secret=passcode)
    assert not (tmp_path / "absent").exists()


def test_the_wrong_secret_restores_nothing(simple, passcode, archive, elsewhere, raises_code):
    """One leaf whatever is wrong with it, exactly as a passcode is (@60sgyvuq)."""
    produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)

    with raises_code(errors.BAD_SECRET):
        produce.Lockbox.restore(archive=archive, path=elsewhere, secret="kjihgfedcba9876543210")
    assert not pathlib.Path(elsewhere).exists()


def test_an_empty_secret_is_malformed(simple, passcode, archive, elsewhere, raises_code):
    """The format is public, so naming an empty secret malformed tells a guesser nothing; a
    well-formed wrong secret is still BAD_SECRET (test_a_chosen_secret_replaces_it...)."""
    produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)
    with raises_code(errors.MALFORMED_SECRET):
        produce.Lockbox.restore(archive=archive, path=elsewhere, secret="")


def test_a_truncated_archive_is_refused(simple, passcode, archive, elsewhere, raises_code):
    """A file that stopped half way and one that was never an archive are one fact from here."""
    produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)
    whole = pathlib.Path(archive).read_bytes()
    pathlib.Path(archive).write_bytes(whole[: len(whole) // 2])

    with raises_code(errors.MALFORMED_ARCHIVE):
        produce.Lockbox.restore(archive=archive, path=elsewhere, secret=passcode)
    assert not pathlib.Path(elsewhere).exists()


def test_a_file_that_is_not_an_archive_at_all_is_refused(tmp_path, elsewhere, passcode,
                                                         raises_code):
    where = tmp_path / "notes.txt"
    where.write_text("this was never a backup")
    with raises_code(errors.MALFORMED_ARCHIVE):
        produce.Lockbox.restore(archive=str(where), path=elsewhere, secret=passcode)


def test_an_archive_that_is_not_there_is_the_filesystems_answer(tmp_path, elsewhere, passcode,
                                                                raises_code):
    with raises_code(errors.FILESYSTEM_REFUSED) as caught:
        produce.Lockbox.restore(archive=str(tmp_path / "never.zip"), path=elsewhere,
                                secret=passcode)
    assert "o such file" in str(caught.value)


def test_a_zip_that_is_not_a_heti_backup_is_refused_by_name(tmp_path, elsewhere, passcode,
                                                            raises_code):
    """It opened, and it belongs to some other program. A different mistake from a broken file."""
    where = _forged(tmp_path / "photos.zip", secret=passcode, manifest=None,
                    entries=(("holiday.jpg", b"not a lockbox"),))
    with raises_code(errors.FOREIGN_ARCHIVE) as caught:
        produce.Lockbox.restore(archive=where, path=elsewhere, secret=passcode)
    assert "manifest" in str(caught.value)
    assert not pathlib.Path(elsewhere).exists()


def test_a_manifest_that_is_not_json_is_refused(tmp_path, elsewhere, passcode, raises_code):
    where = _forged(tmp_path / "odd.zip", secret=passcode, manifest="{not json at all")
    with raises_code(errors.FOREIGN_ARCHIVE):
        produce.Lockbox.restore(archive=where, path=elsewhere, secret=passcode)


@pytest.mark.parametrize("body", ['{"heti": "something else", "version": 1}', '[]', '"a string"'])
def test_a_manifest_that_does_not_say_it_is_heti_is_refused(tmp_path, elsewhere, passcode, body,
                                                            raises_code):
    where = _forged(tmp_path / "odd.zip", secret=passcode, manifest=body)
    with raises_code(errors.FOREIGN_ARCHIVE):
        produce.Lockbox.restore(archive=where, path=elsewhere, secret=passcode)


@pytest.mark.parametrize("version", [archiving.VERSION + 1, archiving.VERSION - 1, None, "one"])
def test_a_version_this_build_does_not_restore_is_refused_by_name(tmp_path, elsewhere, passcode,
                                                                  version, raises_code):
    """Guessing at the difference is not a thing to do with the only copy of somebody's keys."""
    where = _forged(tmp_path / "later.zip", secret=passcode,
                    manifest=_manifest(version=version), entries=_SHAPED)
    with raises_code(errors.UNSUPPORTED_BACKUP) as caught:
        produce.Lockbox.restore(archive=where, path=elsewhere, secret=passcode)
    assert str(archiving.VERSION) in str(caught.value)
    assert not pathlib.Path(elsewhere).exists()


@pytest.mark.parametrize("name", ["../escaped", "/etc/heti-was-here", "keri/../../escaped",
                                  "keri\\ks\\lockbox\\data.mdb"])
def test_an_entry_that_points_outside_the_lockbox_is_refused_rather_than_sanitized(
        tmp_path, elsewhere, passcode, name, raises_code):
    """Refused rather than rewritten: there is no benign archive that contains one of these."""
    where = _forged(tmp_path / "hostile.zip", secret=passcode, manifest=_manifest(),
                    entries=_SHAPED + ((name, b"somewhere else"),))
    with raises_code(errors.MALFORMED_ARCHIVE) as caught:
        produce.Lockbox.restore(archive=where, path=elsewhere, secret=passcode)
    assert "outside" in str(caught.value)
    assert not pathlib.Path(elsewhere).exists()
    assert not pathlib.Path("/etc/heti-was-here").exists()


@pytest.mark.parametrize("held", [(), (("keri/ks/lockbox/data.mdb", b"x"),),
                                  (("keri/db/lockbox/data.mdb", b"y"),)])
def test_an_archive_shaped_like_no_lockbox_is_refused(tmp_path, elsewhere, passcode, held,
                                                      raises_code):
    """It says it is a heti backup and holds no store. Damage, rather than another program."""
    where = _forged(tmp_path / "hollow.zip", secret=passcode, manifest=_manifest(), entries=held)
    with raises_code(errors.MALFORMED_ARCHIVE) as caught:
        produce.Lockbox.restore(archive=where, path=elsewhere, secret=passcode)
    assert "keri/" in str(caught.value)
    assert not pathlib.Path(elsewhere).exists()


def test_restoring_onto_something_that_is_already_there_is_the_systems_answer(simple, passcode,
                                                                             archive, tmp_path,
                                                                             raises_code):
    """Not a lockbox, so not LOCKBOX_EXISTS — and heti did not decide it, so it says who did."""
    produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)
    occupied = tmp_path / "occupied"
    occupied.mkdir()
    (occupied / "somebody elses notes.txt").write_text("mine")

    with raises_code(errors.FILESYSTEM_REFUSED):
        produce.Lockbox.restore(archive=archive, path=str(occupied), secret=passcode)
    assert (occupied / "somebody elses notes.txt").read_text() == "mine"
    assert [path.name for path in tmp_path.iterdir()
            if path.name.startswith(".heti-restore-")] == []


def test_restoring_into_an_empty_directory_somebody_made_is_allowed(simple, passcode, archive,
                                                                    tmp_path):
    """An empty directory is a place, not an occupant — the same reading `create` takes."""
    ready = tmp_path / "ready"
    ready.mkdir()
    produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)

    produce.Lockbox.restore(archive=archive, path=str(ready), secret=passcode)
    with produce.Lockbox.open(path=str(ready), passcode=passcode) as box:
        assert box.facet(alias="work")


def _tamper(where: str, *, before: str) -> None:
    """Flip a byte inside the entry stored immediately before ``before``.

    An entry's own authentication code is the last thing in its stored data, and the next entry's
    local header starts right after it — so the byte five before that offset is inside the code,
    wherever the archiver chose to put anything else.
    """
    with pyzipper.AESZipFile(where) as source:
        at = source.getinfo(before).header_offset
    raw = bytearray(pathlib.Path(where).read_bytes())
    raw[at - 5] ^= 0xFF
    pathlib.Path(where).write_bytes(raw)


def test_a_manifest_altered_after_it_was_written_is_refused(tmp_path, elsewhere, passcode,
                                                            raises_code):
    """AES over a zip authenticates as well as encrypts, and heti reports what that catches.

    Caught at the manifest, which is what is read first — so an archive somebody has edited is
    refused before there is any question of unpacking a keystore out of it.
    """
    where = _forged(tmp_path / "edited.zip", secret=passcode, manifest=_manifest(),
                    entries=_SHAPED)
    _tamper(where, before=_SHAPED[0][0])

    with raises_code(errors.MALFORMED_ARCHIVE) as caught:
        produce.Lockbox.restore(archive=where, path=elsewhere, secret=passcode)
    assert "HMAC" in str(caught.value)
    assert not pathlib.Path(elsewhere).exists()


def test_a_store_entry_altered_after_it_was_written_is_refused_too(tmp_path, elsewhere, passcode,
                                                                   raises_code):
    """The second place the same finding can land: past the manifest, part way through unpacking.

    It is the same refusal, and the destination is still untouched — the tree is unpacked beside
    it and only moved into place once every entry has come out whole.
    """
    where = _forged(tmp_path / "edited.zip", secret=passcode, manifest=_manifest(),
                    entries=_SHAPED)
    _tamper(where, before=_SHAPED[1][0])

    with raises_code(errors.MALFORMED_ARCHIVE) as caught:
        produce.Lockbox.restore(archive=where, path=elsewhere, secret=passcode)
    assert "HMAC" in str(caught.value)
    assert not pathlib.Path(elsewhere).exists()
    assert [path.name for path in tmp_path.iterdir()
            if path.name.startswith(".heti-restore-")] == []


def test_an_entry_that_records_no_permissions_is_left_as_the_system_makes_it(tmp_path, elsewhere,
                                                                             passcode):
    """Not every archiver records a mode, and inventing one for a file would be worse than none.

    A zip written on a platform that stores DOS attributes alone carries nought in the high half
    of every entry's attribute word, which is what is forged here: the archive is written the
    ordinary way and then those four bytes are zeroed in each central-directory record.
    """
    where = _forged(tmp_path / "modeless.zip", secret=passcode, manifest=_manifest(),
                    entries=_SHAPED)
    raw = bytearray(pathlib.Path(where).read_bytes())
    at = raw.find(b"PK\x01\x02")
    while at != -1:
        raw[at + 38: at + 42] = b"\x00\x00\x00\x00"  # external file attributes
        at = raw.find(b"PK\x01\x02", at + 1)
    pathlib.Path(where).write_bytes(raw)
    with pyzipper.AESZipFile(where) as source:
        assert all(source.getinfo(name).external_attr == 0 for name, _ in _SHAPED)

    produce.Lockbox.restore(archive=where, path=elsewhere, secret=passcode)
    assert pathlib.Path(elsewhere, "keri", "ks", "lockbox", "data.mdb").read_bytes() == b"x"


def test_a_crafted_archive_cannot_restore_a_file_that_runs_as_somebody_else(tmp_path, elsewhere,
                                                                            passcode):
    """The mode an entry records is honoured for reading and writing, and never beyond that.

    Whoever wrote an archive chose every byte in it, mode words included, and a restore is
    performed by somebody who was handed one and told it was their backup. Putting back the
    owner-versus-world readability the extraction loosened is the whole of what @0sp4ygs0 asks
    for; setuid, setgid and the sticky bit are not readability, and a file that carries them is
    one the archive's author decided something about the restoring machine.
    """
    entries = tuple((_at_mode(name, 0o4755), body) for name, body in _SHAPED)
    where = _forged(tmp_path / "setuid.zip", secret=passcode, manifest=_manifest(),
                    entries=entries)

    produce.Lockbox.restore(archive=where, path=elsewhere, secret=passcode)

    restored = pathlib.Path(elsewhere, "keri", "ks", "lockbox", "data.mdb")
    assert restored.stat().st_mode & 0o7000 == 0, "no setuid, setgid or sticky bit survives"
    assert restored.stat().st_mode & 0o777 == 0o755, "and the ordinary permissions are kept"


def _at_mode(name: str, mode: int):
    """One archive entry that records the mode a test wants, the way a zip records one.

    ``AESZipInfo`` rather than ``ZipInfo``: an encrypted member carries the extra field that
    says how it was encrypted, and pyzipper's writer wants the class that knows about it.
    """
    info = AESZipInfo(name)
    info.external_attr = mode << 16
    return info


def test_a_restore_refuses_where_permission_bits_do_not_decide_who_may_read(
        tmp_path, elsewhere, passcode, raises_code, monkeypatch):
    """On Windows os.chmod keeps only the read-only bit, so the promise above would be broken.

    Refused before the archive is even opened, so nothing is unpacked anywhere (@6u09gqsv).
    """
    where = _forged(tmp_path / "fine.zip", secret=passcode, manifest=_manifest(),
                    entries=_SHAPED)
    monkeypatch.setattr(archiving, "_modes_decide_access", lambda: False)
    with raises_code(errors.UNENFORCEABLE_PERMISSIONS):
        produce.Lockbox.restore(archive=where, path=elsewhere, secret=passcode)
    assert not pathlib.Path(elsewhere).exists()
    assert [path.name for path in tmp_path.iterdir()
            if path.name.startswith(".heti-restore-")] == []


def test_a_restore_refuses_where_the_filesystem_does_not_keep_the_mode_it_was_given(
        simple, passcode, archive, elsewhere, tmp_path, raises_code, monkeypatch):
    """A POSIX platform is not enough: Linux FAT reports a chmod as done and keeps nothing, so a
    keystore restored there would be readable by everyone (hostile pass on #54). The staged copy
    sits on the destination's filesystem, so its mode is checked there and nothing moves into
    place."""
    keystore = pathlib.Path(simple, "keri", "ks", "lockbox", "data.mdb")
    keystore.chmod(0o600)
    produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)
    monkeypatch.setattr(archiving.os, "chmod", lambda path, mode: None)  # FAT's silent success

    with raises_code(errors.PERMISSIONS_NOT_KEPT) as caught:
        produce.Lockbox.restore(archive=archive, path=elsewhere, secret=passcode)
    assert caught.value.is_a("e.feature.unsupported.permissions")
    assert not pathlib.Path(elsewhere).exists()
    assert [path.name for path in pathlib.Path(elsewhere).parent.iterdir()
            if path.name.startswith(".heti-restore-")] == []


def test_permission_bits_decide_access_exactly_where_the_platform_is_posix(monkeypatch):
    assert archiving._modes_decide_access() is (os.name == "posix")
    monkeypatch.setattr(archiving.os, "name", "nt")
    assert archiving._modes_decide_access() is False


def test_a_restore_that_fails_part_way_leaves_the_destination_alone(tmp_path, elsewhere, passcode,
                                                                     monkeypatch):
    """Unpacked beside the destination and moved onto it, so a failure has nothing to clean up."""
    where = _forged(tmp_path / "fine.zip", secret=passcode, manifest=_manifest(),
                    entries=_SHAPED)

    def collapse(*_args, **_kwargs):
        raise KeyboardInterrupt("the person changed their mind")

    monkeypatch.setattr(archiving, "_match_mode", collapse)
    with pytest.raises(KeyboardInterrupt):
        produce.Lockbox.restore(archive=where, path=elsewhere, secret=passcode)

    assert not pathlib.Path(elsewhere).exists()
    assert [path.name for path in tmp_path.iterdir()
            if path.name.startswith(".heti-restore-")] == []


# --- what a restore confesses: the identifiers whose whereabouts to establish again ---


async def test_a_lockbox_that_knows_nobody_has_nothing_to_re_resolve(simple, passcode, archive,
                                                                     elsewhere):
    """Empty is an ordinary answer rather than a missing one."""
    produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)
    restored = produce.Lockbox.restore(archive=archive, path=elsewhere, secret=passcode)
    assert restored.reresolutions == ()
    assert restored.created
    assert restored.path == elsewhere


async def test_the_report_names_every_contact_and_every_designated_witness(home, passcode,
                                                                           archive, elsewhere,
                                                                           stranger, pool, recovery):
    """A restore is not a pure inverse, and this is the part of it that has to be said out loud.

    Two roles, because the act that re-establishes them differs: only a witness can publish its
    own address, so a witness is reached by resolving its own OOBI, while a contact is refreshed
    and its key history re-read along with it (@6rhk39t8).
    """
    theirs, oobi = await introduce(stranger, pool)
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
        witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
        await box.mint(alias="work", witnesses=witnesses, toad=2)
        await box.mint(alias="clinic", witnesses=witnesses, toad=2)
        contact = await box.add_other(oobi=oobi, alias="the other party")
        expected = contact.oobis

    produce.Lockbox.back_up(path=home, passcode=passcode, archive=archive)
    restored = produce.Lockbox.restore(archive=archive, path=elsewhere, secret=passcode)

    rows = {row.aid: row for row in restored.reresolutions}
    assert len(restored.reresolutions) == 3, (
        "one row per witness however many identifiers designate it, and one per contact"
    )
    assert set(rows) == set(witnesses) | {theirs.aid}
    for witness in witnesses:
        assert rows[witness].role == produce.WITNESS
        assert rows[witness].oobis, "a witness heti knows an address for says where that was"
    assert rows[theirs.aid].role == produce.CONTACT
    assert rows[theirs.aid].alias == "the other party"
    assert rows[theirs.aid].oobis == expected
    assert [row.role for row in restored.reresolutions] == sorted(
        row.role for row in restored.reresolutions
    ), "ordered by role and then by identifier, so two readings of one archive agree"


_GOOD_ROW = {"aid": "EAAA", "alias": "them", "role": produce.CONTACT, "oobis": []}
"""The shape a re-resolution row has, so each case below can spoil exactly one thing about it."""


@pytest.mark.parametrize("report", [
    "not a list at all",
    None,
    ["not a mapping at all"],
    [_GOOD_ROW | {"aid": ""}],
    [_GOOD_ROW | {"aid": 12}],
    [_GOOD_ROW | {"role": "something else entirely"}],
    [_GOOD_ROW | {"role": None}],
    [_GOOD_ROW | {"alias": 12}],
    [_GOOD_ROW | {"oobis": "not a list"}],
    [_GOOD_ROW | {"oobis": [12]}],
])
def test_a_report_this_build_cannot_read_is_refused_before_anything_is_unpacked(
        tmp_path, elsewhere, passcode, report, raises_code):
    """A row is not decoration: it names an identifier and the act that re-establishes it.

    So a row heti cannot read is one it must not render, and a row naming a third kind of thing
    is a manifest this build has no act for — coercing either into a contact would put a
    sentence on somebody's screen telling them to do the wrong thing. Refused before a byte is
    written, like every other refusal here, so the destination is left as it was found.
    """
    where = _forged(tmp_path / "odd.zip", secret=passcode,
                    manifest=_manifest(reresolve=report), entries=_SHAPED)
    with raises_code(errors.MALFORMED_ARCHIVE):
        produce.Lockbox.restore(archive=where, path=elsewhere, secret=passcode)
    assert not pathlib.Path(elsewhere).exists()


def test_a_report_that_reads_cleanly_comes_back_whole(tmp_path, elsewhere, passcode):
    """The other side of the same check: a well-formed row survives the manifest verbatim."""
    row = {"aid": "EAAA", "alias": None, "role": produce.WITNESS, "oobis": ["one", "two"]}
    where = _forged(tmp_path / "fine.zip", secret=passcode,
                    manifest=_manifest(reresolve=[row]), entries=_SHAPED)
    restored = produce.Lockbox.restore(archive=where, path=elsewhere, secret=passcode)
    assert restored.reresolutions == (
        produce.Reresolution(aid="EAAA", alias=None, role=produce.WITNESS,
                             oobis=("one", "two")),
    )


# --- what the archive turns out to carry, measured rather than assumed ---


async def test_an_archive_carries_the_addresses_it_held_frozen_at_the_moment_it_was_made(
        home, passcode, archive, elsewhere, pool, recovery):
    """Measured 2026-08-16, because what a restore should say depends on what one actually loses.

    The archive is a copy of the whole store, and a witness's signed loc-scheme reply lives in
    that store — so the addresses arrive intact and a restored identifier can publish to its own
    witnesses without resolving anything first. What is *not* carried is any assurance that they
    are still right: the archive holds the addresses as they stood when it was written, and
    nothing in it can say which have moved since. That is why the report names them rather than
    heti pretending a restore is a pure inverse of a backup.
    """
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
        witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
        facet = await box.mint(alias="work", witnesses=witnesses, toad=2)
        aid, oobis = facet.aid, facet.oobis

    produce.Lockbox.back_up(path=home, passcode=passcode, archive=archive)
    produce.Lockbox.restore(archive=archive, path=elsewhere, secret=passcode)

    with produce.Lockbox.open(path=elsewhere, passcode=passcode, timeout=8.0) as box:
        facet = box.facet(aid=aid)
        assert facet.oobis == oobis, "the addresses came along with the store that held them"
        assert await facet.publish() == 2, "and the witnesses they name still answer"


def test_the_archive_is_no_more_readable_than_the_keystore_it_holds(simple, passcode, archive):
    """An archive holds everything a lockbox holds, so it must not land world-readable.

    Written through a temporary file the process alone can read, then moved into place — so
    the permissions never widen even for the instant between creating the file and filling it.
    """
    produce.Lockbox.back_up(path=simple, passcode=passcode, archive=archive)
    assert pathlib.Path(archive).stat().st_mode & 0o777 == 0o600
