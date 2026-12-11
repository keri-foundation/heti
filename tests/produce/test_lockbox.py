"""The lockbox's lifetime: create it, open it, close it, and find facets in it (plan group `P`).

heti owns the lockbox and owns its lifetime — a caller never receives a keripy ``Habery``, ``Hab``,
``Keeper`` or ``Manager`` and never opens one alongside heti's (`this.i` @3qsuwul8). The reason is
correctness rather than trust: a second handle onto the same keystore can destroy key material heti
is responsible for, and unlike a dataclass a caller could reconstruct, this is a boundary heti can
actually enforce.

So these tests are mostly about **states** — what a lockbox refuses because of the condition it is
in, rather than because of the bytes it was handed. Minting here is always witnessless (`toad` 0,
which @0wrjurj0 requires be stated rather than defaulted), because what is under test is the store
and not the ceremony; the witnessed paths are in `test_mint.py`.

Plan row P17, which needs an ``OtherFacet``, lives in `test_others.py` beside the OOBI harness.
"""

import contextlib
import fcntl
import os
import pathlib
import subprocess
import sys

import pytest

from heti.anchored import produce
from heti.anchored.produce import errors, lockbox, locking

NONE = dict(witnesses=(), toad=0)
"""No witnesses, threshold nil: the one posture that completes with no network at all."""


# --- P1, P4, P26: create and reopen ---

async def test_a_lockbox_reopens_with_the_same_facets(home, passcode, recovery):
    """P1. The whole point of persistence: the same AIDs, still able to sign and to rotate."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        first = await box.mint(alias="work", **NONE)
        aid = first.aid
        signature = first.sign(data=b"before the close")

    with produce.Lockbox.open(path=home, passcode=passcode, recovery=recovery) as box:
        again = box.facet(aid=aid)
        assert again.aid == aid
        assert again.alias == "work"
        assert again.key_state.sn == 0
        assert again.sign(data=b"before the close") == signature, "the same key, still here"
        await again.rotate()
        assert again.key_state.sn == 1


async def test_creating_over_an_existing_lockbox_is_refused(home, passcode, raises_code, recovery):
    """P4. Key material is never clobbered, and the refusal costs the existing box nothing."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        aid = (await box.mint(**NONE)).aid

    with raises_code(errors.LOCKBOX_EXISTS):
        produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)

    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        assert [facet.aid for facet in box.facets()] == [aid]


def test_a_lockbox_reopens_after_an_unclean_close(home, passcode, recovery):
    """P26. LMDB is crash-consistent, so heti invents no repair step and offers no recovery verb.

    Unclean means unclean: a child process mints a facet and then stops at ``os._exit``, with no
    ``close``, no ``atexit`` and no flush.
    """
    script = (
        "import asyncio\n"
        "from heti.anchored import produce\n"
        f"box = produce.Lockbox.create(path={home!r}, passcode={passcode!r}, recovery={recovery!r})\n"
        "print(asyncio.run(box.mint(alias='abrupt', witnesses=(), toad=0)).aid)\n"
        "import os, sys; sys.stdout.flush(); os._exit(0)\n"
    )
    finished = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    assert finished.returncode == 0, finished.stderr
    aid = finished.stdout.strip().splitlines()[-1]

    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        assert box.facet(aid=aid).alias == "abrupt"


# --- P2, P3, P11, P12: the passcode ---

async def test_the_wrong_passcode_opens_nothing(home, passcode, raises_code, recovery):
    """P2. keripy's own ``AuthError`` shape, surfaced as heti's code."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        await box.mint(**NONE)

    with raises_code(errors.BAD_PASSCODE):
        produce.Lockbox.open(path=home, passcode="kjihgfedcba9876543210")


async def test_an_empty_passcode_is_malformed_on_open(home, passcode, raises_code, recovery):
    """P3. Empty is malformed rather than wrong. @60sgyvuq kept wrong, empty and short as one leaf
    so a refusal would not say which half of a guess was right; under @58jdqk6c the format is
    public, so naming a malformed passcode tells a guesser nothing, while a well-formed wrong one
    is still BAD_PASSCODE (tests/produce/test_generated_passcode.py)."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        await box.mint(**NONE)

    with raises_code(errors.MALFORMED_PASSCODE):
        produce.Lockbox.open(path=home, passcode="")


def test_a_malformed_passcode_is_refused_before_anything_is_written(home, raises_code, recovery):
    """P11. heti generates passcodes (@58jdqk6c), so a chosen one is refused before a byte lands."""
    with raises_code(errors.MALFORMED_PASSCODE):
        produce.Lockbox.create(path=home, passcode="tooshort", recovery=recovery)
    assert not pathlib.Path(home).exists(), "the refusal touched the filesystem"


@pytest.mark.parametrize("bad", [b"0123456789abcdefghijk", None, 12345, ["a"]])
def test_a_passcode_of_the_wrong_type_is_a_programmer_error(home, bad, recovery):
    """P12. A contract violation is a ``TypeError``, never a wire-facing code (@cohnne)."""
    with pytest.raises(TypeError):
        produce.Lockbox.create(path=home, passcode=bad, recovery=recovery)


# --- P7, P8, P9, P10: the path ---

def test_opening_a_path_that_does_not_exist_is_not_a_passcode_problem(home, passcode, raises_code):
    """P7. Distinguishable from P2, which is the whole point of the row."""
    with raises_code(errors.NO_LOCKBOX):
        produce.Lockbox.open(path=home, passcode=passcode)


def test_opening_a_path_that_holds_no_lockbox_says_what_it_found(home, passcode, raises_code):
    """P8."""
    pathlib.Path(home).mkdir(parents=True)
    (pathlib.Path(home) / "notes.txt").write_text("this is not a keystore")

    with raises_code(errors.NO_LOCKBOX) as caught:
        produce.Lockbox.open(path=home, passcode=passcode)
    assert home in str(caught.value)
    assert "holds no keystore" in str(caught.value)


def test_opening_a_path_that_is_a_file_says_so(tmp_path, passcode, raises_code):
    """P8 again, for the mistake that actually happens: pointing at the keystore file itself."""
    where = tmp_path / "lockbox.mdb"
    where.write_bytes(b"")

    with raises_code(errors.NO_LOCKBOX) as caught:
        produce.Lockbox.open(path=str(where), passcode=passcode)
    assert "is a file" in str(caught.value)


def test_create_refuses_rather_than_making_parent_directories(tmp_path, passcode, raises_code, recovery):
    """P9. Creating parents silently is how key material ends up somewhere nobody meant."""
    nested = str(tmp_path / "absent" / "deeper" / "home")
    with raises_code(errors.NO_PARENT):
        produce.Lockbox.create(path=nested, passcode=passcode, recovery=recovery)
    assert not (tmp_path / "absent").exists()


def test_create_on_an_unwritable_path_surfaces_the_operating_system_cause(tmp_path, passcode,
                                                                         raises_code, recovery):
    """P10. heti did not decide this one, so it says who did."""
    parent = tmp_path / "readonly"
    parent.mkdir()
    parent.chmod(0o500)
    try:
        with raises_code(errors.FILESYSTEM_REFUSED) as caught:
            produce.Lockbox.create(path=str(parent / "home"), passcode=passcode, recovery=recovery)
        assert "ermission denied" in str(caught.value)
    finally:
        parent.chmod(0o700)


def test_a_home_heti_cannot_build_in_is_refused_in_the_systems_own_words(home, passcode,
                                                                        raises_code, recovery):
    """P10's real teeth. keripy will not refuse an unusable path, so heti makes the directories.

    hio's ``Filer.remake`` catches the ``OSError`` from ``makedirs`` and falls back to ``~/.keri``
    — "use alt instead should always succeed" — so ``Habery`` quietly writes key material somewhere
    the caller did not choose (@4ee64h25). heti creates the tree itself first, which both proves
    the location works and leaves hio's creation path with nothing to do. Here the home is
    perfectly writable and ``keri`` inside it is a file, which no permission bit would have caught.
    """
    pathlib.Path(home).mkdir(parents=True)
    (pathlib.Path(home) / "keri").write_text("not a directory")

    with raises_code(errors.FILESYSTEM_REFUSED) as caught:
        produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    assert "Not a directory" in str(caught.value)


def test_a_relocated_store_is_refused_and_cleaned_up_even_so(home, passcode, raises_code,
                                                             monkeypatch, recovery):
    """The tripwire behind the guard above, exercised with the guard switched off.

    Making the directories first should mean hio never reaches its fallback. That is a claim about
    somebody else's library, so heti also checks where the store *actually* landed, and this is the
    test of that check: with ``_prepare`` disabled the fallback fires for real, and heti must
    refuse rather than return a working lockbox in the wrong place. hio's fallback is pointed
    inside the home for the duration, so what it leaves behind is the caller's own directory and
    never ``~/.keri`` (@4ee64h25).
    """
    monkeypatch.setattr(lockbox, "_prepare", lambda home: None)
    pathlib.Path(home).mkdir(parents=True)
    (pathlib.Path(home) / "keri").write_text("not a directory")

    with raises_code(errors.FILESYSTEM_REFUSED) as caught:
        produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    assert "relocated" in str(caught.value)

    assert not (pathlib.Path.home() / ".keri" / "db" / lockbox.ENVIRONMENT).exists()
    assert not (pathlib.Path(home) / lockbox._FALLBACK).exists(), "the stray was left behind"


# --- P6: what is actually on disk ---

async def test_private_keys_are_nowhere_in_plaintext_but_public_ones_are(home, passcode, recovery):
    """P6. "Encrypted at rest" is true of the secrets and false of the container (@3qsuwul8).

    Measured rather than taken from documentation: walk every byte under the home and look for the
    private key that just signed. Reaching past the boundary for that key is deliberate — the API
    has no way to hand one out, which is the property being confirmed.
    """
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        facet = await box.mint(**NONE)
        aid, public = facet.aid, facet.key_state.keys[0]
        keeper = box._hby.mgr
        private = keeper.ks.pris.get(keys=public.encode(), decrypter=keeper.decrypter).qb64

    blob = b"".join(
        (pathlib.Path(root) / name).read_bytes()
        for root, _, names in os.walk(home)
        for name in names
    )
    assert private.encode() not in blob, "a private key is sitting in the clear"
    assert public.encode() in blob, "public keys are not secret, and are not hidden"
    assert aid.encode() in blob, "AIDs are not secret, and are not hidden"


# --- P5, P13, P14, P15: closing ---

async def test_using_a_facet_after_close_raises_rather_than_reopening(home, passcode, raises_code, recovery):
    """P5. A silent reopen would mean a lockbox nobody can be sure is shut."""
    box = produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    facet = await box.mint(**NONE)
    box.close()

    with raises_code(errors.LOCKBOX_CLOSED):
        facet.sign(data=b"too late")


def test_the_context_manager_closes_on_the_way_out(home, passcode, recovery):
    """P13."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        assert not box.closed
    assert box.closed


def test_the_context_manager_closes_when_the_body_raises_and_re_raises_unchanged(home, passcode, recovery):
    """P14. A failed operation must not also leak an open keystore."""
    sentinel = RuntimeError("the caller's own problem")
    with pytest.raises(RuntimeError) as caught:
        with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
            raise sentinel
    assert caught.value is sentinel
    assert box.closed


def test_closing_twice_is_a_no_op(home, passcode, recovery):
    """P15. Idempotent, because ``close`` in a ``finally`` is the normal way to call it."""
    box = produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    box.close()
    box.close()
    assert box.closed


# --- P25: two handles onto one keystore ---

async def test_a_second_lockbox_on_the_same_path_is_refused(home, passcode, raises_code, recovery):
    """P25. The hazard @3qsuwul8 exists to prevent, inside the one process where heti can see it."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        aid = (await box.mint(**NONE)).aid

        with raises_code(errors.LOCKBOX_OPEN):
            produce.Lockbox.open(path=home, passcode=passcode)

        assert box.facet(aid=aid).key_state.sn == 0, "the first handle is untouched"


def test_the_path_is_released_when_the_lockbox_closes(home, passcode, recovery):
    """P25's other half: the guard is a lifetime, not a permanent claim on a directory."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery):
        pass
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        assert box.facets() == ()


def test_the_guard_sees_through_a_differently_spelled_path(home, passcode, raises_code, recovery):
    """A second spelling of one directory is still one directory, so the guard resolves first."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery):
        with raises_code(errors.LOCKBOX_OPEN):
            produce.Lockbox.open(path=os.path.join(home, ".", ""), passcode=passcode)


# --- P25 across processes: the mechanism that replaces a convention (@43f5l56f) ---


@contextlib.contextmanager
def held(home, *, record=b"4821 imbu\n"):
    """Stand in for another program: a second descriptor holding this home's lock.

    Faithful rather than merely convenient, and the fidelity is the measured part. ``flock``
    associates a lock with the open file *description*, so two descriptors in one process conflict
    exactly as two processes do — which is precisely what POSIX record locks do **not** do, and the
    reason @43f5l56f chose one primitive over the other. The subprocess row at the end of this
    section is what proves the stand-in against a real second process, so these rows can be cheap.

    ``record`` is what the holder is taken to have written about itself, so a row can hand over a
    record that is missing, empty, oversized or nonsense without needing a program that writes one.
    """
    os.makedirs(home, exist_ok=True)
    handle = os.open(os.path.join(home, locking.RECORD), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.truncate(handle, 0)
        if record:
            os.pwrite(handle, record, 0)
        yield
    finally:
        os.close(handle)


def test_a_home_another_program_holds_is_refused(home, passcode, raises_code, recovery):
    """The point of the whole exercise. imbu's service holds a home for its own lifetime, and
    "stop the service before you run the TUI" stops being a convention (@43f5l56f)."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery):
        pass

    with held(home):
        with raises_code(errors.LOCKBOX_HELD):
            produce.Lockbox.open(path=home, passcode=passcode)


def test_a_home_another_program_holds_cannot_be_created_over_either(home, passcode, raises_code, recovery):
    """``create`` is refused for the same reason ``open`` is, and by the same claim. Two programs
    racing to build one lockbox is not a case a keystore check can catch: neither has written one
    yet, so both pass that check and only the lock decides."""
    os.makedirs(home)
    with held(home):
        with raises_code(errors.LOCKBOX_HELD):
            produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)


def test_the_refusal_names_the_program_and_its_pid(home, passcode, raises_code, recovery):
    """A refusal that cannot say who has it sends a person to ``lsof``. The holder writes its own
    name and pid down on acquiring, and this is the reader of that."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery):
        pass

    with held(home, record=b"4821 imbu\n"):
        with raises_code(errors.LOCKBOX_HELD) as caught:
            produce.Lockbox.open(path=home, passcode=passcode)
    assert "imbu (pid 4821)" in str(caught.value)


@pytest.mark.parametrize("record, why", [
    (b"", "the holder acquired the lock and has not written its record yet"),
    (b"imbu\n", "no pid, so the shape is not the one heti writes"),
    (b"4821\n", "a pid and no program"),
    (b"not-a-pid imbu\n", "where the pid belongs is not a number"),
    (b"4821 \x07\x00\x1b\n", "a name with nothing printable in it"),
    (b"9 " + b"x" * 400 + b"\n", "longer than the door admits"),
])
def test_a_record_it_cannot_read_still_refuses_and_says_less(home, passcode, raises_code,
                                                             record, why, recovery):
    """Best-effort by construction, and it degrades in the safe direction. The holder can die
    between the lock heti failed to take and the record heti went on to read, and anything at all
    can write that file — so an unreadable record costs the refusal its *name*, never its refusal.
    """
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery):
        pass

    with held(home, record=record):
        with raises_code(errors.LOCKBOX_HELD) as caught:
            produce.Lockbox.open(path=home, passcode=passcode)
    assert "another program on this machine" in str(caught.value), why


def test_a_record_that_is_not_there_at_all_still_refuses(home, passcode, raises_code, monkeypatch, recovery):
    """The record is a courtesy and the lock is the mechanism, so losing the first keeps the
    second. Reached by making the read itself fail rather than by deleting the file, because
    unlinking it is the one thing that would break the lock (see the row below)."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery):
        pass

    def refuse(*arguments, **keywords):
        raise OSError(13, "Permission denied")

    with held(home):
        monkeypatch.setattr(locking.io, "open", refuse)
        with raises_code(errors.LOCKBOX_HELD) as caught:
            produce.Lockbox.open(path=home, passcode=passcode)
    assert "another program on this machine" in str(caught.value)


def test_the_record_is_emptied_on_release_and_never_unlinked(home, passcode, recovery):
    """Unlinking is what would break this. A waiter holding a descriptor on a file heti deleted
    holds a lock on an unreachable inode, and the next opener creates a fresh file and takes a
    lock nobody else can see — two programs inside one home, believing they are alone. So the
    record is truncated rather than removed, which also stops a released home naming a dead pid.
    """
    record = pathlib.Path(home, locking.RECORD)
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery):
        assert record.read_bytes().strip(), "a holder says who it is while it holds"
    assert record.exists(), "the file survives the release"
    assert record.read_bytes() == b"", "and says nothing about whoever has gone"


def test_an_in_process_second_handle_is_still_the_in_process_refusal(home, passcode, raises_code, recovery):
    """Order matters, and this is the row that pins it. The lock alone would refuse this case too
    — two descriptors in one process conflict — but the remedies are opposites: share the handle
    you already have, versus go and stop another program. The in-process claim is asked first so
    the caller is told the true one."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery):
        with raises_code(errors.LOCKBOX_OPEN):
            produce.Lockbox.open(path=home, passcode=passcode)


def test_closing_gives_the_home_back_to_another_program(home, passcode, recovery):
    """The hold is a lifetime and not a claim on a directory — @3qsuwul8's property, now true
    across processes as well as within one."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery):
        pass
    with held(home):
        pass  # nothing else has it, so another program can take it and give it back
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        assert box.facets() == ()


def test_a_passcode_that_does_not_open_it_gives_the_home_back(home, passcode, raises_code, recovery):
    """A refusal on the way in must not leave the home held. The lock is taken before the store
    is opened, so every failure after that point unwinds through the same release."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery):
        pass
    with raises_code(errors.BAD_PASSCODE):
        produce.Lockbox.open(path=home, passcode="kjihgfedcba9876543210")

    with held(home):
        pass  # would raise if heti were still holding it


def test_a_home_heti_cannot_write_a_record_into_is_refused_by_the_filesystem(
        home, passcode, raises_code, monkeypatch, recovery):
    """Locking is not optional, so a home heti cannot take a lock in is a home heti will not open.
    Fail-closed: the alternative is opening it unlocked, which is the state this exists to stop.
    """
    def refuse(*arguments, **keywords):
        raise OSError(30, "Read-only file system")

    monkeypatch.setattr(locking.os, "open", refuse)
    with raises_code(errors.FILESYSTEM_REFUSED):
        produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)


@pytest.mark.parametrize("argv, executable, named", [
    (["/usr/local/bin/imbu", "serve"], "/usr/bin/python3", "imbu"),
    (["-c"], "/usr/bin/python3.14", "python3.14"),
    ([], "/usr/bin/python3.14", "python3.14"),
    (["-c"], "", "an unnamed program"),
])
def test_a_holder_says_what_it_is_called_or_admits_it_cannot(monkeypatch, argv, executable, named):
    """What a person actually reads, and the three ways ``sys.argv[0]`` fails to be a name.

    A console script gives one — ``heti``, or imbu's own entry point, which is the case this
    exists for. An interpreter run inline reports ``-c`` and one run interactively reports
    nothing, and neither tells a reader anything, so the interpreter stands in. An embedded
    interpreter can report neither, and then the refusal says so rather than printing a blank.
    """
    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(sys, "executable", executable)

    assert locking._program() == named


def test_closing_a_lockbox_twice_gives_the_home_back_once(home, passcode, recovery):
    """P15's other half. ``close`` is idempotent, and the hold rides on it."""
    box = produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    box.close()
    box.close()

    with held(home):
        pass  # the home came back, and the second close neither raised nor took it again


def test_releasing_a_hold_twice_is_not_an_error(home):
    """Driven straight at :class:`Claim`, because no lockbox reaches this — ``close`` returns
    early on one already shut, so the second release never happens by that road.

    It is tested anyway because it is a promise made to the caller this was built for. A service
    holding a home for its own lifetime unwinds through signal handlers, ``finally`` blocks and
    teardown hooks that do not know about one another, and a release that raised the second time
    would turn an orderly shutdown into a traceback.
    """
    os.makedirs(home)
    claim = locking.Claim(home, release=True)
    with claim:
        pass  # released once, on the way out of the block
    claim.release()  # and again, by a caller that did not know that

    with held(home):
        pass  # still given back exactly once, and nothing raised on the way


def test_a_second_process_is_refused_by_name_and_a_killed_one_leaves_nothing_behind(
        home, passcode, raises_code, recovery):
    """The row the cheap ones rest on, run against a real second process.

    It proves three things at once that nothing in-process can. A separate process is refused;
    the refusal names *that* process, by the pid the operating system gave it, which is only
    possible if the holder really did write its own record; and the hold is **kernel-released** —
    the child is killed with SIGKILL, so it runs no cleanup at all, and the home is openable
    immediately afterwards. That last is the whole reason @43f5l56f is a flock and not a file
    whose existence means locked: a service killed outright must not leave a home nobody can open.
    """
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery):
        pass

    script = (
        "import sys, time\n"
        "from heti.anchored import produce\n"
        f"box = produce.Lockbox.open(path={home!r}, passcode={passcode!r})\n"
        "print('held', flush=True)\n"
        "time.sleep(120)\n"
    )
    holder = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE, text=True)
    try:
        assert holder.stdout.readline().strip() == "held", "the child never got the lockbox open"

        with raises_code(errors.LOCKBOX_HELD) as caught:
            produce.Lockbox.open(path=home, passcode=passcode)
        assert f"(pid {holder.pid})" in str(caught.value)
    finally:
        holder.kill()
        holder.wait()

    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        assert box.facets() == (), "the kernel gave the home back with no cleanup run"


# --- P16 to P24: finding a facet ---

def test_an_empty_lockbox_reports_an_empty_tuple(home, passcode, recovery):
    """P16. Not ``None`` and not an error: having no facets yet is an ordinary state."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        assert box.facets() == ()


async def test_a_facet_is_found_by_its_aid(home, passcode, recovery):
    """P18."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        aid = (await box.mint(**NONE)).aid
        assert box.facet(aid=aid).aid == aid


async def test_an_unknown_aid_raises_and_names_it(home, passcode, raises_code, recovery):
    """P19."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        await box.mint(**NONE)
        with raises_code(errors.NO_SUCH_FACET) as caught:
            box.facet(aid="EAAAstranger_______________________________")
        assert "EAAAstranger" in str(caught.value)


async def test_a_unique_alias_finds_its_facet(home, passcode, recovery):
    """P20. An alias is a search hint over a party's own facets, and that much it may do."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        aid = (await box.mint(alias="the bank", **NONE)).aid
        assert box.facet(alias="the bank").aid == aid


async def test_an_ambiguous_alias_raises_rather_than_choosing(home, passcode, raises_code, recovery):
    """P21. An unenforced convention is not a licence to pick silently between two (@9ezdh7cn)."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        await box.mint(alias="same", **NONE)
        await box.mint(alias="same", **NONE)
        with raises_code(errors.AMBIGUOUS_ALIAS) as caught:
            box.facet(alias="same")
        assert "same" in str(caught.value)


async def test_an_alias_matching_nothing_raises(home, passcode, raises_code, recovery):
    """P22."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        await box.mint(alias="one", **NONE)
        with raises_code(errors.NO_SUCH_FACET):
            box.facet(alias="another")


def test_addressing_a_facet_by_nothing_at_all_is_a_programmer_error(home, passcode, recovery):
    """P23."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        with pytest.raises(TypeError):
            box.facet()


async def test_addressing_a_facet_two_ways_at_once_is_a_programmer_error(home, passcode, recovery):
    """P24. One addressing mode per call: an AID is an identity and an alias is a guess at one."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        aid = (await box.mint(alias="both", **NONE)).aid
        with pytest.raises(TypeError):
            box.facet(aid=aid, alias="both")


async def test_the_lookup_verbs_refuse_on_a_closed_lockbox(home, passcode, raises_code, recovery):
    """P5's reach: closing shuts the whole surface, not only the mutators (M19's row too)."""
    box = produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    aid = (await box.mint(alias="gone", **NONE)).aid
    box.close()

    with raises_code(errors.LOCKBOX_CLOSED):
        box.facets()
    with raises_code(errors.LOCKBOX_CLOSED):
        box.facet(aid=aid)
    with raises_code(errors.LOCKBOX_CLOSED):
        await box.mint(**NONE)
