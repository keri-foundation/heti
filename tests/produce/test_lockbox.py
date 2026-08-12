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

import os
import pathlib
import subprocess
import sys

import pytest

from heti.anchored import produce
from heti.anchored.produce import errors, lockbox

NONE = dict(witnesses=(), toad=0)
"""No witnesses, threshold nil: the one posture that completes with no network at all."""


# --- P1, P4, P26: create and reopen ---

async def test_a_lockbox_reopens_with_the_same_facets(home, passcode):
    """P1. The whole point of persistence: the same AIDs, still able to sign and to rotate."""
    with produce.Lockbox.create(path=home, passcode=passcode) as box:
        first = await box.mint(alias="work", **NONE)
        aid = first.aid
        signature = first.sign(data=b"before the close")

    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        again = box.facet(aid=aid)
        assert again.aid == aid
        assert again.alias == "work"
        assert again.key_state.sn == 0
        assert again.sign(data=b"before the close") == signature, "the same key, still here"
        await again.rotate()
        assert again.key_state.sn == 1


async def test_creating_over_an_existing_lockbox_is_refused(home, passcode, raises_code):
    """P4. Key material is never clobbered, and the refusal costs the existing box nothing."""
    with produce.Lockbox.create(path=home, passcode=passcode) as box:
        aid = (await box.mint(**NONE)).aid

    with raises_code(errors.LOCKBOX_EXISTS):
        produce.Lockbox.create(path=home, passcode=passcode)

    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        assert [facet.aid for facet in box.facets()] == [aid]


def test_a_lockbox_reopens_after_an_unclean_close(home, passcode):
    """P26. LMDB is crash-consistent, so heti invents no repair step and offers no recovery verb.

    Unclean means unclean: a child process mints a facet and then stops at ``os._exit``, with no
    ``close``, no ``atexit`` and no flush.
    """
    script = (
        "import asyncio\n"
        "from heti.anchored import produce\n"
        f"box = produce.Lockbox.create(path={home!r}, passcode={passcode!r})\n"
        "print(asyncio.run(box.mint(alias='abrupt', witnesses=(), toad=0)).aid)\n"
        "import os, sys; sys.stdout.flush(); os._exit(0)\n"
    )
    finished = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    assert finished.returncode == 0, finished.stderr
    aid = finished.stdout.strip().splitlines()[-1]

    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        assert box.facet(aid=aid).alias == "abrupt"


# --- P2, P3, P11, P12: the passcode ---

async def test_the_wrong_passcode_opens_nothing(home, passcode, raises_code):
    """P2. keripy's own ``AuthError`` shape, surfaced as heti's code."""
    with produce.Lockbox.create(path=home, passcode=passcode) as box:
        await box.mint(**NONE)

    with raises_code(errors.BAD_PASSCODE):
        produce.Lockbox.open(path=home, passcode="kjihgfedcba9876543210")


async def test_an_empty_passcode_fails_the_same_way_as_a_wrong_one(home, passcode, raises_code):
    """P3. One leaf, because from outside they are one fact: this passcode does not open this box.

    Distinguishing "too short" from "wrong" on open would tell an attacker which half of a guess
    was right (@60sgyvuq).
    """
    with produce.Lockbox.create(path=home, passcode=passcode) as box:
        await box.mint(**NONE)

    with raises_code(errors.BAD_PASSCODE):
        produce.Lockbox.open(path=home, passcode="")


def test_a_passcode_below_the_floor_is_refused_before_anything_is_written(home, raises_code):
    """P11. On *create* the floor is a refusal to build something weak, so it has its own code."""
    with raises_code(errors.SHORT_PASSCODE):
        produce.Lockbox.create(path=home, passcode="tooshort")
    assert not pathlib.Path(home).exists(), "the refusal touched the filesystem"


@pytest.mark.parametrize("bad", [b"0123456789abcdefghijk", None, 12345, ["a"]])
def test_a_passcode_of_the_wrong_type_is_a_programmer_error(home, bad):
    """P12. A contract violation is a ``TypeError``, never a wire-facing code (@cohnne)."""
    with pytest.raises(TypeError):
        produce.Lockbox.create(path=home, passcode=bad)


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


def test_create_refuses_rather_than_making_parent_directories(tmp_path, passcode, raises_code):
    """P9. Creating parents silently is how key material ends up somewhere nobody meant."""
    nested = str(tmp_path / "absent" / "deeper" / "home")
    with raises_code(errors.NO_PARENT):
        produce.Lockbox.create(path=nested, passcode=passcode)
    assert not (tmp_path / "absent").exists()


def test_create_on_an_unwritable_path_surfaces_the_operating_system_cause(tmp_path, passcode,
                                                                         raises_code):
    """P10. heti did not decide this one, so it says who did."""
    parent = tmp_path / "readonly"
    parent.mkdir()
    parent.chmod(0o500)
    try:
        with raises_code(errors.FILESYSTEM_REFUSED) as caught:
            produce.Lockbox.create(path=str(parent / "home"), passcode=passcode)
        assert "ermission denied" in str(caught.value)
    finally:
        parent.chmod(0o700)


def test_a_home_heti_cannot_build_in_is_refused_in_the_systems_own_words(home, passcode,
                                                                        raises_code):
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
        produce.Lockbox.create(path=home, passcode=passcode)
    assert "Not a directory" in str(caught.value)


def test_a_relocated_store_is_refused_and_cleaned_up_even_so(home, passcode, raises_code,
                                                             monkeypatch):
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
        produce.Lockbox.create(path=home, passcode=passcode)
    assert "relocated" in str(caught.value)

    assert not (pathlib.Path.home() / ".keri" / "db" / lockbox.ENVIRONMENT).exists()
    assert not (pathlib.Path(home) / lockbox._FALLBACK).exists(), "the stray was left behind"


# --- P6: what is actually on disk ---

async def test_private_keys_are_nowhere_in_plaintext_but_public_ones_are(home, passcode):
    """P6. "Encrypted at rest" is true of the secrets and false of the container (@3qsuwul8).

    Measured rather than taken from documentation: walk every byte under the home and look for the
    private key that just signed. Reaching past the boundary for that key is deliberate — the API
    has no way to hand one out, which is the property being confirmed.
    """
    with produce.Lockbox.create(path=home, passcode=passcode) as box:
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

async def test_using_a_facet_after_close_raises_rather_than_reopening(home, passcode, raises_code):
    """P5. A silent reopen would mean a lockbox nobody can be sure is shut."""
    box = produce.Lockbox.create(path=home, passcode=passcode)
    facet = await box.mint(**NONE)
    box.close()

    with raises_code(errors.LOCKBOX_CLOSED):
        facet.sign(data=b"too late")


def test_the_context_manager_closes_on_the_way_out(home, passcode):
    """P13."""
    with produce.Lockbox.create(path=home, passcode=passcode) as box:
        assert not box.closed
    assert box.closed


def test_the_context_manager_closes_when_the_body_raises_and_re_raises_unchanged(home, passcode):
    """P14. A failed operation must not also leak an open keystore."""
    sentinel = RuntimeError("the caller's own problem")
    with pytest.raises(RuntimeError) as caught:
        with produce.Lockbox.create(path=home, passcode=passcode) as box:
            raise sentinel
    assert caught.value is sentinel
    assert box.closed


def test_closing_twice_is_a_no_op(home, passcode):
    """P15. Idempotent, because ``close`` in a ``finally`` is the normal way to call it."""
    box = produce.Lockbox.create(path=home, passcode=passcode)
    box.close()
    box.close()
    assert box.closed


# --- P25: two handles onto one keystore ---

async def test_a_second_lockbox_on_the_same_path_is_refused(home, passcode, raises_code):
    """P25. The hazard @3qsuwul8 exists to prevent, inside the one process where heti can see it."""
    with produce.Lockbox.create(path=home, passcode=passcode) as box:
        aid = (await box.mint(**NONE)).aid

        with raises_code(errors.LOCKBOX_OPEN):
            produce.Lockbox.open(path=home, passcode=passcode)

        assert box.facet(aid=aid).key_state.sn == 0, "the first handle is untouched"


def test_the_path_is_released_when_the_lockbox_closes(home, passcode):
    """P25's other half: the guard is a lifetime, not a permanent claim on a directory."""
    with produce.Lockbox.create(path=home, passcode=passcode):
        pass
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        assert box.facets() == ()


def test_the_guard_sees_through_a_differently_spelled_path(home, passcode, raises_code):
    """A second spelling of one directory is still one directory, so the guard resolves first."""
    with produce.Lockbox.create(path=home, passcode=passcode):
        with raises_code(errors.LOCKBOX_OPEN):
            produce.Lockbox.open(path=os.path.join(home, ".", ""), passcode=passcode)


# --- P16 to P24: finding a facet ---

def test_an_empty_lockbox_reports_an_empty_tuple(home, passcode):
    """P16. Not ``None`` and not an error: having no facets yet is an ordinary state."""
    with produce.Lockbox.create(path=home, passcode=passcode) as box:
        assert box.facets() == ()


async def test_a_facet_is_found_by_its_aid(home, passcode):
    """P18."""
    with produce.Lockbox.create(path=home, passcode=passcode) as box:
        aid = (await box.mint(**NONE)).aid
        assert box.facet(aid=aid).aid == aid


async def test_an_unknown_aid_raises_and_names_it(home, passcode, raises_code):
    """P19."""
    with produce.Lockbox.create(path=home, passcode=passcode) as box:
        await box.mint(**NONE)
        with raises_code(errors.NO_SUCH_FACET) as caught:
            box.facet(aid="EAAAstranger_______________________________")
        assert "EAAAstranger" in str(caught.value)


async def test_a_unique_alias_finds_its_facet(home, passcode):
    """P20. An alias is a search hint over a party's own facets, and that much it may do."""
    with produce.Lockbox.create(path=home, passcode=passcode) as box:
        aid = (await box.mint(alias="the bank", **NONE)).aid
        assert box.facet(alias="the bank").aid == aid


async def test_an_ambiguous_alias_raises_rather_than_choosing(home, passcode, raises_code):
    """P21. An unenforced convention is not a licence to pick silently between two (@9ezdh7cn)."""
    with produce.Lockbox.create(path=home, passcode=passcode) as box:
        await box.mint(alias="same", **NONE)
        await box.mint(alias="same", **NONE)
        with raises_code(errors.AMBIGUOUS_ALIAS) as caught:
            box.facet(alias="same")
        assert "same" in str(caught.value)


async def test_an_alias_matching_nothing_raises(home, passcode, raises_code):
    """P22."""
    with produce.Lockbox.create(path=home, passcode=passcode) as box:
        await box.mint(alias="one", **NONE)
        with raises_code(errors.NO_SUCH_FACET):
            box.facet(alias="another")


def test_addressing_a_facet_by_nothing_at_all_is_a_programmer_error(home, passcode):
    """P23."""
    with produce.Lockbox.create(path=home, passcode=passcode) as box:
        with pytest.raises(TypeError):
            box.facet()


async def test_addressing_a_facet_two_ways_at_once_is_a_programmer_error(home, passcode):
    """P24. One addressing mode per call: an AID is an identity and an alias is a guess at one."""
    with produce.Lockbox.create(path=home, passcode=passcode) as box:
        aid = (await box.mint(alias="both", **NONE)).aid
        with pytest.raises(TypeError):
            box.facet(aid=aid, alias="both")


async def test_the_lookup_verbs_refuse_on_a_closed_lockbox(home, passcode, raises_code):
    """P5's reach: closing shuts the whole surface, not only the mutators (M19's row too)."""
    box = produce.Lockbox.create(path=home, passcode=passcode)
    aid = (await box.mint(alias="gone", **NONE)).aid
    box.close()

    with raises_code(errors.LOCKBOX_CLOSED):
        box.facets()
    with raises_code(errors.LOCKBOX_CLOSED):
        box.facet(aid=aid)
    with raises_code(errors.LOCKBOX_CLOSED):
        await box.mint(**NONE)
