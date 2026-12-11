"""V5's screens: `backup` writes one encrypted archive, `restore` says what it cannot promise.

Real lockboxes in tmp paths and no network at all — witnessless mint, exactly as
``test_lifecycle.py`` arranges it, because what is under test here is what a person reads.

Two things are peculiar to this pair and are what most of the file is about. `backup` **closes
the lockbox** the session has open, because a coherent copy is only possible when nobody is
inside it, and then opens it again; so the session's own state is part of the screen's contract
rather than an implementation detail. And `restore` leaves the session alone entirely, because
what it produces is a lockbox on disk and the secret that opened the archive is not necessarily
the passcode that opens the lockbox.
"""

from .conftest import RECOVERY

import pathlib
import re

from heti.anchored import produce
from heti.tui.commands import COMMANDS, help_text, run_line
from heti.tui.session import Session

NONE = dict(witnesses=(), toad=0)


def _session(console_factory, box=None, **kwargs):
    session = Session(console=console_factory(**kwargs))
    session.lockbox = box
    return session


def _run(line, session):
    status = run_line(line, session)
    return status, session.console.out.getvalue(), session.console.err.getvalue()


def _furnished(home, passcode):
    """A lockbox with one identifier in it, closed — the thing a person would back up."""
    import asyncio

    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        asyncio.run(box.mint(alias="work", **NONE))
    return home


# --- the shapes, refused before anything is opened or written ---


def test_both_verbs_are_on_the_command_surface(console_factory):
    assert "backup" in COMMANDS and "restore" in COMMANDS
    assert "backup <path>" in help_text()
    assert "restore <archive> <path>" in help_text()


def test_backup_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run("backup /tmp/nowhere.zip", _session(console_factory))
    assert status == 2
    assert "e.state.missing.session.lockbox.f" in err


def test_backup_wants_exactly_one_path(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        for line in ("backup", "backup one two"):
            status, _, err = _run(line, _session(console_factory, box))
            assert status == 2, line
            assert "backup <path>" in err


def test_restore_wants_exactly_two_paths(console_factory):
    for line in ("restore", "restore one", "restore one two three"):
        status, _, err = _run(line, _session(console_factory))
        assert status == 2, line
        assert "restore <archive> <path>" in err


def test_backup_refuses_a_flag_it_does_not_have(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        status, _, err = _run("backup /tmp/x.zip --quietly", _session(console_factory, box))
        assert status == 2
        assert "e.input.format.command.f" in err


# --- backup: the archive, and what the screen says about it ---


def test_backup_writes_the_archive_and_says_where_it_went_and_how_big(home, passcode, tmp_path,
                                                                      console_factory):
    where = str(tmp_path / "lockbox.zip")
    _furnished(home, passcode)
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        session = _session(console_factory, box, secrets=[passcode])
        status, out, err = _run(f"backup {where}", session)

    assert status == 0, err
    assert pathlib.Path(where).is_file()
    assert where in out
    assert str(pathlib.Path(where).stat().st_size) in out.replace(",", "")
    assert "AES-256" in out


def test_backup_asks_for_the_passcode_without_echoing_it(home, passcode, tmp_path,
                                                          console_factory):
    """A passcode is asked for through the seam that does not echo, and never through `ask`."""
    prompts = []
    _furnished(home, passcode)
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        session = _session(console_factory, box, secrets=[passcode], prompts=prompts)
        status, out, _ = _run(f"backup {tmp_path / 'a.zip'}", session)

    assert status == 0
    assert prompts == ["Passcode: "]
    assert passcode not in out


def test_backup_keys_the_archive_by_the_passcode_and_says_so(home, passcode, tmp_path,
                                                             console_factory):
    """@0sp4ygs0: one secret to lose rather than two, and the screen says which one it is."""
    where = str(tmp_path / "lockbox.zip")
    _furnished(home, passcode)
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        _run(f"backup {where}", _session(console_factory, box, secrets=[passcode]))

    restored = produce.Lockbox.restore(archive=where, path=str(tmp_path / "back"),
                                       secret=passcode)
    assert restored.files


def test_backup_takes_a_separate_secret_without_echoing_it_either(home, passcode, tmp_path,
                                                                  console_factory):
    """A secret is asked for rather than typed on the line, because a line goes into history."""
    prompts = []
    where = str(tmp_path / "lockbox.zip")
    chosen = "zyxwvutsrqponmlkjihgf"  # a secret in the passcode's format (@58jdqk6c)
    _furnished(home, passcode)
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        session = _session(console_factory, box, secrets=[passcode, chosen], prompts=prompts)
        status, out, err = _run(f"backup {where} --secret", session)

    assert status == 0, err
    assert prompts == ["Passcode: ", "A secret for the backup: "]
    assert chosen not in out and passcode not in out
    assert produce.Lockbox.restore(archive=where, path=str(tmp_path / "back"),
                                   secret=chosen).files


def test_backup_refuses_a_path_that_is_taken_unless_force_says_otherwise(home, passcode, tmp_path,
                                                                         console_factory):
    where = tmp_path / "lockbox.zip"
    where.write_bytes(b"somebody else's backup")
    _furnished(home, passcode)

    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        session = _session(console_factory, box, secrets=[passcode])
        status, _, err = _run(f"backup {where}", session)
        assert status == 2
        assert "e.state.conflict.archive.f" in err
        assert "--force" in err
        assert where.read_bytes() == b"somebody else's backup"
        assert session.lockbox is not None, "a refusal leaves the lockbox open"

        session = _session(console_factory, session.lockbox, secrets=[passcode])
        status, _, err = _run(f"backup {where} --force", session)
        assert status == 0, err
        assert where.read_bytes() != b"somebody else's backup"
        session.lockbox.close()


def test_backup_says_it_shut_the_lockbox_and_leaves_it_open_again(home, passcode, tmp_path,
                                                                  console_factory):
    """The session's own state is part of this screen's contract, so it is on the screen."""
    _furnished(home, passcode)
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        session = _session(console_factory, box, secrets=[passcode])
        status, out, err = _run(f"backup {tmp_path / 'a.zip'}", session)

    assert status == 0, err
    assert "closed" in out and "open again" in out
    assert session.lockbox is not None and not session.lockbox.closed
    assert session.lockbox is not box, "the old handle is gone, and the screen says why"
    assert session.lockbox.facet(alias="work")
    session.lockbox.close()


def test_backup_keeps_the_identifier_you_were_acting_as(home, passcode, tmp_path,
                                                        console_factory):
    """Closing the lockbox to copy it must not quietly cost a person their chosen capacity."""
    _furnished(home, passcode)
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        session = _session(console_factory, box, secrets=[passcode])
        assert run_line("use work", session) == 0
        aid = session.active.aid
        assert run_line(f"backup {tmp_path / 'a.zip'}", session) == 0

    assert session.active is not None
    assert session.active.aid == aid
    assert session.acting() == "work"
    session.lockbox.close()


def test_a_wrong_passcode_writes_nothing_and_leaves_the_lockbox_shut(home, passcode, tmp_path,
                                                                     console_factory):
    """The lockbox was shut so the copy could be coherent, and the passcode that would reopen it
    is the one that has just turned out not to work — so the refusal's own remedy is the way back."""
    where = tmp_path / "lockbox.zip"
    _furnished(home, passcode)
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        session = _session(console_factory, box, secrets=["kjihgfedcba9876543210"])
        status, _, err = _run(f"backup {where}", session)

    assert status == 2
    assert "e.id.invalid.passcode.f" in err
    assert "`open" in err
    assert not where.exists()
    assert session.lockbox is None and session.active is None


def test_a_secret_not_in_the_passcode_s_form_is_refused_in_the_user_register(home, passcode, tmp_path,
                                                                  console_factory):
    _furnished(home, passcode)
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        session = _session(console_factory, box, secrets=[passcode, "short"])
        status, _, err = _run(f"backup {tmp_path / 'a.zip'} --secret", session)

    assert status == 2
    assert "e.input.format.secret.f" in err
    assert "21" in err
    assert not (tmp_path / "a.zip").exists()
    if session.lockbox is not None:
        session.lockbox.close()


# --- restore: what came back, and what it could not promise ---


def test_restore_asks_for_the_secret_without_echoing_it(home, passcode, tmp_path,
                                                         console_factory):
    prompts = []
    where = str(tmp_path / "lockbox.zip")
    _furnished(home, passcode)
    produce.Lockbox.back_up(path=home, passcode=passcode, archive=where)

    session = _session(console_factory, secrets=[passcode], prompts=prompts)
    status, out, err = _run(f"restore {where} {tmp_path / 'back'}", session)

    assert status == 0, err
    assert len(prompts) == 1 and "ecret" in prompts[0]
    assert passcode not in out


def test_restore_produces_a_lockbox_and_names_the_command_that_opens_it(home, passcode, tmp_path,
                                                                        console_factory):
    where = str(tmp_path / "lockbox.zip")
    target = str(tmp_path / "back")
    _furnished(home, passcode)
    produce.Lockbox.back_up(path=home, passcode=passcode, archive=where)

    status, out, err = _run(f"restore {where} {target}",
                            _session(console_factory, secrets=[passcode]))
    assert status == 0, err
    assert target in out
    assert f"`open {target}`" in out

    with produce.Lockbox.open(path=target, passcode=passcode) as box:
        assert box.facet(alias="work")


def test_restore_leaves_an_open_lockbox_alone_and_says_so(home, passcode, tmp_path,
                                                          console_factory):
    """One lockbox at a time is the session model, and a restore does not change which one."""
    where = str(tmp_path / "lockbox.zip")
    _furnished(home, passcode)
    produce.Lockbox.back_up(path=home, passcode=passcode, archive=where)

    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        session = _session(console_factory, box, secrets=[passcode])
        status, out, err = _run(f"restore {where} {tmp_path / 'back'}", session)
        assert status == 0, err
        assert "did not change" in out
        assert session.lockbox is box and not box.closed


def test_restore_with_nothing_to_re_resolve_says_that_rather_than_nothing(home, passcode,
                                                                          tmp_path,
                                                                          console_factory):
    where = str(tmp_path / "lockbox.zip")
    _furnished(home, passcode)
    produce.Lockbox.back_up(path=home, passcode=passcode, archive=where)

    status, out, err = _run(f"restore {where} {tmp_path / 'back'}",
                            _session(console_factory, secrets=[passcode]))
    assert status == 0, err
    assert "nothing" in out.lower()


def test_restore_refuses_over_an_existing_lockbox_in_the_user_register(home, passcode, tmp_path,
                                                                       console_factory):
    where = str(tmp_path / "lockbox.zip")
    _furnished(home, passcode)
    produce.Lockbox.back_up(path=home, passcode=passcode, archive=where)

    status, _, err = _run(f"restore {where} {home}",
                          _session(console_factory, secrets=[passcode]))
    assert status == 2
    assert "e.state.conflict.lockbox.exists.f" in err
    assert "identifier" in err or "keys" in err, "the user register, not the library's"


def test_restore_with_the_wrong_secret_is_refused_in_the_user_register(home, passcode, tmp_path,
                                                                       console_factory):
    where = str(tmp_path / "lockbox.zip")
    _furnished(home, passcode)
    produce.Lockbox.back_up(path=home, passcode=passcode, archive=where)

    status, _, err = _run(f"restore {where} {tmp_path / 'back'}",
                          _session(console_factory, secrets=["kjihgfedcba9876543210"]))
    assert status == 2
    assert "e.id.invalid.secret.f" in err
    assert "`restore" in err
    assert not (tmp_path / "back").exists()


def test_restore_of_something_that_is_not_a_backup_is_refused_in_the_user_register(tmp_path,
                                                                                    passcode,
                                                                                    console_factory
                                                                                    ):
    where = tmp_path / "notes.txt"
    where.write_text("this was never a backup")
    status, _, err = _run(f"restore {where} {tmp_path / 'back'}",
                          _session(console_factory, secrets=[passcode]))
    assert status == 2
    assert "e.input.format.archive.f" in err


# --- both screens under the standing rendering rules ---


def _steady(text: str) -> str:
    """One screen with what cannot repeat taken out: the run's own path, and its own numbers."""
    return re.sub(r"[\d,]+", "#", text.replace("True", "False"))


def test_the_backup_screen_says_the_same_thing_with_and_without_colour(home, passcode, tmp_path,
                                                                       console_factory,
                                                                       assert_plain_parity):
    _furnished(home, passcode)

    def render(color):
        target = tmp_path / f"lockbox-{color}.zip"
        with produce.Lockbox.open(path=home, passcode=passcode) as box:
            session = _session(console_factory, box, color=color, secrets=[passcode])
            assert run_line(f"backup {target}", session) == 0
            session.lockbox.close()
        return session.console.out.getvalue()

    # Two renderings of one screen are two archives, so the path and the byte count differ by
    # construction; the colour is what is under test and the digits are not.
    plain = assert_plain_parity(render, normalize=_steady)
    assert plain.startswith("Backed up to ")


def test_the_restore_screen_says_the_same_thing_with_and_without_colour(home, passcode, tmp_path,
                                                                        console_factory,
                                                                        assert_plain_parity):
    where = str(tmp_path / "lockbox.zip")
    _furnished(home, passcode)
    produce.Lockbox.back_up(path=home, passcode=passcode, archive=where)

    def render(color):
        target = tmp_path / f"back-{color}"
        session = _session(console_factory, color=color, secrets=[passcode])
        assert run_line(f"restore {where} {target}", session) == 0
        return session.console.out.getvalue()

    plain = assert_plain_parity(render, normalize=_steady)
    assert plain.startswith("Restored to ")
