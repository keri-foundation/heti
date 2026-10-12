"""Recovery code ceremonies and the session's one sitting of memory."""

import dataclasses
from pathlib import Path

from heti.anchored import produce
from heti.tui.commands import run_line
from heti.tui.session import Session

from .conftest import RECOVERY


def test_recovery_needs_an_open_lockbox_and_no_arguments(console_factory):
    session = Session(console=console_factory())
    assert run_line("recovery", session) == 2
    assert "e.state.missing.session.lockbox.f" in session.console.err.getvalue()
    assert run_line("recovery extra", session) == 2
    assert "e.input.format.command.f" in session.console.err.getvalue()


def test_create_retries_a_mismatch_then_holds_the_code(home, passcode, console_factory):
    session = Session(console=console_factory(secrets=[passcode],
                                              recovery_answers=["wrong", RECOVERY]))
    assert run_line(f"create {home}", session) == 0
    assert "That did not match. Type the code exactly as shown." in session.console.out.getvalue()
    assert session.recovery == RECOVERY
    session.close()
    assert session.recovery is None


def test_create_accepts_the_code_typed_back_the_way_a_person_copies_it(home, passcode,
                                                                       console_factory):
    """Lower case, spaces for hyphens, and an O for a zero still confirm the code shown."""
    typed = RECOVERY.replace("-", " ").lower().replace("0", "o")
    session = Session(console=console_factory(secrets=[passcode], recovery_answers=[typed]))
    assert run_line(f"create {home}", session) == 0
    assert "did not match" not in session.console.out.getvalue()
    assert session.recovery == RECOVERY
    session.close()


def test_create_retries_a_well_formed_code_that_is_not_the_one_shown(home, passcode,
                                                                     console_factory):
    """A real-looking code that is not the one on screen is a mismatch, not a confirmation."""
    other = "ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ"
    session = Session(console=console_factory(secrets=[passcode],
                                              recovery_answers=[other, RECOVERY]))
    assert run_line(f"create {home}", session) == 0
    assert "That did not match." in session.console.out.getvalue()
    session.close()


def test_create_refuses_three_mismatches_before_writing(home, passcode, console_factory):
    session = Session(console=console_factory(secrets=[passcode],
                                              recovery_answers=["one", "two", "three"]))
    assert run_line(f"create {home}", session) == 2
    assert "e.input.missing.confirmation.recovery-code.f" in session.console.err.getvalue()
    assert not Path(home).exists()


def test_create_refuses_an_unanswered_confirmation(home, passcode, console_factory):
    session = Session(console=console_factory(secrets=[passcode], recovery_answers=[]))
    assert run_line(f"create {home}", session) == 2
    assert "e.input.missing.confirmation.recovery-code.f" in session.console.err.getvalue()
    assert not Path(home).exists()


def test_open_does_not_prompt_for_code_but_mint_does(home, passcode, console_factory):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=RECOVERY):
        pass
    prompts = []
    session = Session(console=console_factory(secrets=[passcode], prompts=prompts))
    assert run_line(f"open {home}", session) == 0
    assert prompts == ["Passcode: "]
    assert session.recovery is None
    assert run_line("mint --alias mine --no-witnesses", session) == 0
    assert prompts == ["Passcode: ", "Recovery code: "]
    assert session.recovery == RECOVERY
    assert run_line("mint --alias mine-two --no-witnesses", session) == 0
    assert prompts == ["Passcode: ", "Recovery code: "]
    session.close()


def test_opening_another_lockbox_drops_the_held_code(tmp_path, passcode, console_factory):
    first, second = str(tmp_path / "first"), str(tmp_path / "second")
    with produce.Lockbox.create(path=first, passcode=passcode, recovery=RECOVERY):
        pass
    with produce.Lockbox.create(path=second, passcode=passcode, recovery=RECOVERY):
        pass
    session = Session(console=console_factory(secrets=[passcode, passcode]))
    assert run_line(f"open {first}", session) == 0
    session.recovery = RECOVERY
    assert run_line(f"open {second}", session) == 0
    assert session.recovery is None
    session.close()


def test_a_wrong_prompted_code_is_not_held(home, passcode, console_factory):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=RECOVERY):
        pass
    prompts = []
    wrong = ("0" if RECOVERY[0] != "0" else "1") + RECOVERY[1:]
    session = Session(console=console_factory(secrets=[passcode], prompts=prompts,
                                              recovery_secret=wrong))
    assert run_line(f"open {home}", session) == 0
    assert run_line("mint --alias mine --no-witnesses", session) == 2
    assert session.recovery is None
    assert "e.id.invalid.recovery-code.f" in session.console.err.getvalue()
    assert prompts == ["Passcode: ", "Recovery code: "]
    session.close()


def test_backup_keeps_a_held_code_and_names_the_boundary(home, passcode, tmp_path,
                                                          console_factory):
    session = Session(console=console_factory(secrets=[passcode, passcode]))
    assert run_line(f"create {home}", session) == 0
    archive = tmp_path / "copy.zip"
    assert run_line(f"backup {archive}", session) == 0
    assert session.recovery == RECOVERY
    assert ("The archive does not contain the recovery code. Keep the archive and code apart.\n"
            in session.console.out.getvalue())
    session.close()


def test_restore_names_the_need_for_the_code(home, passcode, tmp_path, console_factory):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=RECOVERY):
        pass
    archive = str(tmp_path / "copy.zip")
    produce.Lockbox.back_up(path=home, passcode=passcode, archive=archive)
    session = Session(console=console_factory(secrets=[passcode]))
    assert run_line(f"restore {archive} {tmp_path / 'back'}", session) == 0
    assert "The restored lockbox needs its recovery code to mint, rotate, or abandon.\n" in (
        session.console.out.getvalue())


def test_recovery_verb_refuses_a_second_code(home, passcode, console_factory):
    box = produce.Lockbox.create(path=home, passcode=passcode, recovery=RECOVERY)
    session = Session(console=console_factory(), lockbox=box)
    assert run_line("recovery", session) == 2
    assert "e.state.conflict.lockbox.recovery-code.f" in session.console.err.getvalue()
    session.close()


def test_recovery_verb_migrates_an_old_lockbox(tmp_path, passcode, console_factory):
    source = Path(__file__).parents[1] / "fixtures/legacy/lockbox-before-34is.zip"
    home = str(tmp_path / "old")
    produce.Lockbox.restore(archive=str(source), path=home, secret=passcode)
    box = produce.Lockbox.open(path=home, passcode=passcode)
    session = Session(console=console_factory(), lockbox=box)
    assert run_line("recovery", session) == 0
    assert session.recovery == RECOVERY
    assert ("This lockbox now has a recovery code. Each existing identifier is still "
            "not split until you rotate it once with the code.\n") in (
        session.console.out.getvalue())
    session.close()


def test_recovery_verb_leaves_an_unconfirmed_legacy_lockbox_alone(
    tmp_path, passcode, console_factory,
):
    source = Path(__file__).parents[1] / "fixtures/legacy/lockbox-before-34is.zip"
    home = str(tmp_path / "old")
    produce.Lockbox.restore(archive=str(source), path=home, secret=passcode)
    box = produce.Lockbox.open(path=home, passcode=passcode)
    session = Session(console=console_factory(recovery_answers=["no"] * 3), lockbox=box)
    assert run_line("recovery", session) == 2
    assert "e.input.missing.confirmation.recovery-code.legacy.f" in (
        session.console.err.getvalue())
    assert box.has_recovery is False
    session.close()


def test_whois_names_an_identifier_that_is_not_split(tmp_path, passcode, console_factory):
    source = Path(__file__).parents[1] / "fixtures/legacy/lockbox-before-34is.zip"
    home = str(tmp_path / "old")
    produce.Lockbox.restore(archive=str(source), path=home, secret=passcode)
    box = produce.Lockbox.open(path=home, passcode=passcode)
    session = Session(console=console_factory(), lockbox=box)
    assert run_line("whois old", session) == 0
    assert ("not split: its next key can still be derived from this lockbox; "
            "rotate it once to fix that.\n") in (
        session.console.out.getvalue())
    session.close()


def test_input_ending_at_the_recovery_prompt_is_a_coded_refusal(home, passcode, console_factory):
    """Found by the hostile pass on #41: end of input where the code is asked for is the coded
    refusal, not an EOFError escaping the command."""
    produce.Lockbox.create(path=home, passcode=passcode, recovery=RECOVERY).close()

    def no_more_input(prompt):
        raise EOFError

    session = Session(console=console_factory(answers=[], secrets=[passcode]))
    assert run_line(f"open {home}", session) == 0
    session.console = dataclasses.replace(session.console, ask_secret=no_more_input)
    assert run_line("mint --no-witnesses", session) == 2
    assert "e.state.missing.recovery-code.f" in session.console.err.getvalue()
    session.close()
