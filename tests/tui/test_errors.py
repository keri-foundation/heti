"""U3: the TUI's error registry and the one renderer every failure leaves through."""

import re

from heti.anchored.produce import errors as produce_errors
from heti.tui import errors, register
from heti.tui.style import Style


def _lines(rendered: str) -> list[str]:
    return rendered.splitlines()


# --- U3.1: the golden shape, in color and in plain, with the strip property ---

def test_a_permanent_error_renders_code_title_retryability_and_hint(assert_plain_parity):
    error = errors.NO_LOCKBOX_OPEN()
    plain = assert_plain_parity(lambda color: errors.render_error(error, Style(color)))
    assert plain == (
        "ERROR  e.state.missing.session.lockbox.f\n"
        "  No lockbox is open, so there is nothing for that command to work with.\n"
        "  Retrying will not help: this condition is permanent.\n"
        "  Open one with `open <path>`, or make a new one with `create <path>`.\n"
    )


def test_the_colored_banner_paints_only_the_word_error():
    rendered = errors.render_error(errors.NO_LOCKBOX_OPEN(), Style(enabled=True))
    assert rendered.startswith("\x1b[1;31mERROR\x1b[0m  e.state.missing.session.lockbox.f\n")


# --- U3.2: retryability comes from the code's own disposition ---

def test_a_retryable_error_invites_the_retry():
    error = produce_errors.OOBI_UNANSWERED(oobi="http://x", cause="timeout")
    rendered = errors.render_error(error, Style(enabled=False))
    assert "  Retrying may help: this condition is transient.\n" in rendered
    assert "permanent" not in rendered


# --- U3.3: detail appears once, and only when it says more than the title ---

def test_a_detail_that_matches_the_title_is_not_said_twice():
    rendered = errors.render_error(errors.NO_LOCKBOX_OPEN(), Style(enabled=False))
    title = "No lockbox is open, so there is nothing for that command to work with."
    assert rendered.count(title) == 1


def test_a_detail_that_says_more_is_shown_after_the_title():
    error = errors.UNKNOWN_COMMAND(verb="frob")
    lines = _lines(errors.render_error(error, Style(enabled=False)))
    assert lines[1] == "  That is not a command I know, so I did nothing."
    assert lines[2] == "  I don't know the command frob."


# --- U3.4: no hint line when a code carries no hint ---

def test_an_error_without_a_hint_renders_no_hint_line():
    # A code that carries no hint AND has no entry in the register, which is what leaves the
    # renderer with nothing to put on a last line. ALREADY_REVOKED stood here until the
    # multisig ceremonies made it person-reachable and it was given prose of its own.
    error = produce_errors.DIRECT_REGISTRY_CONFLICT(said="S", regid="R")
    lines = _lines(errors.render_error(error, Style(enabled=False)))
    assert lines[-1] == "  Retrying will not help: this condition is permanent."


# --- U3.5: the register change — a library refusal, in the words a person uses ---

def test_a_library_refusal_is_reworded_for_the_person_who_hit_it(assert_plain_parity):
    # The library tells a developer this lockbox holds no facet like that; a screen says it
    # knows no identifier by that name. Same refusal, same code, the reader's own words.
    error = produce_errors.NO_SUCH_FACET(addressed="answering to marta")
    plain = assert_plain_parity(lambda color: errors.render_error(error, Style(color)))
    assert plain == (
        "ERROR  e.state.missing.facet.f\n"
        "  I don't know any identifier by that name.\n"
        "  This lockbox holds no identifier answering to marta.\n"
        "  Retrying will not help: this condition is permanent.\n"
        "  `identifiers` lists your own, `contacts` lists everybody else's, and `find <text>` "
        "searches both.\n"
    )
    # The code itself keeps the theory word and is right to: a code is API surface, matched by
    # prefix and never read aloud. Every line under it is prose, and none of it says facet.
    assert "facet" not in "".join(_lines(plain)[1:])


def test_the_code_line_and_the_retryability_line_are_never_the_tuis_to_reword():
    # Both come from the code itself rather than from any prose, so a reworded transient
    # refusal still says a retry may help, under its own unchanged code.
    error = produce_errors.OOBI_UNANSWERED(oobi="http://witness.example/oobi", cause="ConnectError")
    rendered = errors.render_error(error, Style(enabled=False))
    assert rendered.startswith("ERROR  e.env.oobi.timeout.r\n")
    assert "  Retrying may help: this condition is transient.\n" in rendered
    assert "The address you gave me didn't answer" in rendered


def test_a_rewording_with_no_detail_of_its_own_says_its_sentence_once():
    rendered = errors.render_error(produce_errors.BAD_PASSCODE(), Style(enabled=False))
    title = register.REGISTER["e.id.invalid.passcode.f"].title
    assert rendered.count(title) == 1


def test_an_untranslated_library_code_still_renders_the_librarys_own_sentence():
    # Degrading, not failing: a code the table has no entry for keeps the library's prose,
    # which is complete and correct even where it is not person-facing.
    error = produce_errors.GRANT_SIG_MISMATCH(aid="ESENDER")
    rendered = errors.render_error(error, Style(enabled=False))
    assert error.code not in register.REGISTER
    assert error.title in rendered and error.detail in rendered and error.hint in rendered


# --- U3.6: registry consistency — the import itself validated every code's grammar ---

def test_every_minted_code_is_a_tui_leaf_reading_as_sentences():
    minted = {
        errors.TUI_MISSING: "e.env.missing.tui.f",
        errors.COMMAND_MALFORMED: "e.input.format.command.f",
        errors.UNKNOWN_COMMAND: "e.input.format.command.verb.f",
        errors.NO_LOCKBOX_OPEN: "e.state.missing.session.lockbox.f",
        errors.NO_ACTIVE_FACET: "e.state.missing.session.facet.f",
        errors.FACET_NOT_MINE: "e.state.conflict.facet.theirs.f",
        errors.FACET_NOT_THEIRS: "e.state.conflict.facet.own.f",
        errors.CONFIRM_DECLINED: "e.input.missing.confirmation.f",
        errors.PASSCODE_UNCONFIRMED: "e.input.missing.confirmation.passcode.f",
        errors.RECOVERY_UNCONFIRMED: "e.input.missing.confirmation.recovery-code.f",
        errors.RECOVERY_NOT_SET: "e.input.missing.confirmation.recovery-code.legacy.f",
        errors.UNCHARACTERIZED: "e.input.format.identifier.f",
    }
    for entry, code in minted.items():
        assert entry.code == code
        assert entry.code.endswith(".f"), "every kernel-and-V1a obstacle is permanent"
        assert re.search(r"[.!?]$", entry.title), f"{code} title must be a sentence"
        assert entry.hint is not None, f"{code} must leave the reader able to act"
