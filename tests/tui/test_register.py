"""U9: the rewording table — the register change between the library and a screen.

The library's prose is developer-facing and stays that way (``dev/standards/error-handling.md``
§"Two audiences"); what a person reads is re-rendered from the same symbolic code and the same
named values. So these tests hold the table to three things: it **covers** every library code a
typed command can actually reach, it **speaks the user register** (never "facet", never "AID" —
docs/history/tui-design.md §5), and it re-renders from named values rather than editing a rendered
sentence, which is what makes the table the shape a localization catalog would have.

The person-reachable set below is the enumeration the coverage test asserts against. It is
written here rather than in the module so the table cannot mark its own homework — and it is
drawn by walking the TUI's own commands, not by listing the library's registry.
"""

import re

from heti.anchored.produce import errors as produce_errors
from heti.errors import BakoboError, ErrorCode
from heti.tui import errors as tui_errors
from heti.tui import register

# --- the enumeration: every library code a typed command can reach, and what reaches it ---
#
# Drawn by walking `heti.tui.commands.COMMANDS` into the library verbs each one calls, and
# keeping the codes those verbs raise. Three things are deliberately NOT here:
#
#   * codes only a *programmer* error raises — the library answers those with `TypeError`, not
#     `BakoboError`, so they never leave through the REPL's error door at all;
#   * codes belonging to verticals the command surface does not reach yet — issuing, revoking
#     and the IPEX ceremony (docs/history/tui-design.md §6, V4–V5). No typed line calls
#     `issue`, `revoke`, `grant`, `admit` or `spurn`, so none of their
#     refusals can appear on a screen. Two tiers are no longer among them: V2's `schemas`,
#     `schema` and `learn` reach the schema tier, and V3's `credential` re-verifies a retained
#     credential — which runs the whole `verify_acdc` judgment, so what it can refuse with is
#     a revocation and whatever gathering an issuer's key history needs;
#   * `UNENFORCEABLE_PERMISSIONS`, which only a platform whose permission bits do not decide
#     access can raise — and heti does not import on any such platform (@6u09gqsv, @43hnyugr);
#   * `LOCKBOX_CLOSED`, which the session model makes unreachable: `_adopt` closes the previous
#     lockbox only after the new one is open, and clears the active identifier with it, so no
#     command ever holds a closed one.
#
# A code reachable only over a lockbox some *other* heti consumer built is still reachable, and
# is marked (tier B) below — a person opening that lockbox in this TUI reads the same sentence.

PERSON_REACHABLE: dict[ErrorCode, str] = {
    # `open <path>`
    produce_errors.BAD_PASSCODE: "open: the passcode does not decrypt the store",
    produce_errors.NO_LOCKBOX: "open: nothing at that path is a lockbox",
    produce_errors.LOCKBOX_OPEN: "open/create: that path is already open in this session",
    produce_errors.LOCKBOX_HELD: "open/create/backup: another program on this machine has it",
    produce_errors.FILESYSTEM_REFUSED: "open/create, and every file a ceremony is carried in",
    produce_errors.REMOTE_FILESYSTEM: "open/create: the home is on a network filesystem",
    produce_errors.PERMISSIONS_NOT_KEPT: "restore: the destination's disk does not keep modes",
    produce_errors.UNVERIFIED_FILESYSTEM: "open/create: heti could not ask what filesystem the "
                                          "home is on",
    # `create <path>`
    produce_errors.MALFORMED_PASSCODE: "open: what was typed is not a passcode heti made",
    produce_errors.NO_PARENT: "create: the parent directory does not exist",
    produce_errors.LOCKBOX_EXISTS: "create: a lockbox is already there",
    # every command that names an entry: use, whois, status, kel, rename, confirm, refresh,
    # publish, rotate, abandon, delegation *, and mint's --witness/--delegator
    produce_errors.NO_SUCH_FACET: "any command that names an alias or an identifier prefix",
    produce_errors.AMBIGUOUS_ALIAS: "any command that names an alias two entries answer to",
    # `resolve <url>`, `refresh <alias>`
    produce_errors.OOBI_UNANSWERED: "resolve/refresh/witness: the address did not answer",
    produce_errors.ALREADY_MINE: "resolve: the OOBI names one of your own identifiers",
    produce_errors.PENDING_CORROBORATION: "resolve/refresh: too few witnesses answered",
    produce_errors.NO_OOBI: "refresh: the entry was written down and never resolved, so there "
                            "is no address to fetch from",
    # `remember <identifier> <alias>`
    produce_errors.MALFORMED_CONTACT: "remember: the value typed is not an identifier",
    produce_errors.TRANSFERABLE_CONTACT: "remember: that identifier's keys can move, so there "
                                         "is a key history to resolve",
    produce_errors.MISSING_KEL: "resolve/refresh/delegation accept: no key history reached",
    produce_errors.DUPLICITY: "resolve/refresh: the key history forks",
    # `schemas`, `schema <said-or-prefix>`, `learn <file-or-url-or-said>`
    produce_errors.UNKNOWN_SCHEMA: "schema/learn: nothing here answers to that SAID",
    produce_errors.MALFORMED_SCHEMA: "learn: the file or the address holds no self-naming schema",
    produce_errors.MISNAMED_SCHEMA: "learn: the address served a schema other than the one asked "
                                    "for",
    # `credentials`, `credential <said-or-prefix>`, `forget <said>`
    produce_errors.NOT_RETAINED: "credential/forget: this identifier keeps no copy of that one",
    produce_errors.ACDC_REVOKED: "credential: the standing check finds the issuer has revoked it",
    produce_errors.STALE_OBSERVATION: "credential: no gather could refresh what heti knows of "
                                      "the issuer's keys",
    # `witness <url>`, and every act that designates or reaches a witness
    produce_errors.NO_ENDPOINT: "witness/mint/rotate/publish: no address for a witness",
    # `mint [flags]`, `rotate <alias> [flags]`
    produce_errors.MALFORMED_WITNESS: "mint/rotate: --witness/--add named an unreadable value",
    produce_errors.TRANSFERABLE_WITNESS: "mint/rotate: a named witness can rotate its keys",
    produce_errors.DUPLICATE_WITNESS: "mint/rotate: the same witness named twice",
    produce_errors.UNDESIGNATED_WITNESS: "rotate: --cut named a witness that is not designated",
    produce_errors.WITNESS_CUT_AND_ADDED: "rotate: --cut and --add name the same witness",
    produce_errors.BAD_TOAD: "mint/rotate: --toad cannot be met by the witnesses named",
    produce_errors.PENDING_WITNESS: "mint/rotate/abandon/delegation approve: short of receipts",
    # `rotate`, `abandon`
    produce_errors.ABANDONED: "rotate/abandon: that identifier's history has already ended",
    produce_errors.ROTATION_DIGEST_MISMATCH: "rotate: the stored keys are not the committed ones",
    # `delegation request|approve|accept`
    produce_errors.NOT_DELEGATED: "delegation request/accept: the identifier has no delegator",
    produce_errors.PENDING_APPROVAL: "rotate/abandon/delegation accept: no approval on record",
    produce_errors.WRONG_DELEGATOR: "delegation approve: the request names another delegator",
    produce_errors.DELEGATION_FORBIDDEN: "delegation accept: the delegator carries DND",
    produce_errors.MALFORMED_REQUEST: "delegation approve: the file holds nothing to approve",
    produce_errors.UNSAFE_WITNESS_CHANGE: "delegation approve: the rotation replaces the pool",
    produce_errors.TRAIT_FORBIDS: "delegation approve, acting as an establishment-only "
                                  "identifier (tier B: minted by another heti consumer)",
    # `multisig propose|review|join|assemble`. The ninth of this tranche's codes is reachable
    # only because `--threshold` takes the JSON list a real vLEI configuration is written in:
    # a flag that refused brackets at the door would put NESTED_THRESHOLD out of reach, and an
    # entry for a code nothing can provoke is prose nobody reads.
    produce_errors.NESTED_THRESHOLD: "multisig propose: --threshold nests clauses in clauses",
    produce_errors.DUPLICATE_MEMBER: "multisig propose: --member named one member twice",
    produce_errors.NOT_IN_ROSTER: "multisig propose/join/assemble: the configuration does not "
                                  "name the identifier you are acting as",
    produce_errors.MULTI_KEY_MEMBER: "multisig propose: --member named an identifier that holds "
                                     "several keys, which is what refuses a multisig identifier "
                                     "as a member of another",
    produce_errors.BAD_SITH: "multisig propose: --threshold cannot be met by the members named",
    produce_errors.MALFORMED_PROPOSAL: "multisig review/join/assemble: the file holds no "
                                       "proposal I can read",
    produce_errors.WRONG_GROUP: "multisig assemble: a signature file from another ceremony",
    produce_errors.MEMBER_MOVED: "multisig join/assemble: a member's keys moved since the "
                                 "configuration was made",
    produce_errors.PENDING_SIGNATURES: "status/kel/use of a multisig identifier whose members "
                                       "have not finished signing",
    # `multisig rotate <alias> <file>` — the rotation ceremony, departures included. Each of
    # these is decidable from the typed line or from the group's own key state, so each is
    # something a person reaches by typing a rotation somebody has to read.
    produce_errors.CONTRADICTORY_DEPARTURE: "multisig rotate: one member named both as staying "
                                            "and as departing",
    produce_errors.NOT_A_MEMBER: "multisig rotate: --departing named somebody who holds no "
                                 "rotation authority to give up",
    produce_errors.NOBODY_REMAINS: "multisig rotate: every member departing, which would "
                                   "abandon the identifier",
    produce_errors.MEMBERS_NOT_ROTATED: "multisig rotate: the members have not rotated their "
                                        "own identifiers yet",
    produce_errors.CANNOT_EJECT: "multisig rotate: a roster that leaves out a member the "
                                 "rotation threshold cannot spare",
    produce_errors.WRONG_PRIOR: "multisig join/assemble: a rotation or an anchor that follows "
                                "an event this group's key history has moved past",
    produce_errors.DIVERGED_ROTATION: "multisig join/assemble: the same configuration derives a "
                                      "different rotation here",
    # `multisig issue|revoke` — the same ceremony over a TEL. WRONG_REGISTRY, UNSEALED_PROPOSAL,
    # UNOPENED_SALT and MISBLINDED_PROPOSAL are reached over a file somebody else composed, which
    # is the case they exist for: both halves of an artifact are the proposer's to choose, and so
    # are the sealed salts a member checks the blinded update with.
    produce_errors.DIVERGED_ACT: "multisig issue/revoke: this member has already signed a "
                                 "different act at that point in the history",
    produce_errors.WRONG_REGISTRY: "multisig review/join/assemble: the artifact's two halves "
                                   "name different registries",
    produce_errors.UNSEALED_PROPOSAL: "multisig join/assemble: the anchoring event seals "
                                      "something other than the registry event carried",
    produce_errors.UNOPENED_SALT: "multisig join: no sealed copy of the registry's salt opens "
                                  "with this member's keys (test_multisig_acts.py)",
    produce_errors.MISBLINDED_PROPOSAL: "multisig join: the blinded update does not reproduce "
                                        "from the salt for the credential shown "
                                        "(test_multisig_acts.py)",
    produce_errors.NOT_ISSUED: "revoke, multisig revoke: the registry does not record that "
                               "credential as issued",
    produce_errors.ALREADY_REVOKED: "revoke, multisig revoke: the registry already records it "
                                    "as revoked",
    produce_errors.SCHEMA_MISMATCH: "issue, multisig issue: the answers do not fit the schema "
                                    "named",
    produce_errors.ISSUANCE_OVERSIZE: "issue, multisig issue: the answers, a pasted document "
                                      "say, are past the issuance bound",
    produce_errors.SCHEMA_DIALECT: "issue, multisig issue, credential: the schema is not JSON "
                                   "Schema 2020-12",
    # `backup <path> [--secret] [--force]`
    produce_errors.MALFORMED_SECRET: "backup --secret, restore: the secret is not a passcode's form",
    produce_errors.ARCHIVE_EXISTS: "backup: a file is already at that path",
    # `restore <archive> <path>`
    produce_errors.BAD_SECRET: "restore: the secret does not open the archive",
    produce_errors.MALFORMED_ARCHIVE: "restore: not an archive, or one that has been altered",
    produce_errors.FOREIGN_ARCHIVE: "restore: an archive that is not one of heti's",
    produce_errors.UNSUPPORTED_BACKUP: "restore: a version this build does not restore",
}

_PLACEHOLDER = re.compile(r"\{(\w+)\}")

_THEORY = (
    (r"facet", re.IGNORECASE),  # the UI word is identifier, contact or alias
    # Uppercase and whole-word only. "said", "paid" and "afraid" are ordinary words, and SAID
    # is a term the interface is allowed: it names an artifact — a schema, a credential — and
    # not a party, so it carries none of the theory register's weight about who somebody is
    # (docs/history/tui-design.md §5). A screen still never says AID.
    (r"\bAIDs?\b", 0),
)


def _strings(wording: register.Wording) -> tuple[str, ...]:
    return tuple(text for text in (wording.title, wording.detail, wording.hint) if text)


# --- U9.1: coverage — a refusal that can reach a screen has prose for that screen ---

def test_every_person_reachable_code_has_an_entry():
    missing = sorted(
        entry.code for entry in PERSON_REACHABLE if entry.code not in register.REGISTER
    )
    assert missing == [], (
        "these codes can reach a screen with no rewording, so a person would read the "
        "library's developer prose"
    )


def test_the_table_rewords_nothing_a_command_cannot_reach():
    reachable = {entry.code for entry in PERSON_REACHABLE}
    assert sorted(set(register.REGISTER) - reachable) == [], (
        "an entry for a code no command reaches is prose nobody will ever read, and a typo "
        "in a key looks exactly the same"
    )


def test_the_tui_mints_its_own_prose_in_the_user_register_already():
    # The TUI's own codes are written for a person at the point they are minted, so an entry
    # for one would be a second place to change the same sentence.
    minted = {
        tui_errors.TUI_MISSING, tui_errors.COMMAND_MALFORMED, tui_errors.UNKNOWN_COMMAND,
        tui_errors.NO_LOCKBOX_OPEN, tui_errors.NO_ACTIVE_FACET, tui_errors.FACET_NOT_MINE,
        tui_errors.FACET_NOT_THEIRS, tui_errors.WITNESS_IS_A_URL,
        tui_errors.AMBIGUOUS_SCHEMA, tui_errors.AMBIGUOUS_CREDENTIAL,
        tui_errors.CONFIRM_DECLINED, tui_errors.ABANDON_DECLINED,
        tui_errors.FORGET_DECLINED, tui_errors.FILE_EXISTS,
        tui_errors.UNCHARACTERIZED, tui_errors.NOT_A_MULTISIG,
    }
    assert [entry.code for entry in minted if entry.code in register.REGISTER] == []


# --- U9.2: the register rule, mechanically enforced ---

def test_no_reworded_string_speaks_the_theory_register():
    for code, wording in register.REGISTER.items():
        for text in _strings(wording):
            for word, flags in _THEORY:
                assert not re.search(word, text, flags), (
                    f"{code} says {word!r}, which belongs to the API and never to a screen "
                    f"(docs/history/tui-design.md §5)"
                )


def test_no_reworded_hint_names_an_api_instead_of_a_command():
    # A hint's whole job is the next move, and at this surface a move is something typed. A
    # Python call reaching a screen is the failure this layer exists to prevent.
    for code, wording in register.REGISTER.items():
        assert not re.search(r"\w+\(\)", wording.hint), f"{code} hints at a call, not a command"


# --- U9.3: rendered from named values, so the table is a catalog and not a patch ---

def test_every_placeholder_is_a_value_that_codes_own_args_supply():
    named = {entry.code: set(entry.args) for entry in PERSON_REACHABLE}
    for code, wording in register.REGISTER.items():
        for text in _strings(wording):
            used = set(_PLACEHOLDER.findall(text))
            assert used <= named[code], (
                f"{code} interpolates {sorted(used - named[code])}, which nothing supplies"
            )


def test_every_entry_reads_as_complete_sentences_and_leaves_the_reader_able_to_act():
    for code, wording in register.REGISTER.items():
        assert wording.hint, f"{code} must say what to do next"
        for text in _strings(wording):
            # A sentence may open with a command in backticks — the TUI's own registry does
            # it — or with one of the values, which is a name rather than a word. Anything
            # else starting lowercase is a clause that lost its front half.
            assert re.match(r"[A-Z`{]", text), f"{code} has a fragment starting {text[:20]!r}"
            assert re.search(r"[.!?]$", text), f"{code} does not end {text[-20:]!r} as a sentence"


# --- U9.4: reword() — the join is the code, and the values come from the error ---

def test_a_reworded_code_renders_its_own_prose_from_the_errors_named_values():
    error = produce_errors.AMBIGUOUS_ALIAS(count=3, alias="marta")
    title, detail, hint = register.reword(error)
    assert title == register.REGISTER[error.code].title
    assert "3 identifiers" in detail and "marta" in detail
    assert "`find marta`" in hint  # the hint interpolates too, so it names the person's own line


def test_an_entry_with_no_detail_template_says_its_title_once():
    error = produce_errors.BAD_PASSCODE()
    title, detail, _ = register.reword(error)
    assert detail == title


def test_an_untranslated_code_degrades_to_the_librarys_own_sentence():
    # A refusal from the IPEX ceremony, which no typed line reaches yet.
    error = produce_errors.GRANT_SIG_MISMATCH(aid="ESENDER")
    assert error.code not in register.REGISTER
    assert register.reword(error) == (error.title, error.detail, error.hint)


def test_a_code_the_tui_minted_passes_through_untouched():
    error = tui_errors.NO_ACTIVE_FACET()
    assert register.reword(error) == (error.title, error.detail, error.hint)


def test_every_entry_renders_without_a_missing_value():
    # Every reachable code, raised with a stand-in for each of its own args: proof that no
    # template can raise at render time, which is the one way this layer could make a failure
    # worse than the failure it is rewording.
    for entry in PERSON_REACHABLE:
        error = BakoboError(entry, {name: f"<{name}>" for name in entry.args})
        title, detail, hint = register.reword(error)
        assert title and detail and hint
        assert "{" not in detail and "{" not in hint
