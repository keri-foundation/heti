"""The TUI layer's error registry, and the one renderer every failure leaves through.

The library's refusals pass through with their own codes — codes classify by meaning and
never by origin, so where the REPL meets an obstacle the library already named, it raises
the identical code by importing it (``NO_SUCH_FACET``, ``AMBIGUOUS_ALIAS``, and every code
a ``Lockbox`` verb raises). What is minted here is only what is genuinely new at this
layer: the shape of a typed command, the session's own two pieces of state, and the two
obstacles the interface itself can hit (a missing optional dependency, a value entviz
cannot draw a pill for).

Every failure renders through :func:`render_error`: a stable symbolic code, complete
sentences, an explicit retryability line, and a hint — the Bakobo error standard
(``dev/standards/error-handling.md``), in utina's rendering shape.

What the library's refusals say on the way through is not what they say to a developer.
The prose comes from :mod:`heti.tui.register`, which looks the code up and re-renders the
sentences in the user register; the codes minted *here* need no such entry, because they
are written for a person where they are minted.
"""

from __future__ import annotations

from heti.errors import BakoboError, ErrorCode
from heti.tui.register import reword
from heti.tui.style import RED, Style

__all__ = [
    "ABANDON_DECLINED",
    "ALIAS_UNCOMPOSABLE",
    "AMBIGUOUS_CREDENTIAL",
    "AMBIGUOUS_REGISTRY",
    "AMBIGUOUS_SCHEMA",
    "COMMAND_MALFORMED",
    "CONFIG_MALFORMED",
    "CONFIG_UNREADABLE",
    "CONFIRM_DECLINED",
    "FACET_NOT_MINE",
    "FACET_NOT_THEIRS",
    "FILE_EXISTS",
    "FLAG_NOT_YOURS",
    "FLAG_REFUSED",
    "FORGET_DECLINED",
    "GROUP_SIGNING_UNBUILT",
    "NEEDS_THE_CEREMONY",
    "NO_ACTIVE_FACET",
    "NO_LOCKBOX_OPEN",
    "NO_REGISTRY",
    "NO_SUCH_REGISTRY",
    "RECOVERY_UNCONFIRMED",
    "RECOVERY_NOT_SET",
    "THROWAWAY_WITNESS_UNAVAILABLE",
    "TUI_MISSING",
    "UNCHARACTERIZED",
    "UNKNOWN_COMMAND",
    "WITNESS_IS_A_URL",
    "render_error",
]

# --- starting at all ---

TUI_MISSING = ErrorCode(
    "e.env.missing.tui.f",
    "The interactive pieces of heti are not installed, so I cannot start the terminal "
    "interface.",
    # uv is heti's single tool surface (this.i @d5r7mk), and the two forms are for the two
    # ways a person arrives here: working in a checkout, or having installed the package.
    hint="Run `uv sync --extra tui` in a checkout, or `uv pip install 'heti[tui]'` if you "
    "installed heti as a package, and then start heti again.",
)

# --- reading what a person typed ---

COMMAND_MALFORMED = ErrorCode(
    "e.input.format.command.f",
    "I could not read that command, so I did nothing.",
    detail="I could not read that command: {cause}.",
    args=("cause",),
    hint="Type `help` inside the session, or run `heti --help`, to see every command and "
         "the shape it takes.",
)

UNKNOWN_COMMAND = ErrorCode(
    # A child of the malformed-command leaf's family on purpose: a verb heti does not
    # speak IS-A command it could not read, decidable from the line alone.
    #
    # V0 listed every known command in the detail. V1a's surface grew the list past
    # ARG_CAP — the bound no echoed arg may exceed — so an ellipsized list is what it
    # would render now, and `help` already owns the full answer.
    "e.input.format.command.verb.f",
    "That is not a command I know, so I did nothing.",
    detail="I don't know the command {verb}.",
    args=("verb",),
    hint="Type `help` to see every command and what it does.",
)

# --- reading the settings a person wrote (`this.i` @7trt3us8) ---
#
# Both of these are a **typo**, and both read like one. The file is prose a human typed into an
# editor, so what a refusal owes them is which file, what is wrong with it, and the shape it
# should have had — never a parser's complaint on its own. Permanent, every time: nothing about
# asking again fixes a misspelled key.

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

# --- the session's own state ---

NO_LOCKBOX_OPEN = ErrorCode(
    "e.state.missing.session.lockbox.f",
    "No lockbox is open, so there is nothing for that command to work with.",
    hint="Open one with `open <path>`, or make a new one with `create <path>`.",
)

NO_ACTIVE_FACET = ErrorCode(
    # The code keeps the theory word (codes are API surface, matched by prefix and
    # never shown alone); the prose speaks the UI register: identifier, contact, alias.
    "e.state.missing.session.facet.f",
    "No identifier is active, so I don't know in which capacity you mean to act.",
    hint="Choose one with `use <alias>`; `identifiers` lists the ones you hold.",
)

FACET_NOT_MINE = ErrorCode(
    "e.state.conflict.facet.theirs.f",
    "That alias names somebody else's identifier, and you can only act as your own.",
    detail="The identifier answering to {alias} belongs to another party, and this "
           "lockbox holds no keys for it.",
    args=("alias",),
    hint="`identifiers` lists the ones you can act as.",
)

NOT_A_MEMBER_HERE = ErrorCode(
    # Acting for a multisig needs one of this lockbox's own identifiers to be a current member:
    # knowing the multisig as a contact is not taking part in it, and neither is having taken
    # part once (@6z382ntl, tick 6sad).
    "e.state.conflict.facet.notmember.f",
    "None of your identifiers takes part in that multisig now, so you cannot act for it.",
    detail="{alias} is a multisig this lockbox knows, but no identifier of yours is among the "
           "members its latest key event names.",
    args=("alias",),
    hint="`whois` on it says whether you took part earlier. A removed member keeps the record "
         "and loses the right to act.",
)

SEVERAL_MEMBERS_HERE = ErrorCode(
    "e.state.conflict.facet.members.f",
    "More than one of your identifiers takes part in that multisig, so I won't guess which is "
    "acting.",
    detail="{count} of your identifiers are current members of {alias}.",
    args=("alias", "count"),
    hint="`use` the identifier of yours that should act, then name the multisig again: the one "
         "you are acting as is the one that takes part.",
)

FACET_NOT_THEIRS = ErrorCode(
    # The mirror of FACET_NOT_MINE, for the acts that only apply to somebody else's
    # facet: confirming who is behind it, and fetching its history again. Distinct from
    # the library's ALREADY_MINE (`e.state.conflict.facet.mine.f`), which is about an
    # identifier arriving through the contacts door — this one is about a verb aimed
    # at the wrong kind of entry, decidable from session-side state.
    "e.state.conflict.facet.own.f",
    "That alias names your own identifier, and this act only applies to somebody "
    "else's.",
    detail="The identifier answering to {alias} is your own: {why}.",
    args=("alias", "why"),
    hint="`contacts` lists the parties this lockbox has resolved.",
)

NEEDS_THE_CEREMONY = ErrorCode(
    # The third member of the facet-kind family, and the one that refuses on what an
    # identifier IS rather than on whose it is. A multisig identifier can do everything a
    # single-signer one can; it simply cannot do any of it alone, so the act is not refused
    # but relocated — every message names the ceremony that performs it.
    #
    # Deliberately not a dispatch. `issue` could notice the acting identifier is a multisig
    # and quietly become a four-step ceremony needing other people's signatures, and that
    # is exactly the fact @2u7yextt ruled the screens must make visible rather than hide.
    "e.state.conflict.facet.multisig.f",
    "That identifier is a multisig, so this is not an act you can perform alone.",
    # The ceremony is named in the DETAIL and not in the hint, because only the title and
    # the detail are filled from the named values — a `{ceremony}` in the hint renders as
    # those eight literal characters, which is how this was first written and caught.
    #
    # `others` arrives already worded ("1 other person", "3 other people") rather than as a
    # bare count. A template cannot pluralize, and the count is not decoration: every screen
    # that says multisig also says how many others hold it, so the word is never left to be
    # read as shared key material (docs/tui-design.md §5).
    detail="{alias} is a multisig held with {others}, and {verb} commits the identifier, so "
           "it takes a signature from enough of them. The act that starts that is "
           "`{ceremony}`.",
    args=("alias", "others", "verb", "ceremony"),
    hint="That act writes a proposal for the others to review and sign, and `multisig "
         "assemble` finishes it once you have their signatures back.",
)

NOT_A_MULTISIG = ErrorCode(
    # The mirror of NEEDS_THE_CEREMONY, and the fourth member of the facet-kind family. That code
    # sends somebody holding a multisig to the ceremony; this one sends somebody holding an
    # identifier alone back to the verb that performs the act outright, because a ceremony over
    # an identifier nobody else holds has nobody to circulate a proposal to.
    #
    # A TUI code rather than a library one on purpose: the library's own SINGLY_CONTROLLED
    # refuses this for a REGISTRY, keyed by regid, and what is wrong here is the acting
    # identifier — which is a fact about the session and belongs to the surface that has one.
    "e.state.conflict.facet.solo.f",
    "That identifier is yours alone, so there is nobody to circulate a proposal to.",
    detail="{alias} is an identifier you hold by yourself. A ceremony collects other members' "
           "signatures, and there are none to collect, so {verb} is done outright with "
           "`{alone}`.",
    args=("alias", "verb", "alone"),
    hint="`identifiers` says which of yours are multisig and which are yours alone, and `use "
         "<alias>` switches between them.",
)

GROUP_SIGNING_UNBUILT = ErrorCode(
    # NOT a NEEDS_THE_CEREMONY: that code relocates an act to a ceremony that performs it,
    # and there is no ceremony to relocate this one to. Signing *as* a multisig is its own
    # ceremony over a payload rather than an event, and it is unbuilt (tick 2qbd).
    #
    # Refusing matters more here than it looks. GroupFacet.sign returns ONE member's
    # indexed signature, typed as the same bytes a single-signature facet returns — so a
    # grant produced this way would satisfy no verifier and nothing about it would say so.
    # A refusal a person can read beats an artifact that fails silently somewhere else.
    "e.feature.unsupported.multisig.sign.f",
    "Signing as a multisig identifier isn't built yet, so I can't produce this.",
    detail="{alias} is a multisig, and {verb} has to be signed by it. A multisig signature "
           "is collected from its members the way an event's signatures are, and heti has "
           "no ceremony for that yet — what it can produce alone is one member's signature, "
           "which no verifier would accept and which would not say why.",
    args=("alias", "verb"),
    hint="Act as an identifier you hold alone for this. `identifiers` shows which are "
         "which.",
)

# --- naming the registry a credential is issued in ---

NO_REGISTRY = ErrorCode(
    "e.state.missing.registry.f",
    "That identifier owns no registry, and a credential has to be issued in one.",
    detail="{alias} owns no registry. A registry is where an issuance is recorded, and "
           "where a revocation would later be recorded against it, so there is nowhere "
           "for this credential to live.",
    args=("alias",),
    hint="`registry create` makes one, and `registries` lists what you have.",
)

AMBIGUOUS_REGISTRY = ErrorCode(
    # heti never defaults a capacity (@3v6pr7st), and a registry is one of the same kind:
    # which registry a credential lives in is part of what a verifier checks, so choosing
    # for somebody would be choosing a fact about the credential rather than a convenience.
    "e.state.conflict.registry.choice.f",
    "That identifier owns more than one registry, so I won't choose which to issue in.",
    detail="{alias} owns {count} registries: {names}. Which one a credential lives in is "
           "part of what a verifier checks, so it is not something to guess at.",
    args=("alias", "count", "names"),
    hint="Name one with `--registry <alias-or-said>`; `registries` lists them.",
)

NO_SUCH_REGISTRY = ErrorCode(
    "e.state.missing.registry.named.f",
    "That identifier owns no registry by that name.",
    detail="Nothing {alias} owns answers to {given}.",
    args=("alias", "given"),
    hint="`registries` lists the ones you have, by alias and by SAID.",
)

# --- naming a witness, which is not the same as knowing where one lives ---

WITNESS_IS_A_URL = ErrorCode(
    # Under the library's own witness-designation family, because codes classify by
    # meaning and never by origin: this is one more way a witness can be named wrongly,
    # decidable from the typed line alone, exactly like `e.input.format.witness.aid.f`.
    "e.input.format.witness.url.f",
    "A witness is named here by its identifier, and an address is not one.",
    detail="{given} is an address. Designating a witness records who it is, permanently, "
           "and where it lives is a separate thing this lockbox learns and can relearn.",
    args=("given",),
    hint="Run `witness <url>` first: it learns where that witness lives and prints the "
         "identifier to name here.",
)

THROWAWAY_WITNESS_UNAVAILABLE = ErrorCode(
    # `env` rather than `self`: what did not deliver is keripy's witness machinery, which heti
    # depends on and does not implement — the same reading that puts the missing `tui` extra
    # under `env` above. Retryable, and not as a courtesy: what fails here is binding a port
    # and standing servers up on it, which can fail once and work the next time.
    "e.env.witness.throwaway.r",
    "I could not stand a temporary witness up, so there is nothing here to point an "
    "identifier at.",
    detail="Standing a temporary witness up did not work: {cause}.",
    args=("cause",),
    hint="Run `temp-witness` again — binding a port can fail once and work a moment later. "
         "If it keeps failing, run a witness that outlives this session and learn where it "
         "lives with `witness <url>` instead.",
)

# --- naming a schema, which a person does by the front of its SAID ---

AMBIGUOUS_SCHEMA = ErrorCode(
    # The schema-side sibling of the library's AMBIGUOUS_ALIAS, and minted here rather than
    # there because a prefix is an affordance of this surface: the library is addressed with
    # whole SAIDs, and only somebody typing needs the front of one to be enough.
    "e.state.conflict.schema.prefix.f",
    "More than one schema starts with that, so I won't guess which you meant.",
    detail="{count} schemas in this lockbox have a SAID starting {given}.",
    args=("count", "given"),
    hint="Type more of it — the ones that matched differ somewhere past what you typed. "
         "`schemas` lists every schema this lockbox knows about.",
)

# --- naming a credential, which a person also does by the front of its SAID ---

AMBIGUOUS_CREDENTIAL = ErrorCode(
    # The credential-side sibling of AMBIGUOUS_SCHEMA, minted here for the same reason: the
    # library is addressed with whole SAIDs, and only somebody typing needs a prefix at all.
    "e.state.conflict.credential.prefix.f",
    "More than one credential starts with that, so I won't guess which you meant.",
    detail="{count} credentials this identifier keeps have a SAID starting {given}.",
    args=("count", "given"),
    hint="Type more of it — the ones that matched differ somewhere past what you typed. "
         "`credentials` lists every one this identifier keeps.",
)

# --- the ceremonies' own obstacles ---

RECOVERY_UNCONFIRMED = ErrorCode(
    "e.input.missing.confirmation.recovery-code.f",
    "The recovery code was not confirmed, so the lockbox was not created.",
    hint="Run `create <path>` or `recovery` again, and copy the code exactly as shown.",
)

RECOVERY_NOT_SET = ErrorCode(
    "e.input.missing.confirmation.recovery-code.legacy.f",
    "The recovery code was not confirmed, so it was not set on this lockbox.",
    hint="Run `recovery` again and copy the code exactly as shown.",
)

CONFIRM_DECLINED = ErrorCode(
    "e.input.missing.confirmation.f",
    "That was not the word confirmed, so nothing was recorded.",
    hint="Run `confirm <alias>` again once you have compared the full value over a "
         "channel you trust, and type confirmed at the prompt.",
)

ABANDON_DECLINED = ErrorCode(
    # A sibling of the confirm ceremony's refusal rather than the same code: the same
    # obstacle in shape, and a different remedy to name, which is what a hint is for.
    "e.input.missing.confirmation.abandoned.f",
    "That was not the word abandoned, so that identifier's future is untouched.",
    hint="Run `abandon <alias>` again and type abandoned at the prompt, if giving up that "
         "identifier's future for good really is what you want.",
)

FORGET_DECLINED = ErrorCode(
    # A third sibling under the confirmation family. The obstacle has the same shape every
    # time — a word that was not typed — and the remedy is different every time, which is
    # exactly the split between a family and its leaves.
    "e.input.missing.confirmation.forgotten.f",
    "That was not the word forgotten, so this lockbox still keeps that credential.",
    hint="Run `forget <said>` again and type forgotten at the prompt. Forgetting drops your "
         "own copy and revokes nothing, so whoever else holds it is unaffected either way.",
)

# --- carrying a ceremony's bytes through a file, which is the caller's own transport ---

FILE_EXISTS = ErrorCode(
    "e.state.conflict.file.f",
    "Something is already at that path, so I wrote nothing.",
    detail="{path} is already there, and what is in it may be the only copy of somebody's "
           "ceremony.",
    args=("path",),
    hint="Name a path that is free, or add --force to write over that one deliberately.",
)

# --- the pill's fail-closed edge ([private reference] §1) ---

# --- naming an identifier ---

ALIAS_UNCOMPOSABLE = ErrorCode(
    # Minted here rather than reworded from the convention's own ValueError, which is written
    # for whoever is calling the library. Everything that trips this is something a person
    # typed at a prompt: an empty role, a name that was all punctuation, a language the
    # settings file names and heti has no localization for.
    "e.input.format.alias.f",
    "I could not make an alias out of that, so nothing was named.",
    detail="The convention refused it: {cause}.",
    args=("cause",),
    hint="An alias needs a role at least — what this identifier is for, in a word or two — and "
         "a subject unless it is your own. Punctuation and spaces are fine to type; they are "
         "smoothed out on the way in, but something has to survive them.",
)

FLAG_REFUSED = ErrorCode(
    # A sibling rather than a child: the parts are fine and the qualification is not, so the
    # remedy is a different one to name and that is what a hint is for.
    "e.input.format.alias.flag.f",
    "That flag cannot go on that alias, so nothing was changed.",
    detail="{cause}.",
    args=("cause",),
    hint="The flags are single digits, and heti knows 0 unverified, 1 pairwise, 4 unfit, "
         "5 second-hand, 6 test, 7 do-not-use, 8 retired and 9 compromised. Run `flags "
         "<alias>` to see what is on one now and what would clear it.",
)

FLAG_NOT_YOURS = ErrorCode(
    # A sibling of FLAG_REFUSED rather than a child: the digit is real and allowed on this
    # alias, and what is wrong is who is doing the editing. heti observes five of the eight,
    # and a hand edit would sit there until the next observation overwrote it — so the refusal
    # carries the act that actually decides the flag, which is what somebody wanted.
    "e.state.conflict.alias.flag.f",
    "heti keeps that flag up to date itself, so it is not one to edit by hand.",
    detail="Flag {digit} is maintained by heti, and it is cleared by {cleared}.",
    args=("digit", "cleared"),
    hint="`flags <alias>` says what every digit on a name means and what would clear it. The "
         "three that are yours to set are 1 pairwise, 5 second-hand and 7 do-not-use — the "
         "ones heti has no way to observe for itself.",
)

UNCHARACTERIZED = ErrorCode(
    "e.input.format.identifier.f",
    "That value is not an identifier I can recognize, so I drew nothing for it.",
    detail="I could not recognize {value} as any kind of identifier.",
    args=("value",),
    hint="A pill drawn from a value nothing could parse would be a picture of a value that "
         "is not there, so none is drawn at all; `whois <alias>` prints what this lockbox "
         "holds, whole.",
)


def render_error(error: BakoboError, style: Style) -> str:
    """An error as complete sentences, with its code and its retryability.

    The prose is whatever :func:`heti.tui.register.reword` says a person should read: the
    library's own sentences for a code this surface has no entry for, and the user register
    for one it does. The two lines that are never prose — the symbolic code and the
    retryability — come from the code itself, so a rewording can never disagree with them.

    The detail is shown only when it says more than the title — an absent detail template is
    filled with the title, on both sides of that lookup, and one sentence said twice reads as
    a stutter rather than emphasis.
    """
    title, detail, hint = reword(error)
    lines = [
        f"{style.banner('ERROR', RED)}  {error.code}",
        f"  {title}",
    ]
    if detail != title:
        lines.append(f"  {detail}")
    lines.append(
        "  Retrying may help: this condition is transient."
        if error.retryable
        else "  Retrying will not help: this condition is permanent."
    )
    if hint:
        lines.append(f"  {hint}")
    return "\n".join(lines) + "\n"
